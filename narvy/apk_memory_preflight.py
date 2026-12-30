"""Size the decompiler's Java heap from the app size and the free memory."""

import ctypes
import logging
import os
import platform
import re
import struct
import zipfile
from typing import Iterable, NamedTuple, Optional, Sequence, Union

logger = logging.getLogger(__name__)

HEAP_MB_PER_CLASS = 0.050
HEAP_MB_PER_METHOD = 0.0073
HEAP_MB_PER_DEX_MB = 45.0

MIN_ESTIMATE_MB = 512

# Memory the JVM uses on top of the heap.
JVM_NONHEAP_FIXED_MB = 256
JVM_NONHEAP_PER_HEAP = 0.05
# Left free for the OS.
OS_HEADROOM_MB = 128

MIN_HEAP_MB = 256
HEAP_MARGIN = 2.0
DEFAULT_MIN_HEAP_MB = 1024
UNKNOWN_RAM_CAP_MB = 4096


class DexStats(NamedTuple):
    methods: int
    classes: int
    dex_files: int
    dex_bytes: int
    ok: bool  # False: header read failed


class HeapPlan(NamedTuple):
    xmx_mb: int  # -Xmx of the first run
    estimated_mb: int  # 0 = unknown
    available_mb: Optional[int]  # None = unknown
    requested_mb: Optional[int]  # --max-mem
    fit_mb: Optional[int]  # None = unknown
    stats: DexStats
    fits: bool
    note: str
    warning: str

    @property
    def xmx(self) -> str:
        return f"{self.xmx_mb}m"


def parse_mem_arg(value: str) -> Optional[int]:
    """'4g', '4096m' or '512k' in MB, or None."""
    if not value:
        return None
    m = re.fullmatch(r"\s*(\d+)\s*([kmgKMG]?)[bB]?\s*", str(value))
    if not m:
        return None
    n = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "g":
        return n * 1024
    if unit == "m":
        return n
    if unit == "k":
        return max(1, n // 1024)
    return max(1, n // (1024 * 1024))  # a bare number is bytes, as for java -Xmx


def is_auto(value) -> bool:
    return value is None or str(value).strip().lower() in ("", "auto")


def _linux_meminfo_available_mb(text: Optional[str] = None) -> Optional[int]:
    if text is None:
        try:
            with open("/proc/meminfo", "r") as f:
                text = f.read()
        except OSError:
            return None
    m = re.search(r"^MemAvailable:\s+(\d+)\s*kB", text, re.M)
    return int(m.group(1)) // 1024 if m else None


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except OSError:
        return None


def _cgroup_available_mb(root: str = "/sys/fs/cgroup",
                         proc_cgroup: Optional[str] = None) -> Optional[int]:
    """Memory left under the cgroup limit; in a container, /proc/meminfo shows the whole host."""
    if proc_cgroup is None:
        proc_cgroup = _read("/proc/self/cgroup") or ""
    best = None
    # Every ancestor's limit applies too.
    m = re.search(r"^0::(\S*)", proc_cgroup, re.M)
    if m:
        rel = m.group(1).strip("/")
        parts = rel.split("/") if rel else []
        for depth in range(len(parts), -1, -1):
            d = os.path.join(root, *parts[:depth]) if depth else root
            limit = _read(os.path.join(d, "memory.max"))
            if not limit or limit == "max" or not limit.isdigit():
                continue
            current = _read(os.path.join(d, "memory.current"))
            if not current or not current.isdigit():
                continue
            stat = _read(os.path.join(d, "memory.stat")) or ""
            im = re.search(r"^inactive_file (\d+)", stat, re.M)
            reclaimable = int(im.group(1)) if im else 0
            free = int(limit) - int(current) + reclaimable
            free_mb = max(0, min(free, int(limit)) // (1024 * 1024))
            best = free_mb if best is None else min(best, free_mb)
        return best
    for line in proc_cgroup.splitlines():
        fields = line.split(":", 2)
        if len(fields) == 3 and "memory" in fields[1].split(","):
            rel = fields[2].strip("/")
            for d in (os.path.join(root, "memory", rel), os.path.join(root, "memory")):
                limit = _read(os.path.join(d, "memory.limit_in_bytes"))
                usage = _read(os.path.join(d, "memory.usage_in_bytes"))
                if not (limit and usage and limit.isdigit() and usage.isdigit()):
                    continue
                if int(limit) >= (1 << 60):  # "unlimited" is a huge number
                    return None
                stat = _read(os.path.join(d, "memory.stat")) or ""
                im = re.search(r"^total_inactive_file (\d+)", stat, re.M)
                reclaimable = int(im.group(1)) if im else 0
                return max(0, int(limit) - int(usage) + reclaimable) // (1024 * 1024)
    return None


class _MemStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _windows_available_mb(stat: Optional[_MemStatusEx] = None) -> Optional[int]:
    """Bounded by the commit limit: past it, an allocation fails even with free RAM."""
    if stat is None:
        stat = _MemStatusEx()
        stat.dwLength = ctypes.sizeof(_MemStatusEx)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return None
    phys = int(stat.ullAvailPhys) // (1024 * 1024)
    commit = int(stat.ullAvailPageFile) // (1024 * 1024)
    if phys <= 0:
        return None
    return min(phys, commit) if commit > 0 else phys


def available_ram_mb() -> Optional[int]:
    """In MB, or None if unknown."""
    forced = os.environ.get("NARVY_ASSUME_AVAILABLE_MB", "").strip()
    if forced.isdigit():
        return int(forced)
    system = platform.system()
    try:
        if system == "Linux":
            host = _linux_meminfo_available_mb()
            cg = _cgroup_available_mb()
            known = [v for v in (host, cg) if v is not None]
            if known:
                return min(known)
        elif system == "Darwin":
            return _darwin_available_mb()
        elif system == "Windows":
            return _windows_available_mb()
        if hasattr(os, "sysconf") and "SC_AVPHYS_PAGES" in os.sysconf_names:
            return (os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")) // (1024 * 1024)
    except Exception as e:  # noqa: BLE001
        logger.debug(f"available_ram_mb() failed on {system}: {e}")
    return None


def _sysctl_int(name: str) -> Optional[int]:
    import subprocess
    try:
        out = subprocess.run(["sysctl", "-n", name], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return int(out) if out.isdigit() else None


def _vm_stat_available_mb(out: str) -> Optional[int]:
    page = 4096
    pm = re.search(r"page size of (\d+) bytes", out)
    if pm:
        page = int(pm.group(1))
    counts = dict(re.findall(r"^(.+?):\s+(\d+)\.", out, re.M))
    pages = sum(int(counts.get(k, 0)) for k in
                ("Pages free", "Pages inactive", "Pages speculative", "Pages purgeable"))
    if not pages:
        return None
    return (pages * page) // (1024 * 1024)


def _darwin_available_mb(memsize: Optional[int] = None, level: Optional[int] = None,
                         vm_stat_out: Optional[str] = None) -> Optional[int]:
    """vm_stat reads a few GB low, so it is only the fallback."""
    import subprocess
    if memsize is None:
        memsize = _sysctl_int("hw.memsize")
    if level is None:
        level = _sysctl_int("kern.memorystatus_level")
    from_level = None
    if memsize and level is not None and 0 < level <= 100:
        from_level = (memsize * level // 100) // (1024 * 1024)
    if vm_stat_out is None:
        try:
            vm_stat_out = subprocess.run(["vm_stat"], capture_output=True, text=True,
                                         encoding="utf-8", errors="replace", timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            vm_stat_out = ""
    from_pages = _vm_stat_available_mb(vm_stat_out or "")
    known = [v for v in (from_level, from_pages) if v is not None]
    return max(known) if known else None


def _is_app_dex(name: str) -> bool:
    base = name.rsplit("/", 1)[-1]
    if not (base.startswith("classes") and base.endswith(".dex")):
        return False
    depth = name.count("/")
    if depth == 0:
        return True
    return re.fullmatch(r"[^/]+/dex/classes\d*\.dex", name) is not None


def read_dex_stats(apk_path: str) -> DexStats:
    """Method and class counts from the DEX headers."""
    methods = classes = count = 0
    dex_bytes = 0
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for zi in zf.infolist():
                if not _is_app_dex(zi.filename):
                    continue
                try:
                    with zf.open(zi) as f:
                        hdr = f.read(112)
                except Exception:
                    continue
                if len(hdr) < 0x70 or hdr[:3] != b"dex":
                    continue
                m = struct.unpack_from("<I", hdr, 0x58)[0]
                c = struct.unpack_from("<I", hdr, 0x60)[0]
                # Corrupt header.
                if m > 5_000_000 or c > 1_000_000:
                    continue
                methods += m
                classes += c
                dex_bytes += zi.file_size
                count += 1
    except Exception as e:  # noqa: BLE001
        logger.debug(f"read_dex_stats({apk_path}) failed: {e}")
        return DexStats(0, 0, 0, 0, ok=False)
    return DexStats(methods, classes, count, dex_bytes, ok=count > 0)


def read_dex_stats_all(paths: Iterable[str]) -> DexStats:
    total = DexStats(0, 0, 0, 0, ok=False)
    for p in paths:
        s = read_dex_stats(p)
        if s.ok:
            total = DexStats(total.methods + s.methods, total.classes + s.classes,
                             total.dex_files + s.dex_files, total.dex_bytes + s.dex_bytes, ok=True)
    return total


def _raw_estimate_mb(stats: DexStats) -> int:
    if not stats.ok:
        return 0
    return int(max(
        stats.classes * HEAP_MB_PER_CLASS,
        stats.methods * HEAP_MB_PER_METHOD,
        (stats.dex_bytes / (1024 * 1024)) * HEAP_MB_PER_DEX_MB,
    ))


def estimate_heap_mb(stats: DexStats) -> int:
    if not stats.ok:
        return 0
    return max(MIN_ESTIMATE_MB, _raw_estimate_mb(stats))


NEED_FACTOR = 1.5


def needed_heap_mb(stats: DexStats) -> int:
    raw = _raw_estimate_mb(stats)
    return max(MIN_HEAP_MB, int(raw * NEED_FACTOR)) if raw else 0


def fmt_mb(mb: Optional[int]) -> str:
    if mb is None:
        return "unknown"
    if mb >= 1024:
        return f"{mb / 1024:.1f} GB"
    return f"{mb} MB"


_fmt_mb = fmt_mb


def jvm_resident_mb(xmx_mb: int) -> int:
    return int(xmx_mb * (1 + JVM_NONHEAP_PER_HEAP) + JVM_NONHEAP_FIXED_MB)


def heap_that_fits_mb(available_mb: Optional[int]) -> Optional[int]:
    if available_mb is None:
        return None
    room = available_mb - OS_HEADROOM_MB - JVM_NONHEAP_FIXED_MB
    return max(0, int(room / (1 + JVM_NONHEAP_PER_HEAP)))


def _round_down(mb: int, step: int = 64) -> int:
    return max(step, (mb // step) * step)


def app_scale(stats: DexStats) -> str:
    return (f"~{stats.methods:,} methods / ~{stats.classes:,} classes across "
            f"{stats.dex_files} DEX file(s), {stats.dex_bytes / (1024 * 1024):.0f} MB of bytecode")


_MEASURE = object()


def plan_heap(apk_paths: Union[str, Sequence[str]], max_mem: Optional[str] = None,
              available_mb=_MEASURE, stats: Optional[DexStats] = None) -> HeapPlan:
    """Never refuses: at worst, a warning and the largest heap that fits."""
    if isinstance(apk_paths, str):
        apk_paths = [apk_paths]
    if stats is None:
        stats = read_dex_stats_all(apk_paths)
    requested = None if is_auto(max_mem) else parse_mem_arg(max_mem)
    if available_mb is _MEASURE:
        available_mb = available_ram_mb()
    est = estimate_heap_mb(stats)
    fit = heap_that_fits_mb(available_mb)

    target = max(DEFAULT_MIN_HEAP_MB, int(est * HEAP_MARGIN)) if est else UNKNOWN_RAM_CAP_MB
    caps = [target]
    if requested:
        caps.append(requested)
    if fit is not None:
        caps.append(fit)
    elif not requested:
        caps.append(UNKNOWN_RAM_CAP_MB)
    xmx = min(caps)
    xmx = max(MIN_HEAP_MB, _round_down(xmx))
    if requested and requested < MIN_HEAP_MB:
        xmx = requested

    need = needed_heap_mb(stats)
    fits = not need or xmx >= need
    note = ""
    warning = ""
    if need and not fits:
        if requested and requested == xmx and (fit is None or fit >= need):
            warning = (
                f"--max-mem {max_mem} is below the ~{fmt_mb(need)} of Java heap this app is "
                f"estimated to need ({app_scale(stats)}). Trying anyway; if the decompiler runs out of "
                f"memory, re-run without --max-mem so Narvy sizes the heap itself."
            )
        else:
            warning = (
                f"This app is estimated to need ~{fmt_mb(need)} of Java heap ({app_scale(stats)}), "
                f"but only {fmt_mb(available_mb)} of memory is free right now, which leaves room "
                f"for a {fmt_mb(xmx)} heap. Trying with that; closing other apps (browsers, IDEs) "
                f"before the scan gives it more room."
            )
    elif requested and xmx < requested:
        why = ("free memory" if fit is not None and fit <= target else "the app's size")
        note = (f"Decompiler heap: {fmt_mb(xmx)} (sized to {why}; this app needs about {fmt_mb(need or est)}, "
                f"--max-mem {max_mem} is the upper limit).")
    return HeapPlan(xmx, est, available_mb, requested, fit, stats, fits, note, warning)


def check_memory_preflight(apk_path, max_mem=None, available_mb=_MEASURE) -> HeapPlan:
    return plan_heap(apk_path, max_mem, available_mb=available_mb)
