import subprocess
import os
import platform
import re
import shlex
import shutil
import zipfile
import logging

import requests  # noqa: F401 - patched by tests

from narvy import externals, tool_downloads, tool_log, tool_state
from narvy.proc import run_tree

from .apk_memory_preflight import (
    MIN_HEAP_MB,
    app_scale,
    available_ram_mb,
    check_memory_preflight,
    fmt_mb,
    heap_that_fits_mb,
    is_auto,
    needed_heap_mb,
    parse_mem_arg,
    plan_heap,
)

logger = logging.getLogger(__name__)

DECOMP_VERSION = externals.DECOMPILER_VERSION
DECOMP_URL = externals.DECOMPILER_URL
TOOLS_DIR = os.path.expanduser("~/.narvy/tools")
DECOMP_HOME = os.path.join(TOOLS_DIR, f"decompiler-{DECOMP_VERSION}")
_IS_WINDOWS = platform.system() == "Windows"
_IS_MAC = platform.system() == "Darwin"
_DECOMP_EXE = externals.DECOMPILER_EXE_WIN if _IS_WINDOWS else externals.DECOMPILER_EXE
DECOMP_BIN = os.path.join(DECOMP_HOME, "bin", _DECOMP_EXE)

DECOMP_ARTIFACT = tool_downloads.Artifact(
    tool=f"decompiler {DECOMP_VERSION}",
    url=DECOMP_URL,
    sha256=externals.DECOMPILER_SHA256,
    size=externals.DECOMPILER_SIZE,
    kind="zip",
    install_check=dict(externals.DECOMPILER_INSTALL_CHECK),
)

_JRE_MAJOR = "17"
JRE_RELEASE = externals.JRE_RELEASE
_JRE_FILE_VERSION = externals.JRE_FILE_VERSION
_JRE_OS = "windows" if _IS_WINDOWS else ("mac" if _IS_MAC else "linux")
# No Windows ARM build: Windows on ARM emulates x64.
_JRE_ARCH = (
    "aarch64"
    if not _IS_WINDOWS and platform.machine().lower() in ("arm64", "aarch64")
    else "x64"
)
# (os, arch) -> (sha256, size)
JRE_PINS = {
    ("linux", "x64"): ("5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009", 46737725),
    ("linux", "aarch64"): ("ed968eb2cde06ba38c3d957956cab7faced9181aaeebed4904f89e2e6efa8d11", 46121315),
    ("mac", "x64"): ("5b92ba9954ca63470e896cb50acd17c94dc95d03208803617d04dc53ea2c845b", 37728126),
    ("mac", "aarch64"): ("398046289ca1acef2d3800d74c55a31f08b2fee32a17ee7c1c4e4ad7489f8311", 42828495),
    ("windows", "x64"): ("739d8f2fd286dc2736d55cc8c9260980baefd275ad48cda242335bb0f08e0795", 43874958),
}


def jre_artifact(os_name=None, arch=None):
    os_name = os_name or _JRE_OS
    arch = arch or _JRE_ARCH
    machine = platform.machine().lower()
    if os_name == "linux" and machine not in ("x86_64", "amd64", "arm64", "aarch64"):
        arch = machine or "unknown"
    pin = JRE_PINS.get((os_name, arch))
    if pin is None:
        raise tool_downloads.NoPinnedArtifact(
            f"no checksum-pinned Java runtime for {os_name}/{arch}. "
            "Install a Java runtime 11+ yourself and put it on PATH.")
    ext = "zip" if os_name == "windows" else "tar.gz"
    return tool_downloads.Artifact(tool=f"Java runtime {JRE_RELEASE[4:]}",
                                   url=externals.jre_url(os_name, arch, ext),
                                   sha256=pin[0], size=pin[1], kind=ext)


JRE_HOME = os.path.join(TOOLS_DIR, f"jre-{_JRE_FILE_VERSION}")


# Set by --offline.
OFFLINE = False
LAST_FAILURE_KIND = None


class ToolMissingOffline(RuntimeError):
    pass


def _offline_refuse(tool: str) -> None:
    if OFFLINE:
        raise ToolMissingOffline(
            f"{tool} is not installed and --offline forbids downloading it. "
            f"Run `narvy doctor` once while online (it downloads it to {TOOLS_DIR}), "
            f"then scan with --offline again.")


def _download_decomp(notify=None):
    _offline_refuse(f"decompiler {DECOMP_VERSION}")

    def _post(staging):
        launcher = os.path.join(staging, "bin", _DECOMP_EXE)
        if not os.path.isfile(launcher):
            raise RuntimeError(f"decompiler archive has no {launcher!r} - unexpected layout")
        if not _IS_WINDOWS:
            tool_downloads.make_executable(launcher)

    tool_downloads.install(DECOMP_ARTIFACT, DECOMP_HOME, timeout=120, notify=notify,
                           post_extract=_post)


def resolve_decomp_binary(notify=None):
    on_path = shutil.which(externals.DECOMPILER_EXE)
    if on_path:
        return on_path
    if os.path.exists(DECOMP_BIN) and tool_downloads.is_installed(DECOMP_HOME, DECOMP_ARTIFACT):
        return DECOMP_BIN
    _download_decomp(notify)
    return DECOMP_BIN


def _java_major_version(java_bin):
    try:
        result = subprocess.run([java_bin, "-version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
    except Exception:
        return None
    out = result.stderr or result.stdout or ""
    m = re.search(r'version "(\d+)(?:\.(\d+))?', out)
    if not m:
        return None
    major = int(m.group(1))
    if major == 1 and m.group(2):  # old "1.x" scheme
        major = int(m.group(2))
    return major


def _jre_bin_dir(home=None):
    home = home or JRE_HOME
    if not os.path.isdir(home):
        return None
    for entry in sorted(os.listdir(home)):
        # macOS: Contents/Home/bin.
        for sub in (("bin",), ("Contents", "Home", "bin")):
            candidate = os.path.join(home, entry, *sub)
            if os.path.isdir(candidate):
                return candidate
    return None


def _download_jre(notify=None):
    _offline_refuse(f"Java 11+ (no usable system Java; JRE {_JRE_MAJOR})")
    art = jre_artifact()
    holder = {}

    def _post(staging):
        bin_dir = _jre_bin_dir(staging)
        if not bin_dir:
            raise RuntimeError("JRE archive has no bin/ dir inside - unexpected layout")
        if not _IS_WINDOWS:
            tool_downloads.make_executable(os.path.join(bin_dir, "java"))
        holder["rel"] = os.path.relpath(bin_dir, staging)

    tool_downloads.install(art, JRE_HOME, timeout=180, notify=notify, post_extract=_post)
    return os.path.join(JRE_HOME, holder["rel"]) if "rel" in holder else _jre_bin_dir()


def system_java_ok():
    system_java = shutil.which("java")
    return bool(system_java and (_java_major_version(system_java) or 0) >= 11)


def resolve_java_home(notify=None):
    if system_java_ok():
        return None

    bin_dir = _jre_bin_dir()
    if bin_dir and tool_downloads.marker_ok(JRE_HOME, jre_artifact()):
        java = os.path.join(bin_dir, "java.exe" if _IS_WINDOWS else "java")
        if (_java_major_version(java) or 0) >= 11:
            return bin_dir
        logger.warning(f"The cached JRE in {JRE_HOME} does not run here - downloading a fresh one")

    return _download_jre(notify)


def resolve_tools(notify=None):
    """A failed tool is returned as its exception."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="narvy-tools") as pool:
        fj = pool.submit(resolve_decomp_binary, notify)
        fr = pool.submit(resolve_java_home, notify)
        out = []
        for f in (fj, fr):
            try:
                out.append(f.result())
            except KeyboardInterrupt:
                raise
            except BaseException as e:  # noqa: BLE001
                out.append(e)
    return out[0], out[1]


def _decomp_cmd(decomp_bin, extra_args):
    """On Windows, cmd /s /c needs the whole line in one extra pair of quotes."""
    if _IS_WINDOWS and decomp_bin.lower().endswith((".bat", ".cmd")):
        return 'cmd /d /s /c "' + subprocess.list2cmdline([decomp_bin] + list(extra_args)) + '"'
    return [decomp_bin] + list(extra_args)


def _cmd_text(cmd):
    if isinstance(cmd, str):
        return cmd
    return " ".join(["decompiler"] + [str(c) for c in cmd[1:]])


def _validate_apk_zip(apk_path: str):
    """None if it looks like an Android package, else an error. The decompiler exits 0 on others."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
    except zipfile.BadZipFile as e:
        return f"Could not open {apk_path} as a zip archive: {e}. Not a valid APK/AAB?"
    except OSError as e:
        return f"Could not read {apk_path}: {e}"

    if not names:
        return f"{apk_path} is an empty archive (0 entries) - not a valid APK/AAB."

    has_manifest_or_dex = any(
        n.endswith("AndroidManifest.xml") or n.endswith(".dex") for n in names
    )
    if not has_manifest_or_dex:
        return (
            f"{apk_path} doesn't look like a valid APK/AAB - no AndroidManifest.xml "
            f"or .dex file found anywhere in the archive (found {len(names)} other "
            f"entries). If this is meant to be an Android app, check the file wasn't "
            f"truncated or is the wrong file."
        )
    return None


LAST_HEAP_NOTE = None
LAST_PARTIAL_NOTE = None
LAST_ATTEMPTS = []

_HEAP_OOM_MARKERS = (
    "java.lang.OutOfMemoryError: Java heap space",
    "java.lang.OutOfMemoryError: GC overhead limit exceeded",
    "Terminating due to java.lang.OutOfMemoryError",
    "OutOfMemoryError: Java heap space",
)
# The OS refused the memory: only a smaller heap can work.
_NATIVE_OOM_MARKERS = (
    "There is insufficient memory for the Java Runtime Environment",
    "Native memory allocation (mmap) failed",
    "Native memory allocation (malloc) failed",
    "Could not reserve enough space for",
    "unable to create native thread",
    "Cannot allocate memory",
    "Error occurred during initialization of VM",
)


def _count_sources(output_dir):
    n = 0
    for _root, _dirs, files in os.walk(output_dir):
        n += sum(1 for f in files if f.endswith((".java", ".kt")))
    return n


def _classify_failure(returncode, output):
    if any(m in output for m in _NATIVE_OOM_MARKERS):
        return "native"
    if any(m in output for m in _HEAP_OOM_MARKERS) or "OutOfMemoryError" in output:
        return "heap"
    # SIGKILL, directly or through a shell.
    if returncode in (-9, 137):
        return "native"
    return "other"


def _decomp_env(xmx_mb, jre_bin_dir):
    env = os.environ.copy()
    # Without -Xms, the launcher's own 256M stops a smaller heap from starting.
    opts = f'-Xms{min(256, xmx_mb)}m -Xmx{xmx_mb}m -XX:+ExitOnOutOfMemoryError'
    state = tool_state.state_dir(tool_state.DECOMPILER)
    env.update(tool_state.xdg_env(state))
    if platform.system() == "Darwin":
        # The launcher evals its options.
        opts += ' -Duser.home=' + shlex.quote(state)
    env[externals.DECOMPILER_OPTS_ENV] = opts
    if jre_bin_dir:
        env['JAVA_HOME'] = os.path.dirname(jre_bin_dir)
        env['PATH'] = jre_bin_dir + os.pathsep + env.get('PATH', '')
    else:
        # decompiler.bat prefers JAVA_HOME to PATH: drop a stale one.
        java_home = env.get('JAVA_HOME')
        if java_home:
            candidate = os.path.join(java_home, 'bin', 'java.exe' if _IS_WINDOWS else 'java')
            if not os.path.isfile(candidate) or (_java_major_version(candidate) or 0) < 11:
                logger.warning(f"JAVA_HOME ({java_home}) is broken or too old - ignoring it for this scan only, falling back to PATH java")
                del env['JAVA_HOME']
    return env


def _run_decomp_once(decomp_bin, jre_bin_dir, apk_path, output_dir, extra_inputs, xmx_mb, threads):
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir, ignore_errors=True)
    os.makedirs(output_dir, exist_ok=True)
    args = ['--output-dir', output_dir, '--show-bad-code']
    if threads:
        args += ['-j', str(threads)]
    cmd = _decomp_cmd(decomp_bin, args + [apk_path] + list(extra_inputs or []))
    rec = {"xmx_mb": xmx_mb, "threads": threads, "cmd": cmd, "timed_out": False}
    try:
        proc = run_tree(cmd, timeout=900, env=_decomp_env(xmx_mb, jre_bin_dir))
    except subprocess.TimeoutExpired:
        rec.update(ok=False, kind="timeout", returncode=None, output="", sources=0, timed_out=True)
        return rec
    rc = getattr(proc, "returncode", 0) or 0
    output = (getattr(proc, "stdout", "") or "") + (getattr(proc, "stderr", "") or "")
    rec.update(returncode=rc, output=output, stdout=getattr(proc, "stdout", "") or "",
               stderr=getattr(proc, "stderr", "") or "")
    rec["sources"] = _count_sources(output_dir)
    kind = _classify_failure(rc, output) if rc != 0 or "OutOfMemoryError" in output else None
    if kind is None and "unable to create native thread" in output:
        kind = "native"
    rec["kind"] = kind
    rec["ok"] = rc == 0 and kind is None
    return rec


def _retry_heap(first, plan, requested_mb):
    """(xmx_mb, threads), or None when no retry can help."""
    xmx = first["xmx_mb"]
    if first["kind"] == "heap":
        fit_now = heap_that_fits_mb(available_ram_mb())
        caps = [c for c in (requested_mb, fit_now) if c]
        bigger = min(caps) if caps else None
        if bigger and (bigger // 64) * 64 >= int(xmx * 1.25):
            return (bigger // 64) * 64, None
        # Fewer threads do not help here.
        return None
    if first["kind"] == "native":
        smaller = max(MIN_HEAP_MB, ((int(xmx * 0.6)) // 64) * 64)
        if smaller < xmx:
            return smaller, 1
        return xmx, 1
    return None


def _failure_message(apk_path, attempts, plan):
    last = attempts[-1]
    if last.get("timed_out"):
        return (
            f"Decompiler timed out after 900s decompiling {apk_path}. Large/obfuscated "
            "APKs can take longer - this is a hard ceiling, not currently configurable."
        )
    tried = ", then ".join(
        f"{fmt_mb(a['xmx_mb'])} heap" + (f" with {a['threads']} thread" if a.get("threads") else "")
        for a in attempts)
    if last["kind"] in ("heap", "native"):
        st = plan.stats
        size = f" ({app_scale(st)})" if st.ok else ""
        avail = available_ram_mb()
        if last["kind"] == "heap":
            head = f"Decompiler ran out of Java heap decompiling this app{size}. Tried: {tried}."
        else:
            head = (f"The operating system could not give the decompiler the memory it asked for{size}. "
                    f"Tried: {tried}.")
            if last["returncode"] in (-9, 137):
                head += (" (The process was killed with SIGKILL: the OS out-of-memory killer, a "
                         "container/cgroup memory limit or a CI runner's cap. Check "
                         "`dmesg -T | grep -i oom` and your container/CI limits.)")
        lines = [head]
        need = needed_heap_mb(plan.stats)
        if need:
            lines.append(f"This app is estimated to need about {fmt_mb(need)} of Java heap; "
                         f"{fmt_mb(avail)} of memory is free right now.")
        lines.append("Options:")
        lines.append("  - close other apps (browsers, IDEs, emulators) and re-run: the heap is sized "
                     "from the memory free at the start of the scan")
        if plan.requested_mb:
            lines.append(f"  - drop --max-mem {fmt_mb(plan.requested_mb)} (or raise it) so the heap "
                         f"can grow to what is free")
        lines.append("  - scan on a machine with more free memory, or upload the app from your "
                     "Narvy dashboard for a hosted scan")
        return "\n".join(lines)
    parts = [f"Decompilation failed (exit code {last['returncode']}). Run `narvy doctor` to check this machine."]
    if last["returncode"] == 0 and last.get("sources", 0) == 0:
        parts.insert(0, "Decompiler exited without error but wrote no Java sources, so there is "
                        "nothing to analyse (reported as a failure, not as a clean scan).")
    return "\n".join(parts)


def decompile_apk(apk_path: str, output_dir: str, max_mem: str = None, force: bool = False,
                  extra_inputs=None, notify=None):
    """(success, error_detail). Retries once when memory runs out."""
    validation_error = _validate_apk_zip(apk_path)
    if validation_error:
        return False, validation_error

    global LAST_HEAP_NOTE, LAST_PARTIAL_NOTE, LAST_ATTEMPTS, LAST_FAILURE_KIND
    LAST_HEAP_NOTE = LAST_PARTIAL_NOTE = None
    LAST_ATTEMPTS = []
    LAST_FAILURE_KIND = None

    def _say(level, text):
        if notify and text:
            try:
                notify(level, text)
            except Exception:  # noqa: BLE001
                logger.debug("notify failed", exc_info=True)

    inputs = [apk_path] + list(extra_inputs or [])
    plan = plan_heap(inputs, max_mem)
    requested_mb = plan.requested_mb
    if force and requested_mb:
        xmx = requested_mb
    else:
        xmx = plan.xmx_mb
        _say("warning", plan.warning)

    def _dl_note(text):
        _say("note", text)

    decomp_bin, jre_bin_dir = resolve_tools(_dl_note)
    for res in (decomp_bin, jre_bin_dir):
        if isinstance(res, ToolMissingOffline):
            LAST_FAILURE_KIND = "tool_missing_offline"
            return False, str(res)
    if isinstance(decomp_bin, BaseException):
        if not isinstance(decomp_bin, Exception):
            raise decomp_bin
        return False, f"Could not obtain decompiler: {str(decomp_bin).rstrip('.')}. Run `narvy doctor` to check your setup."
    if isinstance(jre_bin_dir, BaseException):
        if not isinstance(jre_bin_dir, Exception):
            raise jre_bin_dir
        return False, (
            f"No usable Java found, and auto-downloading one failed: {str(jre_bin_dir).rstrip('.')}. "
            "Check your internet connection can reach github.com, "
            "or install a Java runtime 11+ yourself "
            "and put it on PATH. Run `narvy doctor` to check your setup."
        )

    try:
        first = _run_decomp_once(decomp_bin, jre_bin_dir, apk_path, output_dir, extra_inputs, xmx, None)
    except FileNotFoundError as e:
        return False, (
            f"Could not launch the decompiler: {e.strerror or e}. Run `narvy doctor` "
            "to check your setup, or delete ~/.narvy/tools and re-run "
            "to force a clean re-download."
        )
    attempts = [first]
    if not first["ok"] and not force:
        retry = _retry_heap(first, plan, requested_mb)
        if retry:
            r_xmx, r_threads = retry
            what = "ran out of Java heap" if first["kind"] == "heap" else "was refused memory by the OS"
            _say("warning", f"Decompiler {what} at a {fmt_mb(xmx)} heap; retrying once with "
                            f"{fmt_mb(r_xmx)}" + (f" and {r_threads} worker thread" if r_threads else "")
                            + ".")
            attempts.append(_run_decomp_once(decomp_bin, jre_bin_dir, apk_path, output_dir,
                                           extra_inputs, r_xmx, r_threads))
    LAST_ATTEMPTS = [{k: a.get(k) for k in ("xmx_mb", "threads", "returncode", "kind", "sources", "ok")}
                     for a in attempts]
    final = attempts[-1]
    if final["ok"] and plan.stats.ok and plan.stats.classes > 0 and final.get("sources", 0) == 0:
        final["ok"] = False
        final["kind"] = "other"
    if not final["ok"]:
        log = tool_log.write("decompiler", *(
            f"Command: {_cmd_text(a['cmd'])}\nExit code: {a.get('returncode')}\n"
            f"stdout:\n{a.get('stdout') or ''}\nstderr:\n{a.get('stderr') or ''}" for a in attempts))
        return False, "\n".join(filter(None, (_failure_message(apk_path, attempts, plan), tool_log.details(log))))

    used = final["xmx_mb"]
    bits = [f"Decompiler heap {fmt_mb(used)}"]
    if needed_heap_mb(plan.stats):
        bits.append(f"app needs ~{fmt_mb(needed_heap_mb(plan.stats))}")
    if plan.available_mb is not None:
        bits.append(f"{fmt_mb(plan.available_mb)} free at start")
    if requested_mb and used < requested_mb:
        bits.append(f"--max-mem {fmt_mb(requested_mb)} is the upper limit")
    if len(attempts) > 1:
        bits.append(f"succeeded on retry after the {fmt_mb(attempts[0]['xmx_mb'])} run failed")
    note = "; ".join(bits) + "."
    m = re.search(r"finished with errors, count: (\d+)", final.get("output") or "")
    if m and int(m.group(1)):
        LAST_PARTIAL_NOTE = (f"Decompiler could not fully decompile {int(m.group(1))} method(s); they are kept "
                             f"as low-level code, so findings inside them may be missed.")
        note += " " + LAST_PARTIAL_NOTE
    LAST_HEAP_NOTE = note
    return True, ""
