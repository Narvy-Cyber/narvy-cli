import subprocess
import os
import platform
import re
import shutil
import zipfile
import logging

import requests  # noqa: F401 - tests patch decompiler.requests.get

from narvy import tool_downloads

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

JADX_VERSION = "1.5.0"
JADX_URL = f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"
TOOLS_DIR = os.path.expanduser("~/.narvy/tools")
JADX_HOME = os.path.join(TOOLS_DIR, f"jadx-{JADX_VERSION}")
_IS_WINDOWS = platform.system() == "Windows"
_IS_MAC = platform.system() == "Darwin"
# jadx ships a Unix shell script and a Windows .bat; the .bat avoids WinError 193.
JADX_BIN = os.path.join(JADX_HOME, "bin", "jadx.bat" if _IS_WINDOWS else "jadx")

# One archive for every platform (a Java app). jadx publishes no checksum file
# for 1.5.0: the hash is the one of the release asset (see tool_downloads).
JADX_ARTIFACT = tool_downloads.Artifact(
    tool=f"jadx {JADX_VERSION}",
    url=JADX_URL,
    sha256="c5a713fa4800cbb9e6df85ced1bef95ba329040c95cb87d54465f108483e4ef9",
    size=104967983,
    kind="zip",
    install_check={
        f"lib/jadx-{JADX_VERSION}-all.jar": "c1290292e17ff6dcaa030d38b9173794c3eda4b844eaa90d17e82f9a8ab4429f",
        "bin/jadx": "3a615ef8b55b4d577783230402016394a0fed7b99bf003ed813a2806c39a406c",
        "bin/jadx.bat": "91fd0bfd3e1cb2fb38d5339154cbe7816814a01ea7f4290633829afb595495d4",
    },
)

# jadx 1.5.0 needs Java 11+; a JRE is fetched when the system has none.
_JRE_MAJOR = "17"
# Pinned Temurin release (no more "latest": a floating build cannot be pinned
# to a checksum). Hashes match Adoptium's published <file>.sha256.txt.
JRE_RELEASE = "jdk-17.0.21.1+2"
_JRE_FILE_VERSION = "17.0.21.1_2"
_JRE_ADOPTIUM_OS = "windows" if _IS_WINDOWS else ("mac" if _IS_MAC else "linux")
# Apple Silicon and ARM Linux get the native aarch64 build (an x64 JRE needs
# Rosetta on a Mac and does not run at all on ARM Linux). Windows stays x64:
# Temurin 17 has no Windows ARM JRE, and Windows on ARM emulates x64.
_JRE_ADOPTIUM_ARCH = (
    "aarch64"
    if not _IS_WINDOWS and platform.machine().lower() in ("arm64", "aarch64")
    else "x64"
)
# (os, arch) -> (sha256, size in bytes)
JRE_PINS = {
    ("linux", "x64"): ("5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009", 46737725),
    ("linux", "aarch64"): ("ed968eb2cde06ba38c3d957956cab7faced9181aaeebed4904f89e2e6efa8d11", 46121315),
    ("mac", "x64"): ("5b92ba9954ca63470e896cb50acd17c94dc95d03208803617d04dc53ea2c845b", 37728126),
    ("mac", "aarch64"): ("398046289ca1acef2d3800d74c55a31f08b2fee32a17ee7c1c4e4ad7489f8311", 42828495),
    ("windows", "x64"): ("739d8f2fd286dc2736d55cc8c9260980baefd275ad48cda242335bb0f08e0795", 43874958),
}


def jre_artifact(os_name=None, arch=None):
    """The pinned Temurin JRE archive for this platform; NoPinnedArtifact if none."""
    os_name = os_name or _JRE_ADOPTIUM_OS
    arch = arch or _JRE_ADOPTIUM_ARCH
    machine = platform.machine().lower()
    if os_name == "linux" and machine not in ("x86_64", "amd64", "arm64", "aarch64"):
        arch = machine or "unknown"
    pin = JRE_PINS.get((os_name, arch))
    if pin is None:
        raise tool_downloads.NoPinnedArtifact(
            f"no checksum-pinned Java runtime for {os_name}/{arch}. "
            "Install a JRE 11+ yourself (https://adoptium.net) and put it on PATH.")
    ext = "zip" if os_name == "windows" else "tar.gz"
    fname = f"OpenJDK17U-jre_{arch}_{os_name}_hotspot_{_JRE_FILE_VERSION}.{ext}"
    url = (f"https://github.com/adoptium/temurin17-binaries/releases/download/"
           f"{JRE_RELEASE.replace('+', '%2B')}/{fname}")
    return tool_downloads.Artifact(tool=f"Java runtime (Temurin {JRE_RELEASE[4:]})",
                                   url=url, sha256=pin[0], size=pin[1], kind=ext)


JRE_URL = "github.com/adoptium/temurin17-binaries"
# Versioned: a JRE fetched by an older CLI ("latest", unpinned) is not reused.
JRE_HOME = os.path.join(TOOLS_DIR, f"jre-{_JRE_FILE_VERSION}")


# Set by `narvy scan --offline`: a missing tool is never downloaded.
OFFLINE = False
# Why the last decompile_apk failed, when it is not a jadx error: "tool_missing_offline".
LAST_FAILURE_KIND = None


class ToolMissingOffline(RuntimeError):
    """A tool the scan needs is not installed and --offline forbids downloading it."""


def _offline_refuse(tool: str, url: str) -> None:
    if OFFLINE:
        raise ToolMissingOffline(
            f"{tool} is not installed and --offline forbids downloading it from {url}. "
            f"Run `narvy doctor` once while online (it downloads it to {TOOLS_DIR}), "
            f"then scan with --offline again.")


def _download_jadx(notify=None):
    _offline_refuse(f"jadx {JADX_VERSION}", JADX_URL)

    def _post(staging):
        launcher = os.path.join(staging, "bin", "jadx.bat" if _IS_WINDOWS else "jadx")
        if not os.path.isfile(launcher):
            raise RuntimeError(f"jadx archive has no {launcher!r} - unexpected layout")
        if not _IS_WINDOWS:
            tool_downloads.make_executable(launcher)

    tool_downloads.install(JADX_ARTIFACT, JADX_HOME, timeout=120, notify=notify,
                           post_extract=_post)


def resolve_jadx_binary(notify=None):
    on_path = shutil.which("jadx")
    if on_path:
        return on_path
    if os.path.exists(JADX_BIN) and tool_downloads.is_installed(JADX_HOME, JADX_ARTIFACT):
        return JADX_BIN
    _download_jadx(notify)
    return JADX_BIN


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
    if major == 1 and m.group(2):  # old "1.x" scheme: the real major is second
        major = int(m.group(2))
    return major


def _jre_bin_dir(home=None):
    """The bin/ dir inside the downloaded JRE, once extracted."""
    home = home or JRE_HOME
    # Discovered, not hardcoded: the Adoptium top-level dir carries the patch version.
    if not os.path.isdir(home):
        return None
    for entry in sorted(os.listdir(home)):
        # Linux/Windows: <jdk-17...-jre>/bin. macOS: <jdk-17...-jre>/Contents/Home/bin.
        for sub in (("bin",), ("Contents", "Home", "bin")):
            candidate = os.path.join(home, entry, *sub)
            if os.path.isdir(candidate):
                return candidate
    return None


def _download_jre(notify=None):
    _offline_refuse(f"Java 11+ (no usable system Java; JRE {_JRE_MAJOR})", JRE_URL)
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
    """Return a bin/ dir for jadx (None if system java is 11+); downloads a JRE if needed."""
    if system_java_ok():
        return None

    bin_dir = _jre_bin_dir()
    if bin_dir and tool_downloads.marker_ok(JRE_HOME, jre_artifact()):
        java = os.path.join(bin_dir, "java.exe" if _IS_WINDOWS else "java")
        # It must actually run here (a wrong-architecture JRE is replaced).
        if (_java_major_version(java) or 0) >= 11:
            return bin_dir
        logger.warning(f"The cached JRE in {JRE_HOME} does not run here - downloading a fresh one")

    return _download_jre(notify)


def resolve_tools(notify=None):
    """(jadx_bin, jre_bin_dir_or_None). Missing tools are downloaded in parallel.

    Each result is either a value or the exception that resolving it raised,
    so the caller reports jadx and Java failures separately, as before.
    """
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="narvy-tools") as pool:
        fj = pool.submit(resolve_jadx_binary, notify)
        fr = pool.submit(resolve_java_home, notify)
        out = []
        for f in (fj, fr):
            try:
                out.append(f.result())
            except BaseException as e:  # noqa: BLE001 - handed back to the caller
                out.append(e)
    return out[0], out[1]


def _jadx_cmd(jadx_bin, extra_args):
    """argv for jadx. On Windows a .bat goes through cmd.exe as ONE string.

    A list like ["cmd", "/c", bat, ...] breaks as soon as the .bat path is quoted
    (a space in the user name, or C:\\Program Files): cmd /c strips the first
    and the last quote of the line and runs `C:\\Users\\Jean`. With /s and the
    whole line wrapped in one extra pair of quotes, cmd strips exactly that pair.
    """
    if _IS_WINDOWS and jadx_bin.lower().endswith((".bat", ".cmd")):
        return 'cmd /d /s /c "' + subprocess.list2cmdline([jadx_bin] + list(extra_args)) + '"'
    return [jadx_bin] + list(extra_args)


def _cmd_text(cmd):
    return cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)


def _validate_apk_zip(apk_path: str):
    """Return None if the file looks like Android build output, else an error (jadx exits 0 on an empty/non-Android zip). Never raises."""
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


# Set by decompile_apk: the heap line(s) the caller prints after decompilation.
LAST_HEAP_NOTE = None
# What the last decompile_apk did, for tests and the JSON report: list of attempts.
LAST_ATTEMPTS = []

_HEAP_OOM_MARKERS = (
    "java.lang.OutOfMemoryError: Java heap space",
    "java.lang.OutOfMemoryError: GC overhead limit exceeded",
    "Terminating due to java.lang.OutOfMemoryError",
    "OutOfMemoryError: Java heap space",
)
# The OS would not give the JVM memory (commit charge full on Windows, a
# container limit, the OOM killer): a smaller heap is what can still work.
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
    """'heap' (Java heap too small), 'native' (the OS refused memory), or 'other'."""
    if any(m in output for m in _NATIVE_OOM_MARKERS):
        return "native"
    if any(m in output for m in _HEAP_OOM_MARKERS) or "OutOfMemoryError" in output:
        return "heap"
    # SIGKILL: POSIX -9, or 137 when a shell in between reports it.
    if returncode in (-9, 137):
        return "native"
    return "other"


def _jadx_env(xmx_mb, jre_bin_dir):
    env = os.environ.copy()
    # -Xms: the launcher's own -Xms256M would stop a smaller -Xmx from starting.
    # ExitOnOutOfMemoryError: stop at the first heap exhaustion instead of
    # grinding on for minutes, so the retry starts sooner.
    env['JADX_OPTS'] = (f'-Xms{min(256, xmx_mb)}m -Xmx{xmx_mb}m '
                        f'-XX:+ExitOnOutOfMemoryError')
    if jre_bin_dir:
        # jadx.bat reads JAVA_HOME, the Unix launcher just calls `java`.
        env['JAVA_HOME'] = os.path.dirname(jre_bin_dir)
        env['PATH'] = jre_bin_dir + os.pathsep + env.get('PATH', '')
    else:
        # jadx.bat prefers JAVA_HOME over PATH; drop a stale one for this subprocess only.
        java_home = env.get('JAVA_HOME')
        if java_home:
            candidate = os.path.join(java_home, 'bin', 'java.exe' if _IS_WINDOWS else 'java')
            if not os.path.isfile(candidate) or (_java_major_version(candidate) or 0) < 11:
                logger.warning(f"JAVA_HOME ({java_home}) is broken or too old - ignoring it for this scan only, falling back to PATH java")
                del env['JAVA_HOME']
    return env


def _run_jadx_once(jadx_bin, jre_bin_dir, apk_path, output_dir, extra_inputs, xmx_mb, threads):
    """One jadx run. Returns dict(ok, kind, returncode, output, cmd, sources, timed_out)."""
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir, ignore_errors=True)
    os.makedirs(output_dir, exist_ok=True)
    args = ['--output-dir', output_dir, '--show-bad-code']
    if threads:
        args += ['-j', str(threads)]
    cmd = _jadx_cmd(jadx_bin, args + [apk_path] + list(extra_inputs or []))
    rec = {"xmx_mb": xmx_mb, "threads": threads, "cmd": cmd, "timed_out": False}
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=900, env=_jadx_env(xmx_mb, jre_bin_dir),
        )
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
    """(xmx_mb, threads) for the single retry, or None when no retry can help."""
    xmx = first["xmx_mb"]
    if first["kind"] == "heap":
        fit_now = heap_that_fits_mb(available_ram_mb())
        caps = [c for c in (requested_mb, fit_now) if c]
        bigger = min(caps) if caps else None
        if bigger and (bigger // 64) * 64 >= int(xmx * 1.25):
            return (bigger // 64) * 64, None
        # No room for a bigger heap. The same heap with fewer worker threads was
        # measured and does not rescue it (a 1 GB heap that ran out with 4
        # threads also ran out with 2 and 1), so no retry: minutes saved, and the message says why.
        return None
    if first["kind"] == "native":
        smaller = max(MIN_HEAP_MB, ((int(xmx * 0.6)) // 64) * 64)
        if smaller < xmx:
            return smaller, 1
        return xmx, 1
    return None


def _failure_message(apk_path, attempts, plan):
    last = attempts[-1]
    cmd = last["cmd"]
    if last.get("timed_out"):
        return (
            f"JADX timed out after 900s decompiling {apk_path}. Large/obfuscated "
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
            head = f"JADX ran out of Java heap decompiling this app{size}. Tried: {tried}."
        else:
            head = (f"The operating system could not give JADX the memory it asked for{size}. "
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
        lines.append(f"Command run: {_cmd_text(cmd)}")
        return "\n".join(lines)
    parts = [f"JADX failed (exit code {last['returncode']})", f"Command run: {_cmd_text(cmd)}"]
    if last.get("stdout"):
        parts.append(f"JADX stdout:\n{last['stdout'][-4000:]}")
    if last.get("stderr"):
        parts.append(f"JADX stderr:\n{last['stderr'][-4000:]}")
    if not last.get("stdout") and not last.get("stderr"):
        parts.append(
            "No output captured on either stdout or stderr. Run "
            "`narvy doctor` to check your Java/jadx setup, or try "
            f"running this exact command yourself to see the raw error: {_cmd_text(cmd)}"
        )
    if last["returncode"] == 0 and last.get("sources", 0) == 0:
        parts.insert(0, "JADX exited without error but wrote no Java sources, so there is "
                        "nothing to analyse (reported as a failure, not as a clean scan).")
    return "\n".join(parts)


def decompile_apk(apk_path: str, output_dir: str, max_mem: str = None, force: bool = False,
                  extra_inputs=None, notify=None):
    """Decompile an APK with jadx; returns (success, error_detail).

    The Java heap is sized by apk_memory_preflight.plan_heap (never a refusal).
    If jadx runs out of Java heap it is retried once with a bigger heap when free
    memory allows; when the OS refused memory outright (commit limit, OOM killer,
    no native thread) it is retried once with a smaller heap and one thread. `--force` runs exactly --max-mem, no sizing and
    no retry. jadx keeps the FIRST input's manifest, so apk_path stays first;
    `extra_inputs` merge into one tree. `notify(level, text)` receives the heap
    warning before jadx starts (level "warning") and progress notes ("note").
    """
    validation_error = _validate_apk_zip(apk_path)
    if validation_error:
        return False, validation_error

    global LAST_HEAP_NOTE, LAST_ATTEMPTS, LAST_FAILURE_KIND
    LAST_HEAP_NOTE = None
    LAST_ATTEMPTS = []
    LAST_FAILURE_KIND = None

    def _say(level, text):
        if notify and text:
            try:
                notify(level, text)
            except Exception:  # noqa: BLE001 - a display hiccup must not fail the scan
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

    jadx_bin, jre_bin_dir = resolve_tools(_dl_note)
    for res in (jadx_bin, jre_bin_dir):
        if isinstance(res, ToolMissingOffline):
            LAST_FAILURE_KIND = "tool_missing_offline"
            return False, str(res)
    if isinstance(jadx_bin, BaseException):
        if not isinstance(jadx_bin, Exception):
            raise jadx_bin
        return False, f"Could not obtain jadx: {str(jadx_bin).rstrip('.')}. Run `narvy doctor` to check your setup."
    if isinstance(jre_bin_dir, BaseException):
        if not isinstance(jre_bin_dir, Exception):
            raise jre_bin_dir
        return False, (
            f"No usable Java found, and auto-downloading one failed: {str(jre_bin_dir).rstrip('.')}. "
            "Check your internet connection can reach github.com, "
            "or install a JRE 11+ yourself (https://adoptium.net) "
            "and put it on PATH. Run `narvy doctor` to check your setup."
        )

    try:
        first = _run_jadx_once(jadx_bin, jre_bin_dir, apk_path, output_dir, extra_inputs, xmx, None)
    except FileNotFoundError as e:
        return False, (
            f"Could not launch jadx ({jadx_bin}): {e}. Run `narvy doctor` "
            "to check your setup, or delete ~/.narvy/tools and re-run "
            "to force a clean re-download."
        )
    attempts = [first]
    if not first["ok"] and not force:
        retry = _retry_heap(first, plan, requested_mb)
        if retry:
            r_xmx, r_threads = retry
            what = "ran out of Java heap" if first["kind"] == "heap" else "was refused memory by the OS"
            _say("warning", f"JADX {what} at a {fmt_mb(xmx)} heap; retrying once with "
                            f"{fmt_mb(r_xmx)}" + (f" and {r_threads} worker thread" if r_threads else "")
                            + ".")
            attempts.append(_run_jadx_once(jadx_bin, jre_bin_dir, apk_path, output_dir,
                                           extra_inputs, r_xmx, r_threads))
    LAST_ATTEMPTS = [{k: a.get(k) for k in ("xmx_mb", "threads", "returncode", "kind", "sources", "ok")}
                     for a in attempts]
    final = attempts[-1]
    if final["ok"] and plan.stats.ok and plan.stats.classes > 0 and final.get("sources", 0) == 0:
        final["ok"] = False
        final["kind"] = "other"
    if not final["ok"]:
        return False, _failure_message(apk_path, attempts, plan)

    used = final["xmx_mb"]
    bits = [f"JADX heap {fmt_mb(used)}"]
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
        note += (f" JADX could not fully decompile {int(m.group(1))} method(s); they are kept "
                 f"as low-level code, so findings inside them may be missed.")
    LAST_HEAP_NOTE = note
    return True, ""
