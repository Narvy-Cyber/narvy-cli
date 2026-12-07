"""`narvy doctor`: check the local environment and print a fix for each failure."""
import os
import platform
import re
import shutil
import subprocess
import sys

from rich.console import Console
from rich.table import Table
from rich.markup import escape as _rich_escape

from . import decompiler
from .ios import binary_analyzer as ios_binary_analyzer

console = Console()


def _java_version(java_bin):
    """Run `java -version` and return (version_line, major_version_int_or_None)."""
    result = subprocess.run([java_bin, "-version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
    out = result.stderr or result.stdout or ""
    version_line = out.splitlines()[0] if out else "unknown version"
    # Handles both the old "1.8.0_501" scheme and the modern "17.0.2" one.
    m = re.search(r'version "(\d+)(?:\.(\d+))?', out)
    if not m:
        return version_line, None
    major = int(m.group(1))
    if major == 1 and m.group(2):
        major = int(m.group(2))
    return version_line, major


def _check_java():
    try:
        jre_bin_dir = decompiler.resolve_java_home()
    except Exception as e:
        return False, f"No usable Java found and auto-download failed: {e}", (
            "Check that github.com is reachable (the Java runtime is downloaded "
            "from there, checksum-verified), or install a Java runtime 11+ yourself."
        )
    if jre_bin_dir:
        return True, f"Narvy's checksum-verified Java 17 ({jre_bin_dir}); system Java missing or too old", None
    java = shutil.which("java")
    version_line, _ = _java_version(java) if java else ("system java", None)
    return True, version_line, None


def _installed_detail(managed: bool) -> str:
    """A copy found on PATH was not downloaded by Narvy, so its checksum was not checked."""
    return "Installed, checksum-verified" if managed else "Installed (copy found on PATH)"


def _check_decomp():
    try:
        path = decompiler.resolve_decomp_binary()
    except Exception as e:
        return False, "Not installed, auto-download failed", (
            f"Download failed: {e}. Check that github.com is reachable."
        )
    return True, _installed_detail(path == decompiler.DECOMP_BIN), None


def _check_write_access():
    import os
    test_dir = os.path.expanduser("~/.narvy")
    try:
        os.makedirs(test_dir, exist_ok=True)
        test_file = os.path.join(test_dir, ".doctor_write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)
        return True, test_dir, None
    except Exception as e:
        return False, f"Cannot write to {test_dir}: {e}", (
            "Check folder permissions, or that no antivirus/sync tool (OneDrive, "
            "Dropbox) is locking files in your home directory."
        )


def _check_objc_reader():
    """Informational: without it, iOS binary scans read Obj-C class names from the symbol table only."""
    if ios_binary_analyzer.objc_reader_available():
        return True, "Installed", None
    import platform as _platform
    if _platform.system() == "Windows":
        detail = "Not available on Windows"
    else:
        detail = "Not installed - iOS binary scans read Obj-C class names from the symbol table"
    return True, detail, (
        "Optional: `pip install narvy-cli[ios-full]` (Linux/macOS/WSL) adds Obj-C "
        "method and property analysis to .ipa scans."
    )


def _check_memory():
    """Report how much RAM is free and what size of app that buys."""
    from .apk_memory_preflight import (
        HEAP_MB_PER_CLASS, available_ram_mb, heap_that_fits_mb,
    )
    avail = available_ram_mb()
    if avail is None:
        return True, "Could not determine available memory on this platform", None
    usable_heap_mb = heap_that_fits_mb(avail) or 0
    classes = int(usable_heap_mb / HEAP_MB_PER_CLASS)
    detail = (
        f"{avail / 1024:.1f} GB available - room for a {usable_heap_mb / 1024:.1f} GB Java heap, "
        f"enough for an app of roughly {classes // 1000}k classes (the heap is sized per app)"
    )
    if avail < 3 * 1024:
        return True, detail, (
            "Small and mid-size apps decompile fine in this; large commercial apps "
            "(50k+ classes) need several GB free. Close other apps before scanning a "
            "large one, or upload it from your Narvy dashboard for a hosted scan."
        )
    return True, detail, None


def _check_network():
    import socket
    for host in ("github.com",):
        try:
            socket.create_connection((host, 443), timeout=5)
        except Exception as e:
            return False, f"Cannot reach {host}: {e}", (
                "Check your internet connection, firewall or proxy. "
                f"{host} serves the first-run downloads."
            )
    return True, "github.com reachable", None


def _check_engine():
    """Without the code engine, `scan` runs regex rules only."""
    from . import code_engine
    if code_engine.is_available():
        return True, "Installed", None
    from .platform_support import full_support_note
    note = full_support_note()
    if note:
        return True, "Not available on this platform - scans run without the structural pass", note
    return True, "Not found - scans run regex rules only", (
        "The code engine ships with narvy-cli; a missing engine usually means a broken "
        "install. Reinstall: `pip install --force-reinstall narvy-cli`."
    )


def _check_web_engine():
    """Informational: needed by `narvy web-scan` only."""
    from .web import web_engine_binary
    try:
        web_engine_bin = web_engine_binary.resolve_web_engine_binary()
        web_engine_binary.verify_web_engine(web_engine_bin)
    except Exception as e:
        return True, f"Not available yet - auto-download failed: {e}", (
            "Needed only for `narvy web-scan`. Check that github.com is reachable."
        )
    return True, _installed_detail(web_engine_bin == web_engine_binary.WEB_ENGINE_BIN), None


def _check_ssh_client():
    """Informational: `narvy host-audit` uses the system ssh/scp binaries."""
    ssh_bin = shutil.which("ssh")
    scp_bin = shutil.which("scp")
    if not ssh_bin or not scp_bin:
        missing = "ssh" if not ssh_bin else "scp"
        return True, f"{missing} not found on PATH", (
            "Needed only for `narvy host-audit`. Install an OpenSSH "
            "client (usually pre-installed on Linux/macOS; on Windows, "
            "enable the built-in OpenSSH client or use WSL)."
        )
    return True, f"{ssh_bin}", None


def _check_cloud():
    """Informational: the `cloud` extra is needed by `narvy cloud-scan`."""
    try:
        import boto3  # noqa: F401
        return True, "Installed", None
    except ImportError:
        return True, "Not installed", (
            "Needed only for `narvy cloud-scan`. Run: "
            "pip install narvy-cli[cloud]"
        )


def run_doctor():
    console.print(f"\n[bold]Narvy CLI Doctor[/bold] - {platform.system()} {platform.release()}, Python {sys.version.split()[0]}\n")

    checks = [
        ("Java (JRE 11+)", _check_java),
        ("Disk write access (~/.narvy)", _check_write_access),
        ("Available memory (Android decompile)", _check_memory),
        ("Network (github.com, first-run downloads)", _check_network),
        ("Android decompiler", _check_decomp),
        ("Code engine", _check_engine),
        ("iOS Obj-C analysis (optional)", _check_objc_reader),
        ("Web engine (web-scan, optional)", _check_web_engine),
        ("ssh/scp client (host-audit, optional)", _check_ssh_client),
        ("Cloud scan support (cloud-scan, optional)", _check_cloud),
    ]

    table = Table(show_header=True)
    table.add_column("Check")
    table.add_column("Status", justify="center")
    table.add_column("Detail")

    all_ok = True
    fixes = []
    optional_hints = []
    for name, check_fn in checks:
        ok, detail, fix = check_fn()
        if not ok:
            status = "[bold red]FAIL[/bold red]"
        elif fix:
            status = "[bold cyan]INFO[/bold cyan]"
        else:
            status = "[bold green]PASS[/bold green]"
        # Rich would drop '[...]' (an extras spec) as markup.
        table.add_row(name, status, _rich_escape(detail))
        if not ok:
            all_ok = False
            fixes.append((name, fix))
        elif fix:
            optional_hints.append((name, fix))

    console.print(table)

    if all_ok:
        console.print("\n[bold green]Everything looks good. `narvy scan <apk|ipa|android-source-dir|ios-source-dir|web-source-dir>` should work.[/bold green]")
    else:
        console.print("\n[bold red]Found problems - fix these before scanning:[/bold red]")
        for name, fix in fixes:
            console.print(f"\n[bold]{name}:[/bold] {_rich_escape(fix)}")

    for name, hint in optional_hints:
        label = name if "optional" in name else f"{name} (optional)"
        console.print(f"\n[bold cyan]{label}:[/bold cyan] {_rich_escape(hint)}")

    if not all_ok:
        sys.exit(1)
