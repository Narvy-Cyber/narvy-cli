"""Command-line entry point: argument parsing and the scan/audit commands."""
import argparse
import getpass
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import textwrap
import json
from collections import Counter
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from rich.console import Console
from rich.table import Table
from rich.progress import Progress
from rich.panel import Panel
from rich.text import Text
from rich import box as rich_box
from rich.markup import escape as rich_escape
from rich.prompt import Confirm

import warnings
# Silence third-party import noise (requests RequestsDependencyWarning + urllib3
# 'strict' FutureWarning) only; runs before narvy imports pull in requests.
warnings.filterwarnings("ignore", category=FutureWarning, module=r"urllib3(\..*)?")
try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from requests.exceptions import RequestsDependencyWarning as _RequestsDependencyWarning
    warnings.filterwarnings("ignore", category=_RequestsDependencyWarning)
except Exception:
    # If the class ever moves, fall back to a module-scoped filter on requests.
    warnings.filterwarnings("ignore", module=r"requests(\..*)?")

from narvy import __version__
from narvy.reporter import generate_sarif_report, sarif_level, sarif_security_severity
from narvy.gitlab_report import gitlab_sast_from_cli_sarif
from .decompiler import decompile_apk
from . import decompiler as _decompiler
from .apk_memory_preflight import is_auto as is_auto_mem
from .rule_engine import load_rules_from_dir, run_rules_on_file
from . import auth, own_reports, uploader, telemetry
from . import secret_output, tool_log
from . import app_inventory
from . import baseline as baseline_mod
from . import html_report
from .third_party_filter import get_own_package_roots, resolve_file_scope, check_android_override, detect_own_package
from .scope_config import load_scope_config
from . import code_engine
from . import platform_support
from .pathnorm import canonical_path
from . import crypto_taint_lite
from . import baas_security
from . import native_hardening
from . import compiled_bundle
from .doctor import run_doctor
from .ios import binary_analyzer as ios_binary_analyzer
from .ios import source_analyzer as ios_source_analyzer
from .ios.third_party_filter import IOS_VENDOR_DIR_NAMES
from .android import source_analyzer as android_source_analyzer
from .android import split_bundle
from .web import source_analyzer as web_source_analyzer
from .sca import android_deps as sca_android_deps
from .sca import ios_deps as sca_ios_deps
from .sca import web_deps as sca_web_deps
from .sca import vulndb_client as sca_vulndb
from .sca import vulndb_local as sca_vulndb_localdb
from .web.scanner import WebEngineScanner
from .web.scan_blocklist import check_blocklist, ScanBlocked, REFUSAL_MESSAGE
from .web.ssrf_guard import validate_url as web_validate_url, SSRFBlocked
from .host.ssh_exec import HostConn, SSHExecError, _validate_conn
from .host.audit import audit_host
from .store_check import cli as store_check_cli
from .host.report import normalize_host_findings, severity_counts as host_severity_counts
# cloud/aws_scan.py and its boto3 dependency are imported lazily inside
# cmd_cloud_scan(): boto3 is an opt-in extra, not a dependency of the whole CLI.

# Human/progress/status UI goes to stderr so stdout carries only the machine
# payload (JSON/SARIF, or the results table via out_console).
console = Console(stderr=True)
out_console = Console()

# Check the real fd: rich says "terminal" whenever FORCE_COLOR is set, which
# would dump spinner frames into CI logs.
_STDERR_IS_TTY = sys.stderr.isatty()


def _progress_interval() -> float:
    """Seconds between non-TTY 'still running' lines (NARVY_PROGRESS_INTERVAL, default 30, 0 = off)."""
    raw = os.environ.get("NARVY_PROGRESS_INTERVAL", "").strip()
    try:
        return max(0.0, float(raw)) if raw else 30.0
    except ValueError:
        return 30.0


class _PlainProgress:
    """Plain-text progress for non-TTY output: one line per step plus a periodic 'still running'."""

    def __init__(self, out, interval=None):
        self._out = out
        self._last = {}
        self._current = ""
        self._interval = _progress_interval() if interval is None else interval
        self._started = time.monotonic()
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        self._started = time.monotonic()
        if self._interval > 0:
            self._thread = threading.Thread(target=self._heartbeat, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    def _heartbeat(self):
        while not self._stop.wait(self._interval):
            elapsed = int(time.monotonic() - self._started)
            step = self._current or "scan"
            self._out.print(
                f"[dim]... still running ({elapsed // 60}m{elapsed % 60:02d}s elapsed): "
                f"{rich_escape(step)}[/dim]"
            )

    def add_task(self, description, **kwargs):
        tid = len(self._last)
        self._last[tid] = None
        self._emit(tid, description)
        return tid

    def update(self, task_id, description=None, **kwargs):
        if description is not None:
            self._emit(task_id, description)

    def stop(self):
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1)
            self._thread = None

    def _emit(self, tid, description):
        if self._last.get(tid) == description:
            return
        self._last[tid] = description
        try:
            self._current = Text.from_markup(description).plain.rstrip(". ")
        except Exception:
            self._current = str(description)
        self._out.print(description)


def scan_progress():
    """Rich spinner on a real TTY; plain, one-line-per-step status otherwise."""
    if _STDERR_IS_TTY:
        return Progress(console=console, disable=False)
    return _PlainProgress(console)


WEB_MAX_RATE_LIMIT = 50
WEB_DEFAULT_RATE_LIMIT = 20

# getpass raises termios.error/EOFError under CI (non-TTY/closed stdin); termios is POSIX-only.
_GETPASS_ERRORS = [EOFError, KeyboardInterrupt, OSError]
try:  # pragma: no cover - platform dependent
    import termios as _termios
    _GETPASS_ERRORS.append(_termios.error)
except ImportError:  # pragma: no cover - Windows
    pass
_GETPASS_ERRORS = tuple(_GETPASS_ERRORS)

# Exit codes. The same contract for every command; listed in `narvy --help`.
EXIT_OK = 0
EXIT_FAIL_ON = 1        # --fail-on: a finding at or above the threshold
EXIT_COVERAGE = 2       # --fail-on: nothing breached, but a pass did not fully run
EXIT_BAD_TARGET = 3     # target missing, unsupported or refused, or invalid arguments
EXIT_ERROR = 4          # the scan, login, upload or report write failed

EXIT_CODES_HELP = (
    "exit codes:\n"
    "  0  scan completed (and nothing reached the --fail-on threshold)\n"
    "  1  --fail-on: at least one finding at or above the threshold\n"
    "  2  --fail-on: nothing reached the threshold, but part of the scan did not\n"
    "     run (for example a timed-out pass or an unreachable CVE database), so\n"
    "     the result cannot be certified clean\n"
    "  3  the target or arguments are not usable (path not found, unsupported\n"
    "     file type or project, refused URL, invalid option)\n"
    "  4  the scan, login, upload or report write failed\n"
    "  130  interrupted (Ctrl-C, SIGTERM)"
)


FAIL_ON_HELP = (
    "CI gate: exit 1 if any finding is at or above this severity ('any' = Low "
    "and above; an Info finding never fails the gate, as on narvy.io). If "
    "nothing reaches it but part of the scan did not run, exit 2 "
    "instead of 0, because the result cannot be certified clean. Without "
    "--fail-on the exit code is 0 whatever is found."
)

# Public documentation (the repository README/SETUP guide).
DOCS_URL = "https://github.com/Narvy-Cyber/narvy-cli/blob/main/SETUP.md"


class _ArgumentParser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, which would collide with EXIT_COVERAGE."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_BAD_TARGET, f"{self.prog}: error: {message}\n")


# The decompiler takes -Xmx<size>; anything else leaks a raw JVM error, so gate it.
_MAX_MEM_RE = re.compile(r"^\d+[mMgGkK]?$")

_SEVERITY_LEVEL = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

_IOS_SOURCE_MARKER_EXTS = (".xcodeproj", ".xcworkspace")
_IOS_SOURCE_MARKER_FILES = ("Package.swift",)
# `.h` is deliberately absent: a header is just as likely C or C++, so it
# would select ios-source for any repo vendoring a C library.
_IOS_SOURCE_CODE_EXTS = (".swift", ".m", ".mm")
_IOS_DETECT_MAX_DEPTH = 6

_ANDROID_BINARY_EXTS = (".apk", ".aab")
_ANDROID_GRADLE_ROOT_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
_ANDROID_MANIFEST_FILENAME = "AndroidManifest.xml"

# Gradle is a general-purpose JVM build tool, so a Gradle file alone is not
# evidence of Android. Any one of the markers below is required instead.
_ANDROID_GRADLE_PLUGIN_IDS = (
    "com.android.application",
    "com.android.library",
    "com.android.dynamic-feature",
    "com.android.test",
    "com.android.asset-pack",
    "com.android.fused-library",
)
# Anchored so a bare "android" in a comment or a coordinate cannot match. The
# `android { }` block is the only marker left when AGP is wired via buildSrc.
_ANDROID_GRADLE_DSL_RE = re.compile(
    r"""apply\s+plugin\s*:\s*['"]android(-library)?['"]"""
    r"""|^\s*android\s*\{"""
    r"""|^\s*applicationId\s*[=(\s]""",
    re.MULTILINE,
)
_ANDROID_GRADLE_FILE_SUFFIXES = (".gradle", ".gradle.kts")
_ANDROID_MARKER_PROPERTY_FILES = ("gradle.properties",)
_ANDROID_MARKER_PROPERTIES = ("android.useAndroidX", "android.enableJetifier")
_ANDROID_VERSION_CATALOG_FILENAME = "libs.versions.toml"
_ANDROID_BUILD_FILE_SNIFF_BYTES = 512 * 1024
_ANDROID_DETECT_MAX_DEPTH = 6
_ANDROID_SKIP_DIR_NAMES = frozenset({
    "build", ".gradle", ".idea", ".git", "out", ".cxx", "node_modules",
    ".vscode", ".vs", "captures",
})


_WEB_SOURCE_MARKER_FILES = (
    "package.json", "requirements.txt", "setup.py", "pyproject.toml",
    "Pipfile", "composer.json", "go.mod", "go.sum",
    "Gemfile", "Gemfile.lock", "Cargo.toml", "Cargo.lock",
    "packages.config", "Directory.Packages.props",
)
# Markers with no fixed filename: .NET manifests are named after their project.
_WEB_SOURCE_MARKER_SUFFIXES = (
    ".gemspec", ".csproj", ".fsproj", ".vbproj", ".sln", ".slnx",
)
# Fallback for projects with no manifest (e.g. plain .php files). Only reached
# after the iOS and Android checks fail.
_WEB_SOURCE_CODE_EXTS = (
    ".php", ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".go", ".rb", ".rs", ".java", ".cs", ".vb", ".fs",
)
# 6 to match the iOS/Android detectors: monorepos nest a service's manifest
# several levels deep (org/team/service/src), so a shallow cap missed them.
_WEB_SOURCE_DETECT_MAX_DEPTH = 6

# .NET manifests. A cross-platform .NET app (MAUI/Xamarin) ships a generated
# AndroidManifest.xml but is C# at heart, so it must not route to android-source.
_DOTNET_PROJECT_SUFFIXES = (".sln", ".slnx", ".csproj", ".fsproj", ".vbproj")


def _looks_like_web_source_dir(path: str) -> bool:
    """Only valid after the iOS-source and Android-source checks both returned False."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _WEB_SOURCE_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")
                   and d not in ("node_modules", "vendor")]
        for f in files:
            if (f in _WEB_SOURCE_MARKER_FILES
                    or f.endswith(_WEB_SOURCE_MARKER_SUFFIXES)
                    or f.endswith(_WEB_SOURCE_CODE_EXTS)):
                return True
    return False


class UnsupportedScanTarget(Exception):
    """Target is neither a recognized binary format nor a recognized source project."""


def _looks_like_ios_source_dir(path: str) -> bool:
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _IOS_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in IOS_VENDOR_DIR_NAMES and d not in (".git", "node_modules")]
        for d in dirs:
            if d.endswith(_IOS_SOURCE_MARKER_EXTS):
                return True
        for f in files:
            if f in _IOS_SOURCE_MARKER_FILES or f.endswith(_IOS_SOURCE_CODE_EXTS):
                return True
    return False


def _has_ios_project_marker(path: str) -> bool:
    """Xcode project/workspace or Package.swift at the scan root (not nested)."""
    try:
        entries = os.listdir(path)
    except OSError:
        return False
    for e in entries:
        if e.endswith(_IOS_SOURCE_MARKER_EXTS) or e in _IOS_SOURCE_MARKER_FILES:
            return True
    return False


def _file_head_contains(path: str, needles, regex=None) -> bool:
    """True if the head of `path` contains any of `needles` or matches `regex`."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(_ANDROID_BUILD_FILE_SNIFF_BYTES)
    except OSError:
        return False
    for needle in needles:
        if needle in head:
            return True
    return bool(regex and regex.search(head))


def _has_android_gradle_marker(path: str) -> bool:
    """True if path holds an Android Gradle build (AGP plugin id, `android {}` DSL, or AndroidX property)."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _ANDROID_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")]
        for f in files:
            if f.endswith(_ANDROID_GRADLE_FILE_SUFFIXES) or f == _ANDROID_VERSION_CATALOG_FILENAME:
                if _file_head_contains(os.path.join(root, f), _ANDROID_GRADLE_PLUGIN_IDS,
                                       _ANDROID_GRADLE_DSL_RE):
                    return True
            elif f in _ANDROID_MARKER_PROPERTY_FILES:
                if _file_head_contains(os.path.join(root, f), _ANDROID_MARKER_PROPERTIES):
                    return True
    return False


def _has_android_manifest(path: str) -> bool:
    """True if an AndroidManifest.xml exists anywhere in the (pruned) tree."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _ANDROID_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")]
        if _ANDROID_MANIFEST_FILENAME in files:
            return True
    return False


def _has_dotnet_project_marker(path: str) -> bool:
    """True if a .NET solution/project file exists (.sln/.csproj/.fsproj/.vbproj)."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _ANDROID_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")]
        for f in files:
            if f.endswith(_DOTNET_PROJECT_SUFFIXES):
                return True
    return False


def _looks_like_android_source_dir(path: str) -> bool:
    """True if path holds an AndroidManifest.xml or an Android Gradle marker."""
    return _has_android_manifest(path) or _has_android_gradle_marker(path)


def _has_android_marker_outside_android_dirs(path: str) -> bool:
    """True if an Android manifest or Gradle marker exists outside any `android/` dir."""
    base = path.rstrip(os.sep)
    base_depth = base.count(os.sep)

    def outside_android(root: str) -> bool:
        rel = os.path.relpath(root, path)
        segs = [] if rel == "." else rel.split(os.sep)
        return "android" not in segs

    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _ANDROID_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")]
        if not outside_android(root):
            continue
        if _ANDROID_MANIFEST_FILENAME in files:
            return True
        for f in files:
            if f.endswith(_ANDROID_GRADLE_FILE_SUFFIXES) or f == _ANDROID_VERSION_CATALOG_FILENAME:
                if _file_head_contains(os.path.join(root, f), _ANDROID_GRADLE_PLUGIN_IDS,
                                       _ANDROID_GRADLE_DSL_RE):
                    return True
            elif f in _ANDROID_MARKER_PROPERTY_FILES:
                if _file_head_contains(os.path.join(root, f), _ANDROID_MARKER_PROPERTIES):
                    return True
    return False


def _is_hybrid_web_primary(path: str) -> bool:
    """React Native / Capacitor monorepo: JS/TS at the root, native code only under android/."""
    if not os.path.isfile(os.path.join(path, "package.json")):
        return False
    if not _has_code_outside(path, _JS_CODE_EXTS, _HYBRID_SKIP_DIRS):
        return False
    return not _has_android_marker_outside_android_dirs(path)


def _looks_like_jvm_non_android_dir(path: str) -> bool:
    """Only valid after _looks_like_android_source_dir and _looks_like_web_source_dir said no."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _WEB_SOURCE_DETECT_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _ANDROID_SKIP_DIR_NAMES and not d.startswith(".")]
        for f in files:
            if f == "pom.xml" or f in _ANDROID_GRADLE_ROOT_FILES:
                return True
    return False


def _detect_scan_mode(target_path: str) -> str:
    """Detect scan mode (android / android-bundle / android-source / ios-binary / ios-source / web-source); mobile markers win over the web-source fallback."""
    if os.path.isdir(target_path):
        if _has_ios_project_marker(target_path):
            return "ios-source"
        # Android/web manifests beat a stray .m/.mm/.swift file (e.g. a Cgo bridge in a Go repo).
        if _looks_like_android_source_dir(target_path):
            # RN/Capacitor monorepo: native lives only in a nested android/ subdir
            # while the primary JS/TS surface sits at the root. Scan the JS/TS.
            if _is_hybrid_web_primary(target_path):
                return "web-source"
            # MAUI/Xamarin ships an AndroidManifest.xml but no Gradle build; it's C#,
            # so it goes to web-source.
            if _has_dotnet_project_marker(target_path) and not _has_android_gradle_marker(target_path):
                pass
            else:
                return "android-source"
        # iOS projects below the root (up to 4 levels) beat a root Gemfile /
        # package.json that only pins build tooling (fastlane, CocoaPods): a
        # multi-sample iOS repo is an iOS repo. A real web app at the root
        # (Rails routes / config.ru, Express, Django...) keeps the web route.
        if app_inventory.ios_below_root_wins(target_path):
            return "ios-source"
        if _looks_like_web_source_dir(target_path):
            return "web-source"
        if _looks_like_jvm_non_android_dir(target_path):
            return "web-source"
        # Weak fallback: bare Swift/Obj-C source with no competing manifest.
        if _looks_like_ios_source_dir(target_path):
            return "ios-source"
        raise UnsupportedScanTarget(
            "This doesn't look like a supported scan target (not an .apk, not "
            "an .aab, not an .ipa, not an iOS Xcode/Swift project, not an "
            "Android Gradle project, not a web/backend project with a "
            "recognized manifest - package.json/requirements.txt/"
            "composer.json/go.mod/Gemfile/Cargo.toml/pom.xml/build.gradle/"
            "*.csproj/*.sln/etc)."
        )
    ext = os.path.splitext(target_path)[1].lower()
    if ext == ".ipa":
        return "ios-binary"
    if ext in _ANDROID_BINARY_EXTS:
        return "android"
    # .apkm / .xapk / .apks are ZIPs of sibling APKs, unreadable by the decompiler.
    if split_bundle.is_split_bundle(target_path):
        return "android-bundle"
    raise UnsupportedScanTarget(
        f"Unrecognized file type '{ext or os.path.basename(target_path)}'. "
        "Narvy CLI currently supports: .apk or .aab (Android), .apkm / "
        ".xapk / .apks (Android split-APK bundles), .ipa "
        "(iOS binary - unencrypted only), or a directory containing an "
        "Android Gradle project, an iOS Xcode/Swift project, or a web/"
        "backend project (source-mode scanning)."
    )


_JS_CODE_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_HYBRID_SKIP_DIRS = frozenset({
    "node_modules", ".git", "build", "dist", "out", ".gradle", "Pods",
    "android", "ios", "vendor", "__pycache__", ".dart_tool",
})


def _has_code_outside(target_path: str, exts, skip_dirs, max_depth: int = 4) -> bool:
    """True if a source file with one of `exts` exists outside `skip_dirs`."""
    base_depth = target_path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(target_path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
        if any(f.endswith(exts) for f in files):
            return True
    return False


def _subdir_has(target_path: str, subdir: str, exts, names=(), max_depth: int = 4) -> bool:
    root_dir = os.path.join(target_path, subdir)
    if not os.path.isdir(root_dir):
        return False
    base_depth = root_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(root_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("build", "Pods")]
        for f in files:
            if f.endswith(exts) or f in names:
                return True
        for d in dirs:
            if d.endswith((".xcodeproj", ".xcworkspace")):
                return True
    return False


# Deep enough for any real repository; the walk is also bounded by folder count.
_ANY_DEPTH = 32
_PACKAGE_WALK_MAX_DIRS = 50000

# A package root: a manifest, with code of its language in the package (in
# `code_dirs` of it when given). (label, manifests, code extensions,
# code_dirs, scan modes that analyse the language). Dart has no analyzer in
# any mode; the others are analysed by the web/backend scan only. Swift /
# Obj-C and Java / Kotlin trees have their own notes below.
_PACKAGE_LANGUAGES = (
    ("Dart", ("pubspec.yaml",), (".dart",), ("lib", "bin"), ()),
    ("Rust", ("Cargo.toml",), (".rs",), None, ("web-source",)),
    ("Go", ("go.mod",), (".go",), None, ("web-source",)),
    ("Python", ("pyproject.toml", "setup.py", "Pipfile", "requirements.txt"), (".py",), None,
     ("web-source",)),
    ("Ruby", ("Gemfile",), (".rb",), None, ("web-source",)),
    ("PHP", ("composer.json",), (".php",), None, ("web-source",)),
    ("C#", (".csproj",), (".cs",), None, ("web-source",)),
    ("JavaScript/TypeScript", ("package.json",), _JS_CODE_EXTS, None, ("web-source",)),
)
# Never product code of the scanned app: vendored, generated, tool caches.
_PACKAGE_SKIP_DIRS = frozenset({
    "node_modules", "Pods", "Carthage", "vendor", "DerivedData", ".gradle", "__pycache__",
    "venv", ".venv", ".build", "build", "dist", "out", "target", "coverage", ".dart_tool",
    "fastlane", "Dependencies",
})
# Cordova's generated and vendored trees. A Flutter app kept there is still an
# app (its Dart is named); other code there is not the app's own.
_GENERATED_APP_DIRS = frozenset({"platforms", "plugins"})
# Build, release, CI and docs-site tooling: the scripts there (Ruby, Python,
# JavaScript) are not the app's code.
_SCRIPT_TOOLING_DIRS = frozenset({
    "scripts", "script", "ci_scripts", "tools", "tool", "taskcluster", "website",
})
_SCRIPT_LANGUAGES = frozenset({"Ruby", "Python", "JavaScript/TypeScript"})
# Desktop builds of a cross-platform repo: not part of an Android or iOS app.
_DESKTOP_DIR_RE = re.compile(r"^(desktop|linux|windows.*)$", re.IGNORECASE)
_MOBILE_MODES = frozenset({"android-source", "ios-source"})
# Gems that only build, test, lint or release a mobile app.
_TOOLING_GEM_RE = re.compile(
    r"^(fastlane|fastlane-plugin-.*|cocoapods|cocoapods-.*|danger|danger-.*|xcpretty|xcpretty-.*|"
    r"slather|jazzy|xcodeproj|xcov|xcode-install|xcinvoke|xcresult|trainer|rubocop|rubocop-.*|"
    r"rake|bundler|dotenv|plist|octokit|json|colorize|highline|terminal-table|commander|"
    r"git|httparty|rest-client|nokogiri|abbrev|base64|mutex_m|bigdecimal|ostruct|logger)$")
_GEM_LINE_RE = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"]""", re.MULTILINE)
# Python packages that only lint, format, test or release.
_TOOLING_PY_RE = re.compile(
    r"^(pre-commit|ruff|black|flake8.*|isort|mypy|pylint|pytest.*|tox|nox|coverage|"
    r"bump2version|bumpversion|yamllint|codespell|pip|setuptools|wheel|twine)$", re.IGNORECASE)
_PY_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", re.MULTILINE)
# JavaScript files that only configure tools (commitlint, eslint, prettier...).
_JS_CONFIG_FILE_RE = re.compile(
    r"^(\..*|.*\.config\.[cm]?[jt]s|(gruntfile|gulpfile|dangerfile)\.[cm]?[jt]s)$", re.IGNORECASE)
_MODE_LABEL = {"android-source": "Android", "ios-source": "iOS", "web-source": "web/backend"}


def _manifest_matches(filenames, manifests) -> bool:
    return any((m in filenames) if not m.startswith(".") else any(f.endswith(m) for f in filenames)
               for m in manifests)


def _is_tooling_manifest(label: str, d: str, filenames) -> bool:
    """A Gemfile, requirements.txt or pyproject.toml that only pins build,
    test or release tools: not a package of the app."""
    def _read(name):
        try:
            with open(os.path.join(d, name), encoding="utf-8", errors="ignore") as fh:
                return fh.read(200000)
        except OSError:
            return ""
    if label == "Ruby":
        if any(f.endswith(".gemspec") for f in filenames):
            return False
        gems = _GEM_LINE_RE.findall(_read("Gemfile"))
        return all(_TOOLING_GEM_RE.match(g) for g in gems)
    if label == "Python":
        if "setup.py" in filenames or "Pipfile" in filenames:
            return False
        if "pyproject.toml" in filenames:
            tables = re.findall(r"^\s*\[+([^\]]+)\]", _read("pyproject.toml"), re.MULTILINE)
            if any(not tb.strip().startswith("tool.") for tb in tables):
                return False
        if "requirements.txt" in filenames:
            reqs = [r for r in _PY_REQ_RE.findall(_read("requirements.txt"))]
            if not all(_TOOLING_PY_RE.match(r) for r in reqs):
                return False
        return True
    return False


def _code_files(label: str, exts, filenames):
    if label == "JavaScript/TypeScript":
        return [f for f in filenames if f.endswith(exts) and not _JS_CONFIG_FILE_RE.match(f)]
    return [f for f in filenames if f.endswith(exts)]


def _prune_dir(name: str, scan_mode: str) -> bool:
    """Folders no unanalysed-code check walks into."""
    return (name.startswith(".") or name in _PACKAGE_SKIP_DIRS
            or bool(app_inventory.NON_PRODUCT_DIR_RE.match(name))
            or name.endswith((".xcodeproj", ".xcworkspace"))
            or (scan_mode in _MOBILE_MODES and bool(_DESKTOP_DIR_RE.match(name))))


def _unanalysed_package_roots(target_path: str, scan_mode: str, plan) -> Dict[str, List[str]]:
    """{language: {package root: {folders holding its code}}}, absolute, for
    the package roots of the scanned project (another app's folders left to
    that app's note) whose language no pass of this scan analyses. A manifest
    without code of its language (a workspace file, a tooling package.json)
    is not a package, nor is a tooling Gemfile / requirements.txt /
    pyproject.toml, nor scripts in a tooling folder."""
    modes = {scan_mode} | {m for m, _d in (plan or {}).get("parts", [])}
    langs = [lang for lang in _PACKAGE_LANGUAGES if not modes & set(lang[4])]
    if not langs:
        return {}
    root = os.path.abspath(target_path)
    candidates: Dict[str, set] = {lang[0]: set() for lang in langs}
    code_dirs: Dict[str, List[str]] = {lang[0]: [] for lang in langs}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        seen += 1
        if seen > _PACKAGE_WALK_MAX_DIRS:
            break
        dirnames[:] = sorted(x for x in dirnames if not _prune_dir(x, scan_mode))
        d = os.path.abspath(dirpath)
        if app_inventory.in_other_app(d, root, plan or {}):
            continue
        segs = set(os.path.relpath(d, root).split(os.sep))
        for label, manifests, exts, _cd, _m in langs:
            if label != "Dart" and segs & _GENERATED_APP_DIRS:
                continue
            if label in _SCRIPT_LANGUAGES and segs & _SCRIPT_TOOLING_DIRS:
                continue
            if _manifest_matches(filenames, manifests) \
                    and not _is_tooling_manifest(label, d, filenames):
                candidates[label].add(d)
            if _code_files(label, exts, filenames):
                code_dirs[label].append(d)
    out: Dict[str, Dict[str, set]] = {}
    for label, _manifests, _exts, only_in, _m in langs:
        found: Dict[str, set] = {}
        roots = candidates[label]
        for d in code_dirs[label]:
            # the nearest package root of this language holding the code
            cur = d
            while True:
                if cur in roots:
                    break
                if cur == root or not cur.startswith(root + os.sep):
                    cur = None
                    break
                cur = os.path.dirname(cur)
            if cur is None:
                continue
            first = os.path.relpath(d, cur).split(os.sep)[0]
            if only_in and (d == cur or first not in only_in):
                continue
            # where the code is: the package folder itself, or its top folders holding code
            found.setdefault(cur, set()).add(cur if d == cur else os.path.join(cur, first))
        if found:
            out[label] = found
    return out


def _where(target_path: str, d: str) -> str:
    rel = os.path.relpath(d, target_path)
    return "the repository root" if rel in ("", ".") else rel.replace(os.sep, "/") + "/"


def _listing(items: List[str], limit: int = 5) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _unanalysed_package_notes(target_path, scan_mode, plan, covers_android, covers_ios) -> List[str]:
    notes: List[str] = []
    found = _unanalysed_package_roots(target_path, scan_mode, plan)
    root = os.path.abspath(target_path)
    chosen = (plan or {}).get("chosen") or []
    app_dir = chosen[0][0] if chosen and chosen[0][1] == "hybrid" else root
    for label, by_root in found.items():
        dirs = sorted(by_root)
        if label == "Dart":
            rest = [d for d in dirs if d != app_dir]
            if app_dir in dirs:
                where = "" if app_dir == root else f" in {_where(target_path, app_dir)}"
                if covers_android and covers_ios:
                    notes.append(
                        f"Dart/Flutter code{where} (pubspec.yaml and lib/*.dart) is present but was "
                        "NOT scanned - Narvy has no Dart source analyzer. The native android/ and "
                        "ios/ shells of the app were scanned."
                    )
                else:
                    notes.append(
                        f"Dart/Flutter code{where} (pubspec.yaml and lib/*.dart) is present but was "
                        "NOT scanned - only the native shell was. Narvy has no Dart source analyzer; "
                        "scan the native android/ and ios/ shells separately for now."
                    )
            if rest:
                notes.append(
                    f"Dart code in {_listing([_where(target_path, d) for d in rest])} (pubspec.yaml) "
                    "is present but was NOT scanned - Narvy has no Dart source analyzer."
                )
            continue
        if label == "JavaScript/TypeScript":
            # The scanned folder's own package.json has its note above.
            dirs = [d for d in dirs if d != root]
            if not dirs:
                continue
        # A package below the scanned folder is named by its folder; one at the
        # scanned folder's root by the folders holding its code.
        where = _listing(sorted({_where(target_path, c) for d in dirs
                                 for c in (by_root[d] if d == root else (d,))}))
        nested = [d for d in dirs if d != root]
        how = ""
        if len(nested) == 1:
            how = f" Scan it with `narvy scan {os.path.join(target_path, os.path.relpath(nested[0], root))}`."
        elif nested:
            how = " Scan each folder with `narvy scan <folder>`."
        notes.append(
            f"{label} code in {where} is present but was NOT scanned - this "
            f"{_MODE_LABEL.get(scan_mode, scan_mode)} scan does not analyse {label}.{how}"
        )
    return notes


def _with_unanalysed_code(structural, notes):
    """The structural coverage of a source scan that left code unanalysed (a
    language with no analyzer, a tree this mode does not cover): "partial",
    with the lines. A worse status (not_run, incomplete) is kept."""
    if not notes or not structural:
        return structural
    out = dict(structural)
    if out.get("status") == "complete":
        out["status"] = "partial"
    joined = " ".join(notes)
    out["note"] = (out["note"] + " " + joined) if out.get("note") else joined
    out["unanalysed_code"] = list(notes)
    return out


def _uncovered_surface_notes(target_path: str, scan_mode: str, app_plan=None) -> List[str]:
    """Notes for code surfaces in a hybrid repo that the chosen scan mode does not cover.

    ``app_plan`` (app_inventory.one_app_plan): the native shells it analyses as
    parts of the app are covered; a shell that belongs to another app of the
    repo has that app's own note instead."""
    if not os.path.isdir(target_path):
        return []
    notes: List[str] = []
    plan = app_plan or {}
    part_modes = {m for m, _d in plan.get("parts", [])}
    other_kinds = {k for _d, k, _l in plan.get("others", [])}
    covers_js = scan_mode == "web-source"
    covers_android = scan_mode == "android-source" or "android-source" in part_modes
    covers_ios = scan_mode in ("ios-source", "ios-binary") or "ios-source" in part_modes

    def _other_apps(sub):
        return app_inventory.in_other_app(sub, target_path, plan)

    # JS/TS primary code (RN / Capacitor): root package.json + JS outside native shells.
    if not covers_js and os.path.isfile(os.path.join(target_path, "package.json")) \
       and _has_product_code(target_path, scan_mode, "JavaScript/TypeScript", _JS_CODE_EXTS,
                             skip=_HYBRID_SKIP_DIRS):
        notes.append(
            "JavaScript/TypeScript code (a root package.json and .js/.ts files) is "
            "present but was NOT scanned - only the native shell was. Scan it with "
            "`narvy scan <dir>/src` (or the JS/TS subdirectory)."
        )
    # Packages whose language this scan does not analyse (Dart in every mode,
    # Rust / Go / Python... in an Android or iOS scan), at any depth.
    notes += _unanalysed_package_notes(target_path, scan_mode, plan, covers_android, covers_ios)
    # An ios/ tree not covered by an Android/web scan. Fall back to a tree-wide
    # check for a hybrid whose native code is scattered (e.g. Expo modules/x/ios).
    if not covers_ios and not _other_apps("ios"):
        if _subdir_has(target_path, "ios", (".swift", ".m", ".mm"), ("Info.plist",)):
            notes.append(
                "An ios/ project tree is present but was NOT scanned - this scan covered "
                "a different surface. Scan it with `narvy scan <dir>/ios`."
            )
        elif scan_mode == "web-source" and not other_kinds & {"ios", "hybrid", "kmp"} \
                and _looks_like_ios_source_dir(target_path):
            ios_dir = _first_dir_with(target_path, _IOS_SOURCE_CODE_EXTS)
            where = (f"`narvy scan {os.path.join(target_path, ios_dir)}`"
                     if ios_dir else "`narvy scan <path>` on its directory")
            notes.append(
                "Native iOS code (Swift/Obj-C files) is present in this repo without an "
                "Xcode project or Package.swift, so it was NOT scanned - only the "
                f"web/backend source surface was. Scan it with {where}."
            )
    # An android/ tree not covered by an iOS/web scan, with the same fallback.
    if not covers_android and not _other_apps("android"):
        if _subdir_has(target_path, "android", (".java", ".kt"),
                       ("AndroidManifest.xml", "build.gradle")):
            notes.append(
                "An android/ project tree is present but was NOT scanned - this scan "
                "covered a different surface. Scan it with `narvy scan <dir>/android`."
            )
        elif scan_mode == "web-source" and not other_kinds & {"android", "hybrid", "kmp"} \
                and _looks_like_android_source_dir(target_path):
            notes.append(
                "Native Android code (AndroidManifest.xml / *.kt / *.java) is present "
                "in this repo but was NOT scanned - only the web/backend source surface was. Scan "
                "each native module or the android/ shell separately with `narvy scan <path>`."
            )
    # The CLI has no C/C++ rules in any scan mode (web, Android JNI, iOS). Without this
    # note a C/C++-heavy repo with one Python helper script reports "clean".
    if _has_product_code(target_path, scan_mode, "C/C++", _C_CPP_CODE_EXTS, skip=_C_SKIP_DIRS,
                         stub_bytes=_C_STUB_MAX_BYTES):
        notes.append(
            "C/C++ source files (.c/.cpp/.cc) are present but were NOT analyzed by "
            "this local scan (the CLI has no C/C++ rules). Upload the source ZIP to the "
            "Narvy platform to have them read by its C/C++ rules (limited coverage)."
        )
    return notes


def _first_dir_with(target_path: str, exts, max_depth: int = 6):
    """Shallowest dir holding a file with one of `exts`, skipping vendored dirs, or None."""
    base_depth = target_path.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(target_path):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in IOS_VENDOR_DIR_NAMES
                         and d not in ("node_modules", "vendor", "build", "dist", "out")
                         and not d.startswith("."))
        if any(f.endswith(exts) for f in files):
            rel = os.path.relpath(root, target_path)
            return None if rel == "." else rel
    return None


_C_CPP_CODE_EXTS = (".c", ".cc", ".cpp", ".cxx")
_C_SKIP_DIRS = frozenset({
    "node_modules", ".git", "build", "dist", "out", ".gradle", "Pods", "vendor",
    "__pycache__", ".dart_tool", "third_party", "third-party", "external", "deps",
    "Dependencies",
})
# A C file under this size with no code block is a stub (an empty anchor for
# a module map, a comment), not code.
_C_STUB_MAX_BYTES = 100
_C_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _is_stub(path: str, max_bytes: int) -> bool:
    try:
        if os.path.getsize(path) >= max_bytes:
            return False
        with open(path, encoding="utf-8", errors="ignore") as fh:
            body = _C_COMMENT_RE.sub("", fh.read(max_bytes))
    except OSError:
        return True
    return "{" not in body and ";" not in body


def _has_product_code(target_path: str, scan_mode: str, label: str, exts, skip=(),
                      stub_bytes: int = 0) -> bool:
    """True if a file of ``exts`` exists in the product folders of the target,
    at any depth (walk bounded by folder count): vendored, test, fixture and
    sample folders, desktop builds in a mobile scan and, for script languages,
    tooling folders and tool config files left out."""
    seen = 0
    for _root, dirs, files in os.walk(target_path):
        seen += 1
        if seen > _PACKAGE_WALK_MAX_DIRS:
            return False
        dirs[:] = sorted(x for x in dirs if x not in skip and not _prune_dir(x, scan_mode)
                         and not (label in _SCRIPT_LANGUAGES and x in _SCRIPT_TOOLING_DIRS))
        for f in _code_files(label, exts, files):
            if not stub_bytes or not _is_stub(os.path.join(_root, f), stub_bytes):
                return True
    return False


def _positive_int(value):
    """argparse type for an integer >= 1."""
    try:
        ivalue = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"must be an integer >= 1, got {value!r}")
    if ivalue < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {ivalue}")
    return ivalue


def _absolute_url(url):
    """Server responses carry site-relative links ('/pricing'); a terminal needs a full URL."""
    url = str(url or "").strip()
    if url.startswith(("http://", "https://")):
        return url
    return uploader.API_BASE + "/" + url.lstrip("/")


def _scan_dashboard_url(data):
    """Direct link to one scan in the dashboard, from an ingest/analyze response."""
    if not isinstance(data, dict):
        return None
    for key in ("scan_url", "report_url"):
        if data.get(key):
            return _absolute_url(data[key])
    scan_id = data.get("scan_id")
    if scan_id:
        return f"{uploader.API_BASE}/analysis/s/{scan_id}"
    return None


def _print_upgrade_hint(status, data):
    """On a plan refusal (403) always show where to upgrade, as a full URL."""
    if status != 403:
        return
    url = None
    if isinstance(data, dict) and data.get("upgrade_url"):
        url = _absolute_url(data["upgrade_url"])
    if not url:
        url = f"{uploader.API_BASE}/pricing"
    msg = (data.get("message") or "") if isinstance(data, dict) else ""
    if url not in msg:
        console.print(f"[dim]Plans and upgrade: {url}[/dim]")


def _logged_in():
    try:
        creds = auth.load_credentials()
    except Exception:  # noqa: BLE001 - unreadable credentials file: logged out
        return False
    return bool(creds and creds.get("token"))


def _on_free_tier():
    """True when the user is on the free tier: not logged in, or logged in on
    the free / community plan. A token without a known plan (NARVY_TOKEN
    alone in CI) is not assumed free: the "free rule set" / "paid plan"
    wording is for free users only."""
    try:
        creds = auth.load_credentials()
    except Exception:  # noqa: BLE001 - unreadable credentials file: logged out
        creds = None
    if not creds or not creds.get("token"):
        return True
    return str(creds.get("plan") or "").strip().lower() in ("free", "community")


def _format_asset_limit_error(data, tried=None):
    """Readable message for a 402 asset_limit_exceeded response, else None.

    ``tried``: what this upload was matched on (the server's list when it
    sends one, else what the CLI sent), so the user sees WHICH app it looked
    for and how to target an existing one (a GitHub archive folder "x-main"
    does not match the app "x")."""
    if not isinstance(data, dict) or data.get("error") != "asset_limit_exceeded":
        return None
    upgrade_url = _absolute_url(data.get("upgrade_url") or "/pricing")
    if tried is None:
        # Binary upload / cloud ingest: no --app on those commands.
        return (
            "You have reached your asset limit. Free a slot or upgrade at "
            f"{upgrade_url}."
        )
    cur, cap = data.get("current"), data.get("max")
    count = f" ({cur}/{cap})" if cur is not None and cap is not None else ""
    # A remote URL is never echoed (it may come from a misconfigured checkout).
    tried = ["its git remote" if str(t).startswith("git remote") else t
             for t in (data.get("tried") or tried or [])]
    lines = [f"Asset limit reached{count}: this scan matched no app on your account, "
             "so it would add a new one."]
    if tried:
        lines.append("Looked for: " + ", ".join(str(t) for t in tried) + ".")
    lines.append("To add it to an existing app, rerun with --app <name or app ID> "
                 "(`narvy scans` shows app IDs).")
    lines.append(f"To add a new app, free a slot or upgrade at {upgrade_url}.")
    return "\n".join(lines)


def _preflight_output_writable(out_file):
    """Error string if out_file can't be written, else None. Checked before the scan starts."""
    if os.path.isdir(out_file):
        return f"{out_file} is a directory"
    parent = os.path.dirname(os.path.abspath(out_file)) or "."
    if not os.path.isdir(parent):
        return f"the directory {parent} does not exist"
    if not os.access(parent, os.W_OK):
        return f"the directory {parent} is not writable"
    if os.path.exists(out_file) and not os.access(out_file, os.W_OK):
        return f"{out_file} already exists and is not writable"
    return None


def _require_valid_token():
    """Before an --upload scan: exit EXIT_ERROR when not logged in, when the server
    rejects the token (401/403) or cannot be reached, instead of after a long scan.
    Any other answer goes on: the upload reports its own error."""
    creds = auth.load_credentials()
    if not creds or not creds.get("token"):
        console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first, or set NARVY_TOKEN.")
        raise SystemExit(EXIT_ERROR)
    status, data = uploader.whoami(creds["token"])
    if status == 401:
        source = "NARVY_TOKEN" if auth.token_from_env() else "The stored token"
        console.print(f"[bold red]{source} was rejected by {uploader.server_host()} (HTTP 401).[/bold red] "
                      "Run `narvy login` with a current token (narvy.io > Profile > API Credentials).")
        raise SystemExit(EXIT_ERROR)
    if status == 403:
        # The token is valid; the account cannot use the API (subscription, plan).
        d = data if isinstance(data, dict) else {}
        reason = d.get("message") or d.get("error") or "the account cannot upload with its current plan"
        console.print(f"[bold red]Upload refused by {uploader.server_host()} (HTTP 403):[/bold red] "
                      f"{rich_escape(str(reason))}")
        _print_upgrade_hint(403, d)
        raise SystemExit(EXIT_ERROR)
    if not status:
        console.print(f"[bold red]{_upload_failed_label(status)}[/bold red] {(data or {}).get('error')}")
        raise SystemExit(EXIT_ERROR)
    return creds


def cmd_login(args):
    token = args.token
    if not token:
        # Piped stdin (echo TOKEN | narvy login) must work; only a real terminal gets the getpass prompt.
        try:
            stdin_is_tty = bool(sys.stdin) and sys.stdin.isatty()
        except (ValueError, OSError):
            stdin_is_tty = False
        if stdin_is_tty:
            try:
                token = getpass.getpass(
                    "Paste your Narvy API token (Account Settings > API Access): "
                )
            except _GETPASS_ERRORS:
                token = None
        else:
            try:
                token = sys.stdin.readline().strip()
            except (EOFError, OSError):
                token = None
    if not token:
        console.print(
            "[bold red]No token provided.[/bold red] Pass [bold]--token <TOKEN>[/bold] "
            "or run [bold]narvy login[/bold] interactively."
        )
        raise SystemExit(EXIT_BAD_TARGET)
    status, data = uploader.whoami(token)
    if status != 200:
        console.print(f"[bold red]Login to {uploader.server_host()} failed:[/bold red] {data.get('error', status)}")
        raise SystemExit(EXIT_ERROR)
    auth.save_token(token, data["email"], data["plan"])
    console.print(f"[bold green]Logged in as {rich_escape(str(data['email']))} "
                  f"({rich_escape(_plan_name(data['plan']))} plan).[/bold green]")


def cmd_logout(args):
    auth.logout()
    console.print("[bold green]Logged out.[/bold green]")


def cmd_scans(args):
    """List recent scans on the logged-in account."""
    creds = auth.load_credentials()
    if not creds:
        console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first.")
        raise SystemExit(EXIT_ERROR)

    status, data = uploader.list_scans(creds["token"], limit=args.limit, status=args.status)
    if status == 404:
        console.print(
            "[bold red]Scan history isn't available from this server yet[/bold red] "
            "(HTTP 404 from /api/v1/scans - the endpoint isn't deployed). "
            "Your scans are still visible at "
            "[link=https://narvy.io]narvy.io[/link] under your dashboard "
            "in the meantime."
        )
        raise SystemExit(EXIT_ERROR)
    if status != 200:
        error_msg = data.get("error") or data.get("message") or data
        console.print(f"[bold red]Could not fetch scan history from {uploader.server_host()} ({status}):[/bold red] {error_msg}")
        raise SystemExit(EXIT_ERROR)

    scans = data.get("scans", [])
    if args.format == "json":
        print(json.dumps(scans, indent=2))
        return

    if not scans:
        console.print(
            "[bold yellow]No scans found on your account yet.[/bold yellow] "
            "Run `narvy scan <path> --upload` to send findings here."
            + (" Free accounts include 3 uploads." if _on_free_tier() else "")
        )
        return

    table = Table(title=f"Recent scans on {rich_escape(_server_and_account(creds))}")
    table.add_column("Scan ID", style="dim")
    table.add_column("App")
    table.add_column("App ID", justify="right")
    table.add_column("Platform")
    table.add_column("Type")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    table.add_column("Submitted")
    for s in scans:
        scan_id = str(s.get("scan_id", "?"))
        status_val = str(s.get("status", "-"))
        status_style = {"done": "green", "failed": "red", "running": "yellow",
                        "queued": "dim", "scheduled": "dim", "pending_sast": "yellow",
                        "cancelled": "dim"}.get(status_val, "white")
        table.add_row(
            scan_id[:8],
            rich_escape(str(s.get("app_name") or "-")),
            str(s.get("app_id") if s.get("app_id") is not None else "-"),
            str(s.get("platform", "-")),
            str(s.get("analysis_type", "-")),
            f"[{status_style}]{status_val}[/{status_style}]",
            str(s.get("vulnerabilities_found", "-")),
            str(s.get("timestamp", "-")),
        )
    out_console.print(table)
    console.print(f"Full detail at [link=https://narvy.io]narvy.io[/link] under your dashboard.")


def _run_local_scan(apk_path, max_mem, override_config=None, force=False,
                    native_apk_path=None, extra_dex_inputs=None):
    """Android binary scan. Extra APKs go through the same decompiler run."""
    if native_apk_path is None:
        native_apk_path = apk_path
    decompile_error = None
    sca_cov = None
    code_skipped = None
    with scan_progress() as progress:
        task1 = progress.add_task("[green]Decompiling APK...", total=1)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            # Long, resolved spelling (no 8.3 RUNNER~1, no symlink) for decompiler, our
            # relpaths and the engine's path filters alike.
            temp_dir = canonical_path(temp_dir)
            def _heap_notify(level, text):
                style = "yellow" if level == "warning" else "dim"
                console.print(f"[{style}]{rich_escape(text)}[/{style}]")

            ok, decompile_error = decompile_apk(apk_path, temp_dir, max_mem, force=force,
                                                extra_inputs=extra_dex_inputs,
                                                notify=_heap_notify)
            code_skipped = None
            if not ok and _decompiler.LAST_FAILURE_KIND == "tool_missing_offline":
                # --offline and decompiler/Java missing: no download. The passes that read the
                # raw APK (dependencies, native libraries) still run; code analysis is
                # reported not run (INCOMPLETE, exit 2 with --fail-on).
                progress.update(task1, completed=1, description="[yellow]Decompilation skipped (--offline).")
                console.print(f"[bold yellow]Code analysis NOT RUN: {rich_escape(decompile_error)}[/bold yellow]")
                code_skipped = decompile_error
            elif not ok:
                progress.update(task1, completed=1, description="[red]Decompilation Failed.")
                progress.stop()
                # Progress owns the cursor: printing before stop() mangles this.
                # Escaped: the message carries raw decompiler output, which can hold [brackets].
                console.print(f"\n[bold red]{rich_escape(decompile_error)}[/bold red]\n")
                return None
            else:
                progress.update(task1, completed=1, description="[green]Decompilation Complete.")
            if _decompiler.LAST_HEAP_NOTE:
                console.print(f"[dim]{rich_escape(_decompiler.LAST_HEAP_NOTE)}[/dim]")

            rules = []
            rules_run = {}
            all_findings = []
            # The decoded manifest's package attribute (None when decompiler did not run).
            package_id = detect_own_package(temp_dir)
            if code_skipped is None:
                task2 = progress.add_task("[cyan]Analyzing files...", total=None)
                rules_path = os.path.join(os.path.dirname(__file__), 'rules', 'android')
                rules = load_rules_from_dir(rules_path)
                progress.update(task2, description=f"[cyan]Analyzing with {len(rules)} pattern rules...")
                rules_run = {"pattern": len(rules), "taint": len(crypto_taint_lite.RULE_IDS)}

                all_findings = []
                all_source_files = [os.path.join(root, file) for root, _, files in os.walk(temp_dir) for file in files if file.endswith(('.java', '.kt', '.xml'))]

                own_roots = get_own_package_roots(temp_dir)
                if own_roots:
                    console.print(f"[dim]App package roots: {', '.join(sorted(own_roots))} (scoping analysis to this app's own code).[/dim]")
                else:
                    console.print("[dim]Could not determine app package from manifest - falling back to known-SDK denylist.[/dim]")

                source_files = [f for f in all_source_files if resolve_file_scope(f, own_roots, override_config)]
                skipped = len(all_source_files) - len(source_files)
                if skipped:
                    console.print(f"[dim]Skipped {skipped} third-party/framework files ({skipped * 100 // len(all_source_files)}%).[/dim]")
                if override_config:
                    override_calls = [check_android_override(f, override_config) for f in all_source_files]
                    forced_own = override_calls.count('own')
                    forced_vendor = override_calls.count('vendor')
                    if forced_own or forced_vendor:
                        console.print(
                            f"[dim].narvy-scope.yml overrides ({override_config.source_path}): "
                            f"{forced_own} file(s) forced first-party, "
                            f"{forced_vendor} file(s) forced third-party-excluded.[/dim]"
                        )

                progress.update(task2, total=len(source_files))
                for file_path in source_files:
                    relative_path = os.path.relpath(file_path, temp_dir)
                    findings_in_file = run_rules_on_file(file_path, rules)
                    for finding in findings_in_file:
                        finding['file_path'] = relative_path
                        finding['engine'] = 'regex'
                    all_findings.extend(findings_in_file)

                    if file_path.endswith(('.java', '.kt')):
                        try:
                            with open(file_path, 'r', encoding='utf-8', errors='ignore') as fh:
                                taint_findings = crypto_taint_lite.check_file(fh.read())
                        except OSError:
                            taint_findings = []
                        for finding in taint_findings:
                            finding['file_path'] = relative_path
                        all_findings.extend(taint_findings)

                    progress.update(task2, advance=1)
                progress.update(task2, description="[green]Analysis Complete.")

                # Engine takes a directory plus exclude globs, not a file list.
                if code_engine.is_available():
                    console.print("[dim]Running deep structural analysis (AST-aware, taint-tracking) - can take several minutes on larger apps, this is normal, don't interrupt.[/dim]")
                    task3 = progress.add_task("[cyan]Deep structural analysis...", total=None)
                    engine_findings = code_engine.run_engine(temp_dir, own_roots=own_roots, override_config=override_config,
                                                                  decomp_tree=True)
                    if engine_findings:
                        all_findings.extend(engine_findings)
                    if code_engine.LAST_RUN.get('status') == 'ok':
                        rules_run["structural"] = len(code_engine.load_rule_defs())
                    _sg_note = code_engine.degraded_coverage_note()
                    if _sg_note:
                        progress.update(task3, completed=1, description="[yellow]Deep analysis INCOMPLETE (partial coverage).")
                        console.print(f"[bold yellow]{_sg_note}[/bold yellow]")
                    else:
                        progress.update(task3, completed=1, description=f"[green]Deep analysis complete ({len(engine_findings or [])} findings).")
                else:
                    console.print("[dim]" + rich_escape(code_engine.unavailable_note(
                        "engine not found - install with `pip install --force-reinstall narvy-cli` for deeper "
                        "structural detection. Continuing with regex rules only.")) + "[/dim]")

            # Runs against the raw zip at apk_path, not the decompiled temp_dir.
            _print_sca_egress()
            try:
                sca_findings, sca_rule_defs, sca_stats = sca_android_deps.scan(apk_path)
                all_findings.extend(sca_findings)
                rules.extend(sca_rule_defs)
                sca_cov = _sca_coverage(sca_stats)
                if not _sca_not_applicable(sca_stats, "apk"):
                    console.print(_sca_result_line(sca_stats, "dependencies"))
                if sca_stats.get("dependencies_capped"):
                    _detected = sca_stats["unique_dependencies_detected"]
                    _checked = sca_stats["unique_dependencies_checked"]
                    console.print(
                        f"[bold yellow]SCA is INCOMPLETE: {_detected} unique "
                        f"dependencies were found but only {_checked} were queried "
                        f"({_detected - _checked} not checked) - the per-scan dependency "
                        f"query cap was reached. Treat 0 CVEs on the remainder "
                        f"as UNKNOWN, not as clean.[/bold yellow]"
                    )
            except Exception as e:
                sca_cov = _sca_failed_coverage(e)

            console.print("[dim]Checking native library (.so) hardening flags (NX/PIE/RELRO/canary/RPATH)...[/dim]")
            try:
                nh_findings, nh_rule_defs, nh_stats = native_hardening.scan(native_apk_path)
                all_findings.extend(nh_findings)
                rules.extend(nh_rule_defs)
                if nh_stats["arch_analyzed"]:
                    rules_run["native"] = native_hardening.RULE_COUNT
                    _dart_libs = nh_stats.get("dart_aot_libs") or []
                    _dart_note = (
                        f"; {len(_dart_libs)} of the app-owned is its Dart code compiled "
                        f"ahead of time, checked for PIE/RPATH only" if _dart_libs else "")
                    console.print(
                        f"[dim]Native hardening: checked {nh_stats['libs_analyzed']} native "
                        f"librar{'y' if nh_stats['libs_analyzed'] == 1 else 'ies'} "
                        f"({nh_stats['own_libs_analyzed']} app-owned, "
                        f"{nh_stats['vendor_libs_analyzed']} known third-party/bundled"
                        f"{_dart_note}) on "
                        f"{nh_stats['arch_analyzed']}, found {nh_stats['findings']} hardening "
                        f"gap(s).[/dim]"
                    )
                elif not nh_stats["binparse_available"]:
                    console.print("[dim]Native hardening check skipped (binary parser not installed).[/dim]")
            except Exception as e:
                console.print(f"[dim]Native hardening check failed (continuing without it): {e}[/dim]")
    meta = {"sca_coverage": sca_cov, "rules_run": rules_run, "package_id": package_id}
    # Flutter Dart AOT / React Native bundles: not decompiled, so the app's
    # main code is not covered (structural coverage "partial", one line each).
    _bundles = compiled_bundle.detect_android([apk_path, native_apk_path])
    if _bundles:
        compiled_bundle.apply_strings_only(all_findings, _bundles)
        meta["compiled_bundles"] = _bundles
    if code_skipped is not None:
        meta["code_coverage"] = {"status": "not_run", "reason": "tool_missing_offline", "note": code_skipped}
    return all_findings, rules, meta


_SCA_NOT_APPLICABLE = {
    "apk": ("SCA: not applicable to this app - no third-party library with a readable "
            "version was found in it (release builds usually strip that metadata), so "
            "no dependency CVE check could run. This is not a clean result."),
    "ipa": ("SCA: not applicable to this app - no embedded framework with a readable "
            "version was found, so no framework CVE check could run. This is not a "
            "clean result."),
    "source": ("SCA: not applicable here - no dependency manifest or lockfile with "
               "resolvable versions was found, so no dependency CVE check could run. "
               "This is not a clean result."),
}


def _sca_not_applicable(stats, kind):
    """Say SCA had nothing to check instead of printing '0 CVEs'. True if printed."""
    detected = stats.get("unique_dependencies_detected")
    if detected is None:
        detected = stats.get("total_dependencies_detected")
    if detected is None:
        detected = stats.get("unique_dependencies_checked", 0)
    if detected or stats.get("vulndb_unreachable"):
        return False
    console.print(f"[dim]{_SCA_NOT_APPLICABLE[kind]}[/dim]")
    return True


_STRUCTURAL_MODES = ("android", "android-bundle", "android-source", "ios-source", "web-source")


def _structural_coverage(scan_mode):
    """Machine-readable state of the deep structural pass, for JSON/SARIF.

    Without it a JSON consumer saw complete-looking results after a timed-out
    or skipped structural pass (the console said INCOMPLETE, the file did not).
    """
    if scan_mode not in _STRUCTURAL_MODES:
        return None
    if not code_engine.is_available():
        return {"status": "not_run", "note": code_engine.unavailable_note("engine is not installed")}
    note = code_engine.degraded_coverage_note()
    if note:
        return {"status": "incomplete", "note": note}
    return {"status": "complete"}


def _sca_result_line(stats, noun="dependencies"):
    """The one-line SCA result. When lookups failed it must not read "found 0 known CVE(s)"."""
    checked = stats.get("unique_dependencies_checked", 0)
    if stats.get("vulndb_unreachable"):
        return (f"[dim]SCA: {checked} unique {noun} found; the vulnerability lookup failed "
                f"for some or all of them, so their CVE status is UNKNOWN (see the SCA note "
                f"at the end).[/dim]")
    # One count and one label with the end-of-scan sentence ("matched N known
    # advisory(ies)"): distinct advisory ids, not package-version hits (a run
    # printed "127 CVE(s)" here and "109 advisories" at the end).
    found = stats.get("advisories_found", stats.get("cves_found", 0))
    return (f"[dim]SCA: checked {checked} unique {noun}, found {found} "
            f"known advisory(ies) across {stats.get('vulnerable_dependencies', 0)} "
            f"{'framework(s)' if noun.startswith('embedded') else 'dependency(ies)'}.[/dim]")


def _sca_coverage(stats):
    """SCA coverage flag for machine output: 'complete', or 'partial' when a rate limit truncated the dependency queries."""
    detected = stats.get("unique_dependencies_detected")
    if detected is None:
        detected = stats.get("total_dependencies_detected")
    checked = stats.get("unique_dependencies_checked", 0)
    if detected is None:
        detected = checked
    reasons = []
    if stats.get("dependencies_capped"):
        reasons.append("vulndb_dependency_cap")
    # A manifest whose deps never reached the vulnerability database (e.g. Gemfile without a lock)
    # means 'partial', not 'complete'.
    unparsed = stats.get("unparsed_manifests") or []
    if unparsed:
        reasons.append("unparsed_manifest")
    # A vulnerability database outage / cold cache means "0 CVEs" is UNKNOWN, not clean: degrade, don't pass.
    unreachable = bool(stats.get("vulndb_unreachable"))
    if unreachable:
        reasons.append("vulndb_unreachable")
    # Deps in an ecosystem the vulnerability database does not carry were never sent.
    if stats.get("vulndb_unsupported_ecosystem"):
        reasons.append("ecosystem_not_covered")
    # iOS deps with no known repo URL: only a bare-name lookup ran.
    if stats.get("dependencies_unmapped"):
        reasons.append("no_swifturl_mapping")
    # Answers served from an expired local cache while the database was unavailable.
    if stats.get("vulndb_stale_cache_served"):
        reasons.append("vulndb_stale_cache")
    # Zero resolved deps is never 'complete': it usually means a manifest
    # format we don't parse yet.
    if not detected and not unreachable and not reasons:
        status = "none"
    else:
        # The vulnerability database missing, failing or stale: degraded.
        db_degraded = unreachable or bool(stats.get("vulndb_stale_cache_served"))
        status = "degraded" if db_degraded else ("partial" if reasons else "complete")
    cov = {
        "status": status,
        "dependencies_detected": detected,
        "dependencies_checked": checked,
    }
    if status == "none":
        # Not a clean bill: there was nothing this pass could check.
        cov["applicable"] = False
        cov["note"] = "no dependency with a resolvable version was found; nothing was checked"
    if reasons:
        cov["degraded_reasons"] = reasons
    if unparsed:
        cov["unparsed_manifests"] = unparsed
    if stats.get("vulndb_dependencies_unresolved"):
        cov["dependencies_unresolved"] = stats["vulndb_dependencies_unresolved"]
    unverified = (stats.get("vulndb_unsupported_ecosystem") or 0) + (stats.get("dependencies_unmapped") or 0)
    if unverified:
        cov["dependencies_unverified"] = unverified
    if stats.get("vulndb_stale_cache_served"):
        cov["dependencies_from_stale_cache"] = stats["vulndb_stale_cache_served"]
    if stats.get("vulnerability_db"):
        cov["vulnerability_db"] = stats["vulnerability_db"]
    return cov


def _sca_failed_coverage(exc):
    """The dependency check raised: report it degraded (never clean, --fail-on exits 2)."""
    console.print(f"[bold yellow]SCA dependency check stopped with an error: {rich_escape(str(exc))}. "
                  f"Its CVE results are UNKNOWN, not clean.[/bold yellow]")
    return {
        "status": "degraded",
        "degraded_reasons": ["sca_error"],
        "dependencies_unresolved": "all",
        "vulnerability_db": {"endpoint_host": "the dependency check", "last_error": "sca_error"},
        "error": str(exc)[:300],
    }


def _sca_notify(msg):
    console.print(f"[dim]{rich_escape(msg)}[/dim]")


def _configure_vulndb(args):
    """Local vulnerability database by default; --vulndb-api restores the network lookup."""
    use_api = bool(getattr(args, "vulndb_api", False))
    offline = bool(getattr(args, "offline", False))
    if offline and (getattr(args, "upload", False) or getattr(args, "upload_binary", False)):
        console.print("[bold red]--offline and --upload cannot be combined[/bold red] "
                      "(--upload sends the findings to your Narvy account).")
        raise SystemExit(EXIT_ERROR)
    sca_vulndb.configure(api=use_api, offline=offline, notify=_sca_notify)
    _decompiler.OFFLINE = offline
    if use_api:
        host = sca_vulndb.endpoint_host(sca_vulndb.endpoints_from_env()[0])
        console.print(f"[bold yellow]--vulndb-api: the names and versions of your dependencies "
                      f"are sent to {rich_escape(host)}.[/bold yellow]")


def _print_sca_egress():
    """Say where the dependency check sends data, and that it is names + versions only."""
    try:
        url = sca_vulndb.get_default_client().api_url
    except Exception:
        url = None
    console.print(f"[dim]{rich_escape(sca_vulndb.egress_notice(url))}[/dim]")


_SCA_DB_ERROR_TEXT = {
    "mirror_stale": "its data is older than 48 hours (stale mirror), so it refused to answer",
    "mirror_unavailable": "its data was not available",
    "unavailable": "it was unavailable (HTTP 503)",
    "rate_limited": "it rate-limited this machine (HTTP 429)",
    "unreachable": "it could not be reached (network error)",
    "bad_request": "it rejected the request (HTTP 400)",
    "invalid_response": "it returned an unreadable answer",
    "too_large": "it refused the request as too large (HTTP 413)",
    "http_404": "no vulnerability database API was found at that address (HTTP 404; check NARVY_VULNDB_API_URL)",
    "no_local_db_offline": "--offline was set and no copy is cached for this ecosystem; run `{cmd}` while online",
    "download_failed": "it could not be downloaded and no earlier copy is cached",
    "local_db_build_failed": "the downloaded file could not be read",
    "local_db_unreadable": "the cached file is unreadable; run `{cmd}`",
    "local_db_corrupt": "the cached file is corrupt and no new copy could be downloaded; run `{cmd}`",
    "local_db_corrupt_offline": "the cached file is corrupt and --offline forbids downloading a new one; run `{cmd}`",
    "local_db_too_old": "the cached copy is more than 7 days old; run `{cmd}`",
    "sca_error": "it stopped with an error",
    "cache_not_writable": "the cache directory is not writable (NARVY_VULNDB_DIR to use another one)",
}


def _db_update_command(ecosystems):
    """The exact `narvy db update` command that refreshes these ecosystems.
    Without a name it would only refresh what is already cached."""
    ecos = [e for e in (ecosystems or []) if e in sca_vulndb_localdb.ECOSYSTEMS]
    if not ecos:
        return "narvy db update --all"
    return "narvy db update --ecosystem " + ",".join(ecos)


def _sca_db_problem(sca_cov):
    """(host, human reason) for the vulnerability database behind an incomplete SCA."""
    db = (sca_cov or {}).get("vulnerability_db") or {}
    host = db.get("endpoint_host") or "the vulnerability database"
    err = db.get("last_error") or ""
    reason = _SCA_DB_ERROR_TEXT.get(err)
    if reason:
        reason = reason.replace("{cmd}", _db_update_command(db.get("failed_ecosystems") or db.get("ecosystems")))
    reason = reason or (f"it failed ({err})" if err else "it could not be reached (network error / cold cache)")
    return host, reason


def _run_ios_source_scan(source_dir):
    """None on hard failure, else (findings, rule_defs, meta)."""
    with scan_progress() as progress:
        task = progress.add_task("[cyan]Scanning Swift/Objective-C source...", total=None)
        result = ios_source_analyzer.analyze_source(source_dir)
        progress.update(task, completed=1, description="[green]Analysis Complete." if (isinstance(result, dict) and result.get("ok")) else "[red]Analysis failed.")

    if not result["ok"]:
        console.print(f"\n[bold red]{result['error']}[/bold red]\n")
        return None

    for note in result["notes"]:
        console.print(f"[dim]{rich_escape(note)}[/dim]")
    console.print(
        f"[dim]Scanned {result['swift_files_scanned']} Swift file(s) and "
        f"{result['objc_files_scanned']} Objective-C file(s); skipped "
        f"{result['skipped_third_party']} third-party/vendored file(s).[/dim]"
    )

    console.print("[dim]Checking Podfile.lock / Package.resolved dependencies for known CVEs (SCA)...[/dim]")
    _print_sca_egress()
    sca_cov = None
    try:
        sca_findings, sca_rule_defs, sca_stats = sca_ios_deps.scan_source(source_dir)
        result["findings"].extend(sca_findings)
        result["rule_defs"].extend(sca_rule_defs)
        sca_cov = _sca_coverage(sca_stats)
        if not _sca_not_applicable(sca_stats, "source"):
            console.print(_sca_result_line(sca_stats, "dependencies"))
    except Exception as e:
        sca_cov = _sca_failed_coverage(e)

    return result["findings"], result["rule_defs"], {"sca_coverage": sca_cov,
                                                     "rules_run": result.get("rules_run") or {}}


def _run_android_source_scan(source_dir, override_config=None):
    """None on hard failure, else (findings, rule_defs). No decompile step."""
    with scan_progress() as progress:
        task = progress.add_task("[cyan]Scanning Android Gradle/Java/Kotlin source...", total=None)
        result = android_source_analyzer.analyze_source(source_dir, override_config=override_config)
        progress.update(task, completed=1, description="[green]Analysis Complete." if (isinstance(result, dict) and result.get("ok")) else "[red]Analysis failed.")

    if not result["ok"]:
        console.print(f"\n[bold red]{result['error']}[/bold red]\n")
        return None

    for note in result["notes"]:
        console.print(f"[dim]{rich_escape(note)}[/dim]")
    if result["own_roots"]:
        console.print(
            f"[dim]App package roots: {', '.join(result['own_roots'])} "
            f"(scoping analysis to this app's own code, across "
            f"{result['manifests_found']} module manifest(s) found).[/dim]"
        )
    console.print(
        f"[dim]Scanned {result['code_files_scanned']} Java/Kotlin file(s) and "
        f"{result['xml_files_scanned']} XML file(s); skipped "
        f"{result['skipped_third_party']} third-party/vendored file(s).[/dim]"
    )

    console.print(
        f"[dim]Checking {sca_web_deps.SUPPORTED_ECOSYSTEMS_LABEL} dependencies "
        f"(build.gradle/build.gradle.kts/pubspec.lock/Gemfile.lock/etc.) for known CVEs (SCA)...[/dim]"
    )
    _print_sca_egress()
    sca_cov = None
    try:
        sca_findings, sca_rule_defs, sca_stats = sca_web_deps.scan(source_dir)
        result["findings"].extend(sca_findings)
        result["rule_defs"].extend(sca_rule_defs)
        sca_cov = _sca_coverage(sca_stats)
        if not _sca_not_applicable(sca_stats, "source"):
            console.print(_sca_result_line(sca_stats, "dependencies"))
        if sca_stats.get("dependencies_capped"):
            skipped = sca_stats["unique_dependencies_detected"] - sca_stats["unique_dependencies_checked"]
            console.print(
                f"[bold yellow]SCA is INCOMPLETE: {sca_stats['unique_dependencies_detected']} "
                f"unique dependencies were found but only "
                f"{sca_stats['unique_dependencies_checked']} were queried "
                f"({skipped} not checked) - the per-scan dependency query "
                f"cap was reached. Treat 0 CVEs on the remainder as "
                f"UNKNOWN, not as clean.[/bold yellow]"
            )
    except Exception as e:
        sca_cov = _sca_failed_coverage(e)

    return result["findings"], result["rule_defs"], {"sca_coverage": sca_cov,
                                                     "rules_run": result.get("rules_run") or {}}


def _run_web_source_scan(source_dir):
    """None on hard failure, else (findings, rule_defs)."""
    with scan_progress() as progress:
        task = progress.add_task(
            f"[cyan]Scanning web/backend source "
            f"({web_source_analyzer.SUPPORTED_LANGUAGES_LABEL})...",
            total=None,
        )
        result = web_source_analyzer.analyze_source(source_dir, free_tier=_on_free_tier())
        progress.update(task, completed=1, description="[green]Analysis Complete." if (isinstance(result, dict) and result.get("ok")) else "[red]Analysis failed.")

    if not result["ok"]:
        console.print(f"\n[bold red]{result['error']}[/bold red]\n")
        return None

    for note in result["notes"]:
        console.print(f"[dim]{rich_escape(note)}[/dim]")
    if result["stacks_detected"]:
        console.print(
            f"[dim]Detected stack(s): {', '.join(result['stacks_detected'])} "
            f"({result['files_scanned']} source file(s) in scope).[/dim]"
        )

    console.print(
        f"[dim]Checking {sca_web_deps.SUPPORTED_ECOSYSTEMS_LABEL} dependencies "
        f"for known CVEs (SCA)...[/dim]"
    )
    _print_sca_egress()
    sca_cov = None
    try:
        sca_findings, sca_rule_defs, sca_stats = sca_web_deps.scan(source_dir)
        result["findings"].extend(sca_findings)
        result["rule_defs"].extend(sca_rule_defs)
        sca_cov = _sca_coverage(sca_stats)
        if not _sca_not_applicable(sca_stats, "source"):
            console.print(_sca_result_line(sca_stats, "dependencies"))
        if sca_stats.get("dependencies_capped"):
            skipped = sca_stats["unique_dependencies_detected"] - sca_stats["unique_dependencies_checked"]
            console.print(
                f"[yellow]SCA is INCOMPLETE: {sca_stats['unique_dependencies_detected']} "
                f"unique dependencies were found but only "
                f"{sca_stats['unique_dependencies_checked']} were queried "
                f"({skipped} not checked) - the per-scan dependency query "
                f"cap was reached. Treat 0 CVEs on the remainder as "
                f"UNKNOWN, not as clean.[/yellow]"
            )
    except Exception as e:
        sca_cov = _sca_failed_coverage(e)

    return result["findings"], result["rule_defs"], {"sca_coverage": sca_cov,
                                                     "rules_run": result.get("rules_run") or {}}


def _run_ios_binary_scan(ipa_path, override_config=None):
    """(findings, rule_defs, meta) or None on hard failure. meta has {"encrypted": bool}."""
    with scan_progress() as progress:
        task = progress.add_task("[cyan]Extracting and analyzing Mach-O binary...", total=None)
        result = ios_binary_analyzer.analyze_ipa(ipa_path, override_config=override_config)
        progress.update(task, completed=1, description="[green]Analysis Complete." if (isinstance(result, dict) and result.get("ok")) else "[red]Analysis failed.")

    if not result["ok"]:
        console.print(f"\n[bold red]{result['error']}[/bold red]\n")
        return None

    if result.get("encrypted"):
        console.print(f"\n[bold yellow]{result['encrypted_message']}[/bold yellow]\n")
    for note in result["notes"]:
        console.print(f"[dim]{rich_escape(note)}[/dim]")

    # Embedded-framework SCA works even on a FairPlay-encrypted IPA.
    console.print("[dim]Checking embedded frameworks for known CVEs (SCA)...[/dim]")
    _print_sca_egress()
    sca_cov = None
    try:
        sca_findings, sca_rule_defs, sca_stats = sca_ios_deps.scan_binary(ipa_path)
        result["findings"].extend(sca_findings)
        result["rule_defs"].extend(sca_rule_defs)
        sca_cov = _sca_coverage(sca_stats)
        if not _sca_not_applicable(sca_stats, "ipa"):
            console.print(_sca_result_line(sca_stats, "embedded framework(s)"))
    except Exception as e:
        sca_cov = _sca_failed_coverage(e)

    meta = {"encrypted": bool(result.get("encrypted")), "sca_coverage": sca_cov,
            "rules_run": {"binary": len(ios_binary_analyzer.all_rule_defs())},
            "package_id": result.get("bundle_id")}
    _bundles = compiled_bundle.detect_ios(ipa_path)
    if _bundles:
        compiled_bundle.apply_strings_only(result["findings"], _bundles)
        meta["compiled_bundles"] = _bundles
    return result["findings"], result["rule_defs"], meta


def _run_split_bundle_scan(bundle_path, max_mem, override_config=None, force=False):
    """Unpack a .apkm/.xapk/.apks and hand the members to _run_local_scan. None on hard failure, else (findings, rule_defs)."""
    tmp_dir = tempfile.mkdtemp(prefix="narvy-bundle-")
    try:
        try:
            bundle = split_bundle.extract_for_scan(bundle_path, tmp_dir)
        except split_bundle.SplitBundleError as e:
            console.print(f"\n[bold red]{e}[/bold red]\n")
            return None

        for style, text in split_bundle.summary_lines(bundle):
            # markup=False: rich would otherwise eat bracketed package names.
            console.print(text, style=style, markup=False)

        return _run_local_scan(
            bundle.base_apk_path,
            max_mem,
            override_config=override_config,
            force=force,
            native_apk_path=bundle.native_apk_path or bundle.base_apk_path,
            extra_dex_inputs=bundle.feature_apk_paths,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEV_STYLE = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue",
              "LOW": "cyan", "INFO": "dim"}
_CONF_STYLE = {"LOW": "dim", "MEDIUM": "white", "HIGH": "bold"}


def _finding_location_text(finding: Dict[str, Any]) -> str:
    """'File:Line', or 'File (symbol)' for binary findings without line info."""
    # file_path and location_symbol carry attacker-controlled text from the
    # scanned target: escape before rich parses it as markup.
    location_symbol = finding.get('location_symbol')
    file_path = rich_escape(str(finding.get('file_path', '')))
    if location_symbol:
        return f"{file_path} [dim]({rich_escape(str(location_symbol))})[/dim]"
    return f"{file_path}:{finding.get('line', '?')}"


def _details_text(value: Any) -> str:
    """Coerce `details` to a string (engine metadata can be a YAML list)."""
    if isinstance(value, list):
        return ", ".join(str(v).strip() for v in value if v)
    return str(value or "").strip()


def _render_finding_panel(finding: Dict[str, Any]) -> Panel:
    """One finding: location, description, recommendation and CWE/MASVS refs."""
    severity = str(finding.get('severity') or 'UNKNOWN').upper()
    sev_style = _SEV_STYLE.get(severity, "white")
    confidence = finding.get('confidence', 'MEDIUM')
    conf_style = _CONF_STYLE.get(confidence, "white")
    details = finding.get('details') or {}
    # description/recommendation embed raw content from the scanned target.
    description = rich_escape(_details_text(details.get('description')))
    recommendation = rich_escape(_details_text(details.get('recommendation')))
    cwe = rich_escape(_details_text(details.get('cwe')))
    masvs = rich_escape(_details_text(details.get('masvs')))

    lines = [
        f"[dim]Location:[/dim] {_finding_location_text(finding)}",
        f"[dim]Confidence:[/dim] [{conf_style}]{confidence}[/{conf_style}]",
    ]
    if description:
        lines.append("")
        lines.append(description)
    if recommendation and recommendation != description:
        lines.append("")
        lines.append(f"[bold]Recommendation:[/bold] {recommendation}")
    ref_bits = [b for b in (cwe, masvs) if b]
    if ref_bits:
        lines.append("")
        lines.append(f"[dim]{'  ·  '.join(ref_bits)}[/dim]")

    body = "\n".join(lines)
    rule_name = rich_escape(str(finding.get('name') or finding.get('rule_id') or 'Finding'))
    title = f"[{sev_style}]{severity}[/{sev_style}] {rule_name}"
    return Panel(body, title=title, title_align="left", border_style=sev_style,
                 box=rich_box.ROUNDED, padding=(0, 1))


def _print_findings_detail(console: Console, all_findings: List[Dict[str, Any]]) -> None:
    """Per-finding detail, grouped by severity, most severe first."""
    known_order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    for severity in known_order:
        group = [f for f in all_findings if str(f.get('severity') or '').upper() == severity]
        if not group:
            continue
        sev_style = _SEV_STYLE.get(severity, "white")
        console.print(f"\n[bold {sev_style}]{severity} ({len(group)})[/bold {sev_style}]")
        for finding in group:
            console.print(_render_finding_panel(finding))
    leftover = [f for f in all_findings if str(f.get('severity') or '').upper() not in known_order]
    if leftover:
        console.print(f"\n[bold white]OTHER ({len(leftover)})[/bold white]")
        for finding in leftover:
            console.print(_render_finding_panel(finding))


def _ingest_platform_for_scan_mode(scan_mode: str) -> str:
    """Map a scan_mode onto the platform value the ingest endpoint expects."""
    if scan_mode.startswith("ios"):
        return "ios"
    if scan_mode.startswith("web"):
        return "web"
    return "android"


def _ingest_scan_mode_label(scan_mode: str) -> str:
    """Send 'android-binary' instead of 'android' so the server doesn't file it as source."""
    return "android-binary" if scan_mode == "android" else scan_mode


# Server plan keys -> the names on narvy.io/pricing (website/payment_routes._DISPLAY_NAMES).
_PLAN_NAMES = {
    "free": "Community", "community": "Community", "solo": "Solo", "starter": "Starter",
    "starter_legacy": "Starter (legacy)", "titan": "Pro", "pro": "Pro", "team": "Pro",
    "business": "Business", "compliance": "Business", "professional": "Business",
    "scale": "Business", "enterprise": "Enterprise",
}


def _plan_name(plan):
    """User-facing plan name ('Pro', not 'titan'); an unknown key is shown capitalized."""
    key = str(plan or "").strip()
    return _PLAN_NAMES.get(key.lower(), key[:1].upper() + key[1:])


def _server_and_account(creds):
    """'narvy.io (you@example.com, Starter)'; NARVY_TOKEN alone carries no email or plan."""
    parts = [p for p in ((creds or {}).get("email"), _plan_name((creds or {}).get("plan"))) if p]
    host = uploader.server_host()
    return f"{host} ({', '.join(parts)})" if parts else host


def _upload_failed_label(status):
    return f"Upload to {uploader.server_host()} failed ({f'HTTP {status}' if status else 'no response'}):"


# The ingest's app_matched_by -> what the upload line says. An unknown value
# or none gets no qualifier: never "new app" unless the server says "new".
_APP_MATCH_LABELS = {
    "new": "new app",
    "app": "matched by --app",
    "package_id": "matched by package id",
    "git_remote": "matched by repository",
    "normalized_name": "matched by repository name",
    "name": "matched by name",
    "cloud_account": "matched by cloud account",
    "package_upgrade": "matched by package id",
    "reactivated": "reactivated",
}


def _app_match_label(value):
    return _APP_MATCH_LABELS.get(str(value).strip().lower()) if isinstance(value, str) else None


_BINARY_SCAN_MODES = ("android", "android-bundle", "ios-binary")
_PACKAGE_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,199}$")


def _ingest_package_id(scan_mode, package_id):
    """The package / bundle id to send, or None. Binary scans only, dotted ids only
    (the server's clean_package_id shape): never a source scan, never a placeholder."""
    if scan_mode not in _BINARY_SCAN_MODES or not isinstance(package_id, str):
        return None
    pkg = package_id.strip()
    if not _PACKAGE_ID_RE.match(pkg) or "." not in pkg.strip("."):
        return None
    return pkg


_SCA_COVERAGE_WORDS = ("complete", "partial", "degraded", "none")


def _sca_coverage_word(scan_meta):
    """The dependency check's coverage as one word for the ingest summary.

    complete: the vulnerability database answered, every manifest was parsed
    and every dependency with a version was looked up; partial: some were not
    (unparsed manifest, query cap, unsupported ecosystem); degraded: the
    database was missing, stale or failing, or the check stopped on an error;
    none: no dependency to check (or the check did not run). The platform
    closes dependency rows only on 'complete' (security_task._sca_coverage_complete)."""
    cov = (scan_meta or {}).get("sca_coverage")
    status = cov.get("status") if isinstance(cov, dict) else cov
    status = str(status or "").strip().lower()
    return status if status in _SCA_COVERAGE_WORDS else "none"


def _submit_results_ingest(all_findings, scan_mode, target_path, app=None, package_id=None,
                           sca_coverage=None):
    """POST results to /api/v1/ingest. Exits with EXIT_ERROR on any failure.
    ``app``: --app (name or app ID) of an existing app to file the scan under.
    ``package_id``: the scanned binary's package / bundle id (binary modes only)."""
    creds = auth.load_credentials()
    if not creds:
        console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first, or drop --upload for a local-only scan.")
        raise SystemExit(EXIT_ERROR)

    platform = _ingest_platform_for_scan_mode(scan_mode)
    app_name = os.path.basename(os.path.abspath(target_path))
    app_name = re.sub(r"\.(zip|apk|aab|ipa|xapk|apkm|apks)$", "", app_name, flags=re.IGNORECASE) or app_name

    from narvy.repo_identity import git_identity, repo_name
    git_remote, git_branch = (None, None) if app else git_identity(target_path)
    # A checkout root with a remote: the repo name, not the runner's clone dir.
    app_name = repo_name(git_remote) or app_name
    tried = ([f"app {app}"] if app else
             (["git remote"] if git_remote else []) + [f'name "{app_name}"'])

    console.print(
        f"[cyan]Uploading {len(all_findings)} finding(s) to {rich_escape(_server_and_account(creds))} "
        f"for server-side curation...[/cyan]"
    )
    try:
        status, data = uploader.ingest_results(
            creds["token"], app_name=app_name, platform=platform,
            scan_mode=_ingest_scan_mode_label(scan_mode), findings=all_findings,
            app=app, git_remote=git_remote, git_branch=git_branch,
            package_id=_ingest_package_id(scan_mode, package_id),
            sca_coverage=sca_coverage,
        )
    except Exception as e:
        console.print(f"[bold red]Upload to {uploader.server_host()} failed:[/bold red] {e}")
        raise SystemExit(EXIT_ERROR)

    if status not in (200, 201):
        asset_msg = _format_asset_limit_error(data, tried=tried) if status == 402 else None
        if asset_msg:
            console.print(f"[bold red]{rich_escape(asset_msg)}[/bold red]")
            raise SystemExit(EXIT_ERROR)
        if status == 404 and isinstance(data, dict) and data.get("error") == "app_not_found":
            console.print(f"[bold red]--app {rich_escape(str(app))}: no such app on your account.[/bold red] "
                          "`narvy scans` shows your apps and their IDs.")
            raise SystemExit(EXIT_BAD_TARGET)
        if status == 409 and isinstance(data, dict) and data.get("error") == "app_ambiguous":
            ids = ", ".join(f"{c.get('app_id')} ({c.get('name')})" for c in data.get("candidates") or [])
            console.print(f"[bold red]--app {rich_escape(str(app))} matches several apps:[/bold red] "
                          f"{rich_escape(ids)}. Pass the app ID instead.")
            raise SystemExit(EXIT_BAD_TARGET)
        error_msg = data.get("error") or data if isinstance(data, dict) else data
        console.print(f"[bold red]{_upload_failed_label(status)}[/bold red] {error_msg}")
        if isinstance(data, dict) and data.get("message"):
            console.print(f"[dim]{data['message']}[/dim]")
        _print_upgrade_hint(status, data)
        raise SystemExit(EXIT_ERROR)

    scan_id = data.get("scan_id")
    received = data.get("cli_findings_received", len(all_findings))
    normalized = data.get("normalized", "?")
    total_detected = data.get("total_detected", "?")
    actionable = data.get("actionable", "?")
    hidden = data.get("hidden", "?")
    dropped = data.get("dropped", 0)

    console.print(f"[bold green]Results uploaded.[/bold green] scan_id={scan_id}")
    if data.get("app_id") is not None:
        _label = _app_match_label(data.get("app_matched_by"))
        if str(data.get("app_matched_by") or "").strip().lower() == "reactivated":
            # The App had been removed in Narvy and this scan brought it
            # back; app_matched_on says how it was found.
            _on = _app_match_label(data.get("app_matched_on"))
            if _on and _on != _label and _on != "new app":
                _label = f"{_label}, {_on}"
        console.print(f"[dim]App ID {data.get('app_id')}{f' ({_label})' if _label else ''}.[/dim]")
    console.print(
        f"[dim]CLI detected {received} -> Narvy cloud curated: {total_detected} distinct "
        f"after dedup, {actionable} actionable, {hidden} hidden by default on the dashboard.[/dim]"
    )
    if dropped:
        console.print(
            f"[bold yellow]{dropped} finding(s) were DROPPED server-side during "
            f"normalization (unidentifiable/malformed) - they are NOT in the "
            f"dashboard. See the server response for details.[/bold yellow]"
        )
        for d in (data.get("dropped_details") or [])[:10]:
            console.print(f"  [yellow]- idx {d.get('index')}: {d.get('reason')}[/yellow]")
    scan_url = _scan_dashboard_url(data)
    if scan_url:
        console.print(f"View this scan: [link={scan_url}]{scan_url}[/link]")
    else:
        console.print("Track it at [link=https://narvy.io]narvy.io[/link] under your dashboard.")
    return data


# Team triage that keeps a finding out of the build gate (the platform's
# "dismissed" statuses: tracker false positive / accepted risk / won't fix).
_DISMISSED_STATUSES = frozenset({"false_positive", "accepted_risk", "wont_fix"})


def _dismissed_indices(data, sent_count):
    """{index: status} of the submitted findings the team dismissed in Narvy,
    or None when the response does not say (older server).

    Contract (server side, POST /api/v1/ingest response): ``dismissed`` = a
    list of {"index": <position in the submitted ``findings`` array>,
    "status": "false_positive" | "accepted_risk" | "wont_fix"}, present (even
    empty) whenever the server applied triage. A rolled-up dependency finding
    lists every submitted index it was built from. Entries out of range or
    with another status are ignored."""
    if not isinstance(data, dict) or not isinstance(data.get("dismissed"), list):
        return None
    out = {}
    for e in data["dismissed"]:
        if not isinstance(e, dict):
            continue
        idx, status = e.get("index"), str(e.get("status") or "").strip().lower()
        if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < sent_count \
                and status in _DISMISSED_STATUSES:
            out[idx] = status
    return out


def _submit_results_by_surface(all_findings, scan_mode, target_path, scan_meta=None, app=None):
    """Upload each scanned surface under its own platform (nested iOS goes up as iOS source).

    Returns the findings of ``all_findings`` the team dismissed in Narvy (a
    list, possibly empty) when EVERY upload's response carried the
    ``dismissed`` field, else None (the build gate then stays local)."""
    by_root: Dict[str, List[Dict[str, Any]]] = {}
    origin: Dict[str, List[Dict[str, Any]]] = {}
    main: List[Dict[str, Any]] = []
    for f in all_findings:
        root = f.get("_surface_root")
        if root:
            g = {k: v for k, v in f.items() if k != "_surface_root"}
            fp = g.get("file_path") or ""
            prefix = root.rstrip(os.sep) + os.sep
            if fp.startswith(prefix):
                g["file_path"] = fp[len(prefix):]
            by_root.setdefault(root, []).append(g)
            origin.setdefault(root, []).append(f)
        else:
            main.append(f)
    for s in (scan_meta or {}).get("surfaces", [])[1:]:
        if s.get("mode") == "ios-source" and s.get("status") != "failed" and not s.get("part_of_app"):
            by_root.setdefault(s["path"], [])
            origin.setdefault(s["path"], [])
    dismissed: Optional[List[Dict[str, Any]]] = []
    # --app targets the scanned project; a nested iOS project keeps its own app.
    data = _submit_results_ingest(main, scan_mode, target_path, app=app,
                                  package_id=(scan_meta or {}).get("package_id"),
                                  sca_coverage=_sca_coverage_word(scan_meta))
    idx = _dismissed_indices(data, len(main))
    if idx is None:
        dismissed = None
    else:
        dismissed.extend(main[i] for i in sorted(idx))
    for root, findings in by_root.items():
        console.print(f"[dim]iOS project in {rich_escape(root)}/:[/dim]")
        data = _submit_results_ingest(findings, "ios-source", os.path.join(target_path, root))
        idx = _dismissed_indices(data, len(findings))
        if idx is None:
            dismissed = None
        elif dismissed is not None:
            dismissed.extend(origin[root][i] for i in sorted(idx))
    return dismissed


_ENGINE_LABELS = {
    "pattern": "pattern", "structural": "structural", "taint": "taint", "native": "native-library",
    "config": "config/plist", "binary": "binary", "baas": "backend access-control",
}


def _is_sca_finding(f):
    return str(f.get("rule_id") or "").startswith("SCA-") or f.get("engine") == "sca"


def _rule_stats(all_findings, scan_meta):
    """Rules actually executed (per engine) vs distinct rules that produced a finding."""
    run = dict((scan_meta or {}).get("rules_run") or {})
    executed = sum(run.values()) if run else None
    matched = len({f.get("rule_id") for f in all_findings if not _is_sca_finding(f)})
    sca = len({f.get("rule_id") for f in all_findings if _is_sca_finding(f)})
    return {"executed": executed, "by_engine": run, "matched": matched, "sca_matched": sca}


def _rules_sentence(scope, all_findings, scan_meta):
    st = _rule_stats(all_findings, scan_meta)
    sca = (f" The dependency check (SCA) matched {st['sca_matched']} known advisory(ies)."
           if st["sca_matched"] else "")
    if st["executed"] is None:
        return f"Scanned {scope}: {st['matched']} rule(s) produced findings.{sca}"
    parts = ", ".join(
        f"{n} {_ENGINE_LABELS.get(k.replace('ios-', ''), k)}{' (nested iOS)' if k.startswith('ios-') else ''}"
        for k, n in st["by_engine"].items() if n)
    return (f"Scanned {scope} with {st['executed']} local rules"
            f"{f' ({parts})' if parts else ''}; {st['matched']} of them produced findings.{sca}")


def _parts_not_covered(scan_meta):
    """Short labels of the parts of this scan that did not run or did not
    cover their target. Empty when the whole scan ran. 0 findings in any of
    them is UNKNOWN, never clean, so the summary must not say "No issues"."""
    m = scan_meta or {}
    out = []
    if m.get("code_coverage"):
        out.append("code analysis (the app was not decompiled)")
    else:
        st = m.get("structural_coverage") or {}
        if st.get("status") == "not_run":
            out.append("the deep structural pass")
        elif st.get("status") == "incomplete":
            out.append("part of the deep structural pass")
    sca = m.get("sca_coverage")
    if isinstance(sca, dict):
        if sca.get("status") == "degraded":
            out.append(f"the dependency check for {sca.get('dependencies_unresolved', 0)} "
                       "dependency(ies)")
        elif sca.get("status") == "partial":
            out.append("part of the dependency check")
    if m.get("uncovered_surfaces"):
        out.append("the parts listed in the coverage notice")
    if m.get("unreadable_paths"):
        out.append(f"{len(m['unreadable_paths'])} file(s) or folder(s) that could not be read")
    return out


def _group_findings(findings, state=None):
    """One row per (severity, rule, file): hit count and the lines involved.
    ``state(finding)``: with a baseline, new and unchanged hits get separate rows."""
    groups: Dict[tuple, Dict[str, Any]] = {}
    for f in findings:
        key = (f.get("severity"), f.get("rule_id"), f.get("name"), f.get("file_path"),
               state(f) if state else None)
        g = groups.get(key)
        if g is None:
            groups[key] = g = {"finding": f, "count": 0, "lines": []}
        g["count"] += 1
        if not f.get("location_symbol") and f.get("line") is not None:
            g["lines"].append(f.get("line"))
    out = list(groups.values())
    out.sort(key=lambda g: (_SEV_ORDER.get(g["finding"].get("severity"), 5), -g["count"]))
    return out


def _lines_cell(lines, limit=4):
    uniq = sorted({l for l in lines if isinstance(l, int)})
    if not uniq:
        return "-"
    shown = ", ".join(str(l) for l in uniq[:limit])
    return shown + (f" (+{len(uniq) - limit})" if len(uniq) > limit else "")


def _scan_to_json(all_findings, rules, scan_mode, target_path, encrypted, scan_meta=None,
                  triage=None):
    """Flat machine-readable JSON for `narvy scan --output json`. Paths are
    relative to the scanned folder; no absolute local path is written."""
    if triage is None:
        triage = baseline_mod.Triage(all_findings, target_path)
    by_sev: Dict[str, int] = {}
    out_findings: List[Dict[str, Any]] = []
    for f in all_findings:
        sev = str(f.get("severity", "") or "").upper()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        details = f.get("details") if isinstance(f.get("details"), dict) else {}
        out_findings.append({
            "rule_id": f.get("rule_id"),
            "name": f.get("name"),
            "severity": sev,
            "confidence": f.get("confidence", "MEDIUM"),
            "file_path": baseline_mod.report_path(f.get("file_path"), target_path),
            "line": f.get("line"),
            "location_symbol": f.get("location_symbol"),
            "engine": f.get("engine"),
            "description": details.get("description"),
            "recommendation": details.get("recommendation"),
            "cwe": details.get("cwe"),
            "masvs": details.get("masvs"),
            **secret_output.json_secret_fields(f),
            **triage.json_fields(f),
        })
        if f.get("original_severity"):
            out_findings[-1]["original_severity"] = f["original_severity"]
        if f.get("severity_reason"):
            out_findings[-1]["severity_reason"] = f["severity_reason"]
            out_findings[-1]["severity_reason_text"] = f.get("severity_reason_text")
        if f.get("review"):
            out_findings[-1]["review"] = True
        if f.get("value_evidence"):
            out_findings[-1]["value_evidence"] = f["value_evidence"]
    summary = {
        "total_findings": len(all_findings),
        "by_severity": by_sev,
    }
    rule_stats = _rule_stats(all_findings, scan_meta)
    if rule_stats["executed"] is not None:
        summary["rules_executed"] = rule_stats["executed"]
        summary["rules_executed_by_engine"] = rule_stats["by_engine"]
    summary["rules_matched"] = rule_stats["matched"]
    summary["sca_advisories_matched"] = rule_stats["sca_matched"]
    sca_cov = (scan_meta or {}).get("sca_coverage")
    if sca_cov is not None:
        summary["sca_coverage"] = sca_cov
    uncovered = (scan_meta or {}).get("uncovered_surfaces")
    if uncovered:
        summary["uncovered_surfaces"] = uncovered
    surfaces = (scan_meta or {}).get("surfaces")
    if surfaces:
        summary["surfaces"] = surfaces
    premium = (scan_meta or {}).get("premium_checks_not_run")
    if premium:
        summary["premium_checks_not_run"] = premium
    unreadable = (scan_meta or {}).get("unreadable_paths")
    if unreadable:
        summary["unreadable_paths"] = unreadable
    if (scan_meta or {}).get("code_coverage"):
        summary["code_coverage"] = scan_meta["code_coverage"]
    structural = (scan_meta or {}).get("structural_coverage")
    if structural:
        summary["structural_coverage"] = structural
    not_covered = _parts_not_covered(scan_meta)
    if not_covered:
        # Machine form of the terminal line: 0 findings in these is UNKNOWN.
        summary["not_covered"] = not_covered
    tri = triage.counts(all_findings)
    if triage.uses_baseline:
        summary["baseline"] = {"file": os.path.basename(triage.baseline.source),
                               "new": tri["new"], "unchanged": tri["unchanged"],
                               "absent": tri["absent"]}
    if tri["ignored"]:
        summary["ignored"] = tri["ignored"]
    root_name = os.path.basename(os.path.normpath(os.path.abspath(target_path))) if target_path else ""
    return {
        "tool": "Narvy CLI",
        "version": __version__,
        "scan_mode": scan_mode,
        "target": root_name,
        "scan_root_name": root_name,
        "encrypted": bool(encrypted),
        "summary": baseline_mod.scrub(summary, target_path),
        "findings": out_findings,
    }


def _scanned_modes_label(scan_mode, scan_meta):
    extra = [s["mode"] + " (" + s["path"] + ")" for s in (scan_meta or {}).get("surfaces", [])[1:]]
    return scan_mode + (" + " + ", ".join(extra) if extra else "")


def _scan_app_parts(target_path, parts, scan_mode, all_findings, rules, scan_meta, override_config=None):
    """Analyse the native shells of a cross-platform app (React Native,
    Capacitor, Flutter) with their platform's engine and merge them into this
    scan: one app, one result, one upload. A finding both passes report at the
    same place is kept once (the platform engine's)."""
    scan_meta = dict(scan_meta)
    surfaces = scan_meta.setdefault("surfaces", [{"mode": scan_mode, "path": "."}])
    main_run = dict(code_engine.LAST_RUN)
    rules = list(rules)
    part_findings = []
    for mode, part_dir in parts:
        rel_root = os.path.relpath(part_dir, target_path)
        label = "Android" if mode == "android-source" else "iOS"
        console.print(f"\n[cyan]{label} part of this app in {rich_escape(rel_root)}/ - scanning it too.[/cyan]")
        if mode == "android-source":
            res = _run_android_source_scan(part_dir, override_config=override_config)
        else:
            res = _run_ios_source_scan(part_dir)
        if res is None:
            surfaces.append({"mode": mode, "path": rel_root, "status": "failed", "part_of_app": True})
            scan_meta.setdefault("uncovered_extra", []).append(
                f"The {label} part of this app in {rel_root}/ could not be scanned (see the error above)."
            )
            continue
        p_findings, p_rules, p_meta = res
        for f in p_findings:
            fp = f.get("file_path")
            if fp and not os.path.isabs(fp):
                f["file_path"] = os.path.join(rel_root, fp)
        part_findings.extend(p_findings)
        known = {r.get("id") for r in rules if isinstance(r, dict)}
        rules.extend(r for r in p_rules if not (isinstance(r, dict) and r.get("id") in known))
        merged_run = dict(scan_meta.get("rules_run") or {})
        prefix = "android-" if mode == "android-source" else "ios-"
        for k, v in ((p_meta or {}).get("rules_run") or {}).items():
            merged_run[prefix + k] = merged_run.get(prefix + k, 0) + v
        scan_meta["rules_run"] = merged_run
        surfaces.append({"mode": mode, "path": rel_root, "part_of_app": True,
                         "findings": len(p_findings),
                         "sca_coverage": (p_meta or {}).get("sca_coverage")})
    # The main pass also walks the shells (secret and generic rules): the same
    # rule at the same place, or any finding where the platform engine already
    # reports one, is one finding.
    part_places = {(f.get("file_path"), f.get("line")) for f in part_findings}
    part_keys = {(f.get("rule_id"), f.get("file_path"), f.get("line")) for f in part_findings}
    kept = [f for f in all_findings
            if (f.get("file_path"), f.get("line")) not in part_places
            and (f.get("rule_id"), f.get("file_path"), f.get("line")) not in part_keys]
    all_findings = kept + part_findings
    # A degraded main pass must not be hidden by a clean part pass that ran after it.
    if main_run.get("degraded") and not code_engine.LAST_RUN.get("degraded"):
        code_engine.LAST_RUN.update(main_run)
    return all_findings, rules, scan_meta


def _inventory_bound_notes(app_plan):
    """The app inventory reads at most app_inventory.INVENTORY_MAX_DIRS folders."""
    if not (app_plan or {}).get("truncated"):
        return []
    return [f"The app inventory stopped after {app_inventory.INVENTORY_MAX_DIRS} folders: not all "
            "of this repository was checked for other apps, so findings of another app further "
            "down may be included in this scan."]


def _other_app_notes(target_path, others):
    """One note per other app of the repo (one scan analyses one app)."""
    notes = []
    for d, _kind, label in others:
        rel = os.path.relpath(d, target_path)
        where = "the repository root" if rel in ("", ".") else f"{rel}/"
        cmd = target_path if rel in ("", ".") else os.path.join(target_path, rel)
        notes.append(
            f"Another app ({label}, {where}) is in this repository and was not analysed: "
            f"one scan covers one app. Scan it separately with `narvy scan {cmd}`."
        )
    return notes


_UNREADABLE_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".gradle", ".idea", "Pods", "Carthage", "__pycache__",
    ".venv", "venv", "DerivedData", ".build",
})


def _unreadable_paths(source_dir):
    """Files and directories under source_dir this user cannot read (vendored dirs aside)."""
    bad = []

    def _onerror(err):
        if getattr(err, "filename", None):
            bad.append(os.path.relpath(err.filename, source_dir) + os.sep)

    for root, dirs, files in os.walk(source_dir, onerror=_onerror):
        dirs[:] = [d for d in dirs if d not in _UNREADABLE_SKIP_DIRS]
        for name in files:
            full = os.path.join(root, name)
            if not os.path.islink(full) and not os.access(full, os.R_OK):
                bad.append(os.path.relpath(full, source_dir))
    return sorted(bad)


def _parse_ecosystems(values):
    by_lower = {e.lower(): e for e in sca_vulndb_localdb.ECOSYSTEMS}
    out = []
    for v in values:
        for part in str(v).split(","):
            part = part.strip()
            if not part:
                continue
            eco = by_lower.get(part.lower())
            if eco is None:
                console.print(f"[bold red]Unknown ecosystem '{rich_escape(part)}'.[/bold red] "
                              f"Supported: {', '.join(sca_vulndb_localdb.ECOSYSTEMS)}")
                raise SystemExit(EXIT_ERROR)
            if eco not in out:
                out.append(eco)
    return out


def cmd_db_update(args):
    """Download the database export of each ecosystem and swap it in."""
    if args.all:
        ecos = list(sca_vulndb_localdb.ECOSYSTEMS)
    else:
        ecos = _parse_ecosystems(args.ecosystem) or sca_vulndb_localdb.cached_ecosystems()
    if not ecos:
        # Exit 0 here read as "updated" in scripts while nothing was downloaded.
        console.print("[bold red]Nothing updated: no vulnerability database is cached yet.[/bold red] "
                      "Name the ecosystems, e.g. `narvy db update --ecosystem Maven,npm`, or use --all. "
                      f"Supported: {', '.join(sca_vulndb_localdb.ECOSYSTEMS)}")
        raise SystemExit(EXIT_ERROR)
    failed = []
    for eco in ecos:
        try:
            sca_vulndb_localdb.download(eco, notify=_sca_notify)
        except sca_vulndb_localdb.LocalDBError as exc:
            failed.append(eco)
            console.print(f"[bold red]{rich_escape(eco)}: update failed[/bold red] ({rich_escape(str(exc))}); "
                          f"the previous copy, if any, is kept.")
    if failed:
        raise SystemExit(EXIT_ERROR)


def cmd_db_status(args):
    rows = sca_vulndb_localdb.status()
    console.print(f"Vulnerability database directory: {rich_escape(str(sca_vulndb_localdb.cache_dir()))}")
    if not rows:
        console.print("Nothing cached yet.")
        return
    table = Table()
    for col in ("Ecosystem", "Snapshot (UTC)", "Age (h)", "Records", "Size (MB)"):
        table.add_column(col)
    for r in rows:
        table.add_row(r["ecosystem"], str(r.get("snapshot_utc") or r.get("error", "")),
                      str(r.get("age_hours", "")), str(r.get("records", "")), f"{r['db_bytes'] / 1e6:.0f}")
    console.print(table)


def _bom_target_supported(target_path):
    if os.path.isdir(target_path):
        return True
    return (target_path.lower().endswith((".apk", ".aab", ".ipa")) and os.path.isfile(target_path)
            and zipfile.is_zipfile(target_path))


def _load_sign_key_or_exit(key_path):
    """Load the Ed25519 key before any scan work, so a bad key fails fast."""
    from . import sbom as _sbom
    if not key_path:
        return None
    try:
        return _sbom.load_private_key(key_path)
    except _sbom.SigningUnavailable as e:
        console.print(f"[bold red]{rich_escape(str(e))}[/bold red]")
        raise SystemExit(EXIT_ERROR)
    except (OSError, ValueError, TypeError) as e:
        console.print(f"[bold red]Cannot use signing key {rich_escape(key_path)}:[/bold red] {rich_escape(str(e))}")
        raise SystemExit(EXIT_ERROR)


def _write_sbom(target_path, out_file, private_key):
    from . import sbom as _sbom
    doc = _sbom.build_sbom(target_path)
    if private_key is not None:
        doc = _sbom.sign_document(doc, private_key)
    _sbom.write_json(doc, out_file)
    n = len(doc["components"])
    with_lic = sum(1 for c in doc["components"] if c.get("licenses"))
    state = "signed (Ed25519)" if private_key is not None else "unsigned"
    console.print(f"[green]SBOM[/green] CycloneDX {_sbom.SPEC_VERSION}, {state}: {n} component{'s' if n != 1 else ''}, "
                  f"{with_lic} with a license -> {rich_escape(out_file)}")
    return doc


def _write_cbom(target_path, out_file):
    from . import cbom as _cbom
    from . import sbom as _sbom
    doc, summary = _cbom.build_cbom(target_path)
    _sbom.write_json(doc, out_file)
    score = "none (no asymmetric algorithm found)" if summary["score"] is None else f"{summary['score']}/100"
    console.print(f"[green]CBOM[/green] CycloneDX {_cbom.SPEC_VERSION}: {len(doc['components'])} algorithm{'s' if len(doc['components']) != 1 else ''}, "
                  f"{summary['scanned']} {summary['scanned_label']} -> {rich_escape(out_file)}")
    console.print(f"     PQC score: {score}. Quantum-vulnerable: {', '.join(summary['vulnerable']) or 'none found'}. "
                  f"Post-quantum: {', '.join(summary['pqc']) or 'none found'}. "
                  f"Classically weak: {', '.join(summary['weak']) or 'none found'}.")
    if summary.get("providers"):
        console.print(f"     {', '.join(summary['providers'])} bundled: post-quantum names it ships are listed, not scored.")
    return doc, summary


def _preflight_bom_paths(args, target_path):
    for flag, attr in (("--sbom", "sbom"), ("--cbom", "cbom")):
        out = getattr(args, attr, None)
        if not out:
            continue
        if not _bom_target_supported(target_path):
            console.print(f"[bold red]{flag} needs a source directory, or a valid .apk/.aab/.ipa (zip) file.[/bold red]")
            raise SystemExit(EXIT_BAD_TARGET)
        err = _preflight_output_writable(out)
        if err:
            console.print(f"[bold red]Cannot write {flag} output to {rich_escape(out)}: {err}.[/bold red]")
            raise SystemExit(EXIT_ERROR)
    if getattr(args, "sign_key", None) and not getattr(args, "sbom", None):
        console.print("[bold red]--sign-key signs the SBOM: add --sbom FILE.[/bold red]")
        raise SystemExit(EXIT_BAD_TARGET)


def cmd_baseline_create(args):
    try:
        baseline = baseline_mod.load_baseline(args.report)
    except baseline_mod.BaselineError as e:
        console.print(f"[bold red]Error:[/bold red] {rich_escape(str(e))}")
        raise SystemExit(EXIT_BAD_TARGET)
    try:
        n = baseline_mod.write_baseline(baseline, args.file, __version__)
    except OSError as e:
        console.print(f"[bold red]Could not write {rich_escape(args.file)}: {rich_escape(str(e))}[/bold red]")
        raise SystemExit(EXIT_ERROR)
    console.print(f"[bold green]Baseline with {n} finding(s) written to {rich_escape(args.file)}.[/bold green]")
    console.print(f"[dim]Use it with: narvy scan <target> --baseline {rich_escape(args.file)} "
                  "--fail-on high[/dim]")


def cmd_sbom(args):
    target = args.target
    if not os.path.exists(target) or not _bom_target_supported(target):
        console.print("[bold red]Error:[/bold red] give a source directory, or a valid .apk/.aab/.ipa (zip) file.")
        raise SystemExit(EXIT_BAD_TARGET)
    key = _load_sign_key_or_exit(args.sign_key)
    _write_sbom(target, args.file, key)
    if key is None:
        console.print("[dim]Unsigned. Add --sign-key KEY.pem (Ed25519) to sign it.[/dim]")


def cmd_cbom(args):
    target = args.target
    if not os.path.exists(target) or not _bom_target_supported(target):
        console.print("[bold red]Error:[/bold red] give a source directory, or a valid .apk/.aab/.ipa (zip) file.")
        raise SystemExit(EXIT_BAD_TARGET)
    _write_cbom(target, args.file)


def cmd_verify_sbom(args):
    from . import sbom as _sbom
    try:
        with open(args.file, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        console.print(f"[bold red]Cannot read {rich_escape(args.file)}:[/bold red] {rich_escape(str(e))}")
        raise SystemExit(EXIT_BAD_TARGET)
    try:
        ok, reason = _sbom.verify_document(doc, args.public_key)
    except _sbom.SigningUnavailable as e:
        console.print(f"[bold red]{rich_escape(str(e))}[/bold red]")
        raise SystemExit(EXIT_ERROR)
    except (OSError, ValueError, TypeError) as e:
        console.print(f"[bold red]Cannot use public key {rich_escape(str(args.public_key))}:[/bold red] {rich_escape(str(e))}")
        raise SystemExit(EXIT_ERROR)
    if ok:
        console.print(f"[bold green]Signature {reason}.[/bold green]")
        return
    console.print(f"[bold red]Not verified: {reason}.[/bold red]")
    raise SystemExit(EXIT_FAIL_ON)


_DEFAULT_OUT = {"sarif": "narvy-results.sarif", "json": "narvy-results.json",
                "gitlab": "gl-sast-report.json", "html": "narvy-report.html"}
_FILE_OUTPUTS = ("sarif", "json", "gitlab", "html")


def _load_triage_inputs(args, target_path):
    """--baseline and the ignore file, read before the scan: a bad file is exit 3."""
    baseline = None
    if getattr(args, "baseline", None):
        try:
            baseline = baseline_mod.load_baseline(args.baseline)
        except baseline_mod.BaselineError as e:
            console.print(f"[bold red]Error:[/bold red] --baseline: {rich_escape(str(e))}")
            raise SystemExit(EXIT_BAD_TARGET)
        console.print(f"[dim]Baseline: {len(baseline.entries)} finding(s) from "
                      f"{rich_escape(args.baseline)}.[/dim]")
    ignore_path = getattr(args, "ignore_file", None)
    if ignore_path:
        if not os.path.isfile(ignore_path):
            console.print(f"[bold red]Error:[/bold red] --ignore-file: file not found: "
                          f"{rich_escape(ignore_path)}")
            raise SystemExit(EXIT_BAD_TARGET)
    else:
        base = target_path if os.path.isdir(target_path) else os.getcwd()
        candidate = os.path.join(base, baseline_mod.IGNORE_FILE_NAME)
        ignore_path = candidate if os.path.isfile(candidate) else None
    entries = []
    if ignore_path:
        try:
            entries = baseline_mod.load_ignore_file(ignore_path)
        except baseline_mod.BaselineError as e:
            console.print(f"[bold red]Error:[/bold red] {rich_escape(str(e))}")
            raise SystemExit(EXIT_BAD_TARGET)
        console.print(f"[dim]Ignore file: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'} "
                      f"from {rich_escape(ignore_path)}.[/dim]")
    return baseline, entries, ignore_path


def _incomplete_lines(scan_meta):
    """(style, text) of the code and dependency coverage warnings, shared by the
    terminal and the HTML report."""
    out = []
    if scan_meta.get("code_coverage"):
        out.append(("bold yellow",
                    f"Code analysis is INCOMPLETE: it did not run "
                    f"({scan_meta['code_coverage']['note']}). 0 code findings is UNKNOWN, "
                    f"not clean."))
    sca_cov = scan_meta.get("sca_coverage")
    if isinstance(sca_cov, dict) and sca_cov.get("status") == "degraded":
        _unres = sca_cov.get("dependencies_unresolved", 0)
        _host, _why = _sca_db_problem(sca_cov)
        out.append(("bold yellow",
                    f"SCA is INCOMPLETE: the vulnerability database at "
                    f"{_host} gave no usable answer ({_why}), so {_unres} "
                    f"dependency(ies) could not be checked. Treat 0 CVEs on those as UNKNOWN, "
                    f"not as clean - re-run later."))
    if isinstance(sca_cov, dict) and sca_cov.get("dependencies_unverified"):
        _reasons = sca_cov.get("degraded_reasons") or []
        _why = []
        if "no_swifturl_mapping" in _reasons:
            _why.append("iOS libraries with no known source repository URL "
                        "(the advisory data is keyed by repository)")
        if "ecosystem_not_covered" in _reasons:
            _why.append("an ecosystem the vulnerability database does not carry")
        out.append(("yellow",
                    f"SCA coverage note: {sca_cov['dependencies_unverified']} "
                    f"dependency(ies) could not be fully verified ({'; '.join(_why) or 'no lookup key'}). "
                    f"0 CVEs on those is UNKNOWN, not clean."))
    if isinstance(sca_cov, dict) and sca_cov.get("dependencies_from_stale_cache"):
        _vdb = sca_cov.get("vulnerability_db") or {}
        if _vdb.get("source") == "local":
            _stale = [e for e, i in (_vdb.get("ecosystems") or {}).items() if i.get("stale")]
            _ages = ", ".join(f"{e} {_vdb['ecosystems'][e].get('age_hours')} h" for e in _stale)
            out.append(("yellow",
                        f"SCA coverage note: {sca_cov['dependencies_from_stale_cache']} "
                        f"dependency result(s) came from a local vulnerability database older than "
                        f"{sca_vulndb_localdb.max_age_hours():g} h ({_ages}); newer advisories may be "
                        f"missing. Run `{_db_update_command(_stale)}`."))
        else:
            out.append(("yellow",
                        f"SCA coverage note: {sca_cov['dependencies_from_stale_cache']} "
                        f"dependency result(s) came from an expired local cache because the "
                        f"vulnerability database was unavailable; newer advisories may be missing."))
    return out


def _coverage_report_lines(scan_mode, scan_meta, uncovered_notes, unreadable, encrypted, target_path):
    """What this scan did NOT analyse, as plain text for the HTML report
    (the terminal's wording, local paths removed)."""
    lines = []
    if encrypted:
        lines.append("This IPA is FairPlay-encrypted: this local run covered the cleartext "
                     "surface only, not the app's own (encrypted) code.")
    if uncovered_notes:
        lines.append("COVERAGE NOTICE: this scan did not cover the whole project. "
                     f"Scanned mode: {_scanned_modes_label(scan_mode, scan_meta)}.")
        lines.extend(uncovered_notes)
    if unreadable:
        lines.append(f"{len(unreadable)} file(s) or folder(s) could not be read (permissions) "
                     "and were not scanned.")
    lines.extend(text for _style, text in _incomplete_lines(scan_meta))
    not_covered = _parts_not_covered(scan_meta)
    if not_covered:
        lines.append(f"Partial scan, not covered: {'; '.join(not_covered)}. "
                     "The parts not covered are UNKNOWN, not clean.")
    return [baseline_mod.scrub_text(str(l), target_path) for l in lines]


def _print_triage_summary(triage, all_findings):
    """Baseline counts and the ignored findings with their reason."""
    counts = triage.counts(all_findings)
    if triage.uses_baseline:
        gone = (f", {counts['absent']} in the baseline no longer found" if counts["absent"] else "")
        console.print(f"\n[bold]Baseline: {counts['new']} new, {counts['unchanged']} already in "
                      f"baseline{gone}.[/bold]")
    ignored = [f for f in all_findings if triage.is_ignored(f)]
    if ignored:
        console.print(f"\n[bold]Ignored by {rich_escape(str(triage.ignore_source or baseline_mod.IGNORE_FILE_NAME))} "
                      f"({len(ignored)}), not counted by --fail-on:[/bold]")
        for f in sorted(ignored, key=lambda x: _SEV_ORDER.get(str(x.get("severity") or "").upper(), 5)):
            console.print(f"  - {rich_escape(str(f.get('severity') or '').upper())} "
                          f"{rich_escape(str(f.get('name') or f.get('rule_id')))}  "
                          f"{_finding_location_text(f)}  "
                          f"[dim]ignored ({rich_escape(triage.ignored[id(f)])})[/dim]")


def cmd_scan(args):
    target_path = args.apk_path
    scan_started = time.time()
    own_reports.SKIPPED.clear()
    own_reports.set_output_path(None)
    if getattr(args, "app", None) is not None:
        args.app = str(args.app).strip()
        if not args.app:
            console.print("[bold red]Error:[/bold red] --app needs an app name or app ID.")
            raise SystemExit(EXIT_BAD_TARGET)
        if not args.upload or getattr(args, "upload_binary", False):
            console.print("[bold red]Error:[/bold red] --app applies to --upload (results "
                          "upload) only.")
            raise SystemExit(EXIT_BAD_TARGET)
    if getattr(args, "upload_binary", False):
        args.upload = True
    if not os.path.exists(target_path):
        console.print(f"[bold red]Error:[/bold red] File not found at {target_path}")
        raise SystemExit(EXIT_BAD_TARGET)

    try:
        scan_mode = _detect_scan_mode(target_path)
    except UnsupportedScanTarget as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        raise SystemExit(EXIT_BAD_TARGET)
    telemetry.note(surface=telemetry.surface_for_scan_mode(scan_mode))
    _platform_note = platform_support.full_support_note()
    if _platform_note:
        console.print(f"[yellow]{rich_escape(_platform_note)}[/yellow]")
    _configure_vulndb(args)
    if scan_mode in ("android", "ios-binary") and not zipfile.is_zipfile(target_path):
        console.print(f"[bold red]Error:[/bold red] {target_path} is not a valid zip archive, "
                      "so it can't be an APK, AAB or IPA. The file may be truncated or corrupt.")
        raise SystemExit(EXIT_BAD_TARGET)

    # Fail fast on bad input before the (possibly long) scan starts.
    # Check login first so --upload doesn't fail only after the scan.
    if args.upload or getattr(args, "upload_binary", False):
        _require_valid_token()

    # --max-mem goes straight to the decompiler as -Xmx; validate before a bad value leaks a raw JVM error.
    if scan_mode in ("android", "android-bundle"):
        if not is_auto_mem(args.max_mem) and not _MAX_MEM_RE.match(str(args.max_mem or "")):
            console.print(
                f"[bold red]Invalid --max-mem value '{args.max_mem}'.[/bold red] "
                "Expected 'auto' (the default) or a decompiler heap size like '4g', '2048m' "
                "or '512k' (digits optionally followed by k/m/g)."
            )
            raise SystemExit(EXIT_BAD_TARGET)

    # Make sure the --file destination is writable before scanning.
    if args.output in _FILE_OUTPUTS and args.file != "-":
        _default_out = _DEFAULT_OUT[args.output]
        _preflight_out = args.file or _default_out
        _werr = _preflight_output_writable(_preflight_out)
        if _werr:
            console.print(f"[bold red]Cannot write {args.output.upper()} output to {_preflight_out}: {_werr}.[/bold red]")
            console.print("[dim]Check the parent directory exists and is writable, or pick a different --file path.[/dim]")
            raise SystemExit(EXIT_ERROR)
        own_reports.set_output_path(_preflight_out)

    _preflight_bom_paths(args, target_path)
    _bom_key = _load_sign_key_or_exit(getattr(args, "sign_key", None))
    _baseline, _ignore_entries, _ignore_source = _load_triage_inputs(args, target_path)

    # Android and iOS-binary paths only: iOS source mode classifies vendored
    # code by directory convention instead.
    override_config = load_scope_config(target_path)
    if override_config:
        console.print(f"[dim]Loaded scope overrides from {override_config.source_path}: "
                       f"{len(override_config.own)} 'own' pattern(s), "
                       f"{len(override_config.vendor)} 'vendor' pattern(s).[/dim]")

    unreadable = _unreadable_paths(target_path) if os.path.isdir(target_path) else []

    if scan_mode == "ios-source":
        result = _run_ios_source_scan(target_path)
    elif scan_mode == "ios-binary":
        result = _run_ios_binary_scan(target_path, override_config=override_config)
    elif scan_mode == "android-source":
        result = _run_android_source_scan(target_path, override_config=override_config)
    elif scan_mode == "web-source":
        result = _run_web_source_scan(target_path)
    elif scan_mode == "android-bundle":
        result = _run_split_bundle_scan(target_path, args.max_mem,
                                        override_config=override_config,
                                        force=getattr(args, "force", False))
    else:
        result = _run_local_scan(target_path, args.max_mem,
                                 override_config=override_config,
                                 force=getattr(args, "force", False))

    if result is None:
        raise SystemExit(EXIT_ERROR)
    if len(result) == 3:
        all_findings, rules, scan_meta = result
    else:
        all_findings, rules = result
        scan_meta = {}
    encrypted_scan = bool(scan_meta.get("encrypted"))

    # A web repo can also carry a whole iOS app in a subdirectory (a server/ next
    # to an Xcode project). Scan that surface too instead of reporting it unscanned.
    # Repository config secrets (.env, YAML, .properties, INI, compose): the
    # web-source pass runs these rules with its secrets pack; an Android / iOS
    # source scan runs them here (narvy.io reports them on every platform).
    if scan_mode in ("android-source", "ios-source") and os.path.isdir(target_path):
        cfg_findings, cfg_defs = web_source_analyzer.run_config_secret_rules(target_path)
        if cfg_findings:
            have = {(f.get("rule_id"), f.get("file_path"), f.get("line")) for f in all_findings}
            all_findings = list(all_findings) + [
                f for f in cfg_findings if (f.get("rule_id"), f.get("file_path"), f.get("line")) not in have]
            known = {r.get("id") for r in rules if isinstance(r, dict)}
            rules = list(rules) + [d for d in cfg_defs if d.get("id") not in known]

    # Backend access control of apps on a hosted database (Supabase RLS and
    # policies, Firebase security rules), secrets shipped to the client and
    # server functions that never check the caller: read on every source scan,
    # whatever the platform (a Flutter app keeps its Firestore rules next to
    # lib/, a web app its SQL migrations next to src/).
    if scan_mode in ("android-source", "ios-source", "web-source") and os.path.isdir(target_path):
        baas_findings = baas_security.scan(target_path)
        if baas_findings:
            all_findings = list(all_findings) + baas_findings
        known = {r.get("id") for r in rules if isinstance(r, dict)}
        rules = list(rules) + [d for d in baas_security.rule_defs() if d["id"] not in known]
        scan_meta = dict(scan_meta)
        rules_run = dict(scan_meta.get("rules_run") or {})
        if rules_run:
            rules_run[baas_security.ENGINE] = len(baas_security.RULES)
            scan_meta["rules_run"] = rules_run

    # One scan = one app (the narvy.io rule). A cross-platform app (React
    # Native, Capacitor, Flutter) is one app: its native android/ and ios/
    # shells are analysed with it. Another app of the repo (a web app next to
    # an iOS app, a native app next to a React Native one) is not: it gets a
    # note and no finding located in its folder is reported.
    app_plan = app_inventory.one_app_plan(target_path, scan_mode) if os.path.isdir(target_path) else {}
    if app_plan.get("parts"):
        all_findings, rules, scan_meta = _scan_app_parts(
            target_path, app_plan["parts"], scan_mode, all_findings, rules, scan_meta,
            override_config=override_config)
    other_app_notes = _inventory_bound_notes(app_plan)
    if app_plan.get("others"):
        all_findings = [f for f in all_findings
                        if not app_inventory.in_other_app(f.get("file_path") or "", target_path, app_plan)]
        other_app_notes += _other_app_notes(target_path, app_plan["others"])

    # Our own earlier reports (narvy.sarif, results JSON) quote rule text that
    # the secret rules would match; they are not project code.
    if os.path.isdir(target_path):
        all_findings = own_reports.drop_own_reports(all_findings, target_path)
    if own_reports.SKIPPED:
        names = ", ".join(sorted(own_reports.SKIPPED)[:5])
        more = len(own_reports.SKIPPED) - 5
        console.print(f"[dim]Ignored Narvy report file(s) from an earlier run: {rich_escape(names)}"
                      f"{f' and {more} more' if more > 0 else ''}.[/dim]")

    # Honest secret wording + masking, once, on the final list: after every
    # severity decision, before the table, JSON, SARIF and the upload payload.
    # Narvy never tests a secret; no output (local or uploaded) carries a raw value.
    secret_output.present_cli_findings(all_findings, target_path, scan_mode)
    triage = baseline_mod.Triage(all_findings, target_path, _baseline, _ignore_entries,
                                 _ignore_source)

    # Say so when a hybrid repo (RN/Flutter/Capacitor) has code this mode
    # didn't cover, instead of exiting 0 silently.
    code_gap_notes = _uncovered_surface_notes(target_path, scan_mode, app_plan=app_plan)
    uncovered_notes = list(code_gap_notes)
    uncovered_notes += other_app_notes
    uncovered_notes += scan_meta.get("uncovered_extra", [])
    uncovered_notes += compiled_bundle.coverage_notes(scan_meta.get("compiled_bundles"))

    premium_counts = {}
    if scan_mode == "web-source":
        try:
            premium_counts = web_source_analyzer.detect_premium_frameworks(target_path)
        except Exception:
            premium_counts = {}
        if premium_counts:
            scan_meta = dict(scan_meta)
            scan_meta["premium_checks_not_run"] = premium_counts
    if uncovered_notes:
        scan_meta = dict(scan_meta)
        scan_meta["uncovered_surfaces"] = uncovered_notes
    if unreadable:
        scan_meta = dict(scan_meta)
        scan_meta["unreadable_paths"] = unreadable

    structural_cov = _structural_coverage(scan_mode)
    code_cov = scan_meta.get("code_coverage")
    if code_cov and structural_cov:
        structural_cov = {"status": "not_run", "note": code_cov["note"]}
    structural_cov = compiled_bundle.structural_coverage(structural_cov, scan_meta.get("compiled_bundles"))
    structural_cov = _with_unanalysed_code(structural_cov, code_gap_notes)
    if structural_cov:
        scan_meta = dict(scan_meta)
        scan_meta["structural_coverage"] = structural_cov

    if args.output in _FILE_OUTPUTS:
        # Written to a file, never stdout: progress notes would interleave.
        report_text = None
        if args.output in ('sarif', 'gitlab'):
            report = generate_sarif_report(
                all_findings, rules,
                encrypted=encrypted_scan,
                encrypted_artifact_uri=os.path.basename(target_path) if encrypted_scan else None,
                coverage_notes=(compiled_bundle.coverage_notes(scan_meta.get("compiled_bundles"))
                                + code_gap_notes),
                result_extra=triage.sarif_fields,
                uri_for=lambda p: baseline_mod.report_path(p, target_path),
            )
            if structural_cov:
                try:
                    report["runs"][0].setdefault("properties", {})["structuralCoverage"] = structural_cov
                except (KeyError, IndexError, TypeError, AttributeError):
                    pass
            out_file = args.file or _DEFAULT_OUT[args.output]
            label = "SARIF report"
            if args.output == 'gitlab':
                # GitLab SAST report schema, for artifacts:reports:sast.
                report = gitlab_sast_from_cli_sarif(
                    report, version=__version__, started=scan_started, ended=time.time(),
                    default_file=target_path if os.path.isfile(target_path) else None)
                label = "GitLab SAST report"
        elif args.output == 'html':
            report = _scan_to_json(all_findings, rules, scan_mode, target_path, encrypted_scan,
                                   scan_meta=scan_meta, triage=triage)
            report_text = html_report.render(report, _coverage_report_lines(
                scan_mode, scan_meta, uncovered_notes, unreadable, encrypted_scan, target_path))
            out_file = args.file or _DEFAULT_OUT["html"]
            label = "HTML report"
        else:
            report = _scan_to_json(all_findings, rules, scan_mode, target_path, encrypted_scan,
                                   scan_meta=scan_meta, triage=triage)
            out_file = args.file or "narvy-results.json"
            label = "JSON report"
        if report_text is None:
            report_text = json.dumps(report, indent=2)
        # `--file -` streams machine output to stdout (progress/notes go to stderr) so `... -f - | jq` works.
        if args.file == "-":
            sys.stdout.write(report_text.rstrip("\n") + "\n")
            sys.stdout.flush()
        else:
            try:
                with open(out_file, 'w', encoding='utf-8') as f:
                    f.write(report_text)
            except OSError as e:
                console.print(f"\n[bold red]Could not write {label} to {out_file}: {e}[/bold red]")
                console.print("[dim]Check the parent directory exists and is writable, or pick a different --file path.[/dim]")
                raise SystemExit(EXIT_ERROR)
            console.print(f"\n[bold green]{label} saved to {out_file}[/bold green]")
    else:
        console.print("\n[bold]--- Local Analysis Complete ---[/bold]")
        shown = [f for f in all_findings if not triage.is_ignored(f)]
        if not shown and all_findings:
            console.print("[bold green]No issues found besides the ignored findings listed "
                          "below.[/bold green]")
        elif not shown:
            if encrypted_scan:
                console.print(
                    "[bold yellow]No issues in the readable surface of this "
                    "FairPlay-encrypted binary (see the encryption notice above). This is not "
                    "a verdict on the app's own code, which is encrypted here: Narvy dynamic "
                    "analysis on the platform covers it for most apps.[/bold yellow]"
                )
            elif _parts_not_covered(scan_meta):
                # Never "No issues found" over a part that did not run, not even
                # at the start of a qualified sentence (a grep or a quick read
                # stops there).
                console.print(
                    "[bold yellow]Partial scan, not covered: "
                    f"{rich_escape('; '.join(_parts_not_covered(scan_meta)))}. "
                    "Nothing found in what ran. The parts not covered are UNKNOWN, "
                    "not clean.[/bold yellow]")
            else:
                console.print("[bold green]No issues found based on the current rule set.[/bold green]")
        else:
            console.print(f"[bold red]Found {len(shown)} potential issues:[/bold red]")
            group_rows = not getattr(args, "no_group", False)
            with_state = triage.uses_baseline
            table = Table(title="Vulnerability Summary")
            table.add_column("Severity", justify="center", style="bold")
            # fold, not the default ellipsis: a path has no space to wrap on,
            # so an 80-column terminal showed "sources/com/…" (unreadable).
            table.add_column("Rule Name", style="cyan", overflow="fold")
            table.add_column("File", style="magenta", overflow="fold", min_width=12)
            table.add_column("Lines" if group_rows else "Line", justify="right", style="dim")
            if group_rows:
                table.add_column("Hits", justify="right")
            table.add_column("Confidence", justify="center", style="dim")
            if with_state:
                table.add_column("Status", justify="center")
            if group_rows:
                rows = [(g["finding"], g["count"], _lines_cell(g["lines"]))
                        for g in _group_findings(
                            shown, state=(lambda f: triage.state.get(id(f))) if with_state else None)]
            else:
                # A compiled binary has no line-number table, so `line` there is
                # a placeholder kept only for SARIF.
                rows = [(f, 1, "-" if f.get('location_symbol') else str(f.get('line', '?')))
                        for f in sorted(shown, key=lambda x: _SEV_ORDER.get(x['severity'], 5))]
            for finding, count, line_cell in rows:
                sev_style = _SEV_STYLE.get(finding['severity'], "white")
                confidence = finding.get('confidence', 'MEDIUM')
                conf_style = _CONF_STYLE.get(confidence, "white")
                cells = [
                    f"[{sev_style}]{finding['severity']}[/{sev_style}]",
                    rich_escape(str(finding['name'])), rich_escape(str(finding['file_path'])), line_cell,
                ]
                if group_rows:
                    cells.append(str(count))
                cells.append(f"[{conf_style}]{confidence}[/{conf_style}]")
                if with_state:
                    cells.append("baseline" if triage.is_baselined(finding) else "[bold]new[/bold]")
                table.add_row(*cells)
            out_console.print(table)
            if group_rows and len(rows) < len(shown):
                console.print(
                    f"[dim]{len(rows)} rows for {len(shown)} hits: the same rule in the "
                    "same file is one row (Hits = how many times). --no-group shows one row "
                    "per hit. JSON/SARIF output always lists every hit.[/dim]")
            console.print()
            console.rule("[bold]Finding Detail[/bold]")
            _print_findings_detail(console, shown)
            console.print()
            if scan_mode in ("android", "android-bundle", "android-source",
                             "ios-binary", "ios-source"):
                console.print(
                    "[dim]Tip: seeing your own code flagged as third-party, or a vendor SDK "
                    "flagged as yours? Add a .narvy-scope.yml to this repo to correct "
                    f"it - see the '.narvy-scope.yml' section of {DOCS_URL}[/dim]"
                )

    _print_triage_summary(triage, all_findings)

    if uncovered_notes:
        console.print(
            "\n[bold yellow]COVERAGE NOTICE: this scan did not cover the whole "
            f"project.[/bold yellow] Scanned mode: [bold]{_scanned_modes_label(scan_mode, scan_meta)}[/bold]."
        )
        for note in uncovered_notes:
            console.print(f"[bold yellow]  - {note}[/bold yellow]")

    if unreadable:
        console.print(
            f"\n[bold yellow]{len(unreadable)} file(s) or folder(s) could not be read (permissions) "
            "and were not scanned.[/bold yellow]"
            + ("" if getattr(args, "verbose", False) else " [dim]Add -v to list them.[/dim]"))
        if getattr(args, "verbose", False):
            for rel in unreadable:
                console.print(f"[yellow]  - {rich_escape(rel)}[/yellow]")

    if getattr(args, "sbom", None) or getattr(args, "cbom", None):
        console.print()
        if getattr(args, "sbom", None):
            _write_sbom(target_path, args.sbom, _bom_key)
        if getattr(args, "cbom", None):
            _write_cbom(target_path, args.cbom)

    _premium_note = web_source_analyzer.premium_checks_note(premium_counts, free_tier=_on_free_tier())
    if _premium_note:
        console.print(f"\n[dim]{rich_escape(_premium_note)}[/dim]")

    team_dismissed = None
    if args.upload and not getattr(args, "upload_binary", False):
        team_dismissed = _submit_results_by_surface(all_findings, scan_mode, target_path, scan_meta,
                                                    app=getattr(args, "app", None))
    elif args.upload:
        # Legacy --upload-binary: POST the binary and let the server re-scan it.
        # upload_scan() opens the path in binary mode, so refuse a directory.
        if scan_mode in ("ios-source", "android-source", "web-source"):
            platform_label = {"ios-source": "iOS", "android-source": "Android", "web-source": "web/backend"}[scan_mode]
            console.print(f"[bold red]--upload-binary isn't supported for {platform_label} source-directory scans[/bold red] (the binary re-scan API expects a single .apk/.aab/.ipa file). Use plain [bold]--upload[/bold] instead - it submits this scan's RESULTS for server-side curation and DOES support source directories.")
            raise SystemExit(EXIT_BAD_TARGET)
        creds = auth.load_credentials()
        if not creds:
            console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first, or drop --upload for a local-only scan.")
            raise SystemExit(EXIT_ERROR)
        # The server does its own base-module extraction, so the original
        # bundle is what gets sent. `.apks` is not in its allowlist.
        if scan_mode == "android-bundle" and target_path.lower().endswith(".apks"):
            console.print(
                "[bold red]--upload isn't supported for .apks bundles[/bold red] "
                "(the server accepts .apk, .aab, .apkm and .xapk). The local scan above "
                "already ran and its results are shown; to get a server-side scan too, "
                "extract the app module yourself (`unzip -j app.apks splits/base-master.apk`) "
                "and upload that .apk."
            )
            raise SystemExit(EXIT_BAD_TARGET)
        upload_platform = "android" if scan_mode in ("android", "android-bundle") else "ios"
        confirm_upload = getattr(args, "confirm_upload", False)
        console.print(f"\n[cyan]Uploading {os.path.basename(target_path)} to {rich_escape(_server_and_account(creds))} for the full server-side scan...[/cyan]")
        status, data = uploader.upload_scan(
            target_path, creds["token"], platform=upload_platform, analysis_type="sast",
            confirm_warning=confirm_upload,
        )
        # 409 means the triage severity is 'warn', which a resubmit with
        # confirm_warning=true clears. One retry at most.
        if status == 409 and not confirm_upload and sys.stdin.isatty() and sys.stdout.isatty():
            triage = data.get('triage') or {}
            severity = triage.get('severity', '?')
            score = triage.get('score', '?')
            console.print(f"[bold yellow]Triage verdict:[/bold yellow] severity={severity} score={score}")
            findings = triage.get('findings') or []
            if findings:
                console.print("[bold yellow]Triage findings:[/bold yellow]")
                for finding in findings:
                    console.print(f"  - {finding}")
            try:
                proceed = Confirm.ask("Upload anyway?", default=False)
            except (EOFError, KeyboardInterrupt):
                proceed = False
            if proceed:
                status, data = uploader.upload_scan(
                    target_path, creds["token"], platform=upload_platform, analysis_type="sast",
                    confirm_warning=True,
                )
                confirm_upload = True
        if status not in (200, 202):
            asset_msg = _format_asset_limit_error(data) if status == 402 else None
            if asset_msg:
                console.print(f"[bold red]{asset_msg}[/bold red]")
                raise SystemExit(EXIT_ERROR)
            # The malware-triage gate returns a 'triage' dict alongside the
            # top-level error on 400 (refuse) and 409 (warn).
            error_msg = data.get('error') or data.get('warning') or data
            console.print(f"[bold red]{_upload_failed_label(status)}[/bold red] {error_msg}")
            _print_upgrade_hint(status, data)
            triage = data.get('triage')
            if isinstance(triage, dict):
                severity = triage.get('severity', '?')
                score = triage.get('score', '?')
                console.print(f"[bold yellow]Triage verdict:[/bold yellow] severity={severity} score={score}")
                bundle_id = triage.get('bundle_id')
                if bundle_id:
                    console.print(
                        f"[dim]bundle_id={bundle_id} "
                        f"signing_identity={triage.get('signing_identity')}[/dim]"
                    )
                findings = triage.get('findings') or []
                if findings:
                    console.print("[bold yellow]Triage findings:[/bold yellow]")
                    for finding in findings:
                        console.print(f"  - {finding}")
            if status == 409 and not confirm_upload:
                console.print(
                    "[dim]This was a warning, not a hard refusal - skip the interactive "
                    "confirmation next time (CI/non-interactive use) with "
                    "[bold]--confirm-upload[/bold].[/dim]"
                )
            else:
                hint = data.get('hint')
                if hint:
                    console.print(f"[dim]{hint}[/dim]")
            raise SystemExit(EXIT_ERROR)
        scan_id = data.get('scan_id')
        console.print(f"[bold green]Server scan submitted.[/bold green] scan_id={scan_id}")
        scan_url = _scan_dashboard_url(data)
        if scan_url:
            console.print(f"Follow it here: [link={scan_url}]{scan_url}[/link]")
        else:
            console.print("Track it at [link=https://narvy.io]narvy.io[/link] under your dashboard.")

        # Informational only: the response carries no app id to sync overrides to.
        if override_config:
            console.print(
                "[dim]Local scope overrides in "
                f"{override_config.source_path} only apply to this local check. "
                "The server scan does not read this file; set the same own/vendor "
                "rules on the app's dashboard page if you want them there.[/dim]"
            )
    else:
        console.print("\n[bold yellow]Local scan only, not linked to your account.[/bold yellow]")
        scope = {"android": "the decompiled app", "android-bundle": "the decompiled app",
                 "ios-binary": "the compiled binary only"}.get(
            scan_mode, "the source checkout")
        if scan_meta.get("code_coverage") and scan_mode in ("android", "android-bundle"):
            # Nothing was decompiled: only the passes reading the raw APK ran.
            scope = "the APK without decompiling it (dependency and native library checks only)"
        elif scan_meta.get("compiled_bundles") and scan_mode in ("android", "android-bundle"):
            scope = "the decompiled Java/Kotlin part of the app (see the coverage notice)"
        console.print(_rules_sentence(scope, all_findings, scan_meta))
        if args.output not in _FILE_OUTPUTS and all_findings:
            if getattr(args, "no_group", False):
                console.print("One row per rule hit, no de-duplication.")
            else:
                console.print("Same rule in the same file is grouped into one row; no cross-file "
                              "de-duplication or false-positive filtering was applied.")
        _how = "add [bold]--upload[/bold]" if _logged_in() else "run `narvy login` and add [bold]--upload[/bold]"
        console.print("To keep results in your Narvy dashboard (de-duplication, false-positive filtering, "
                      f"history), {_how}.")

    for _style, _text in _incomplete_lines(scan_meta):
        console.print(f"[{_style}]{rich_escape(_text)}[/{_style}]")
    sca_cov = scan_meta.get("sca_coverage")

    # Must stay last so failing the build never swallows the report/upload.
    # A coverage gap = a pass that couldn't read the target, where exit 0 would falsely claim clean.
    coverage_gaps = []
    if getattr(args, "fail_on", None):
        if isinstance(sca_cov, dict) and sca_cov.get("status") == "degraded":
            _host, _why = _sca_db_problem(sca_cov)
            coverage_gaps.append(
                f"The SCA dependency pass got no usable answer from the vulnerability "
                f"database at {_host} ({_why}) for "
                f"{sca_cov.get('dependencies_unresolved', 0)} dependency(ies), so their "
                "CVE status is UNKNOWN. Re-run later."
            )
        if encrypted_scan:
            coverage_gaps.append(
                "This IPA is FairPlay-encrypted: this local run covered the cleartext "
                "surface only, not the app's own (encrypted) code. Narvy dynamic analysis "
                "on the platform covers that code for most apps."
            )
        if scan_meta.get("code_coverage"):
            coverage_gaps.append("Code analysis did not run: " + scan_meta["code_coverage"]["note"])
        elif scan_mode in ("android", "android-bundle", "android-source",
                           "ios-source", "web-source"):
            if not code_engine.is_available():
                coverage_gaps.append(
                    "The deep structural pass did not run at all - engine is not "
                    "on PATH. Install it (`pip install --force-reinstall narvy-cli`) for the code analysis this "
                    "scan mode relies on."
                )
            else:
                _gap_note = code_engine.degraded_coverage_note()
                if _gap_note:
                    coverage_gaps.append(_gap_note)
    gated = triage.gated(all_findings)
    if getattr(args, "fail_on", None) and len(gated) < len(all_findings):
        _tc = triage.counts(all_findings)
        _bits = []
        if _tc["unchanged"]:
            _bits.append(f"{_tc['unchanged']} already in the baseline")
        if _tc["ignored"]:
            _bits.append(f"{_tc['ignored']} ignored")
        console.print(f"[dim]--fail-on: {' and '.join(_bits)} not counted; "
                      f"{len(gated)} new finding(s) checked.[/dim]")
    _exit_on_fail_on(_gate_findings(gated, team_dismissed, getattr(args, "fail_on", None)),
                     getattr(args, "fail_on", None), coverage_gaps=coverage_gaps)


def _gate_findings(all_findings, team_dismissed, fail_on):
    """The findings --fail-on gates on: all of them, minus the ones the team
    dismissed in Narvy when the upload's response said which (else the local
    gate, unchanged). Reports, SARIF and the upload keep every finding."""
    if not team_dismissed:
        return all_findings
    gone = {id(f) for f in team_dismissed}
    kept = [f for f in all_findings if id(f) not in gone]
    excluded = len(all_findings) - len(kept)
    if fail_on and excluded:
        console.print(f"[dim]--fail-on: {excluded} finding(s) excluded because your team "
                      "dismissed them in Narvy (false positive, accepted risk or won't fix).[/dim]")
    return kept


_UPLOAD_ALL_TARGET_EXTS = (".apk", ".aab", ".apkm", ".xapk", ".ipa")
# .apks is excluded from the walk entirely: the server does not accept it.
_UPLOAD_ALL_SKIP_DIR_NAMES = frozenset({
    ".git", ".gradle", ".idea", ".vscode", ".vs", "build", "out", ".cxx",
    "node_modules", "Pods", "Carthage", "DerivedData", ".build", "venv",
    ".venv", "__pycache__", ".narvy",
})


def _find_upload_targets(directory, recursive=True):
    """Sorted scan targets under `directory`, plus a count of .apks skipped."""
    targets = []
    apks_skipped = 0
    if recursive:
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in _UPLOAD_ALL_SKIP_DIR_NAMES
                      and not d.startswith(".")]
            for name in files:
                ext = os.path.splitext(name)[1].lower()
                if ext in _UPLOAD_ALL_TARGET_EXTS:
                    targets.append(os.path.join(root, name))
                elif ext == ".apks":
                    apks_skipped += 1
    else:
        for name in sorted(os.listdir(directory)):
            full = os.path.join(directory, name)
            if not os.path.isfile(full):
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext in _UPLOAD_ALL_TARGET_EXTS:
                targets.append(full)
            elif ext == ".apks":
                apks_skipped += 1
    return sorted(targets), apks_skipped


def cmd_upload_all(args):
    directory = args.directory
    if not os.path.isdir(directory):
        console.print(f"[bold red]Error:[/bold red] {directory} is not a directory.")
        raise SystemExit(EXIT_BAD_TARGET)

    creds = auth.load_credentials()
    if not creds:
        console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first, or drop `upload-all` for local-only scanning of each app individually.")
        raise SystemExit(EXIT_ERROR)

    targets, apks_skipped = _find_upload_targets(directory, recursive=not args.no_recursive)
    if apks_skipped:
        console.print(
            f"[dim]Skipped {apks_skipped} .apks bundle(s) - upload-all only submits "
            ".apk/.aab/.apkm/.xapk/.ipa (the server doesn't accept raw bundletool "
            ".apks). Extract the app module first (`unzip -j app.apks "
            "splits/base-master.apk`) to include it.[/dim]"
        )
    if not targets:
        console.print(
            f"[bold yellow]No .apk/.aab/.apkm/.xapk/.ipa found under {directory}"
            f"{'' if not args.no_recursive else ' (top level only, --no-recursive set)'}."
            "[/bold yellow]"
        )
        return

    console.print(
        f"[cyan]Found {len(targets)} target(s) under {directory}. "
        f"Scanning and uploading to {rich_escape(_server_and_account(creds))}...[/cyan]\n"
    )

    succeeded, failed = [], []
    for i, target in enumerate(targets, start=1):
        console.rule(f"[bold]{i}/{len(targets)}: {os.path.relpath(target, directory)}[/bold]")
        scan_args = argparse.Namespace(
            apk_path=target, max_mem=args.max_mem, force=args.force,
            upload=True, output="console", file="narvy-results.sarif",
            confirm_upload=getattr(args, "confirm_upload", False),
        )
        try:
            cmd_scan(scan_args)
        except SystemExit as e:
            if e.code not in (0, None):
                failed.append(target)
                continue
        succeeded.append(target)
        console.print()

    console.rule("[bold]upload-all summary[/bold]")
    console.print(f"[bold green]{len(succeeded)} succeeded[/bold green], "
                 f"[bold red]{len(failed)} failed[/bold red] out of {len(targets)}.")
    if failed:
        console.print("[bold red]Failed:[/bold red]")
        for f in failed:
            console.print(f"  - {os.path.relpath(f, directory)}")
        raise SystemExit(EXIT_ERROR)


def _reject_format_as_file(output_file):
    """Catch a swapped flag: -f/--file given a format name (e.g. `-f json`) instead of a path."""
    if output_file in ("text", "json", "sarif", "gitlab", "html"):
        console.print(
            f"[bold red]ERROR:[/bold red] -f/--file expects a file path but got "
            f"'{output_file}', which is a format name. Use [bold]-o {output_file}[/bold] "
            f"to select the format, and -f/--file for the output path ('-' for stdout)."
        )
        raise SystemExit(EXIT_BAD_TARGET)
    if output_file and output_file != "-":
        err = _preflight_output_writable(output_file)
        if err:
            console.print(f"[bold red]Cannot write results to {output_file}: {err}.[/bold red]")
            raise SystemExit(EXIT_ERROR)


def _write_or_print(output_text, output_path):
    if output_path and output_path != "-":
        try:
            Path(output_path).write_text(output_text)
        except OSError as e:
            console.print(f"[bold red]Could not write results to {output_path}: {e}[/bold red]")
            console.print("[dim]Check the parent directory exists and is writable, or pick a different --output-file path.[/dim]")
            raise SystemExit(EXIT_ERROR)
        console.print(f"[bold green]Results written to {output_path}[/bold green]")
    else:
        print(output_text)


def _gate_severity(f, get_severity):
    """A vulnerable library shown Low still gates at its advisory severity."""
    if isinstance(f, dict) and f.get("severity_reason") == sca_android_deps.NO_CALL_TAG \
            and f.get("original_severity"):
        return f["original_severity"]
    return get_severity(f)


def _exit_on_fail_on(findings, fail_on, get_severity=lambda f: f.get("severity", "info"),
                     coverage_gaps=None):
    telemetry.note(findings=findings, get_severity=get_severity)
    if not fail_on:
        return
    # Same rule as the platform gate (tier_view.blocking_findings): 'any' is
    # Low and above, and an Info finding never fails the gate.
    threshold = max(_SEVERITY_LEVEL.get(fail_on, 0) if fail_on != "any" else _SEVERITY_LEVEL["low"],
                    _SEVERITY_LEVEL["low"])
    # Severities arrive in mixed case across the scan paths, so normalise before
    # ranking. One the map cannot rank fails the gate closed.
    breaching = []
    unrankable = {}
    for f in findings:
        raw = _gate_severity(f, get_severity)
        s = "" if raw is None else str(raw).strip().lower()
        level = _SEVERITY_LEVEL.get(s)
        if level is None:
            unrankable[s or "(empty)"] = unrankable.get(s or "(empty)", 0) + 1
        elif level >= threshold:
            breaching.append(f)
    if unrankable:
        detail = ", ".join(f"{n} x '{s}'" for s, n in sorted(unrankable.items()))
        console.print(
            f"\n[bold red]Failing this build: --fail-on {fail_on} was asked to gate on "
            f"{sum(unrankable.values())} finding(s) whose severity this CLI cannot rank "
            f"({detail}).[/bold red]"
        )
        console.print(
            "[dim]Known values are critical/high/medium/low/info. Rather than treat an "
            "unrecognised severity as harmless (which is what silently passes a build), "
            "the gate fails. Please report this output - it means a scanner path is "
            "emitting a severity the CLI has never seen.[/dim]"
        )
        raise SystemExit(EXIT_FAIL_ON)
    # Exit 2, not 1: the gate couldn't run, which is different from tripping.
    if coverage_gaps and not breaching:
        console.print(
            f"\n[bold red]Cannot pass this build: --fail-on {fail_on} found nothing at or "
            f"above that severity, but this scan did not have full coverage of the "
            f"target.[/bold red]"
        )
        for gap in coverage_gaps:
            console.print(f"[yellow]  - {gap}[/yellow]")
        console.print(
            "[dim]0 findings from a pass that did not run means UNKNOWN, not clean, so the "
            "gate has nothing to certify. Fix the gap above and re-run, or drop --fail-on "
            "if you want this scan as a log rather than a gate.[/dim]"
        )
        raise SystemExit(EXIT_COVERAGE)
    if not breaching:
        return
    counts = {}
    for f in breaching:
        s = str(_gate_severity(f, get_severity)).strip().lower()
        counts[s] = counts.get(s, 0) + 1
    detail = ", ".join(f"{counts[s]} {s}"
                       for s in ("critical", "high", "medium", "low", "info")
                       if counts.get(s))
    console.print(f"\n[bold red]Failing this build: --fail-on {fail_on} "
                  f"and the scan found {detail}.[/bold red]")
    raise SystemExit(EXIT_FAIL_ON)


def _sarif_result(rule_id, message_text, uri, severity):
    """One SARIF result carrying level + security-severity, so consumers can rank it."""
    return {
        "ruleId": rule_id,
        "level": sarif_level(severity),
        "message": {"text": message_text},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri or ""}}}],
        "properties": {"security-severity": sarif_security_severity(severity)},
    }


def _distinct_rules_from_results(results):
    """SARIF rule descriptors for every ruleId in `results`, with the highest severity seen."""
    rules = []
    seen = {}
    for r in results:
        rid = r.get("ruleId")
        if not rid:
            continue
        ss = r.get("properties", {}).get("security-severity", "0.0")
        lvl = r.get("level", "warning")
        if rid not in seen:
            entry = {"id": rid,
                     "defaultConfiguration": {"level": lvl},
                     "properties": {"security-severity": ss}}
            seen[rid] = entry
            rules.append(entry)
        elif float(ss) > float(seen[rid]["properties"]["security-severity"]):
            seen[rid]["properties"]["security-severity"] = ss
            seen[rid]["defaultConfiguration"]["level"] = lvl
    return rules


def _web_to_sarif(findings, coverage_notes=None, coverage_incomplete=False):
    results = [_sarif_result(
        f.get("template_id", "web-finding"),
        f.get("title", f.get("description", "")),
        f.get("url", ""),
        f.get("severity"),
    ) for f in findings]
    for res, f in zip(results, findings):
        res["properties"].update(secret_output.sarif_secret_properties(f))
    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Narvy Web Scanner CLI", "informationUri": "https://narvy.io",
                                "rules": _distinct_rules_from_results(results)}},
            "properties": {"coverage": "partial" if (coverage_notes or coverage_incomplete) else "complete",
                           "coverageNotes": [n["message"] for n in coverage_notes or []]},
            "results": results,
        }],
    }


def _allow_hosts_entry(url):
    """The host:port entry of SSRF_GUARD_ALLOW_HOSTS that lets web-scan reach `url`; None for a
    link-local address (cloud metadata lives there)."""
    import ipaddress
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        return "host:port"
    if not host:
        return "host:port"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or (getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_link_local):
            return None
    except ValueError:
        pass
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _web_finding_label(f, repeated):
    """Title shown in the text report: the missing header is named, and a title repeated for
    the same URL carries what the check matched."""
    title = f.get("title", "?")
    header = WebEngineScanner.missing_header_name(f)
    if header:
        return f"{title}: {header}"
    matcher = (f.get("matcher_name") or "").strip()
    if matcher and repeated:
        return f"{title}: {matcher}"
    return title


def cmd_web_scan(args):
    telemetry.note(surface="web")
    _reject_format_as_file(args.output_file)
    # The web engine treats a non-positive rate as no rate limiting at all.
    rate_limit = max(1, min(args.rate_limit, WEB_MAX_RATE_LIMIT))

    active = getattr(args, "active", False)
    mode_label = "active/dynamic" if active else "passive-only"

    if args.format == "text":
        console.print(f"\n[bold]Narvy Web Scanner[/bold] (free, local, {mode_label})")
        console.print(f"Target: {args.url}")
        console.print(f"Rate limit: {rate_limit} req/s (ceiling {WEB_MAX_RATE_LIMIT}, not overridable)")
        if active:
            console.print("[yellow]Active mode sends non-GET probes. Only scan targets you own or are authorized to test.[/yellow]")
        console.print("")

    try:
        check_blocklist(args.url)
    except ScanBlocked:
        console.print(f"[bold red]ERROR:[/bold red] {REFUSAL_MESSAGE}")
        raise SystemExit(EXIT_BAD_TARGET)
    try:
        web_validate_url(args.url)
    except SSRFBlocked as e:
        console.print(f"[bold red]ERROR:[/bold red] {rich_escape(str(e))}")
        if any(w in str(e) for w in ("loopback", "internal", "private")):
            console.print(
                "[dim]web-scan only scans publicly reachable URLs by default. Loopback, private-network "
                "and cloud metadata addresses are refused so a scan never reaches internal services "
                "by mistake.[/dim]")
            allow = None if "metadata" in str(e) else _allow_hosts_entry(args.url)
            if allow:
                # One unwrapped line, so the command can be copied as it is.
                console.print(rich_escape(
                    f"To scan a local or private target you own, allow its host:port (comma-separated "
                    f"list): SSRF_GUARD_ALLOW_HOSTS={allow} narvy web-scan {args.url}"), soft_wrap=True)
        raise SystemExit(EXIT_BAD_TARGET)

    with scan_progress() as progress:
        scan_desc = "active web scan" if active else "passive web scan"
        task = progress.add_task(f"[cyan]Running {scan_desc} (can take several minutes)...", total=None)
        try:
            scanner = WebEngineScanner(notify=lambda t: console.print(f"[dim]{rich_escape(t)}[/dim]"))
        except Exception as e:
            progress.stop()
            console.print(f"\n[bold red]Could not obtain web engine: {e}[/bold red]\n")
            raise SystemExit(EXIT_ERROR)
        result = scanner.scan(target=args.url, rate_limit=rate_limit, active=active)
        progress.update(task, completed=1, description="[green]Scan complete.")

    raw = result.pop("stderr", None)
    if not result.get("success"):
        log = tool_log.write("web-engine", result.get("error"), raw)
        console.print(f"[bold red]ERROR: scan failed - {rich_escape(result.get('error') or 'unknown error')}[/bold red]")
        if log:
            console.print(f"[dim]{tool_log.details(log)}[/dim]")
        raise SystemExit(EXIT_ERROR)

    if getattr(args, "verbose", False):
        log = tool_log.write("web-engine", raw)
        if log:
            console.print(f"[dim]Web engine log: {log}[/dim]")
    if result.get("templates_note"):
        console.print(f"[yellow]WARNING: {rich_escape(result['templates_note'])}[/yellow]")

    findings = result.get("findings", [])
    # Honest secret wording + masking before any output (same list as result["findings"]).
    secret_output.present_web_findings(findings)

    if args.format == "json":
        output = json.dumps({"tool": "Narvy Web Scanner CLI", **result}, indent=2)
    elif args.format == "sarif":
        output = json.dumps(_web_to_sarif(findings, result.get("coverage_notes"),
                                          bool(result.get("coverage_incomplete"))), indent=2)
    else:
        lines = [
            "=" * 60, f"NARVY WEB SCAN RESULTS ({mode_label})", "=" * 60, "",
            f"Target: {args.url}",
        ]
        scanned_url = result.get("scanned_url")
        if scanned_url and scanned_url != args.url:
            lines.append(f"Scanned URL: {scanned_url} (resolved from the redirect chain)")
        if result.get("redirect_note"):
            lines.append(f"Redirect: {result['redirect_note']}")
        lines += [
            f"Total Findings: {len(findings)}", "",
        ]
        seen = Counter((f.get("title"), f.get("url")) for f in findings)
        for f in findings:
            label = _web_finding_label(f, seen[(f.get("title"), f.get("url"))] > 1)
            lines.append(f"[{f.get('severity', '?').upper()}] {label} - {f.get('url', '')}")
        if not findings:
            lines.append("No issues found with the passive-only template set.")
        lines.append("")
        for note in result.get("coverage_notes") or []:
            lines += [textwrap.fill(f"WARNING: {note['message']}", 72), ""]
        if result.get("throttle_note"):
            lines += [textwrap.fill(result["throttle_note"], 72), ""]
        if active:
            lines.append("This was an ACTIVE/dynamic scan: the non-destructive template set")
            lines.append("ran on this scheme, host and port only and sent non-GET detection")
            lines.append("probes (destructive tags dos/fuzzing/brute-force/intrusive excluded).")
            lines.append("Only run active scans on targets you own or are authorized to test.")
        else:
            lines.append("This was a passive-only scan (no injection payloads sent). Re-run with")
            lines.append("--active to send the non-destructive dynamic template set. Only run")
            lines.append("active scans on targets you own or are authorized to test.")
        output = "\n".join(lines)

    _write_or_print(output, args.output_file)
    coverage_gaps = [n["message"] for n in result.get("coverage_notes") or []]
    if result.get("coverage_incomplete") and (result.get("redirect_note") or not coverage_gaps):
        coverage_gaps.append(
            result.get("redirect_note")
            or "Only part of the target could be scanned (a redirect led to a host the "
               "SSRF policy would not follow), so these results are incomplete - 0 "
               "findings means UNKNOWN, not clean."
        )
    if args.format != "text":
        # On stderr: stdout may carry the JSON or SARIF document.
        for note in result.get("coverage_notes") or []:
            console.print(f"[yellow]WARNING: {rich_escape(note['message'])}[/yellow]")
    _exit_on_fail_on(findings, args.fail_on, coverage_gaps=coverage_gaps)


def _host_to_sarif(findings, coverage="unknown", audit_privilege="unknown"):
    results = [_sarif_result(
        f.get("rule_id") or "host-finding",
        f.get("title") or f.get("description", ""),
        f.get("location") or "host-audit",
        f.get("severity"),
    ) for f in findings]
    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Narvy Host Audit CLI", "informationUri": "https://narvy.io",
                                "rules": _distinct_rules_from_results(results)}},
            "properties": {"coverage": coverage, "auditPrivilege": audit_privilege},
            "results": results,
        }],
    }


def _split_host_port(host, port):
    """Split `host:port` (or `[ipv6]:port`); an inline port wins."""
    h = (host or "").strip()
    if h.startswith("["):
        end = h.find("]")
        if end != -1:
            addr, rest = h[1:end], h[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                return addr, int(rest[1:])
            return addr, port
        return h, port
    if h.count(":") == 1:
        left, right = h.rsplit(":", 1)
        if left and right.isdigit():
            return left, int(right)
    return h, port


def cmd_host_audit(args):
    telemetry.note(surface="host")
    _reject_format_as_file(args.output_file)
    args.host, args.port = _split_host_port(args.host, args.port)
    try:
        _validate_conn(HostConn(hostname=args.host, user=args.user, port=args.port))
    except SSHExecError as e:
        console.print(f"[bold red]ERROR: {e}[/bold red]")
        raise SystemExit(EXIT_BAD_TARGET)
    if args.format == "text":
        console.print(f"\n[bold]Narvy Host Audit[/bold] - {args.user}@{args.host}:{args.port}")
        console.print("Runs locally, using your own SSH access (~/.ssh/config, ssh-agent, default identity files). "
                       "No credentials are sent to Narvy.\n")

    password = os.environ.get("NARVY_SSH_PASSWORD", "").strip()
    if not password and getattr(args, "ask_password", False):
        password = getpass.getpass(f"SSH password for {args.user}@{args.host}: ")
    if password:
        from .host.ssh_exec import capture_host_key
        host_key = capture_host_key(args.host, args.port)
        if not host_key:
            console.print(f"[bold red]ERROR: could not fetch the host key for {args.host}:{args.port} to pin it for password auth[/bold red]")
            raise SystemExit(EXIT_ERROR)
        conn = HostConn(
            hostname=args.host,
            user=args.user,
            port=args.port,
            password=password,
            known_host_key=host_key,
            use_ambient_identity=False,
        )
    else:
        conn = HostConn(
            hostname=args.host,
            user=args.user,
            port=args.port,
            use_ambient_identity=True,
        )

    start = time.time()
    with scan_progress() as progress:
        task = progress.add_task("[cyan]Running host audit over SSH (can take a few minutes)...", total=None)
        try:
            outcome = audit_host(conn, privilege=args.privilege)
        except SSHExecError as e:
            progress.stop()
            console.print(f"\n[bold red]ERROR: SSH connection failed - {e}[/bold red]\n")
            raise SystemExit(EXIT_ERROR)
        progress.update(task, completed=1, description="[green]Audit complete.")
    duration = time.time() - start

    if not outcome.ok:
        log = tool_log.write("host-audit", outcome.error)
        what = ("could not connect over SSH" if (outcome.error or "").startswith("ssh_connect_failed")
                else "the host audit did not complete")
        console.print(f"[bold red]ERROR: audit failed - {what}.[/bold red]")
        if log:
            console.print(f"[dim]{tool_log.details(log)}[/dim]")
        raise SystemExit(EXIT_ERROR)

    if getattr(args, "verbose", False):
        log = tool_log.write("host-audit", outcome.raw)
        if log:
            console.print(f"[dim]Host audit report: {log}[/dim]")

    findings = normalize_host_findings(outcome.findings or [])
    counts = host_severity_counts(findings)

    meta = outcome.meta or {}
    audit_privilege = meta.get("audit_privilege", "unknown")
    coverage = meta.get("coverage", "unknown")
    scan_engine = meta.get(
        "scan_engine",
        "Narvy host checks + hardening baseline")

    result = {
        "tool": "Narvy Host Audit CLI",
        "target": f"{args.user}@{args.host}:{args.port}",
        "duration_seconds": round(duration, 1),
        "scan_engine": scan_engine,
        "hardening_index": outcome.hardening_index,
        "severity_counts": counts,
        "total_findings": len(findings),
        "coverage": coverage,
        "audit_privilege": audit_privilege,
        "findings": findings,
    }

    if args.format == "json":
        output = json.dumps(result, indent=2)
    elif args.format == "sarif":
        output = json.dumps(_host_to_sarif(findings, coverage=coverage,
                                           audit_privilege=audit_privilege), indent=2)
    else:
        lines = [
            "=" * 60, "NARVY HOST AUDIT RESULTS", "=" * 60, "",
            f"Target: {result['target']}",
            f"Duration: {result['duration_seconds']}s",
            f"Scan engine: {result['scan_engine']}",
            f"Hardening Index: {result['hardening_index']}",
            f"Total Findings: {result['total_findings']}",
        ]
        if coverage == "partial":
            lines.append(
                "Coverage: PARTIAL (non-root audit; root-only CIS checks - deep "
                "file-permission and many hardening controls - were skipped. Run "
                "as root or with NOPASSWD sudo for full coverage.)")
        elif coverage == "full":
            lines.append(f"Coverage: FULL (privilege: {audit_privilege})")
        else:
            lines.append(f"Coverage: {coverage} (privilege: {audit_privilege})")
        lines += [
            "",
            "Severity Distribution:",
        ]
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            c = counts.get(sev, 0)
            if c:
                lines.append(f"  {sev.upper()}: {c}")
        lines.append("")
        for f in findings:
            lines.append(f"[{f.get('severity', '?').upper()}] {f.get('title', '?')}")
        output = "\n".join(lines)

    _write_or_print(output, args.output_file)
    coverage_gaps = []
    if coverage == "partial":
        coverage_gaps.append(
            f"This was a PARTIAL audit (privilege: {audit_privilege}) - the root-only "
            "CIS/deep hardening checks were skipped, so 0 findings at/above the "
            "threshold means UNKNOWN for those checks, not clean. Run as root or with "
            "NOPASSWD sudo for full coverage."
        )
    _exit_on_fail_on(findings, args.fail_on, coverage_gaps=coverage_gaps)


def _cloud_to_sarif(findings):
    results = [_sarif_result(
        f.get("cloud_rule_id") or f.get("rule_id") or f.get("category"),
        f.get("title"),
        f.get("location") or f.get("category"),
        f.get("severity"),
    ) for f in findings]
    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Narvy Cloud Scanner CLI", "informationUri": "https://narvy.io",
                                "rules": _distinct_rules_from_results(results)}},
            "results": results,
        }],
    }


def _cloud_coverage(provider, report):
    """{status, checks_skipped, errors}: a check that could not run is a gap, never a pass."""
    if provider == "gcp":
        denied = list(report.get("denied_apis") or report.get("permission_warnings") or [])
        failed = list(report.get("failed_apis") or [])
        errors = [f"permission denied: {u}" for u in denied] + [f"no answer: {u}" for u in failed]
        return {"status": "partial" if errors else "complete",
                "checks_skipped": len(errors),
                "errors": errors}
    cov = report.get("coverage") or {}
    return {"status": cov.get("status") or "complete",
            "checks_skipped": int(cov.get("checks_skipped") or 0),
            "errors": list(cov.get("errors") or [])}


def _cloud_passed_count(report):
    passed = report.get("passed_checks")
    if isinstance(passed, list):
        return len(passed)
    return passed if isinstance(passed, int) else 0


def _submit_cloud_ingest(body):
    """POST the cloud results to /api/v1/ingest. Exits with EXIT_ERROR on any failure."""
    creds = auth.load_credentials()
    if not creds:
        console.print("[bold red]Not logged in.[/bold red] Run `narvy login` first, or drop --upload for a local-only scan.")
        raise SystemExit(EXIT_ERROR)
    console.print(
        f"[cyan]Uploading {len(body['findings'])} finding(s) to "
        f"{rich_escape(_server_and_account(creds))} (findings only, no credential)...[/cyan]"
    )
    status, data = uploader.ingest_body(creds["token"], body)
    if status not in (200, 201):
        asset_msg = _format_asset_limit_error(data) if status == 402 else None
        if asset_msg:
            console.print(f"[bold red]{asset_msg}[/bold red]")
            raise SystemExit(EXIT_ERROR)
        error_msg = data.get("error") or data if isinstance(data, dict) else data
        console.print(f"[bold red]{_upload_failed_label(status)}[/bold red] {error_msg}")
        if isinstance(data, dict) and data.get("message"):
            console.print(f"[dim]{data['message']}[/dim]")
        _print_upgrade_hint(status, data)
        raise SystemExit(EXIT_ERROR)
    console.print(f"[bold green]Results uploaded.[/bold green] scan_id={data.get('scan_id')}")
    if data.get("dropped"):
        console.print(f"[bold yellow]{data['dropped']} finding(s) were DROPPED server-side "
                      "(malformed) - they are NOT in the dashboard.[/bold yellow]")
    scan_url = _scan_dashboard_url(data)
    if scan_url:
        console.print(f"View this scan: [link={scan_url}]{scan_url}[/link]")
    return data


STORE_CHECK_EXIT_CODES_HELP = (
    "exit codes:\n"
    "  0  no blocker (with --fail-on warning: no warning either)\n"
    "  1  at least one blocker (with --fail-on warning: or at least one warning)\n"
    "  3  the file cannot be analysed (not found, not an APK, AAB, split-APK set\n"
    "     or IPA, damaged archive) or an option is invalid\n"
    "  130  interrupted (Ctrl-C, SIGTERM)\n\n"
    "Offline: no network call, no telemetry, nothing written to disk. Store\n"
    "requirements are dated; --as-of evaluates them at another date."
)


def cmd_store_check(args, parser):
    """Store readiness checks (narvy.store_check). Not a security scan, no telemetry."""
    raise SystemExit(store_check_cli.run(args, parser, input_error_code=EXIT_BAD_TARGET))


def cmd_cloud_scan(args):
    telemetry.note(surface="cloud")
    _reject_format_as_file(args.output_file)
    provider = args.provider
    try:
        if provider == "gcp":
            from .cloud.gcp_scan import analyze_gcp_security
        else:
            from .cloud.aws_scan import analyze_aws_security
    except ImportError:
        lib = "google-auth" if provider == "gcp" else "boto3"
        console.print(
            f"[bold red]ERROR:[/bold red] the {provider.upper()} cloud scanner needs {lib}, which isn't "
            "installed (it's an opt-in extra to keep the base install light).\n"
            "Run: [bold]pip install narvy-cli\\[cloud][/bold] (or `pip install boto3 google-auth` "
            "into the same environment)."
        )
        raise SystemExit(EXIT_ERROR)
    from .cloud.normalize import normalize_report
    from .cloud import upload as cloud_upload

    if provider == "aws" and getattr(args, "profile", None):
        # The AWS chain reads the profile itself (shared config, SSO, assume-role).
        os.environ["AWS_PROFILE"] = args.profile

    if args.format == "text":
        console.print("\n[bold]Narvy Cloud Scanner[/bold] (local, your own credentials)")
        if provider == "aws":
            where = f" | Region: {args.region}" if args.region else " | All regions"
        else:
            where = f" | Project: {args.project}" if args.project else " | Project: from gcloud"
        console.print(f"Provider: {provider}{where}")
        sent = "Only the findings are sent to Narvy (--upload)." if args.upload else "Nothing is sent to Narvy."
        chain = "AWS" if provider == "aws" else "Google"
        console.print(f"Credentials: standard {chain} credential chain. {sent}\n")

    start = time.time()
    with scan_progress() as progress:
        label = ("Scanning AWS account (can take a few minutes across all regions)..." if provider == "aws"
                 else "Scanning GCP project...")
        task = progress.add_task(f"[cyan]{label}", total=None)
        try:
            if provider == "gcp":
                report = analyze_gcp_security(project_id=args.project)
            else:
                report = analyze_aws_security(region=args.region)
        except Exception as e:
            progress.stop()
            console.print(f"\n[bold red]ERROR: scan failed - {e}[/bold red]")
            hint = ("gcloud auth application-default login, or GOOGLE_APPLICATION_CREDENTIALS" if provider == "gcp"
                    else "aws configure / aws sso login / AWS_PROFILE / env vars / instance role")
            console.print(f"[dim]Check that credentials are configured ({hint}).[/dim]")
            raise SystemExit(EXIT_ERROR)
        progress.update(task, completed=1, description="[green]Scan complete.")
    duration = time.time() - start

    account_id = str((report.get("project_id") if provider == "gcp" else report.get("account_id")) or "")
    findings = normalize_report(provider, report, account_id)
    coverage = _cloud_coverage(provider, report)
    coverage_partial = coverage["status"] == "partial"
    coverage_gaps = []
    if coverage_partial:
        coverage_gaps.append(
            f"{coverage['checks_skipped']} {provider.upper()} check(s) could not complete (e.g. "
            "AccessDenied / throttling / a denied permission), so those services/regions were NOT "
            "assessed. 0 findings there means UNKNOWN, not clean. See coverage.errors "
            "in the JSON output and re-run with a role that can read them."
        )

    if args.format == "json":
        output = json.dumps({"tool": "Narvy Cloud Scanner CLI", "provider": provider,
                             "account_id": account_id, **report,
                             "coverage": coverage, "findings": findings}, indent=2, default=str)
    elif args.format == "sarif":
        sarif = _cloud_to_sarif(findings)
        sarif["runs"][0]["properties"] = {"coverage": coverage}
        output = json.dumps(sarif, indent=2)
    else:
        target = (f" | {'Project' if provider == 'gcp' else 'Account'}: {account_id}" if account_id else "")
        lines = [
            "=" * 60, "NARVY CLOUD POSTURE RESULTS", "=" * 60, "",
            f"Provider: {provider}{target}",
            f"Total Findings: {len(findings)}", "",
        ]
        by_sev = {}
        for f in findings:
            sev = str(f["severity"]).lower()
            by_sev[sev] = by_sev.get(sev, 0) + 1
        for sev in ["critical", "high", "medium", "low", "info", "undetermined"]:
            if by_sev.get(sev):
                lines.append(f"  {sev.upper()}: {by_sev[sev]}")
        lines.append("")
        if coverage_partial:
            lines.append(
                f"Coverage: PARTIAL - {coverage['checks_skipped']} check(s) "
                "could not complete (AccessDenied / throttling / denied permission). "
                "Those services/regions were NOT assessed; 0 findings there is UNKNOWN, "
                "not clean:")
            for err in coverage["errors"]:
                lines.append(f"  - {err}")
            lines.append("")
        for f in findings:
            lines.append(f"[{str(f['severity']).upper()}] ({f['category']}) {f['title']}")
        if not findings:
            lines.append("No issues found." if not coverage_partial
                         else "Partial coverage: nothing found in the services that could be assessed "
                              "(see the coverage note above).")
        output = "\n".join(lines)

    _write_or_print(output, args.output_file)

    if args.upload:
        try:
            body = cloud_upload.build_body(provider, account_id, findings, coverage=coverage,
                                           scan_seconds=duration,
                                           checks_passed=_cloud_passed_count(report),
                                           secrets=cloud_upload.provider_secrets(provider))
        except cloud_upload.CredentialInPayload as e:
            console.print(f"[bold red]Upload refused: {e}.[/bold red]")
            raise SystemExit(EXIT_ERROR)
        _submit_cloud_ingest(body)

    _exit_on_fail_on(findings, args.fail_on, coverage_gaps=coverage_gaps)


_CI_VERSION_TOKEN = "@NARVY_VERSION@"
_CI_TEMPLATES = {
    "github": ("github.yml", os.path.join(".github", "workflows", "narvy.yml")),
    "gitlab": ("gitlab.yml", ".gitlab-ci.yml"),
    "bitbucket": ("bitbucket.yml", "bitbucket-pipelines.yml"),
}


def cmd_telemetry(args):
    action = args.action
    if action in ("on", "off"):
        if not telemetry.set_enabled(action == "on"):
            console.print(f"[bold red]Could not write {telemetry.CONFIG_PATH}.[/bold red]")
            raise SystemExit(EXIT_ERROR)
    st = telemetry.status()
    state = "on" if st["enabled"] else "off"
    console.print(f"Anonymous usage telemetry: [bold]{state}[/bold] ({st['reason']}).")
    if action == "on" and not st["enabled"]:
        console.print("[yellow]Saved, but an environment variable keeps it off for now.[/yellow]")
    if action == "status" or (action == "on" and st["enabled"]):
        console.print(f"[dim]{telemetry.NOTICE if st['enabled'] else telemetry.OFF_HINT}[/dim]")
        console.print(f"[dim]Details: {DOCS_URL.replace('SETUP.md', 'README.md')}#telemetry[/dim]")


def cmd_init_ci(args):
    platform = getattr(args, "platform", None) or "github"
    template_name, rel_dest = _CI_TEMPLATES[platform]
    src = os.path.join(os.path.dirname(__file__), "ci_templates", template_name)
    try:
        template_text = Path(src).read_text(encoding="utf-8")
    except OSError as e:
        console.print(f"[bold red]Could not read the {platform} CI template: {e}[/bold red]")
        raise SystemExit(EXIT_ERROR)

    # The template installs the CLI version that wrote it: a later release
    # never changes a pipeline that worked.
    template_text = template_text.replace(_CI_VERSION_TOKEN, __version__)
    dest = Path(args.output_dir) / rel_dest

    # stat() can raise on an unreadable parent; exit clean, not with a traceback.
    try:
        _dest_exists = dest.exists()
    except OSError as e:
        console.print(f"[bold red]Cannot access {dest}: {e}[/bold red]")
        raise SystemExit(EXIT_ERROR)

    if _dest_exists:
        if args.force:
            pass
        elif sys.stdin.isatty() and sys.stdout.isatty():
            console.print(f"[bold yellow]{dest} already exists.[/bold yellow]")
            if platform in ("gitlab", "bitbucket"):
                console.print(
                    "[dim]This is usually your existing pipeline. Overwriting REPLACES it - "
                    "if you meant to add Narvy to an existing pipeline, decline and copy "
                    "the job/step from the template instead.[/dim]"
                )
            try:
                proceed = Confirm.ask("Overwrite it?", default=False)
            except (EOFError, KeyboardInterrupt):
                proceed = False
            if not proceed:
                console.print("[dim]Left the existing file untouched.[/dim]")
                raise SystemExit(EXIT_ERROR)
        else:
            console.print(
                f"[bold red]{dest} already exists.[/bold red] Refusing to overwrite it in a "
                "non-interactive shell. Re-run with [bold]--force[/bold] to replace it."
            )
            raise SystemExit(EXIT_ERROR)

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(template_text, encoding="utf-8")
    except OSError as e:
        console.print(f"[bold red]Could not write {dest}: {e}[/bold red]")
        console.print("[dim]Check the parent directory is writable, or pass a different --output-dir.[/dim]")
        raise SystemExit(EXIT_ERROR)

    console.print(f"[bold green]Wrote {platform} CI template to {dest}[/bold green]")
    _runs_on = {
        "github": "on pushes to main or master and on every pull request",
        "gitlab": "on every push (merge request branches included)",
        "bitbucket": "on every push and every pull request",
    }.get(platform, "on every push")
    console.print(
        f"[dim]It installs the CLI from PyPI with [bold]pip install \"narvy-cli=={__version__}\"[/bold] "
        f"and runs {_runs_on}.[/dim]"
    )
    if platform == "gitlab":
        console.print(
            "[dim]The template runs `narvy scan . --output gitlab --file gl-sast-report.json "
            "--fail-on high`, declared under artifacts:reports:sast; the narvy_gate job fails "
            "the pipeline on the --fail-on result. Adjust --fail-on (critical/high/medium/low/any) "
            "to set how strict the gate is, and commit the file to enable it.[/dim]"
        )
        return
    console.print(
        "[dim]The template runs `narvy scan . --output sarif --file narvy-results.sarif "
        "--fail-on high`. Adjust --fail-on (critical/high/medium/low/any) to set how strict the "
        "build gate is, and commit the file to enable it.[/dim]"
    )


def _safe_console_streams():
    """Redirected output on Windows uses the ANSI code page (cp1252): a finding
    snippet with a character outside it would crash the whole run with
    UnicodeEncodeError. Replace such characters instead of dying."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc.startswith("utf"):
            continue
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def cli(prog=None):
    _safe_console_streams()
    # Mask provider-format tokens, PEM blocks, JWTs and URL passwords in any log record.
    secret_output.sp.install_log_masking()
    parser =_ArgumentParser(prog=prog, allow_abbrev=False, description=(
        "Narvy CLI - Static Analysis for Android APKs/AABs, iOS IPAs, "
        "Android/iOS source projects, and web/backend source projects "
        f"({web_source_analyzer.SUPPORTED_LANGUAGES_LABEL})"
    ), epilog=EXIT_CODES_HELP + "\n\nDocumentation: " + DOCS_URL,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--version", action="version",
        version=f"narvy {__version__}",
        help="Show the Narvy CLI version and exit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Shared -v/--verbose: surface the raw underlying tool output for debugging.
    verbose_parent = _ArgumentParser(add_help=False)
    verbose_parent.add_argument(
        "-v", "--verbose", action="store_true",
        help="Write the raw engine output to a log file in ~/.narvy/logs/ and print its path.")

    p_login = sub.add_parser("login", allow_abbrev=False, help="Link this machine to your Narvy account")
    p_login.add_argument("--token", help="API token (skips interactive prompt)")
    p_login.set_defaults(func=cmd_login)

    p_logout = sub.add_parser("logout", allow_abbrev=False, help="Remove the locally stored API token")
    p_logout.set_defaults(func=cmd_logout)

    p_scans = sub.add_parser("scans", allow_abbrev=False, help="List recent scans on your Narvy account (requires `narvy login`)")
    p_scans.add_argument("--limit", type=_positive_int, default=20, help="Max number of scans to show (default: 20, must be >= 1)")
    p_scans.add_argument("--status", choices=["queued", "running", "done", "failed", "cancelled", "pending_sast", "scheduled"],
                         help="Filter by scan status")
    p_scans.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text)")
    p_scans.set_defaults(func=cmd_scans)

    p_doctor = sub.add_parser(
        "doctor", allow_abbrev=False, help="Check your Java/decompiler/network/iOS-tooling setup before scanning",
        epilog="exit codes:\n  0  every required check passed (missing optional tools are INFO only)\n"
               "  1  at least one required check failed",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p_doctor.set_defaults(func=lambda args: run_doctor())

    p_scan = sub.add_parser(
        "scan", allow_abbrev=False,
        help="Scan an APK/AAB, an IPA, an Android/iOS source directory, or a web/backend source directory (runs locally; add --upload to send the results to your Narvy dashboard)",
        epilog=EXIT_CODES_HELP, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_scan.add_argument("apk_path", help=(f"What to scan: an .apk/.aab, an .apkm/.xapk/.apks bundle, an .ipa (unencrypted), or a source directory (Android Gradle, Xcode/Swift, or web/backend: "
        f"{web_source_analyzer.SUPPORTED_LANGUAGES_LABEL})."))
    p_scan.add_argument("--max-mem", default="auto", help="Upper limit for the decompiler Java heap, e.g. '2g' or '4096m'. Default 'auto': sized from the app and the memory free right now. Android only.")
    p_scan.add_argument("--force", action="store_true",
                        help="Run the decompiler with exactly --max-mem, without automatic heap sizing or the out-of-memory retry.")
    p_scan.add_argument("--output", "-o", "--format", dest="output", default="console", choices=["console", "sarif", "json", "gitlab", "html"],
                        type=str.lower, help="Output format: console (default), sarif, json, gitlab (GitLab SAST report for artifacts:reports:sast) or html (a self-contained report to share or print to PDF). sarif, json, gitlab and html are written to --file.")
    p_scan.add_argument("-v", "--verbose", action="store_true",
                        help="List every file the scan could not read, not just the count.")
    p_scan.add_argument("--file", "-f", default=None, help="Output file for --output sarif/json/gitlab/html (default: narvy-results.sarif, narvy-results.json, gl-sast-report.json or narvy-report.html). Ignored for console output.")
    p_scan.add_argument("--upload", action="store_true", help="Send the findings (never your code or binary) to your Narvy dashboard. Needs `narvy login`. Free accounts include 3 uploads.")
    p_scan.add_argument("--upload-binary", action="store_true", help="Upload the binary itself (.apk/.aab/.ipa) for a server-side scan instead of the results. Implies --upload. Needs a paid plan.")
    p_scan.add_argument("--app", metavar="NAME_OR_ID", help="With --upload: add the results to this existing app (name or app ID, see `narvy scans`) instead of matching it by git remote or folder name.")
    p_scan.add_argument("--confirm-upload", action="store_true",
                        help="Don't prompt when the server flags the file as suspicious (warn only, never a hard refuse). For CI.")
    p_scan.add_argument("--no-group", action="store_true",
                        help="Console table: one row per rule hit instead of grouping the same rule in the same file.")
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any"],
                        help=FAIL_ON_HELP + " Evaluated after --upload, so the results are still sent.")
    p_scan.add_argument("--baseline", metavar="FILE", default=None,
                        help="A previous JSON report (-o json) or a file written by `narvy baseline create`. "
                             "Findings already in it are reported but not counted by --fail-on: only new "
                             "findings fail the build.")
    p_scan.add_argument("--ignore-file", metavar="FILE", default=None,
                        help=f"Accepted findings, one `rule_id path_glob reason` per line (default: "
                             f"{baseline_mod.IGNORE_FILE_NAME} in the scanned folder). Ignored findings are "
                             "listed with their reason and not counted by --fail-on.")
    p_scan.add_argument("--sbom", metavar="FILE", default=None,
                        help="Also write a CycloneDX SBOM of the dependencies (offline). Source directory, .apk/.aab or .ipa.")
    p_scan.add_argument("--sign-key", metavar="KEY.pem", default=None,
                        help="Sign the --sbom with this Ed25519 private key (PEM, no passphrase). Needs: " + "pip install 'narvy-cli[sign]'.")
    p_scan.add_argument("--cbom", metavar="FILE", default=None,
                        help="Also write a CycloneDX CBOM (crypto algorithms found) with a post-quantum readiness score.")
    _vulndb_mode = p_scan.add_mutually_exclusive_group()
    _vulndb_mode.add_argument("--offline", action="store_true",
                           help="Dependency check (SCA) uses only the vulnerability database already cached in "
                                "~/.cache/narvy/vulndb (NARVY_VULNDB_DIR to change it); nothing is downloaded.")
    _vulndb_mode.add_argument("--vulndb-api", action="store_true",
                           help="Dependency check (SCA) through the vulnerability database API instead of the local database. "
                                "Sends the names and versions of your dependencies to the API "
                                "(Narvy's EU mirror, or NARVY_VULNDB_API_URL).")
    p_scan.set_defaults(func=cmd_scan)

    p_db = sub.add_parser("db", allow_abbrev=False,
                          help="Manage the local vulnerability database used by the dependency check")
    db_sub = p_db.add_subparsers(dest="db_command", required=True)
    p_db_up = db_sub.add_parser("update", allow_abbrev=False,
                                help="Download the vulnerability database again (default: the ecosystems already cached)")
    p_db_up.add_argument("--ecosystem", "-e", action="append", default=[],
                         help=f"Ecosystem to download (repeatable or comma separated): "
                              f"{', '.join(sca_vulndb_localdb.ECOSYSTEMS)}")
    p_db_up.add_argument("--all", action="store_true", help="Download every supported ecosystem")
    p_db_up.set_defaults(func=cmd_db_update)
    p_db_st = db_sub.add_parser("status", allow_abbrev=False, help="List the cached ecosystems, their age and size")
    p_db_st.set_defaults(func=cmd_db_status)

    p_base = sub.add_parser("baseline", allow_abbrev=False,
                            help="Write a baseline file for `narvy scan --baseline`")
    base_sub = p_base.add_subparsers(dest="baseline_command", required=True)
    p_base_create = base_sub.add_parser("create", allow_abbrev=False,
                                        help="Write a baseline from a JSON report (`narvy scan ... -o json`)")
    p_base_create.add_argument("report", help="JSON report written by `narvy scan ... -o json`")
    p_base_create.add_argument("--output", "-o", "--file", "-f", dest="file",
                               default=baseline_mod.DEFAULT_BASELINE_FILE,
                               help=f"Baseline file to write (default: {baseline_mod.DEFAULT_BASELINE_FILE})")
    p_base_create.set_defaults(func=cmd_baseline_create)

    p_sbom = sub.add_parser("sbom", allow_abbrev=False,
                            help="Write a CycloneDX SBOM of a source directory, APK/AAB or IPA (offline, optional Ed25519 signature)")
    p_sbom.add_argument("target", help="Source directory, .apk/.aab or .ipa")
    p_sbom.add_argument("--file", "-f", default="narvy-sbom.cdx.json", help="Output file (default: narvy-sbom.cdx.json)")
    p_sbom.add_argument("--sign-key", metavar="KEY.pem", default=None,
                        help="Ed25519 private key (PEM, no passphrase). Without it the SBOM is unsigned. Needs: pip install 'narvy-cli[sign]'.")
    p_sbom.set_defaults(func=cmd_sbom)

    p_cbom = sub.add_parser("cbom", allow_abbrev=False,
                            help="Write a CycloneDX CBOM: crypto algorithms found and a post-quantum readiness score (offline)")
    p_cbom.add_argument("target", help="Source directory, .apk/.aab or .ipa")
    p_cbom.add_argument("--file", "-f", default="narvy-cbom.cdx.json", help="Output file (default: narvy-cbom.cdx.json)")
    p_cbom.set_defaults(func=cmd_cbom)

    p_vsbom = sub.add_parser("verify-sbom", allow_abbrev=False,
                             help="Check the Ed25519 signature of an SBOM written by narvy sbom --sign-key")
    p_vsbom.add_argument("file", help="Signed CycloneDX JSON file")
    p_vsbom.add_argument("--public-key", metavar="PUB.pem", default=None,
                         help="Trusted Ed25519 public key (PEM). Without it only integrity is checked, not who signed.")
    p_vsbom.set_defaults(func=cmd_verify_sbom)

    p_tel = sub.add_parser(
        "telemetry", allow_abbrev=False,
        help="Show or change anonymous usage telemetry (off by default; the README lists what is sent)",
    )
    p_tel.add_argument("action", choices=["status", "on", "off"], nargs="?", default="status",
                       help="status (default), on, or off. NARVY_TELEMETRY=1 also turns it on; NARVY_TELEMETRY=0 or DO_NOT_TRACK=1 keep it off.")
    p_tel.set_defaults(func=cmd_telemetry)

    p_initci = sub.add_parser(
        "init-ci", allow_abbrev=False,
        help="Write a CI pipeline template (GitHub Actions, GitLab CI or Bitbucket Pipelines)",
    )
    _ci_group = p_initci.add_mutually_exclusive_group()
    _ci_group.add_argument("--github", dest="platform", action="store_const", const="github",
                           help="GitHub Actions -> .github/workflows/narvy.yml (default)")
    _ci_group.add_argument("--gitlab", dest="platform", action="store_const", const="gitlab",
                           help="GitLab CI -> .gitlab-ci.yml")
    _ci_group.add_argument("--bitbucket", dest="platform", action="store_const", const="bitbucket",
                           help="Bitbucket Pipelines -> bitbucket-pipelines.yml")
    p_initci.add_argument("--output-dir", default=".",
                          help="Directory to write the template into (default: current directory)")
    p_initci.add_argument("--force", action="store_true",
                          help="Overwrite an existing file without asking (for non-interactive/CI use)")
    p_initci.set_defaults(func=cmd_init_ci, platform=None)

    p_upload_all = sub.add_parser(
        "upload-all", allow_abbrev=False,
        help="Scan every .apk/.aab/.apkm/.xapk/.ipa in a directory and send the findings to your Narvy dashboard (needs `narvy login`)",
        description="Scan every .apk/.aab/.apkm/.xapk/.ipa found in a directory and send the findings (never your code or binary) to your Narvy dashboard. Needs `narvy login`. Free accounts include 3 uploads.",
    )
    p_upload_all.add_argument("directory", help="Directory to search for scan targets")
    p_upload_all.add_argument("--no-recursive", action="store_true",
                              help="Only look in the top-level directory, don't walk subdirectories")
    p_upload_all.add_argument("--max-mem", default="auto", help="Upper limit for the decompiler Java heap on each Android target, e.g. '2g' or '4096m' (default: auto, sized per app and free memory).")
    p_upload_all.add_argument("--force", action="store_true",
                              help="Run the decompiler with exactly --max-mem, without automatic heap sizing or the out-of-memory retry.")
    p_upload_all.add_argument("--confirm-upload", action="store_true",
                              help="Don't prompt when the server flags a file as suspicious (warn only, never a hard refuse). For CI.")
    p_upload_all.set_defaults(func=cmd_upload_all)

    # allow_abbrev=False so `--activ` can't silently turn into `--active`.
    p_web = sub.add_parser("web-scan", allow_abbrev=False, parents=[verbose_parent], epilog=EXIT_CODES_HELP, formatter_class=argparse.RawDescriptionHelpFormatter, help="Scan a URL. Passive by default; --active sends real probes.")
    p_web.add_argument("url", help="Target URL to scan")
    p_web.add_argument("--active", action="store_true",
                        help="Run the active template set instead of passive GET-only checks; requests stay on the URL's scheme, host and port. Only scan targets you are allowed to test. dos/fuzzing/brute-force/intrusive stay excluded.")
    p_web.add_argument("--rate-limit", type=int, default=WEB_DEFAULT_RATE_LIMIT,
                        help=f"Requests per second (default {WEB_DEFAULT_RATE_LIMIT}, max "
                             f"{WEB_MAX_RATE_LIMIT}, enforced). Checks the target throttles are "
                             f"run again more slowly.")
    p_web.add_argument("--output", "-o", "--format", dest="format", choices=["text", "json", "sarif"],
                       default="text", type=str.lower,
                       help="Output format: text (default), json or sarif. Consistent with `scan`: -o = format.")
    p_web.add_argument("--file", "-f", "--output-file", dest="output_file", default=None,
                       help="Write output to this path ('-' = stdout, the default). Consistent with `scan`: -f = file.")
    p_web.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any"], help=FAIL_ON_HELP)
    p_web.set_defaults(func=cmd_web_scan)

    p_host = sub.add_parser("host-audit", allow_abbrev=False, parents=[verbose_parent], epilog=EXIT_CODES_HELP, formatter_class=argparse.RawDescriptionHelpFormatter, help="Audit a host over your own SSH access (no credentials sent to Narvy)")
    p_host.add_argument("host", help="Target hostname or IP")
    p_host.add_argument("--user", "-u", required=True, help="SSH username")
    p_host.add_argument("--port", "-p", type=int, default=22, help="SSH port (default: 22)")
    p_host.add_argument("--ask-password", action="store_true",
                        help="Use an SSH password instead of a key (prompted, or NARVY_SSH_PASSWORD). The host key is trusted on first use, so only do this on a network you trust.")
    p_host.add_argument("--privilege", choices=["auto", "root", "nopasswd_sudo", "none"],
                         default="auto", help="Privilege mode (default: auto-detect)")
    p_host.add_argument("--output", "-o", "--format", dest="format", choices=["text", "json", "sarif"],
                        default="text", type=str.lower,
                        help="Output format: text (default), json or sarif. Consistent with `scan`: -o = format.")
    p_host.add_argument("--file", "-f", "--output-file", dest="output_file", default=None,
                        help="Write output to this path ('-' = stdout, the default). Consistent with `scan`: -f = file.")
    p_host.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any"], help=FAIL_ON_HELP)
    p_host.set_defaults(func=cmd_host_audit)

    p_cloud = sub.add_parser("cloud-scan", allow_abbrev=False, epilog=EXIT_CODES_HELP, formatter_class=argparse.RawDescriptionHelpFormatter, help="Cloud posture scan of an AWS account or GCP project with your own credentials (standard credential chain)")
    p_cloud.add_argument("--provider", choices=["aws", "gcp"], default="aws", help="Cloud provider (default: aws)")
    p_cloud.add_argument("--region", help="AWS: one region to scan (default: all enabled regions)")
    p_cloud.add_argument("--profile", help="AWS: named profile from ~/.aws/config (SSO and assume-role profiles work)")
    p_cloud.add_argument("--project", help="GCP: project id (default: the gcloud / ADC project)")
    p_cloud.add_argument("--output", "-o", "--format", dest="format", choices=["text", "json", "sarif"],
                         default="text", type=str.lower,
                         help="Output format: text (default), json or sarif. Consistent with `scan`: -o = format.")
    p_cloud.add_argument("--file", "-f", "--output-file", dest="output_file", default=None,
                         help="Write output to this path ('-' = stdout, the default). Consistent with `scan`: -f = file.")
    p_cloud.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any"], help=FAIL_ON_HELP)
    p_cloud.add_argument("--upload", action="store_true", help="Send the findings (never a credential) to your Narvy dashboard after the scan. Needs `narvy login`.")
    p_cloud.set_defaults(func=cmd_cloud_scan)

    p_store = sub.add_parser(
        "store-check", allow_abbrev=False, epilog=STORE_CHECK_EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="Check an APK, AAB, XAPK or IPA against Google Play and App Store upload requirements (offline)")
    store_check_cli.add_arguments(p_store)
    p_store.set_defaults(func=lambda a: cmd_store_check(a, p_store))

    args = parser.parse_args()
    # SIGTERM/SIGHUP (CI job cancel, docker stop, dropped SSH) take the Ctrl-C path so
    # child scanners (engine workers) are torn down instead of orphaned.
    from .proc import install_termination_handlers
    install_termination_handlers()
    command = getattr(args, "command", None)
    # --offline: no usage event either (nothing leaves the machine).
    track = command in telemetry.COMMANDS and not getattr(args, "offline", False)
    if track:
        telemetry.maybe_show_notice()
    started = time.monotonic()
    exit_code, failure = EXIT_OK, None
    # Last-resort guard: turn any escaped exception into a clean one-line message, never a raw traceback.
    try:
        args.func(args)
    except KeyboardInterrupt:
        console.print("[yellow]Aborted.[/yellow]")
        exit_code = 130
        raise SystemExit(130)
    except SystemExit as e:
        exit_code = e.code if isinstance(e.code, int) else (EXIT_OK if e.code is None else EXIT_ERROR)
        raise
    except Exception as e:
        failure = e
        exit_code = EXIT_ERROR
        console.print(f"[bold red]Unexpected error:[/bold red] {e}")
        console.print("[dim]This looks like a bug. Please report it.[/dim]")
        raise SystemExit(EXIT_ERROR)
    finally:
        if track:
            telemetry.send(command, time.monotonic() - started, exit_code, failure)
            telemetry.flush()
