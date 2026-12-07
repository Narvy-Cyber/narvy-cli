"""Folders below a production source root are package names, never test /
vendor / sample folders.

A real command injection in ``app/src/main/java/com/acme/app/test/P1.java``
or ``.../com/acme/app/vendor/P5.java`` produced no finding: the engine's built-in
ignore list drops every folder called ``test/``, ``tests/``, ``testsuite/`` or
``vendor/`` at any depth, and the path filters read the package segment
``test`` / ``fixtures`` as a test folder (a finding in ``.../fixtures/`` came
out LOW). A Java/Kotlin package named ``test`` or ``vendor`` under
``src/main/java`` is compiled into the shipped app.

Still excluded:
  * real test source sets: ``src/test/``, ``src/androidTest/``,
    ``src/commonTest/``... (any source set whose name holds "test"),
    ``Tests/`` targets, ``__tests__``, ``*_test.go``, ``*.spec.ts``;
  * a test / vendor / sample module or folder ABOVE the source root
    (``sample/src/main/java/...``, Go ``vendor/github.com/...``, PHP
    ``vendor/composer/...``): only the folders BELOW a production source
    root are package folders.

Production source roots:
  * JVM: ``src/<set>/(java|kotlin|scala|groovy)/`` with a non-test ``<set>``
    and ``src/(java|kotlin)/``, for a JVM source file (.java .kt .kts .scala
    .groovy);
  * SwiftPM: ``Sources/<Target>/`` for a Swift file. A folder under a SwiftPM
    target that holds C-family files keeps the vendored-C convention.

Same rule as narvy.io source scans.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

from narvy import externals

_JVM_ROOTS = frozenset(("java", "kotlin", "scala", "groovy"))
_JVM_EXTS = (".java", ".kt", ".kts", ".scala", ".groovy")
_SWIFT_EXTS = (".swift",)

# Known Gradle / KMP TEST source sets: test, testDebug, testFixtures,
# androidTest(Debug), sharedTest, screenshotTest, uiTest, nativeTest,
# androidHostTest, minifiedTest, commonTest, jvmTest, iosX64Test... matched
# on the lower-cased name.
_KNOWN_TEST_SET_RE = re.compile(
    r"^test[a-z0-9]*$|^(?:android|androidhost|androiddevice|androidunit|androidinstrumented|"
    r"unit|common|shared|integration|ui|screenshot|jvm|js|wasm[a-z0-9]*|native|functional|"
    r"instrumented|robolectric|e2e|desktop|apple|ios[a-z0-9]*|linux[a-z0-9]*|macos[a-z0-9]*|"
    r"mingw[a-z0-9]*|tvos[a-z0-9]*|watchos[a-z0-9]*|minified|benchmark|connected|device|"
    r"host|local|instrumentation)test[a-z0-9]*$")
# Flavor / build-type names declared by the scanned project's Gradle files
# (register_gradle_variants): an "abTest", "loadTest" or "betaTest" flavor
# is production code.
_DECLARED_VARIANTS: set = set()
_DSL_WORDS = frozenset(("create", "register", "getByName", "maybeCreate", "named", "all",
                        "configureEach", "matching", "configure", "withType"))
_SKIP_WALK = frozenset(("build", "node_modules", ".gradle", "Pods", ".git"))


def _variant_names(text: str) -> set:
    """Names of the productFlavors / buildTypes blocks of a Gradle file
    (Groovy `abTest { }`, Kotlin DSL create("abTest") / register(...) /
    getByName(...) / maybeCreate(...))."""
    out = set()
    for m in re.finditer(r"\b(?:productFlavors|buildTypes)\s*\{", text):
        i, depth, j = m.end(), 1, m.end()
        while j < len(text) and depth:
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
            j += 1
        body = text[i:j - 1]
        for q in re.finditer(r"""(?:create|register|getByName|maybeCreate|named)\s*\(\s*["']([A-Za-z0-9_]+)["']""", body):
            out.add(q.group(1))
        d = 0
        for k, ch in enumerate(body):
            if ch == "{":
                if d == 0:
                    w = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*$", body[max(0, k - 120):k])
                    if w and w.group(1) not in _DSL_WORDS:
                        out.add(w.group(1))
                d += 1
            elif ch == "}":
                d -= 1
    return out


def register_gradle_variants(root: str, max_files: int = 400) -> set:
    """Read the flavor / build-type names of every build.gradle(.kts) under
    ``root`` (the scanned project) for the source-set rules below. Called
    once per scan; the previous scan's names are replaced."""
    names = set()
    n = 0
    try:
        for dp, dn, fns in os.walk(root):
            dn[:] = [d for d in dn if d not in _SKIP_WALK]
            for f in fns:
                if f in ("build.gradle", "build.gradle.kts"):
                    n += 1
                    try:
                        with open(os.path.join(dp, f), "r", encoding="utf-8", errors="ignore") as fh:
                            names |= _variant_names(fh.read(400000))
                    except OSError:
                        pass
            if n >= max_files:
                break
    except Exception:  # noqa: BLE001 - never breaks a scan
        pass
    _DECLARED_VARIANTS.clear()
    _DECLARED_VARIANTS.update(names)
    _DECLARED_VARIANTS.update(x.lower() for x in names)
    _PLAN_MEMO.clear()
    return names


def source_set_kind(name: str) -> str:
    """"test" (a known test source set), "prod" (main, a flavor / build
    type, or a <x>Test name the project declares as a flavor / build type),
    or "hidden": a <x>Test name that is neither (production code, kept and
    lowered like test code, never removed)."""
    low = name.lower()
    # a known test set stays a test set even when a build type carries its
    # name (buildTypes { create("minifiedTest") } = testBuildType)
    if _KNOWN_TEST_SET_RE.match(low):
        return "test"
    if name in _DECLARED_VARIANTS or low in _DECLARED_VARIANTS:
        return "prod"
    if re.search(r"[a-z0-9]Test(?:[A-Z0-9]|$)", name) or (
            low == name and low.endswith("test") and low not in ("latest", "contest")):
        return "hidden"
    return "prod"


def _is_test_set(name: str) -> bool:
    """A source set that is not production code (known test set or an
    undeclared <x>Test name)."""
    return source_set_kind(name) != "prod"


def source_set_of(path: str) -> Optional[str]:
    """source_set_kind of the JVM source set holding ``path``, or None."""
    segs = _segments(path)
    kind = None
    for i, x in enumerate(segs[:-2]):
        if x == "src" and segs[i + 2].lower() in _JVM_ROOTS:
            kind = source_set_kind(segs[i + 1])
    return kind


def in_test_source_set(path: str) -> bool:
    """``path`` lies in a KNOWN Gradle / KMP test source set (src/test/,
    src/androidTest/, src/testDebug/, src/commonTest/kotlin/...)."""
    return source_set_of(path) == "test"


def _strip_line(base: str) -> str:
    return base.split(":", 1)[0]


def _jvm_package_start(segs: List[str]) -> Optional[int]:
    """Index of the first package segment after a production JVM source root
    in the DIRECTORY segments ``segs`` (file name excluded), or None."""
    start = None
    for i, s in enumerate(segs):
        if s != "src" or i + 1 >= len(segs):
            continue
        nxt = segs[i + 1]
        if nxt.lower() in _JVM_ROOTS:
            start = i + 2
            continue
        if i + 2 < len(segs) and segs[i + 2].lower() in _JVM_ROOTS:
            # the last source root of the path decides
            start = None if _is_test_set(nxt) else i + 3
    return start


def _swiftpm_package_start(segs: List[str], exact: bool = False) -> Optional[int]:
    start = None
    for i, s in enumerate(segs):
        if (s == "Sources" if exact else s.lower() == "sources") and i + 1 < len(segs):
            start = i + 2
    return start


def _segments(path: str) -> List[str]:
    return [s for s in str(path or "").replace("\\", "/").split("/") if s]


def package_start(path: str, is_dir: bool = False) -> Optional[int]:
    """Index (into the ``/``-split, empty-free segments of ``path``) of the
    first segment BELOW a production source root, or None when ``path`` is
    not under one."""
    segs = _segments(path)
    if not segs:
        return None
    if is_dir:
        dirs = segs
        base = ""
    else:
        base = _strip_line(segs[-1]).lower()
        dirs = segs[:-1]
    if is_dir or base.endswith(_JVM_EXTS):
        st = _jvm_package_start(dirs)
        if st is not None and st <= len(dirs):
            return st
    if is_dir or base.endswith(_SWIFT_EXTS):
        st = _swiftpm_package_start(dirs)
        if st is not None and st <= len(dirs):
            return st
    return None


def scope_view(path: str) -> str:
    """``path`` without its package segments when it is a source file under a
    production source root: ``app/src/main/java/com/acme/test/P1.java`` ->
    ``app/src/main/java/P1.java``. Path-segment classifiers (test / vendor /
    fixture / mock folder lists) read this view, so the app's own package
    names never match while the module, the source set and the file name
    still do. Any other path is returned unchanged. Case, a leading ``/`` and
    a ``:line`` suffix are kept."""
    if not path:
        return path
    raw = str(path)
    p = raw.replace("\\", "/")
    st = package_start(p)
    if st is None:
        return raw
    lead = "/" if p.startswith("/") else ""
    segs = _segments(p)
    dirs, base = segs[:-1], segs[-1]
    keep = list(dirs[:st])
    # A production flavor / build-type source set (src/dev/java,
    # src/qa/kotlin, src/release/java) reads as src/main: its name is not a
    # dev-tooling / sample folder.
    if (st >= 3 and keep[st - 3] == "src" and keep[st - 1].lower() in _JVM_ROOTS
            and base.split(":", 1)[0].lower().endswith(_JVM_EXTS)
            and keep[st - 2] != "main"):
        keep[st - 2] = "main"
    if keep == dirs:
        return raw
    return lead + "/".join(keep + [base])


def dir_package_kind(rel_dir: str) -> Optional[str]:
    """"jvm" / "swiftpm" when ``rel_dir`` is a package folder below a
    production source root (``.../src/main/java/com/acme/vendor``), else None.
    SwiftPM: the exact ``Sources`` spelling only."""
    segs = _segments(rel_dir)
    st = _jvm_package_start(segs)
    if st is not None and st < len(segs):
        return "jvm"
    st = _swiftpm_package_start(segs, exact=True)
    if st is not None and st < len(segs):
        return "swiftpm"
    return None


_C_FAMILY_EXTS = (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".m", ".mm")


def subtree_has_c(path: str) -> bool:
    """A C-family file anywhere under ``path`` (vendored-C convention)."""
    for _dp, _dn, fns in os.walk(path):
        if any(f.lower().endswith(_C_FAMILY_EXTS) for f in fns):
            return True
    return False


def subtree_has_jvm(path: str) -> bool:
    """A JVM source file anywhere under ``path``."""
    for _dp, _dn, fns in os.walk(path):
        if any(f.lower().endswith(_JVM_EXTS) for f in fns):
            return True
    return False


def keep_package_dir(path: str) -> bool:
    """A folder a directory walk must not prune by its name: a JVM package
    folder of a production source set, or a SwiftPM target subfolder with no
    C-family file. ``path``: the folder, absolute or relative to the scan
    root (the classification reads the full path)."""
    kind = dir_package_kind(path)
    if kind == "jvm":
        # the folder must also hold JVM source,
        # so a PHP / Go vendor/ under a checkout that happens to sit in
        # ~/src/java/ is still excluded.
        return subtree_has_jvm(path) if os.path.isdir(path) else True
    if kind == "swiftpm":
        return not subtree_has_c(path) if os.path.isdir(path) else True
    return False


# ---------------------------------------------------------------------------
# the engine's built-in ignore list (pinned release), applied when the
# scanned project has no engine ignore file. It drops every folder called test/,
# tests/, testsuite/ or vendor/ AT ANY DEPTH.
# ---------------------------------------------------------------------------
ENGINE_DEFAULT_IGNORE = (
    ".git", ".svn", "_darcs",
    "build/", "vendor/", "dist/", "*.min.js", ".env/", ".tox/",
    "node_modules/", ".npm/", ".yarn/", ".venv/", "_opam/", "_build/", "_cargo/",
    "test/", "tests/", "testsuite/", "*_test.go",
)
_DEFAULT_DIR_WORDS = frozenset(("test", "tests", "testsuite", "vendor", "build", "dist"))
_DEFAULT_PRUNE = frozenset(("node_modules", ".git", ".venv", ".tox",
                            ".npm", ".yarn", "_opam", "_build", "_cargo", ".svn", "_darcs"))
IGNORE_FLAG = externals.ENGINE_NO_IGNORE_FILES_FLAG
_MAX_ANCHORED = 400
# The flag and the default list above are verified on this engine release
# (the version narvy-cli pins). Another version keeps its own targeting.
_VERIFIED_ENGINE = (1, 152)
_PLAN_MEMO: Dict[str, Optional[List[str]]] = {}
_VERSION_MEMO: Dict[str, Optional[Tuple[int, int]]] = {}


def _engine_version(engine: str) -> Optional[Tuple[int, int]]:
    if engine in _VERSION_MEMO:
        return _VERSION_MEMO[engine]
    ver = None
    try:
        from .code_engine import engine_env
        out = subprocess.run([engine, "--version"], capture_output=True, text=True,
                             timeout=60, env=engine_env()).stdout or ""
        m = re.search(r"(\d+)\.(\d+)\.\d+", out)
        if m:
            ver = (int(m.group(1)), int(m.group(2)))
    except Exception:  # noqa: BLE001 - unknown version: command left alone
        ver = None
    _VERSION_MEMO[engine] = ver
    return ver


def _has_engine_ignore(target: str) -> bool:
    """An engine ignore file at the target or above it replaces the engine's default
    list: the command is left alone."""
    d = os.path.abspath(target)
    for _ in range(64):
        if os.path.isfile(os.path.join(d, externals.ENGINE_IGNORE_FILE)):
            return True
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return False


def _anchor_prefix(target: str) -> str:
    """The engine anchors a ``/x/`` exclude at the project root: the first
    ancestor holding a .git, else the target itself. Returns the target's
    path below that root ("" when the target is the root)."""
    t = os.path.abspath(target)
    d = t
    for _ in range(64):
        if os.path.exists(os.path.join(d, ".git")):
            rel = os.path.relpath(t, d).replace(os.sep, "/")
            return "" if rel == "." else rel
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return ""


def _anchored(prefix: str, rel: str) -> str:
    return f"/{prefix}/{rel}/" if prefix else f"/{rel}/"


def _under_decomp_sources(path: str, decomp_root: Optional[str]) -> bool:
    """``path`` is a folder below ``<decomp_root>/sources/`` (decompiler output of an
    APK/AAB): an APK has no test source set, everything in the dex ships in
    the app, so every folder there is a package folder."""
    if not decomp_root:
        return False
    base = os.path.join(os.path.abspath(decomp_root), "sources") + os.sep
    return os.path.abspath(path).startswith(base)


def default_ignore_plan(target: str, decomp_root: Optional[str] = None) -> Optional[List[str]]:
    """The ``--exclude`` patterns that reproduce the engine's default ignore list
    on ``target`` EXCEPT for test/ tests/ testsuite/ vendor/ build/ dist/
    folders that are package folders of a production source set, or None
    when no such folder exists (the command then stays as it was)."""
    target = os.path.abspath(target)
    key = f"{target}\0{os.path.abspath(decomp_root) if decomp_root else ''}"
    if key in _PLAN_MEMO:
        return _PLAN_MEMO[key]
    anchored: List[str] = []
    rescued = 0
    prefix = _anchor_prefix(target)
    nested_ignore = False
    for dirpath, dirnames, files in os.walk(target):
        if dirpath != target and externals.ENGINE_IGNORE_FILE in files:
            nested_ignore = True
            break
        rel_dir = os.path.relpath(dirpath, target).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirnames:
            if d in _DEFAULT_PRUNE or os.path.islink(os.path.join(dirpath, d)):
                continue
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in _DEFAULT_DIR_WORDS:
                _p = os.path.join(dirpath, d)
                if _under_decomp_sources(_p, decomp_root) or keep_package_dir(_p):
                    rescued += 1
                    keep.append(d)
                else:
                    anchored.append(_anchored(prefix, rel))
                continue
            keep.append(d)
        dirnames[:] = keep
    plan: Optional[List[str]] = None
    if rescued and not nested_ignore and len(anchored) <= _MAX_ANCHORED:
        plan = [x for x in ENGINE_DEFAULT_IGNORE
                if x.rstrip("/") not in _DEFAULT_DIR_WORDS] + anchored
    if len(_PLAN_MEMO) > 256:
        _PLAN_MEMO.clear()
    _PLAN_MEMO[key] = plan
    return plan


def default_ignore_args(engine: Optional[str], target: str,
                        decomp_root: Optional[str] = None) -> List[str]:
    """Extra engine arguments for a scan of the folder ``target``: the
    default ignore list made explicit minus the production package folders
    (see default_ignore_plan). [] (command unchanged) when the target is not a
    folder, an engine ignore file governs it, no package folder would be dropped,
    or the engine is not the verified release."""
    try:
        if not engine or not target or not os.path.isdir(target):
            return []
        if _has_engine_ignore(target):
            return []
        plan = default_ignore_plan(target, decomp_root)
        if not plan:
            return []
        if _engine_version(engine) != _VERIFIED_ENGINE:
            return []
        out = [IGNORE_FLAG]
        for pat in plan:
            out += ["--exclude", pat]
        return out
    except Exception:  # noqa: BLE001 - targeting help never breaks a scan
        return []


def split_name_excludes(root: str, names: Iterable[str],
                        prune: Iterable[str] = ()) -> Tuple[List[str], List[str]]:
    """Bare folder-name ``--exclude`` values (``vendor``, ``build``: any
    depth) made safe for production packages. Returns ``(bare, anchored)``:
    a name none of whose folders under ``root`` is a JVM package folder of a
    production source set stays bare (command unchanged); for a name that is
    one somewhere, every OTHER folder of that name is excluded by an anchored
    ``/rel/dir/`` pattern and the bare name is dropped. ``prune``: folder
    names the walk never enters (excluded anyway)."""
    names = list(names)
    hits: Dict[str, List[str]] = {n: [] for n in names}
    rescued = set()
    try:
        prune = set(prune)
        prefix = _anchor_prefix(root)
        for dirpath, dirnames, _f in os.walk(os.path.abspath(root)):
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            keep = []
            for d in dirnames:
                if os.path.islink(os.path.join(dirpath, d)):
                    continue
                rel = f"{rel_dir}/{d}" if rel_dir else d
                if d in hits:
                    _p = os.path.join(dirpath, d)
                    if dir_package_kind(_p) == "jvm" and subtree_has_jvm(_p):
                        rescued.add(d)
                        keep.append(d)
                    else:
                        hits[d].append(_anchored(prefix, rel))
                    continue
                if d in prune:
                    continue
                keep.append(d)
            dirnames[:] = keep
    except Exception:  # noqa: BLE001 - never weaken: keep the bare names
        return names, []
    bare = [n for n in names if n not in rescued]
    anchored = [p for n in names if n in rescued for p in hits[n]]
    if len(anchored) > _MAX_ANCHORED:
        return names, []
    return bare, anchored
