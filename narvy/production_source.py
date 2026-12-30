"""Below a production source root, a folder named test or vendor is a package."""
from __future__ import annotations

import os
import re
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

from narvy import externals

_JVM_ROOTS = frozenset(("java", "kotlin", "scala", "groovy"))
_JVM_EXTS = (".java", ".kt", ".kts", ".scala", ".groovy")
_SWIFT_EXTS = (".swift",)

_KNOWN_TEST_SET_RE = re.compile(
    r"^test[a-z0-9]*$|^(?:android|androidhost|androiddevice|androidunit|androidinstrumented|"
    r"unit|common|shared|integration|ui|screenshot|jvm|js|wasm[a-z0-9]*|native|functional|"
    r"instrumented|robolectric|e2e|desktop|apple|ios[a-z0-9]*|linux[a-z0-9]*|macos[a-z0-9]*|"
    r"mingw[a-z0-9]*|tvos[a-z0-9]*|watchos[a-z0-9]*|minified|benchmark|connected|device|"
    r"host|local|instrumentation)test[a-z0-9]*$")
# Names declared by the scanned project: an "abTest" flavor is production code.
_DECLARED_VARIANTS: set = set()
_DSL_WORDS = frozenset(("create", "register", "getByName", "maybeCreate", "named", "all",
                        "configureEach", "matching", "configure", "withType"))
_SKIP_WALK = frozenset(("build", "node_modules", ".gradle", "Pods", ".git"))


_BRACE_RE = re.compile(r"[{}]")
_QUOTED_VARIANT_RE = re.compile(
    r"""(?:create|register|getByName|maybeCreate|named)\s*\(\s*["']([A-Za-z0-9_]+)["']""")
_BLOCK_NAME_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*$")


def _variant_names(text: str, blocks: str = "productFlavors|buildTypes") -> set:
    out = set()
    opened_by = {m.end() - 1 for m in re.finditer(rf"\b(?:{blocks})\s*\{{", text)}
    if not opened_by:
        return out
    last = len(text) - 1
    stack: List[Tuple[int, bool]] = []
    inside, start = 0, 0
    for m in _BRACE_RE.finditer(text):
        at = m.start()
        if m.group() == "{":
            if stack and stack[-1][1] and at < last:
                w = _BLOCK_NAME_RE.search(text[max(stack[-1][0] + 1, at - 120):at])
                if w and w.group(1) not in _DSL_WORDS:
                    out.add(w.group(1))
            stack.append((at, at in opened_by))
            if at in opened_by:
                start = start if inside else at + 1
                inside += 1
        elif stack and stack.pop()[1]:
            inside -= 1
            if not inside:
                out.update(q.group(1) for q in _QUOTED_VARIANT_RE.finditer(text, start, at))
    if inside:
        out.update(q.group(1) for q in _QUOTED_VARIANT_RE.finditer(text, start, last))
    return out


_MODULE_FLAVORS: Dict[str, Optional[set]] = {}


def _module_flavors(module_dir: str) -> Optional[set]:
    key = os.path.abspath(module_dir)
    if key not in _MODULE_FLAVORS:
        text = ""
        for build in ("build.gradle", "build.gradle.kts"):
            try:
                with open(os.path.join(module_dir, build), encoding="utf-8", errors="ignore") as fh:
                    text += fh.read(400000)
            except OSError:
                continue
        _MODULE_FLAVORS[key] = _variant_names(text, "productFlavors") if text else None
    return _MODULE_FLAVORS[key]


def debug_source_set(manifest_path: str) -> str:
    """"" when the manifest is not in a debug source set."""
    set_dir = os.path.dirname(manifest_path)
    src_dir, name = os.path.split(set_dir)
    if os.path.basename(src_dir) != "src" or not (name == "debug" or name.endswith("Debug")):
        return ""
    flavors = _module_flavors(os.path.dirname(src_dir))
    if flavors is None or name in flavors:
        return ""
    return name if name == "debug" or name[:-len("Debug")] in flavors else ""


def register_gradle_variants(root: str, max_files: int = 400) -> set:
    """Call once per scan: replaces the previous names."""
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
    except Exception:  # noqa: BLE001
        pass
    _DECLARED_VARIANTS.clear()
    _DECLARED_VARIANTS.update(names)
    _DECLARED_VARIANTS.update(x.lower() for x in names)
    _PLAN_MEMO.clear()
    _MODULE_FLAVORS.clear()
    return names


def source_set_kind(name: str) -> str:
    """"test", "prod", or "hidden" (kept, but lowered like test code)."""
    low = name.lower()
    # A known test set stays one, even as a build type.
    if _KNOWN_TEST_SET_RE.match(low):
        return "test"
    if name in _DECLARED_VARIANTS or low in _DECLARED_VARIANTS:
        return "prod"
    if re.search(r"[a-z0-9]Test(?:[A-Z0-9]|$)", name) or (
            low == name and low.endswith("test") and low not in ("latest", "contest")):
        return "hidden"
    return "prod"


def _is_test_set(name: str) -> bool:
    return source_set_kind(name) != "prod"


def source_set_of(path: str) -> Optional[str]:
    segs = _segments(path)
    kind = None
    for i, x in enumerate(segs[:-2]):
        if x == "src" and segs[i + 2].lower() in _JVM_ROOTS:
            kind = source_set_kind(segs[i + 1])
    return kind


def in_test_source_set(path: str) -> bool:
    return source_set_of(path) == "test"


def _strip_line(base: str) -> str:
    return base.split(":", 1)[0]


def _jvm_package_start(segs: List[str]) -> Optional[int]:
    """Index of the first package segment, or None."""
    start = None
    for i, s in enumerate(segs):
        if s != "src" or i + 1 >= len(segs):
            continue
        nxt = segs[i + 1]
        if nxt.lower() in _JVM_ROOTS:
            start = i + 2
            continue
        if i + 2 < len(segs) and segs[i + 2].lower() in _JVM_ROOTS:
            # The last source root of the path decides.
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
    """Index of the first segment below a production source root, or None."""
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
    """The path without its package folders, for test and vendor filters."""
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
    if (st >= 3 and keep[st - 3] == "src" and keep[st - 1].lower() in _JVM_ROOTS
            and base.split(":", 1)[0].lower().endswith(_JVM_EXTS)
            and keep[st - 2] != "main"):
        keep[st - 2] = "main"
    if keep == dirs:
        return raw
    return lead + "/".join(keep + [base])


def dir_package_kind(rel_dir: str) -> Optional[str]:
    """"jvm", "swiftpm" or None."""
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
    for _dp, _dn, fns in os.walk(path):
        if any(f.lower().endswith(_C_FAMILY_EXTS) for f in fns):
            return True
    return False


def subtree_has_jvm(path: str) -> bool:
    for _dp, _dn, fns in os.walk(path):
        if any(f.lower().endswith(_JVM_EXTS) for f in fns):
            return True
    return False


def keep_package_dir(path: str) -> bool:
    """True for a package folder, whatever its name."""
    kind = dir_package_kind(path)
    if kind == "jvm":
        # Must hold JVM source: a PHP or Go vendor/ stays excluded.
        return subtree_has_jvm(path) if os.path.isdir(path) else True
    if kind == "swiftpm":
        return not subtree_has_c(path) if os.path.isdir(path) else True
    return False


# The engine's own default ignore list. Check it when the engine version changes.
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
    except Exception:  # noqa: BLE001
        ver = None
    _VERSION_MEMO[engine] = ver
    return ver


def _has_engine_ignore(target: str) -> bool:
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
    """The engine anchors `/x/` at the first ancestor holding a .git."""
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
    """In a decompiled app, every folder there is a package."""
    if not decomp_root:
        return False
    base = os.path.join(os.path.abspath(decomp_root), "sources") + os.sep
    return os.path.abspath(path).startswith(base)


def default_ignore_plan(target: str, decomp_root: Optional[str] = None) -> Optional[List[str]]:
    """None when the engine's own list is fine as it is."""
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
    except Exception:  # noqa: BLE001
        return []


def split_name_excludes(root: str, names: Iterable[str],
                        prune: Iterable[str] = ()) -> Tuple[List[str], List[str]]:
    """(bare names, anchored patterns) that spare package folders."""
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
    except Exception:  # noqa: BLE001
        return names, []
    bare = [n for n in names if n not in rescued]
    anchored = [p for n in names if n in rescued for p in hits[n]]
    if len(anchored) > _MAX_ANCHORED:
        return names, []
    return bare, anchored
