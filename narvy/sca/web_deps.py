"""Vulnerable dependencies of a project, from its manifests and lock files."""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import severity_calibration as _cal
from .fix_version import advice as fix_advice
from .gradle_scope import CatalogLibrary, GradleUses, exact_version
from .locate import dependency_line
from .vulndb_client import SCA_DEPENDENCY_CWE, SCA_DEPENDENCY_CWE_SECONDARY, MAX_DEPENDENCIES_PER_SCAN, VulnDBClient, coverage_after, coverage_before, get_default_client
from .yarn_scope import first_pattern, shipped_entries

logger = logging.getLogger(__name__)

_MAX_DETAIL_QUERIES = MAX_DEPENDENCIES_PER_SCAN

SUPPORTED_ECOSYSTEMS_LABEL = "npm/PyPI/Packagist/Go/RubyGems/crates.io/Maven/NuGet/Pub"

_MANIFEST_WALK_MAX_DEPTH = 6
_MAX_MANIFEST_FILES = 300


@dataclass(frozen=True)
class _WebDep:
    name: str
    version: str
    ecosystem: str
    source: str
    # "": given by the file it comes from.
    version_source: str = ""
    # "runtime", "dev", "unknown" or "tools:<names>".
    declared_spec: str = ""
    scope: str = "unknown"
    # Other files that list the same version.
    also_in: Tuple[str, ...] = ()
    # The lock file proves that only development needs it.
    dev_only: bool = False
    # Gradle: the configurations that take it, when none ships it.
    only_for: str = ""


# An installed version, an exact one, or the lowest of a range.
VERSION_SOURCE_LOCKFILE = "lockfile"
VERSION_SOURCE_DECLARED_EXACT = "declared_exact"
VERSION_SOURCE_DECLARED_RANGE = "declared_range"

_LOCKFILE_SOURCES = frozenset({
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "pipfile.lock",
    "composer.lock", "gemfile.lock", "cargo.lock", "go.sum", "podfile.lock",
    "package.resolved", "packages.lock.json", "pubspec.lock",
})
_EXACT_ONLY_SOURCES = frozenset({
    "requirements.txt", "gemfile", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
    "libs.versions.toml", "packages.config",
})
_EXACT_ONLY_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".props", ".targets")
_RANGE_SOURCES = frozenset({"package.json", "composer.json", "cargo.toml"})

_FULL_SEMVER_RE = re.compile(r'^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$')


def version_source_for(source: str, tagged: str = "") -> Optional[str]:
    """None when the file is not a known one."""
    if tagged:
        return tagged
    base = os.path.basename(str(source or "").replace("\\", "/")).lower()
    if base in _LOCKFILE_SOURCES:
        return VERSION_SOURCE_LOCKFILE
    if base in _EXACT_ONLY_SOURCES or base.endswith(_EXACT_ONLY_SUFFIXES):
        return VERSION_SOURCE_DECLARED_EXACT
    if base in _RANGE_SOURCES:
        return VERSION_SOURCE_DECLARED_RANGE
    return None


_NPM_RANGE_PREFIX_RE = re.compile(r'^[\^~><=\s]+')
_NPM_NONREGISTRY_RE = re.compile(r'^(file:|link:|git\+|git:|github:|workspace:|https?://|npm:)', re.IGNORECASE)


def _strip_npm_range(spec: str) -> Optional[str]:
    """None when it is not a version."""
    got = _npm_declared(spec)
    return got[0] if got else None


def _npm_declared(spec: str) -> Optional[Tuple[str, str]]:
    """Only a full "1.2.3" is exact."""
    spec = (spec or "").strip()
    if not spec or spec in ("*", "latest"):
        return None
    if _NPM_NONREGISTRY_RE.match(spec):
        return None
    if "||" in spec or " - " in spec or " " in spec.strip():
        return None
    cleaned = _NPM_RANGE_PREFIX_RE.sub("", spec).strip()
    if not cleaned or not re.match(r'^\d', cleaned):
        return None
    exact = cleaned == spec and _FULL_SEMVER_RE.match(cleaned)
    return cleaned, (VERSION_SOURCE_DECLARED_EXACT if exact else VERSION_SOURCE_DECLARED_RANGE)


def _parse_package_lock(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    deps: List[_WebDep] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue
            # A workspace member is the project, not a package.
            if "node_modules/" not in key:
                continue
            version = meta.get("version")
            if not version:
                continue
            # An alias is installed under its own name; "name" is then the real one.
            name = str(meta.get("name") or key.split("node_modules/")[-1])
            if not name:
                continue
            dev = bool(meta.get("dev") or meta.get("devOptional"))
            # devOptional: also an optional dependency of the app.
            deps.append(_WebDep(name, version, "npm", "package-lock.json",
                                scope="dev" if dev else "runtime", dev_only=meta.get("dev") is True))
        if deps:
            return deps
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        for name, meta in dependencies.items():
            if isinstance(meta, dict) and meta.get("version"):
                version = str(meta["version"])
                if version.startswith("npm:"):  # an alias: "npm:real-name@1.2.3"
                    name, version = _split_name_rest(version[4:])
                if not name:
                    continue
                deps.append(_WebDep(name, version, "npm", "package-lock.json",
                                    scope="dev" if meta.get("dev") else "runtime",
                                    dev_only=meta.get("dev") is True))
    return deps


def _parse_package_json(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    deps: List[_WebDep] = []
    for key in ("dependencies", "devDependencies"):
        section = data.get(key)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            got = _npm_declared(str(spec))
            if got:
                deps.append(_WebDep(name, got[0], "npm", "package.json", got[1],
                                    declared_spec=(str(spec).strip()
                                                   if got[1] == VERSION_SOURCE_DECLARED_RANGE else ""),
                                    scope="dev" if key == "devDependencies" else "runtime"))
    return deps


# The "/" and the "(react@18)" suffix change with the version of the file.
_PNPM_PKG_KEY_RE = re.compile(r'^/?((?:@[^/@]+/)?[^/@][^@]*)@(\d[^()]*)')


def _pnpm_dev_only(data: Dict[str, Any]) -> Set[str]:
    """Empty when the file does not tell for each package."""
    packages = data.get("packages")
    snapshots = data.get("snapshots")
    if not isinstance(packages, dict):
        return set()

    def plain(key: str) -> str:
        return str(key).lstrip("/").split("(", 1)[0]

    if not isinstance(snapshots, dict):  # lockfile 6: a flag on each package
        flags = [m.get("dev") if isinstance(m, dict) else None for m in packages.values()]
        if not all(isinstance(v, bool) for v in flags):
            return set()
        return ({plain(k) for k, dev in zip(packages, flags) if dev}
                - {plain(k) for k, dev in zip(packages, flags) if not dev})
    importers = data.get("importers")
    if not isinstance(importers, dict) or not importers:
        return set()

    def reached(sections: Tuple[str, ...]) -> Optional[Set[str]]:
        todo: List[str] = []

        def add(section: Any) -> bool:
            if section is None:
                return True
            if not isinstance(section, dict):
                return False
            for name, spec in section.items():
                version = str(spec.get("version") if isinstance(spec, dict) else spec)
                if version.startswith("link:"):
                    continue  # another project of the workspace: an importer itself
                key = next((k for k in (f"{name}@{version}", version) if k in snapshots), None)
                if key is None:
                    return False
                todo.append(key)
            return True

        for project in importers.values():
            if not isinstance(project, dict) or not all(add(project.get(s)) for s in sections):
                return None
        seen: Set[str] = set()
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            seen.add(key)
            node = snapshots[key] or {}
            if not isinstance(node, dict) or not all(
                    add(node.get(s)) for s in ("dependencies", "optionalDependencies")):
                return None
        return {plain(k) for k in seen}

    shipped = reached(("dependencies", "optionalDependencies"))
    development = reached(("devDependencies",))
    return set() if shipped is None or development is None else development - shipped


def _parse_pnpm_lock(path: str) -> List[_WebDep]:
    try:
        import yaml
    except ModuleNotFoundError:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, dict):
        return []
    section = data.get("packages") or data.get("snapshots") or {}
    if not isinstance(section, dict):
        return []
    seen = set()
    development = _pnpm_dev_only(data)
    deps: List[_WebDep] = []
    for key in section:
        m = _PNPM_PKG_KEY_RE.match(str(key))
        if not m:
            continue
        name, version = m.group(1), m.group(2).strip()
        if (name, version) in seen:
            continue
        seen.add((name, version))
        dev = f"{name}@{version}" in development
        deps.append(_WebDep(name, version, "npm", "pnpm-lock.yaml",
                            scope="dev" if dev else "unknown", dev_only=dev))
    return deps


_YARN_VERSION_RE = re.compile(r'^\s+version:?\s+"?([0-9][^"\s]*)"?\s*$')


def _yarn_name_from_spec(spec: str) -> Optional[str]:
    """'@babel/code-frame@npm:^7.0.0' / 'js-tokens@^4.0.0' -> package name."""
    spec = spec.strip().strip('"').strip("'")
    if not spec:
        return None
    name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
    return name or None


_YARN_RESOLUTION_RE = re.compile(r'^\s+resolution:\s+"?([^"]+?)"?\s*$')
# Folders and git checkouts, not registry packages.
_YARN_NON_REGISTRY = ("workspace:", "link:", "portal:", "file:", "exec:", "git", "http:", "https:")


def _split_name_rest(spec: str) -> Tuple[Optional[str], str]:
    """'@scope/pkg@npm:1.2.3' -> ('@scope/pkg', 'npm:1.2.3')."""
    idx = spec.find("@", 1 if spec.startswith("@") else 0)
    if idx <= 0:
        return None, ""
    return spec[:idx], spec[idx + 1:]


def _yarn_real_name(header_spec: str) -> Optional[str]:
    """Reads through an alias."""
    name, rest = _split_name_rest(header_spec.strip().strip('"').strip("'"))
    if rest.startswith("npm:") and "@" in rest[4:].lstrip("@"):
        real, _ = _split_name_rest(rest[4:])
        return real or name
    return name or _yarn_name_from_spec(header_spec)


def _yarn_entry(header: str, version: Optional[str], resolution: Optional[str]) -> Optional[Tuple[str, str]]:
    """None when it is not a registry package."""
    if not version:
        return None
    if resolution:
        name, rest = _split_name_rest(resolution)
        if not name:
            return None
        if rest.startswith("patch:"):
            inner = rest[len("patch:"):].replace("%3A", ":")
            _, inner_rest = _split_name_rest(inner)
            rest = inner_rest
        if not rest.startswith("npm:"):
            return None
        return name, version
    first = header.split(",")[0]
    name = _yarn_real_name(first)
    if not name or name == "__metadata":
        return None
    _, rest = _split_name_rest(first.strip().strip('"').strip("'"))
    if rest.startswith(_YARN_NON_REGISTRY):
        return None
    return name, version


def _parse_yarn_lock(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []
    found: Dict[Tuple[str, str], bool] = {}  # (name, version) -> development only
    entry: Optional[Dict[str, Optional[str]]] = None
    root = os.path.dirname(path)
    shipped = shipped_entries(lines, root, _npm_workspace_members(root))

    def _flush(e):
        if not e or e["header"].strip().strip('"') == "__metadata":
            return
        got = _yarn_entry(e["header"], e["version"], e["resolution"])
        if got:
            dev = shipped is not None and first_pattern(e["header"]) not in shipped
            found[got] = dev and found.get(got, True)

    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and line.rstrip().endswith(":"):
            _flush(entry)
            entry = {"header": line.rstrip()[:-1], "version": None, "resolution": None}
            continue
        if entry is None:
            continue
        m = _YARN_VERSION_RE.match(line)
        if m and entry["version"] is None:
            entry["version"] = m.group(1)
            continue
        r = _YARN_RESOLUTION_RE.match(line)
        if r and entry["resolution"] is None:
            entry["resolution"] = r.group(1)
    _flush(entry)
    return [_WebDep(name, version, "npm", "yarn.lock", scope="dev" if dev else "unknown", dev_only=dev)
            for (name, version), dev in found.items()]


def _collect_npm_deps(root_path: str) -> List[_WebDep]:
    # A pnpm workspace also has other files: this one is right.
    pnpm = os.path.join(root_path, "pnpm-lock.yaml")
    if os.path.isfile(pnpm):
        locked = _parse_pnpm_lock(pnpm)
        if locked:
            return locked
    yarn = os.path.join(root_path, "yarn.lock")
    if os.path.isfile(yarn):
        locked = _parse_yarn_lock(yarn)
        if locked:
            return locked
    lock = os.path.join(root_path, "package-lock.json")
    if os.path.isfile(lock):
        locked = _parse_package_lock(lock)
        if locked:
            return locked
    manifest = os.path.join(root_path, "package.json")
    if os.path.isfile(manifest):
        return _parse_package_json(manifest)
    return []


_REQ_EXACT_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([0-9][A-Za-z0-9.*+!_-]*)')


# Poetry: "main" is the app, other group names are free text.
_POETRY_DEV_GROUPS = frozenset({"dev", "development", "test", "tests", "testing", "lint", "docs", "typing"})


def _poetry_dev_only(pkg: Dict[str, Any]) -> bool:
    groups = pkg.get("groups")
    if groups is None:
        return pkg.get("category") == "dev"  # before Poetry 1.5
    return isinstance(groups, list) and bool(groups) and all(g in _POETRY_DEV_GROUPS for g in groups)


def _parse_poetry_lock(path: str) -> List[_WebDep]:
    try:
        import tomllib as _toml
    except ModuleNotFoundError:
        try:
            import tomli as _toml
        except ModuleNotFoundError:
            return []
    try:
        with open(path, "rb") as f:
            data = _toml.load(f)
    except (OSError, ValueError):
        return []
    deps: List[_WebDep] = []
    for pkg in (data.get("package") or []):
        name = pkg.get("name")
        version = pkg.get("version")
        if name and version and re.match(r'^\d', str(version)):
            dev = _poetry_dev_only(pkg)
            deps.append(_WebDep(str(name), str(version), "PyPI", "poetry.lock",
                                scope="dev" if dev else "unknown", dev_only=dev))
    return deps


def _collect_pypi_deps(root_path: str) -> List[_WebDep]:
    poetry = os.path.join(root_path, "poetry.lock")
    if os.path.isfile(poetry):
        locked = _parse_poetry_lock(poetry)
        if locked:
            return locked
    path = os.path.join(root_path, "requirements.txt")
    if not os.path.isfile(path):
        return []
    deps: List[_WebDep] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith(("#", "-e ", "-r ", "--")):
            continue
        line = line.split(";", 1)[0].split("#", 1)[0].strip()
        m = _REQ_EXACT_RE.match(line)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        deps.append(_WebDep(name, version, "PyPI", "requirements.txt"))
    return deps


_PHP_RANGE_PREFIX_RE = re.compile(r'^[\^~><=\s]+')


def _strip_php_range(spec: str) -> Optional[str]:
    got = _php_declared(spec)
    return got[0] if got else None


def _php_declared(spec: str) -> Optional[Tuple[str, str]]:
    """None when it is not a version."""
    spec = (spec or "").strip()
    if not spec or spec in ("*", "dev-master", "dev-main"):
        return None
    if spec.startswith(("dev-", "@")):
        return None
    if "||" in spec or " " in spec or "," in spec:
        return None
    cleaned = _PHP_RANGE_PREFIX_RE.sub("", spec).strip()
    if not cleaned or not re.match(r'^\d', cleaned):
        return None
    exact = cleaned == spec and _FULL_SEMVER_RE.match(cleaned)
    return cleaned, (VERSION_SOURCE_DECLARED_EXACT if exact else VERSION_SOURCE_DECLARED_RANGE)


def _parse_composer_lock(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    deps: List[_WebDep] = []
    for key in ("packages", "packages-dev"):
        for entry in data.get(key, []) or []:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            version = entry.get("version")
            if name and version:
                deps.append(_WebDep(name, str(version).lstrip("vV"), "Packagist", "composer.lock",
                                    scope="dev" if key == "packages-dev" else "runtime",
                                    dev_only=key == "packages-dev"))
    return deps


def _parse_composer_json(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    deps: List[_WebDep] = []
    for key in ("require", "require-dev"):
        section = data.get(key)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            if name == "php" or name.startswith("ext-"):
                continue
            got = _php_declared(str(spec))
            if got:
                deps.append(_WebDep(name, got[0], "Packagist", "composer.json", got[1],
                                    declared_spec=(str(spec).strip()
                                                   if got[1] == VERSION_SOURCE_DECLARED_RANGE else ""),
                                    scope="dev" if key == "require-dev" else "runtime"))
    return deps


def _collect_packagist_deps(root_path: str) -> List[_WebDep]:
    lock = os.path.join(root_path, "composer.lock")
    if os.path.isfile(lock):
        locked = _parse_composer_lock(lock)
        if locked:
            return locked
    manifest = os.path.join(root_path, "composer.json")
    if os.path.isfile(manifest):
        return _parse_composer_json(manifest)
    return []


GO_TESTS = "a Go module that only holds tests"
_GO_DIRECTIVE_RE = re.compile(r"^(require|replace)\s+(?!\()(.+)$")
_GO_BLOCK_RE = re.compile(r"^(\w+)\s*\($")
_GO_REQUIRE_RE = re.compile(r"^([A-Za-z0-9][\w.\-/~]*)\s+(v[0-9][\w.+-]*)$")
# The version of a module of the same repository.
_GO_NO_VERSION = ("v0.0.0", "v0.0.0-00010101000000-000000000000")
_GO_REPLACE_RE = re.compile(r"^(\S+)(?:\s+(v\S+))?\s*=>\s*(\S+)(?:\s+(v\S+))?$")


def _collect_go_deps(root_path: str, unchecked: Optional[Set[str]] = None, own: bool = False) -> List[_WebDep]:
    """One replaced by a folder or by a fork goes to ``unchecked``."""
    required: List[Tuple[str, str]] = []
    replaced: Dict[Tuple[str, str], Tuple[str, str]] = {}
    block = ""
    for raw in _read_text(os.path.join(root_path, "go.mod")).splitlines():
        line = re.sub(r"(?:^|\s)//.*$", "", raw).strip().replace('"', "").replace("`", "")
        opened = _GO_BLOCK_RE.match(line)
        if opened or line == ")":
            block = opened.group(1) if opened else ""
            continue
        directive = _GO_DIRECTIVE_RE.match(line)
        verb, body = directive.groups() if directive and not block else (block, line)
        m = _GO_REQUIRE_RE.match(body) if verb == "require" else None
        if m:
            required.append((m.group(1), m.group(2)))
        m = _GO_REPLACE_RE.match(body) if verb == "replace" else None
        if m:
            replaced[(m.group(1), m.group(2) or "")] = (m.group(3), m.group(4) or "")
    deps: List[_WebDep] = []
    for name, version in required:
        used, used_version = replaced.get((name, version)) or replaced.get((name, "")) or (name, version)
        if used_version:
            deps.append(_WebDep(used, used_version, "Go", "go.mod"))
            # The advisories of a fork are published under the first name.
            if used != name and unchecked is not None:
                unchecked.add(f"{name} (replaced by {used})")
        # v0.0.0-<date>-<hash> is a library without a tag.
        elif unchecked is not None and (own or version not in _GO_NO_VERSION):
            unchecked.add(f"{name} (replaced by {used})")
    return deps


def _only_tests(module_dir: str) -> bool:
    """False on any doubt."""
    unreadable: List[OSError] = []
    tests = 0
    for folder, dirs, files in os.walk(module_dir, onerror=unreadable.append):
        if folder != module_dir and "go.mod" in files:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in ("vendor", ".git")]
        for name in files:
            if name.endswith(".go"):
                if not name.endswith("_test.go"):
                    return False
                tests += 1
    return bool(tests) and not unreadable


def _collect_go_module(root_path: str, unchecked: Optional[Set[str]] = None) -> List[_WebDep]:
    deps = _collect_go_deps(root_path, unchecked)
    if deps and _only_tests(root_path):
        return [replace(d, scope="dev", dev_only=True, only_for=GO_TESTS) for d in deps]
    return deps


# Four spaces: a gem. Six: a range it asks for.
_GEMFILE_LOCK_SPEC_RE = re.compile(r'^ {4}([A-Za-z0-9][\w.-]*) \((\d[^)]*)\)\s*$')

# Not the hyphen of "1.0.0-beta1".
_GEM_PLATFORM_SUFFIX_RE = re.compile(
    r'-(?:x86_64|x86|x64|arm64|aarch64|arm|universal|riscv64|ppc64le|ppc64|s390x'
    r'|java|dalvik|mswin\d*|mingw\d*)'
    r'(?:[-_][\w.]+)*$'
)


_GEMFILE_EXACT_RE = re.compile(
    r"""^\s*gem\s+['"]([A-Za-z0-9][\w.-]*)['"]\s*,\s*['"](\d[\w.]*)['"]"""
)


def _parse_gemfile(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []
    deps: List[_WebDep] = []
    for raw in lines:
        m = _GEMFILE_EXACT_RE.match(raw.rstrip("\n"))
        if m:
            deps.append(_WebDep(m.group(1), m.group(2), "RubyGems", "Gemfile"))
    return deps


# Gems that only build, sign, test or release a mobile app.
_BUILD_TOOL_GEM_RE = re.compile(
    r"(?:fastlane|cocoapods|danger|xcpretty)(?:-[\w-]+)?|xcodeproj|slather|jazzy|xcov|xcode-install|rake|bundler")


def _gem_tools_scope(lines: List[str]) -> str:
    """"tools:<names>" when the lock file only asks for build tools, else "unknown"."""
    names, section = [], ""
    for raw in lines:
        line = raw.rstrip()
        if line and not line.startswith(" "):
            section = line
            if section == "PATH":
                return "unknown"
        elif line and section == "DEPENDENCIES":
            names.append(re.split(r"[ !(]", line.strip(), maxsplit=1)[0])
    if not names or not all(_BUILD_TOOL_GEM_RE.fullmatch(n) for n in names):
        return "unknown"
    return "tools:" + ", ".join(names)


def _collect_rubygems_deps(root_path: str) -> List[_WebDep]:
    path = os.path.join(root_path, "Gemfile.lock")
    if not os.path.isfile(path):
        gemfile = os.path.join(root_path, "Gemfile")
        if os.path.isfile(gemfile):
            return _parse_gemfile(gemfile)
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []

    scope = _gem_tools_scope(lines)
    deps: List[_WebDep] = []
    in_gem_section = False
    in_specs = False
    for raw_line in lines:
        line = raw_line.rstrip("\n")
        if line and not line.startswith(" "):
            in_gem_section = line.strip() == "GEM"
            in_specs = False
            continue
        if not in_gem_section:
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        if not in_specs:
            continue
        m = _GEMFILE_LOCK_SPEC_RE.match(line)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        version = _GEM_PLATFORM_SUFFIX_RE.sub("", version)
        deps.append(_WebDep(name, version, "RubyGems", "Gemfile.lock", scope=scope))
    return deps


# Python 3.10 has no TOML reader.
_CARGO_LOCK_KV_RE = re.compile(r'^(name|version|source)\s*=\s*"([^"]*)"\s*$')
_CRATES_IO_REGISTRY_PREFIX = "registry+https://github.com/rust-lang/crates.io-index"


def _parse_cargo_lock(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []

    deps: List[_WebDep] = []
    cur: Dict[str, str] = {}

    def _flush() -> None:
        name, version, src = cur.get("name"), cur.get("version"), cur.get("source", "")
        if name and version and src.startswith(_CRATES_IO_REGISTRY_PREFIX):
            deps.append(_WebDep(name, version, "crates.io", "Cargo.lock"))

    for raw_line in lines:
        line = raw_line.strip()
        if line == "[[package]]":
            _flush()
            cur = {}
            continue
        if line.startswith("["):
            _flush()
            cur = {}
            continue
        m = _CARGO_LOCK_KV_RE.match(line)
        if m:
            cur[m.group(1)] = m.group(2)
    _flush()
    return deps


_CARGO_TOML_SIMPLE_DEP_RE = re.compile(r'^([A-Za-z0-9][\w.-]*)\s*=\s*"([^"]*)"\s*$')
_CARGO_TOML_TABLE_DEP_RE = re.compile(r'^([A-Za-z0-9][\w.-]*)\s*=\s*\{(.*)\}\s*$')
_CARGO_TOML_TABLE_VERSION_RE = re.compile(r'\bversion\s*=\s*"([^"]*)"')
_CARGO_TOML_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_CARGO_RANGE_PREFIX_RE = re.compile(r'^[\^~><=\s]+')


def _strip_cargo_range(spec: str) -> Optional[str]:
    got = _cargo_declared(spec)
    return got[0] if got else None


def _cargo_declared(spec: str) -> Optional[Tuple[str, str]]:
    '''"1.2.3" is a range in Cargo, only "=1.2.3" is exact.'''
    spec = (spec or "").strip()
    if not spec or spec == "*":
        return None
    if "," in spec or "||" in spec:
        return None
    cleaned = _CARGO_RANGE_PREFIX_RE.sub("", spec).strip()
    if not cleaned or not re.match(r'^\d', cleaned):
        return None
    exact = (spec.startswith("=") and _CARGO_RANGE_PREFIX_RE.sub("", spec[1:]) == spec[1:].strip()
             and _FULL_SEMVER_RE.match(cleaned))
    return cleaned, (VERSION_SOURCE_DECLARED_EXACT if exact else VERSION_SOURCE_DECLARED_RANGE)


def _parse_cargo_toml(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []

    deps: List[_WebDep] = []
    in_dep_section = False
    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line.strip("[]").strip()
            in_dep_section = section.rsplit(".", 1)[-1] in _CARGO_TOML_DEP_SECTIONS
            continue
        if not in_dep_section or not line:
            continue
        m = _CARGO_TOML_SIMPLE_DEP_RE.match(line)
        if m:
            got = _cargo_declared(m.group(2))
            if got:
                deps.append(_WebDep(m.group(1), got[0], "crates.io", "Cargo.toml", got[1]))
            continue
        m = _CARGO_TOML_TABLE_DEP_RE.match(line)
        if m:
            body = m.group(2)
            if "path" in body or "git" in body:
                continue
            vm = _CARGO_TOML_TABLE_VERSION_RE.search(body)
            if vm:
                got = _cargo_declared(vm.group(1))
                if got:
                    deps.append(_WebDep(m.group(1), got[0], "crates.io", "Cargo.toml", got[1]))
    return deps


# Only packages of the public registry have advisories.
_PUB_PUBLIC_HOSTS = ("https://pub.dev", "https://pub.dartlang.org")
_PUB_KV_RE = re.compile(r'^(\s*)([A-Za-z0-9_.\-]+):\s*(.*?)\s*$')
_PUB_SCOPE = {"direct main": "runtime", "direct overridden": "runtime", "direct dev": "dev"}


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _parse_pubspec_lock(path: str) -> List[_WebDep]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return []

    deps: List[_WebDep] = []
    in_packages = False
    pkg_indent: Optional[int] = None
    field_indent: Optional[int] = None
    cur: Dict[str, str] = {}

    def _flush() -> None:
        name, version = cur.get("name"), cur.get("version")
        url = cur.get("url", "").rstrip("/")
        if (name and version and cur.get("source") == "hosted"
                and (not url or url in _PUB_PUBLIC_HOSTS)):
            deps.append(_WebDep(cur.get("registry_name") or name, version, "Pub", "pubspec.lock",
                                scope=_PUB_SCOPE.get(cur.get("dependency", ""), "unknown")))

    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        m = _PUB_KV_RE.match(raw)
        if not m:
            continue
        indent, key, value = len(m.group(1)), m.group(2), _unquote(m.group(3))
        if indent == 0:
            if in_packages:
                _flush()
                cur = {}
            in_packages = key == "packages"
            pkg_indent = field_indent = None
            continue
        if not in_packages:
            continue
        if pkg_indent is None:
            pkg_indent = indent
        if indent <= pkg_indent:
            _flush()
            cur = {"name": key}
            field_indent = None
            continue
        if field_indent is None:
            field_indent = indent
        if indent == field_indent:
            if key in ("dependency", "source", "version"):
                cur[key] = value
        elif indent > field_indent and key in ("url", "name"):
            cur["url" if key == "url" else "registry_name"] = value
    if in_packages:
        _flush()
    return deps


def _collect_pub_deps(root_path: str) -> List[_WebDep]:
    lock = os.path.join(root_path, "pubspec.lock")
    return _parse_pubspec_lock(lock) if os.path.isfile(lock) else []


def _collect_crates_deps(root_path: str) -> List[_WebDep]:
    lock = os.path.join(root_path, "Cargo.lock")
    if os.path.isfile(lock):
        locked = _parse_cargo_lock(lock)
        if locked:
            return locked
    manifest = os.path.join(root_path, "Cargo.toml")
    if os.path.isfile(manifest):
        return _parse_cargo_toml(manifest)
    return []


_MANIFEST_SKIP_DIR_NAMES = frozenset({
    "node_modules", "vendor", "bower_components",
    ".venv", "venv", ".tox", "__pycache__",
    "Pods", "Carthage", "DerivedData",
    ".git", ".gradle", ".idea", ".vscode", ".vs",
    "build", "dist", "target", "out", "bin", "obj",
    ".next", ".nuxt", ".cache", "coverage", ".pytest_cache",
})
# `packages/` often holds the members of a workspace.


def _is_nuget_restore_dir(path: str) -> bool:
    """It holds .nupkg files."""
    try:
        entries = sorted(os.listdir(path))
    except OSError:
        return False
    if "repositories.config" in entries:
        return True
    checked = 0
    for name in entries:
        sub = os.path.join(path, name)
        if not os.path.isdir(sub):
            continue
        checked += 1
        try:
            if any(f.endswith(".nupkg") for f in os.listdir(sub)):
                return True
        except OSError:
            pass
        if checked >= 5:
            break
    return False


def _prune_dirs(cur_root: str, dirs: List[str]) -> List[str]:
    return [d for d in dirs
            if d not in _MANIFEST_SKIP_DIR_NAMES and not d.startswith(".")
            and not (d == "packages" and _is_nuget_restore_dir(os.path.join(cur_root, d)))]


def _walk_manifests(root_path: str, matcher, under: Optional[List[str]] = None) -> List[str]:
    """Sorted. ``under``: only these folders and their subfolders."""
    found: List[str] = []
    base_depth = root_path.rstrip(os.sep).count(os.sep)
    for cur_root, dirs, files in os.walk(root_path):
        depth = cur_root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _MANIFEST_WALK_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = _prune_dirs(cur_root, dirs)
        if under is not None and not any(cur_root == d or cur_root.startswith(d + os.sep) for d in under):
            continue
        for f in files:
            if matcher(f):
                found.append(os.path.join(cur_root, f))
        if len(found) >= _MAX_MANIFEST_FILES:
            break
    return sorted(found)[:_MAX_MANIFEST_FILES]


_MAVEN_PROPERTY_RE = re.compile(r'\$\{([^}]+)\}')

_MAVEN_CONCRETE_VERSION_RE = re.compile(r'^\d[\w.\-+]*$')


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_children(element, name: str):
    for child in element:
        if _xml_local_name(child.tag) == name:
            yield child


def _xml_text(element, name: str) -> Optional[str]:
    for child in _xml_children(element, name):
        return (child.text or "").strip()
    return None


def _parse_pom(path: str):
    """(properties, managed_versions, declared_dependencies)."""
    import xml.etree.ElementTree as ET

    properties: Dict[str, str] = {}
    managed: Dict[Tuple[str, str], str] = {}
    declared: List[Tuple[str, str, Optional[str]]] = []

    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return properties, managed, declared

    for props in _xml_children(root, "properties"):
        for prop in props:
            properties[_xml_local_name(prop.tag)] = (prop.text or "").strip()

    def _read_dependency_list(container, into_managed: bool) -> None:
        for dep in _xml_children(container, "dependency"):
            group = _xml_text(dep, "groupId")
            artifact = _xml_text(dep, "artifactId")
            version = _xml_text(dep, "version")
            if not group or not artifact:
                continue
            if into_managed:
                if version:
                    managed[(group, artifact)] = version
                # It only lists versions.
                if _xml_text(dep, "scope") == "import":
                    continue
            declared.append((group, artifact, version))

    for dep_mgmt in _xml_children(root, "dependencyManagement"):
        for deps in _xml_children(dep_mgmt, "dependencies"):
            _read_dependency_list(deps, into_managed=True)

    for deps in _xml_children(root, "dependencies"):
        _read_dependency_list(deps, into_managed=False)

    return properties, managed, declared


def _resolve_maven_version(raw: Optional[str], properties: Dict[str, str],
                           depth: int = 0) -> Optional[str]:
    """None for a range, a SNAPSHOT or an unknown variable."""
    if not raw or depth > 5:
        return None
    raw = raw.strip()
    if not raw:
        return None
    if _MAVEN_PROPERTY_RE.search(raw):
        def _expand(match):
            key = match.group(1)
            if key.startswith(("project.", "pom.")):
                return ""
            return properties.get(key, "")
        expanded = _MAVEN_PROPERTY_RE.sub(_expand, raw)
        if not expanded or _MAVEN_PROPERTY_RE.search(expanded):
            return None
        return _resolve_maven_version(expanded, properties, depth + 1)
    if raw.upper() in ("LATEST", "RELEASE"):
        return None
    if raw.upper().endswith("-SNAPSHOT"):
        return None
    if not _MAVEN_CONCRETE_VERSION_RE.match(raw):
        return None
    return raw


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def _parse_gradle(path: str) -> List[Tuple[str, str, str]]:
    return GradleUses().read(_read_text(path))


_TOML_SECTION_RE = re.compile(r'^\s*\[([A-Za-z0-9_.\-]+)\]')
_TOML_VERSION_RE = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*"([^"]+)"\s*$')
_CATALOG_STRING_DEP_RE = re.compile(
    r'^\s*[A-Za-z0-9_.\-]+\s*=\s*"([^:"]+):([^:"]+)(?::([^"]+))?"\s*(?:#.*)?$'
)
_CATALOG_ALIAS_RE = re.compile(r'^\s*"?([A-Za-z0-9_.\-]+)"?\s*=')
_CATALOG_GROUP_RE = re.compile(r'\bgroup\s*=\s*"([^"]+)"')
_CATALOG_NAME_RE = re.compile(r'\bname\s*=\s*"([^"]+)"')
_CATALOG_MODULE_RE = re.compile(r'\bmodule\s*=\s*"([^"]+)"')
_CATALOG_VERSION_REF_RE = re.compile(r'\bversion\.ref\s*=\s*"([^"]+)"')
_CATALOG_VERSION_LIT_RE = re.compile(r'\bversion\s*=\s*"([^"]+)"')


def _catalog_libraries(path: str) -> List[CatalogLibrary]:
    """Version None when the file does not give it."""
    lines = _read_text(path).splitlines()
    versions: Dict[str, str] = {}
    section = ""
    for line in lines:
        sec = _TOML_SECTION_RE.match(line)
        if sec:
            section = sec.group(1).lower()
            continue
        if section == "versions" and not line.lstrip().startswith("#"):
            m = _TOML_VERSION_RE.match(line)
            if m:
                versions[m.group(1)] = m.group(2)

    out: List[CatalogLibrary] = []
    section = ""
    for line in lines:
        sec = _TOML_SECTION_RE.match(line)
        if sec:
            section = sec.group(1).lower()
            continue
        alias = _CATALOG_ALIAS_RE.match(line)
        if section != "libraries" or not alias:
            continue

        sm = _CATALOG_STRING_DEP_RE.match(line)
        if sm:
            out.append(CatalogLibrary(alias.group(1), sm.group(1), sm.group(2), (sm.group(3) or "").strip() or None))
            continue

        module_m = _CATALOG_MODULE_RE.search(line)
        if module_m and ":" in module_m.group(1):
            group, artifact = module_m.group(1).split(":", 1)
        else:
            gm = _CATALOG_GROUP_RE.search(line)
            nm = _CATALOG_NAME_RE.search(line)
            if not (gm and nm):
                continue
            group, artifact = gm.group(1), nm.group(1)

        ref = _CATALOG_VERSION_REF_RE.search(line)
        if ref:
            version = versions.get(ref.group(1))
        else:
            lit = _CATALOG_VERSION_LIT_RE.search(line)
            version = lit.group(1) if lit else None
        out.append(CatalogLibrary(alias.group(1), group.strip(), artifact.strip(), (version or "").strip() or None))
    return out


def _parse_gradle_version_catalog(path: str) -> List[Tuple[str, str, str]]:
    return [(lib.group, lib.artifact, lib.version) for lib in _catalog_libraries(path) if lib.version]


def _catalog_bundles(path: str) -> Dict[str, List[str]]:
    m = re.search(r"^\s*\[bundles\]\s*$(.*?)(?=^\s*\[\w+\]\s*$|\Z)", _read_text(path), re.MULTILINE | re.DOTALL)
    return {name: re.findall(r'"([^"]+)"', body)
            for name, body in re.findall(r"^\s*([\w.\-]+)\s*=\s*\[(.*?)\]", m.group(1) if m else "",
                                         re.MULTILINE | re.DOTALL)}


_BUILD_PLUGIN_RE = re.compile(r"kotlin-dsl|(?:java|groovy)-gradle-plugin")


def _collect_gradle_deps(root_path: str, scripts: List[str], catalogs: List[str], poms: Set[Tuple[str, str]],
                         unchecked: Set[str]) -> List[_WebDep]:
    """Those with no version to look up go to ``unchecked``."""
    libraries = {path: _catalog_libraries(path) for path in catalogs}
    bundles = {name: members for path in catalogs for name, members in _catalog_bundles(path).items()}
    uses = GradleUses([lib for libs in libraries.values() for lib in libs], bundles)
    found: List[Tuple[str, str, str, str]] = []
    plugin_dirs = []
    for path in scripts:
        text = _read_text(path)
        found.extend((*dep, path) for dep in uses.read(text))
        here = os.path.dirname(path)
        if _BUILD_PLUGIN_RE.search(text) or "buildSrc" in here.split(os.sep):
            plugin_dirs.append(here)
    buildsrc = os.path.join(root_path, "buildSrc")
    code = _walk_manifests(root_path, lambda f: f.endswith((".kt", ".java", ".groovy")),
                           under=[*plugin_dirs, buildsrc]) if plugin_dirs or os.path.isdir(buildsrc) else []
    for path in code:
        uses.read(_read_text(path), script=False)
    for path in _walk_manifests(root_path, lambda f: f == "gradle.lockfile"):
        uses.read_lock(_read_text(path))
    if max(len(scripts), len(code)) >= _MAX_MANIFEST_FILES:
        uses.doubt = True
    for path, libs in libraries.items():
        found.extend((lib.group, lib.artifact, exact_version(lib.version), path) for lib in libs
                     if exact_version(lib.version))

    deps = []
    for group, artifact, version, path in found:
        only_for = "" if (group, artifact) in poms else uses.only_for(group, artifact)
        deps.append(_WebDep(f"{group}:{artifact}", version, "Maven", os.path.relpath(path, root_path),
                            scope="dev" if only_for else "unknown", dev_only=bool(only_for), only_for=only_for))
    unchecked.update(set(uses.no_version) - {d.name for d in deps}, uses.unnamed, uses.platforms)
    return deps


def _collect_maven_deps(root_path: str, unchecked: Optional[Set[str]] = None) -> List[_WebDep]:
    """``unchecked`` receives the libraries that have no version to look up."""
    no_version: Set[str] = set()
    pom_unread: Set[str] = set()
    pom_paths = _walk_manifests(root_path, lambda f: f == "pom.xml")
    gradle_paths = _walk_manifests(
        root_path, lambda f: f in ("build.gradle", "build.gradle.kts")
    )
    gradle_paths += _walk_manifests(
        root_path, lambda f: f.endswith((".gradle", ".gradle.kts")) and not f.startswith("build.gradle"))
    catalog_paths = _walk_manifests(root_path, lambda f: f == "libs.versions.toml")
    if not pom_paths and not gradle_paths and not catalog_paths:
        return []

    all_properties: Dict[str, str] = {}
    all_managed: Dict[Tuple[str, str], str] = {}
    all_declared: List[Tuple[str, str, Optional[str], str]] = []

    parsed = []
    for pom_path in pom_paths:
        properties, managed, declared = _parse_pom(pom_path)
        parsed.append((pom_path, declared))
        all_properties.update(properties)
        all_managed.update(managed)

    for pom_path, declared in parsed:
        source = os.path.relpath(pom_path, root_path)
        for group, artifact, raw_version in declared:
            all_declared.append((group, artifact, raw_version, source))

    deps: List[_WebDep] = []
    for group, artifact, raw_version, source in all_declared:
        version = _resolve_maven_version(raw_version, all_properties)
        if version is None:
            managed_raw = all_managed.get((group, artifact))
            version = _resolve_maven_version(managed_raw, all_properties)
        if version is None:
            pom_unread.add(f"{group}:{artifact}")
            continue
        deps.append(_WebDep(f"{group}:{artifact}", version, "Maven", source))

    if gradle_paths or catalog_paths:
        deps.extend(_collect_gradle_deps(root_path, gradle_paths, catalog_paths,
                                         {(g, a) for g, a, _v, _s in all_declared}, no_version))
    if unchecked is not None:
        unchecked.update(no_version, pom_unread - {d.name for d in deps})
    return deps


_NUGET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".props", ".targets")
_MSBUILD_PROPERTY_RE = re.compile(r'\$\(([^)]+)\)')
# `[8.0.2]` is one version, other brackets are ranges.
_NUGET_EXACT_PIN_RE = re.compile(r'^\[\s*([^,\[\]()]+?)\s*\]$')
_NUGET_CONCRETE_VERSION_RE = re.compile(r'^\d[\w.\-+]*$')


def _normalize_nuget_version(raw: Optional[str], properties: Dict[str, str],
                             depth: int = 0) -> Optional[str]:
    """None for a range."""
    if not raw or depth > 5:
        return None
    raw = raw.strip()
    if not raw:
        return None
    if _MSBUILD_PROPERTY_RE.search(raw):
        def _expand(match):
            return properties.get(match.group(1), "")
        expanded = _MSBUILD_PROPERTY_RE.sub(_expand, raw)
        if not expanded or _MSBUILD_PROPERTY_RE.search(expanded):
            return None
        return _normalize_nuget_version(expanded, properties, depth + 1)
    pinned = _NUGET_EXACT_PIN_RE.match(raw)
    if pinned:
        raw = pinned.group(1).strip()
    if "*" in raw:
        return None
    if not _NUGET_CONCRETE_VERSION_RE.match(raw):
        return None
    return raw


def _parse_nuget_project(path: str) -> Tuple[Dict[str, str], List[Tuple[str, Optional[str]]]]:
    """(properties, [(package, version)]) of one project file."""
    import xml.etree.ElementTree as ET

    properties: Dict[str, str] = {}
    packages: List[Tuple[str, Optional[str]]] = []
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return properties, packages

    for element in root.iter():
        name = _xml_local_name(element.tag)
        if name == "PropertyGroup":
            for prop in element:
                properties[_xml_local_name(prop.tag)] = (prop.text or "").strip()
        elif name in ("PackageReference", "PackageVersion"):
            package_id = element.get("Include") or element.get("Update")
            if not package_id:
                continue
            version = element.get("Version") or element.get("VersionOverride")
            if version is None:
                version = _xml_text(element, "Version")
            packages.append((package_id.strip(), version))
    return properties, packages


def _parse_packages_config(path: str) -> List[Tuple[str, Optional[str]]]:
    import xml.etree.ElementTree as ET

    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return []
    out: List[Tuple[str, Optional[str]]] = []
    for element in root.iter():
        if _xml_local_name(element.tag) != "package":
            continue
        package_id = element.get("id")
        if package_id:
            out.append((package_id.strip(), element.get("version")))
    return out


def _parse_packages_lock(path: str) -> List[Tuple[str, Optional[str]]]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    out: List[Tuple[str, Optional[str]]] = []
    frameworks = data.get("dependencies")
    if not isinstance(frameworks, dict):
        return []
    for packages in frameworks.values():
        if not isinstance(packages, dict):
            continue
        for package_id, meta in packages.items():
            if isinstance(meta, dict) and meta.get("resolved"):
                out.append((package_id, str(meta["resolved"])))
    return out


def _collect_nuget_deps(root_path: str) -> List[_WebDep]:
    lock_paths = _walk_manifests(root_path, lambda f: f == "packages.lock.json")
    project_paths = _walk_manifests(
        root_path, lambda f: f.endswith(_NUGET_PROJECT_SUFFIXES)
    )
    config_paths = _walk_manifests(root_path, lambda f: f == "packages.config")
    if not lock_paths and not project_paths and not config_paths:
        return []

    locked_dirs = {os.path.dirname(p) for p in lock_paths}

    all_properties: Dict[str, str] = {}
    project_packages: List[Tuple[str, List[Tuple[str, Optional[str]]]]] = []
    for project_path in project_paths:
        properties, packages = _parse_nuget_project(project_path)
        all_properties.update(properties)
        project_packages.append((project_path, packages))

    deps: List[_WebDep] = []

    for lock_path in lock_paths:
        source = os.path.relpath(lock_path, root_path)
        for package_id, version in _parse_packages_lock(lock_path):
            if version:
                deps.append(_WebDep(package_id, version, "NuGet", source))

    for project_path, packages in project_packages:
        if os.path.dirname(project_path) in locked_dirs:
            continue
        source = os.path.relpath(project_path, root_path)
        for package_id, raw_version in packages:
            version = _normalize_nuget_version(raw_version, all_properties)
            if version:
                deps.append(_WebDep(package_id, version, "NuGet", source))

    for config_path in config_paths:
        if os.path.dirname(config_path) in locked_dirs:
            continue
        source = os.path.relpath(config_path, root_path)
        for package_id, raw_version in _parse_packages_config(config_path):
            version = _normalize_nuget_version(raw_version, all_properties)
            if version:
                deps.append(_WebDep(package_id, version, "NuGet", source))

    return deps


# Files that give the installed version.
_RESOLVED_SOURCES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "composer.lock", "Gemfile.lock", "Cargo.lock", "go.mod", "go.sum", "packages.lock.json",
    "pubspec.lock",
})


def _is_resolved(dep: _WebDep) -> bool:
    return os.path.basename(dep.source.replace("\\", "/")) in _RESOLVED_SOURCES


def _source_dir(dep: _WebDep) -> str:
    """'' is the scan root."""
    return os.path.dirname(dep.source.replace("\\", "/"))


def _rel_ancestors(rel_dir: str) -> List[str]:
    """'a/b' -> ['a/b', 'a', '']."""
    out = [rel_dir]
    while rel_dir:
        rel_dir = os.path.dirname(rel_dir)
        out.append(rel_dir)
    return out


# A range is not the installed version when one of these lock files is there.
_RANGE_DROP_LOCKFILES = {
    "npm": frozenset({"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}),
    "Packagist": frozenset({"composer.lock"}),
    "RubyGems": frozenset({"Gemfile.lock"}),
}
_RANGE_DROP_MANIFESTS = frozenset({"package.json", "composer.json", "Gemfile"})


# Lock files that do not say what is for development.
_GRAPH_LOCKFILES = frozenset({"yarn.lock", "pnpm-lock.yaml", "poetry.lock"})


def _walk_order(dep: _WebDep) -> Tuple[str, ...]:
    """The root first, then each folder before its subfolders."""
    d = _source_dir(dep)
    return tuple(d.split("/")) if d else ()


def _dedupe(deps: List[_WebDep]) -> List[_WebDep]:
    """One entry per package version. A lock file wins over the ranges beside or below it."""
    resolved = {(d.ecosystem, _source_dir(d), d.name) for d in deps if _is_resolved(d)}
    lock_dirs = {(d.ecosystem, _source_dir(d)) for d in deps
                 if os.path.basename(d.source) in _RANGE_DROP_LOCKFILES.get(d.ecosystem, ())}
    # A folder outside the workspace may really need it.
    needed = {(d.ecosystem, a, d.name) for d in deps if not _is_resolved(d) and d.scope != "dev"
              for a in _rel_ancestors(_source_dir(d))}
    needed -= {(d.ecosystem, _source_dir(d), d.name) for d in deps if _is_resolved(d) and not d.dev_only}
    best: Dict[Tuple[str, str, str], _WebDep] = {}
    for dep in sorted(deps, key=_walk_order):
        if (dep.dev_only and os.path.basename(dep.source) in _GRAPH_LOCKFILES
                and (dep.ecosystem, _source_dir(dep), dep.name) in needed):
            dep = replace(dep, scope="unknown", dev_only=False)
        if not _is_resolved(dep):
            above = _rel_ancestors(_source_dir(dep))
            if any((dep.ecosystem, a, dep.name) in resolved for a in above):
                continue
            if (os.path.basename(dep.source) in _RANGE_DROP_MANIFESTS
                    and version_source_for(dep.source, dep.version_source) == VERSION_SOURCE_DECLARED_RANGE
                    and any((dep.ecosystem, a) in lock_dirs for a in above)):
                continue
        key = (dep.ecosystem, dep.name, dep.version)
        # The most certain source and the widest use win.
        prev = best.get(key)
        if prev is None or (_VERSION_SOURCE_RANK.get(version_source_for(dep.source, dep.version_source), 0)
                            > _VERSION_SOURCE_RANK.get(version_source_for(prev.source, prev.version_source), 0)):
            best[key] = dep
        if prev is not None:
            scope = max((prev.scope, dep.scope), key=lambda sc: _SCOPE_RANK.get(sc.split(":")[0], 2))
            sources = [s for s in (prev.source, *prev.also_in, dep.source, *dep.also_in)
                       if s != best[key].source]
            also_in = tuple(dict.fromkeys(sources))
            best[key] = replace(best[key], scope=scope, also_in=also_in,
                                dev_only=prev.dev_only and dep.dev_only,
                                only_for=prev.only_for and dep.only_for)
    return list(best.values())


def _with_advisories(client: Any, unchecked: Set[str]) -> List[str]:
    """The libraries not checked that have, or may have, an advisory."""
    ask = getattr(client, "may_have_advisories", lambda *_: True)
    out = []
    for name in sorted(unchecked):
        package, _, replaced = name.partition(" (replaced by ")
        coordinate = replaced or re.fullmatch(r"[\w.\-]+:[\w.\-]+", package)
        if not coordinate or ask(package, "Go" if replaced else "Maven"):
            out.append(name)
    return out


_SCOPE_RANK = {"dev": 0, "build": 1, "tools": 1, "unknown": 2, "runtime": 3}


_VERSION_SOURCE_RANK = {VERSION_SOURCE_DECLARED_RANGE: 1, VERSION_SOURCE_DECLARED_EXACT: 2,
                        VERSION_SOURCE_LOCKFILE: 3}


def _finding_from_vulndb(dep: _WebDep, vulndb_finding_dict: Dict[str, Any]) -> Dict[str, Any]:
    cve_id = vulndb_finding_dict.get("cve") or vulndb_finding_dict.get("advisory_id") or "UNKNOWN"
    severity = vulndb_finding_dict.get("severity", "MEDIUM")
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        severity = "MEDIUM"
    fixed_version = vulndb_finding_dict.get("fixed_version")
    summary = vulndb_finding_dict.get("summary") or (vulndb_finding_dict.get("details") or "")[:400] or "No summary available."

    description = (
        f"{dep.name}@{dep.version} ({dep.ecosystem}) is affected by {cve_id} "
        f"(detected via {dep.source}). {summary}"
    )
    recommendation = fix_advice(dep.name, dep.version, vulndb_finding_dict, dep.ecosystem) or (
        f"No fixed version is listed by the vulnerability database yet for {dep.name}. "
        f"Check its release notes / consider an alternative package."
    )

    rule_id = f"SCA-{cve_id}"
    version_source = version_source_for(dep.source, dep.version_source)
    if version_source == VERSION_SOURCE_DECLARED_RANGE:
        # Most summaries have no final period.
        description = description.rstrip()
        if not description.endswith((".", "!", "?")):
            description += "."
        description += (f" {dep.version} is the lower bound of the range declared in {dep.source}; "
                        f"the installed version may be newer.")
    if dep.scope.startswith("tools:"):
        description = description.rstrip()
        description += "" if description.endswith((".", "!", "?")) else "."
        description += (" Development-only dependency: "
                       f"{os.path.basename(dep.source)} only asks for build and release tools "
                       f"({dep.scope[6:]}), which are not part of the app.")
    elif dep.only_for:
        description = description.rstrip()
        description += "" if description.endswith((".", "!", "?")) else "."
        description += (f" Not part of the app: only required by {dep.only_for}." if dep.only_for == GO_TESTS else
                        f" Not part of the app: the build files only use it in {dep.only_for}.")
    elif dep.dev_only or dep.scope == "dev":
        lock = os.path.basename(dep.source)
        description = description.rstrip()
        description += "" if description.endswith((".", "!", "?")) else "."
        description += (f" Development-only dependency: {lock} lists it for development only, so a production "
                        "install leaves it out. A build can still bundle its code into the app."
                        if dep.dev_only else f" Listed as a development dependency in {lock}.")
    finding = {
        "rule_id": rule_id,
        "file_path": dep.source,
        "name": f"{cve_id}: {dep.name}@{dep.version} (vulnerable dependency)",
        "severity": severity,
        "details": {
            "description": description,
            "recommendation": recommendation,
            "cwe": SCA_DEPENDENCY_CWE,
            "cwe_secondary": SCA_DEPENDENCY_CWE_SECONDARY,
            "masvs": "MSTG-CODE-5",
        },
        "line": 1,
        "engine": "sca",
        "sca": {
            "package": dep.name,
            "version": dep.version,
            "detected_via": dep.source,
            **({"manifests": [dep.source, *dep.also_in]} if dep.also_in else {}),
            "fixed_version": fixed_version,
            "references": vulndb_finding_dict.get("references", []),
            "ecosystem": dep.ecosystem,
        },
    }
    if version_source:
        finding["version_source"] = version_source
        finding["sca"]["version_source"] = version_source
    return finding


def _calibrate(dep: _WebDep, vulndb_findings: List[Dict[str, Any]],
               go_imports: Optional[Set[str]]) -> Dict[str, Any]:
    """Severity of a package version, from all its advisories."""
    recs = [f for f in vulndb_findings if isinstance(f, dict)]
    if not recs:
        return {}
    advisory_worst = None
    for f in recs:
        advisory_worst = _cal.worst([w for w in (advisory_worst, f.get("advisory_worst_severity"),
                                                 _cal.canonical(f.get("severity"))) if w])
    declared_range = version_source_for(dep.source, dep.version_source) == VERSION_SOURCE_DECLARED_RANGE
    adv: Dict[int, str] = {}
    why: Dict[int, List[str]] = {}
    patched: Dict[int, bool] = {}
    for f in recs:
        adv[id(f)], why[id(f)] = _cal.advisory_severity(
            f.get("mirror_worst_severity") or _cal.canonical(f.get("severity")),
            f.get("reviewed_severity") or "", f.get("cvss_vector") or "")
        patched[id(f)] = bool(declared_range and dep.declared_spec
                              and _cal.fix_within_range(dep.declared_spec, f.get("fixed_version"),
                                                        dep.ecosystem) is True)
    remaining = [f for f in recs if not patched[id(f)]]
    all_patched = not remaining
    considered = remaining or recs
    affected_imported: Optional[bool] = None
    if dep.ecosystem == "Go" and go_imports is not None:
        verdicts = [_cal.imports_affected(f.get("affected_imports") or [], go_imports) for f in considered]
        if verdicts and all(v is False for v in verdicts):
            affected_imported = False
        elif any(v is True for v in verdicts):
            affected_imported = True
    base = _cal.worst(adv[id(f)] for f in considered) or "Medium"
    base = _cal.cap(base, advisory_worst or base)
    shown, ctx_reasons = _cal.calibrate(base, all_patched_within_range=all_patched,
                                        scope=dep.scope, affected_imported=affected_imported)
    reasons: List[str] = []
    if _cal.rank(base) < _cal.rank(advisory_worst or base):
        for f in considered:
            if _cal.rank(adv[id(f)]) == _cal.rank(base) or why[id(f)]:
                for w in why[id(f)]:
                    if w not in reasons:
                        reasons.append(w)
        if any(patched.values()) and not all_patched:
            reasons.append(_cal.REASON_FIX_IN_RANGE)
    for r in ctx_reasons:
        if r not in reasons:
            reasons.append(r)
    per = {id(f): ("Low" if patched[id(f)] else adv[id(f)]) for f in recs}
    return {"shown": shown, "per": per, "reasons": reasons, "advisory_worst": advisory_worst}


def _apply_calibration(finding: Dict[str, Any], vulndb_finding: Dict[str, Any],
                       calibrated: Dict[str, Any]) -> None:
    """Lowers one advisory at most to the severity of its package."""
    if not calibrated:
        return
    own = calibrated["per"].get(id(vulndb_finding)) or calibrated["shown"]
    sev = own if _cal.rank(own) <= _cal.rank(calibrated["shown"]) else calibrated["shown"]
    sev = sev.upper()
    if sev != finding["severity"]:
        finding["severity_advisory"] = finding["severity"]
        finding["severity"] = sev
        reasons = list(calibrated["reasons"])
        if reasons:
            finding["severity_calibration"] = reasons
            notes = [_cal.REASON_NOTES_EN[r] if r != _cal.REASON_DEV else "lowered as a development dependency."
                     for r in reasons if r in _cal.REASON_NOTES_EN]
            if notes and isinstance(finding.get("details"), dict):
                finding["details"]["description"] = (finding["details"]["description"].rstrip()
                                                     + " Severity: " + " ".join(notes))


def _rule_def_from_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": finding["rule_id"],
        "name": finding["name"],
        "severity": finding["severity"],
        "masvs": finding["details"]["masvs"],
        "details": dict(finding["details"]),
    }


def _collect_recursive(root_path: str, filenames, collector, members=None) -> List[_WebDep]:
    dirs = set()
    for fn in filenames:
        for p in _walk_manifests(root_path, lambda f, _fn=fn: f == _fn):
            dirs.add(os.path.dirname(p))
    # The walk does not reach every workspace member.
    for d in (members(root_path) if members else ()):
        if any(os.path.isfile(os.path.join(d, fn)) for fn in filenames):
            dirs.add(d)
    if root_path not in dirs and any(
        os.path.isfile(os.path.join(root_path, fn)) for fn in filenames
    ):
        dirs.add(root_path)
    out: List[_WebDep] = []
    for d in sorted(dirs):
        rel = _rel_dir(root_path, d)
        for dep in collector(d):
            out.append(replace(dep, source=f"{rel}/{dep.source}" if rel and "/" not in dep.source
                               else dep.source))
    return out


def _rel_dir(root_path: str, path: str) -> str:
    """``path`` relative to ``root_path`` with '/' ('' for the root itself)."""
    rel = os.path.relpath(path, root_path).replace(os.sep, "/").replace("\\", "/")
    return "" if rel == "." else rel


def _safe_rel_source(source: str) -> str:
    """Never absolute, never outside the root."""
    p = str(source or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    parts = p.split("/")
    if (p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in parts or "" in parts):
        return parts[-1] if parts and parts[-1] not in ("", "..") else p.rsplit("/", 1)[-1]
    return p


# Tells "no manifest" from "a manifest that could not be read".
_ECOSYSTEM_MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "npm": ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "package.json"),
    "PyPI": ("poetry.lock", "requirements.txt", "Pipfile", "Pipfile.lock", "setup.py", "pyproject.toml"),
    "Packagist": ("composer.lock", "composer.json"),
    "Go": ("go.mod",),
    "RubyGems": ("Gemfile.lock", "Gemfile"),
    "crates.io": ("Cargo.lock", "Cargo.toml"),
    "Pub": ("pubspec.lock", "pubspec.yaml"),
}
_ECOSYSTEM_MANIFEST_SUFFIXES: Dict[str, Tuple[str, ...]] = {
    "Maven": ("pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml"),
    "NuGet": (".csproj", ".fsproj", ".vbproj", "packages.config", "packages.lock.json"),
}


def _present_manifest_ecosystems(source_dir: str) -> Set[str]:
    present: Set[str] = set()
    for eco, names in _ECOSYSTEM_MANIFESTS.items():
        if _walk_manifests(source_dir, lambda f, _n=names: f in _n):
            present.add(eco)
    for eco, sufs in _ECOSYSTEM_MANIFEST_SUFFIXES.items():
        if _walk_manifests(source_dir, lambda f, _s=sufs: f.endswith(_s)):
            present.add(eco)
    return present


def _coverage_gaps(source_dir: str, deps: List[_WebDep]) -> List[str]:
    present = _present_manifest_ecosystems(source_dir)
    with_deps = {d.ecosystem for d in deps}
    gaps = sorted(present - with_deps)
    if _walk_manifests(source_dir, lambda f: f == "Gemfile") and \
       not _walk_manifests(source_dir, lambda f: f == "Gemfile.lock"):
        gaps.append("RubyGems:Gemfile-without-lock")
    return gaps


def _braces(patterns: Iterable[Any]) -> List[Any]:
    """'{apps,libs}/*' -> 'apps/*', 'libs/*'."""
    out: List[Any] = []
    for pat in patterns:
        m = re.search(r"\{([^{}]*)\}", pat) if isinstance(pat, str) else None
        out.extend(_braces(pat[:m.start()] + one + pat[m.end():] for one in m.group(1).split(",")) if m else [pat])
    return out


def _expand_member_globs(root_path: str, patterns) -> List[str]:
    """Never outside the root, never node_modules."""
    import glob as _glob
    root = os.path.realpath(root_path)
    include: Set[str] = set()
    exclude: Set[str] = set()
    for pat in _braces(patterns or ()):
        if not isinstance(pat, str) or not pat.strip():
            continue
        pat = pat.strip()
        neg = pat.startswith("!")
        pat = pat.lstrip("!").strip().rstrip("/")
        while pat.startswith("./"):
            pat = pat[2:]
        if not pat or os.path.isabs(pat) or ".." in pat.split("/"):
            continue
        hits = _glob.glob(os.path.join(root, pat), recursive=True)
        if len(hits) > _MAX_MANIFEST_FILES:
            hits = sorted(hits)[:_MAX_MANIFEST_FILES]
        for h in hits:
            real = os.path.realpath(h)
            if not os.path.isdir(real) or not (real == root or real.startswith(root + os.sep)):
                continue
            if "node_modules" in os.path.relpath(real, root).split(os.sep):
                continue
            (exclude if neg else include).add(real)
    return sorted(include - exclude)


def _read_json(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _pnpm_workspace_globs(path: str) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        return []
    try:
        import yaml
        data = yaml.safe_load(text)
        pk = data.get("packages") if isinstance(data, dict) else None
        return [p for p in pk if isinstance(p, str)] if isinstance(pk, list) else []
    except Exception:  # noqa: BLE001
        out, in_pk = [], False
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if not line[0].isspace():
                in_pk = line.split("#", 1)[0].strip() == "packages:"
                continue
            m = re.match(r'^\s+-\s*["\']?([^"\'#]+?)["\']?\s*(?:#.*)?$', line)
            if in_pk and m:
                out.append(m.group(1))
        return out


def _npm_workspace_members(root_path: str) -> List[str]:
    globs: List[str] = []
    pkg = _read_json(os.path.join(root_path, "package.json"))
    if isinstance(pkg, dict):
        ws = pkg.get("workspaces")
        if isinstance(ws, dict):
            ws = ws.get("packages")
        if isinstance(ws, list):
            globs.extend(p for p in ws if isinstance(p, str))
    pnpm_ws = os.path.join(root_path, "pnpm-workspace.yaml")
    if os.path.isfile(pnpm_ws):
        globs.extend(_pnpm_workspace_globs(pnpm_ws))
    lerna = _read_json(os.path.join(root_path, "lerna.json"))
    if isinstance(lerna, dict) and isinstance(lerna.get("packages"), list):
        globs.extend(p for p in lerna["packages"] if isinstance(p, str))
    return _expand_member_globs(root_path, globs)


_CARGO_MEMBERS_RE = re.compile(r'^\s*members\s*=\s*\[(.*?)\]', re.MULTILINE | re.DOTALL)


def _cargo_workspace_members(root_path: str) -> List[str]:
    try:
        with open(os.path.join(root_path, "Cargo.toml"), "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        return []
    m = re.search(r'^\[workspace\]\s*$(.*?)(?=^\[|\Z)', text, re.MULTILINE | re.DOTALL)
    if not m:
        return []
    mm = _CARGO_MEMBERS_RE.search(m.group(1))
    if not mm:
        return []
    body = "\n".join(l.split("#", 1)[0] for l in mm.group(1).splitlines())
    return _expand_member_globs(root_path, re.findall(r'"([^"]+)"', body))


def _go_work_members(root_path: str) -> List[str]:
    try:
        with open(os.path.join(root_path, "go.work"), "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    uses, in_block = [], False
    for raw in lines:
        line = raw.split("//", 1)[0].strip()
        if line.startswith("use ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("use "):
            uses.append(line[4:].strip())
        elif in_block and line:
            uses.append(line)
    return _expand_member_globs(root_path, [u.strip('"') for u in uses])


def collect_dependencies(source_dir: str, unchecked: Optional[Set[str]] = None) -> List[_WebDep]:
    """``unchecked`` receives the libraries that have no version to look up."""
    deps: List[_WebDep] = []
    deps.extend(_collect_recursive(source_dir, ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "package.json"), _collect_npm_deps,
                                   members=_npm_workspace_members))
    deps.extend(_collect_recursive(source_dir, ("poetry.lock", "requirements.txt"), _collect_pypi_deps))
    deps.extend(_collect_recursive(source_dir, ("composer.lock", "composer.json"), _collect_packagist_deps))
    deps.extend(_collect_recursive(source_dir, ("go.mod",), lambda d: _collect_go_module(d, unchecked), members=_go_work_members))
    deps.extend(_collect_recursive(source_dir, ("Gemfile.lock", "Gemfile"), _collect_rubygems_deps))
    deps.extend(_collect_recursive(source_dir, ("Cargo.lock", "Cargo.toml"), _collect_crates_deps,
                                   members=_cargo_workspace_members))
    deps.extend(_collect_recursive(source_dir, ("pubspec.lock",), _collect_pub_deps))
    deps.extend(_collect_maven_deps(source_dir, unchecked))
    deps.extend(_collect_nuget_deps(source_dir))
    return [replace(d, source=_safe_rel_source(d.source)) for d in deps]


def scan(source_dir: str, vulndb_client: VulnDBClient = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """(findings, rule_defs, stats)."""
    client = vulndb_client or get_default_client()

    unchecked: Set[str] = set()
    all_deps = collect_dependencies(source_dir, unchecked)
    deduped = _dedupe(all_deps)

    # Files found but not read: the check is not complete.
    coverage_gaps = _coverage_gaps(source_dir, deduped)
    if "Go" in coverage_gaps:
        for go_mod in _walk_manifests(source_dir, lambda f: f == "go.mod"):
            _collect_go_deps(os.path.dirname(go_mod), unchecked, own=True)
    # The libraries are named instead of the file.
    for ecosystem, named in (("Go", [n for n in unchecked if "(replaced by " in n]),
                             ("Maven", [n for n in unchecked if "(replaced by " not in n])):
        if named and ecosystem in coverage_gaps:
            coverage_gaps.remove(ecosystem)

    # A fork is counted once, with the libraries not checked.
    forks = {n.partition(" (replaced by ")[2][:-1] for n in unchecked if "(replaced by " in n}
    forked = sum(1 for d in deduped if d.ecosystem == "Go" and d.name in forks)

    stats: Dict[str, Any] = {
        "total_dependencies_detected": len(all_deps),
        "unique_dependencies_detected": len(deduped) - forked,
        "unique_dependencies_checked": len(deduped) - forked,
        "dependencies_capped": False,
        "cves_found": 0,
        "vulnerable_dependencies": 0,
        "unparsed_manifests": coverage_gaps,
        "dependencies_without_version": sorted(unchecked),
        "not_checked_with_advisories": _with_advisories(client, unchecked),
    }

    if not deduped:
        return [], [], stats

    if len(deduped) > _MAX_DETAIL_QUERIES:
        logger.warning(
            f"[SCA] {len(deduped)} unique dependencies detected - capping the vulnerability lookup "
            f"queries at {_MAX_DETAIL_QUERIES} per scan."
        )
        stats["dependencies_capped"] = True
        deduped = deduped[:_MAX_DETAIL_QUERIES]
        stats["unique_dependencies_checked"] = min(len(deduped), stats["unique_dependencies_detected"])

    by_ecosystem: Dict[str, List[_WebDep]] = {}
    for dep in deduped:
        by_ecosystem.setdefault(dep.ecosystem, []).append(dep)

    findings: List[Dict[str, Any]] = []
    rule_defs: List[Dict[str, Any]] = []
    vulnerable_coords: Set[str] = set()
    shipped_coords: Set[str] = set()

    cov_before = coverage_before(client)
    _go_cache: Dict[str, Any] = {}
    _line_cache: Dict[str, List[str]] = {}

    def go_imports(dep: _WebDep):
        if dep.ecosystem != "Go":
            return None
        if "v" not in _go_cache:
            try:
                _go_cache["v"] = _cal.go_first_party_imports(source_dir)
            except Exception:  # noqa: BLE001
                _go_cache["v"] = None
        return _go_cache["v"]

    for ecosystem, eco_deps in by_ecosystem.items():
        pkg_version_pairs = [(d.name, d.version) for d in eco_deps]
        has_vuln = client.has_any_vuln_batch(pkg_version_pairs, ecosystem=ecosystem)

        for dep in eco_deps:
            if not dep.version:
                continue
            key = (dep.name, dep.version)
            if not has_vuln.get(key, False):
                continue

            try:
                vulndb_findings = client.query_dict(dep.name, dep.version, ecosystem=ecosystem,
                                                 platform_grouping=True)
            except TypeError:
                vulndb_findings = client.query_dict(dep.name, dep.version, ecosystem=ecosystem)
            calibrated = _calibrate(dep, vulndb_findings, go_imports(dep))
            for vulndb_finding in vulndb_findings:
                finding = _finding_from_vulndb(dep, vulndb_finding)
                _apply_calibration(finding, vulndb_finding, calibrated)
                finding["line"] = dependency_line(source_dir, dep.source, dep.name, dep.version,
                                                  _line_cache)
                findings.append(finding)
                rule_defs.append(_rule_def_from_finding(finding))
                stats["cves_found"] += 1
                vulnerable_coords.add(f"{dep.ecosystem}:{dep.name}")
                if not (dep.dev_only or dep.scope.startswith("tools:")):
                    shipped_coords.add(f"{dep.ecosystem}:{dep.name}")

    stats["vulnerable_dependencies"] = len(vulnerable_coords)
    stats["vulnerable_dev_only"] = len(vulnerable_coords - shipped_coords)
    stats["advisories_found"] = len({f["rule_id"] for f in findings})
    stats.update(coverage_after(client, cov_before))
    return findings, rule_defs, stats
