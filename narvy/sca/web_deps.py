"""Dependency CVEs for web/backend repos from manifests and lockfiles, from the vulnerability database."""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Set, Tuple

from . import severity_calibration as _cal
from .vulndb_client import SCA_DEPENDENCY_CWE, SCA_DEPENDENCY_CWE_SECONDARY, MAX_DEPENDENCIES_PER_SCAN, VulnDBClient, coverage_after, coverage_before, get_default_client

logger = logging.getLogger(__name__)

# Per-scan cap on unique dependencies queried (reported as partial when reached).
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
    # "" = the class of `source` (version_source_for). A manifest parser sets
    # it per spec: "declared_exact" for an exact pin, "declared_range" for a
    # range reduced to its lower bound.
    version_source: str = ""
    # SCA severity calibration inputs (same as the platform's lockfile parser):
    # the declared range when the version is its lower bound, and the scope
    # the file states ("runtime", "dev", or "unknown" when it does not say).
    declared_spec: str = ""
    scope: str = "unknown"
    # Other manifests that carry the same package@version (a workspace
    # member next to the root lockfile): set by _dedupe on the kept entry.
    also_in: Tuple[str, ...] = ()


# version_source, as the Narvy platform's lockfile parser tags a dependency:
#   lockfile        resolved version (what is installed)
#   declared_exact  exact pin in a manifest
#   declared_range  lower bound of a declared range (the installed version
#                   may be newer)
VERSION_SOURCE_LOCKFILE = "lockfile"
VERSION_SOURCE_DECLARED_EXACT = "declared_exact"
VERSION_SOURCE_DECLARED_RANGE = "declared_range"

_LOCKFILE_SOURCES = frozenset({
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "pipfile.lock",
    "composer.lock", "gemfile.lock", "cargo.lock", "go.sum", "podfile.lock",
    "package.resolved", "packages.lock.json", "pubspec.lock",
})
# Manifests the CLI reads exact versions only from (ranges are skipped).
_EXACT_ONLY_SOURCES = frozenset({
    "requirements.txt", "gemfile", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
    "libs.versions.toml", "packages.config",
})
_EXACT_ONLY_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".props", ".targets")
# Manifests whose ranges are reduced to their lower bound: the parser tags
# each dependency; an untagged one is a range.
_RANGE_SOURCES = frozenset({"package.json", "composer.json", "cargo.toml"})

_FULL_SEMVER_RE = re.compile(r'^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$')


def version_source_for(source: str, tagged: str = "") -> Optional[str]:
    """version_source of a dependency read from `source` (a path), None when
    the file is none of the known lockfiles / manifests."""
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
    """Exact version from a package.json range specifier, or None if not pinnable."""
    got = _npm_declared(spec)
    return got[0] if got else None


def _npm_declared(spec: str) -> Optional[Tuple[str, str]]:
    """(version, version_source) for a package.json spec, None if not pinnable.

    declared_exact only for a bare full semver ("1.2.3"); an operator
    ("^1.2.3", "~1.2.3", ">=1.2.3") or a partial / x-range ("1.2", "1.x") is
    declared_range, as on the platform."""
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
    # lockfileVersion 2/3: flat "packages" map keyed by "node_modules/<name>";
    # the root project is keyed "".
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue
            # A workspace member's own entry ("packages/a") is the project,
            # not an installed package (the platform skips it too).
            if "node_modules/" not in key:
                continue
            version = meta.get("version")
            if not version:
                continue
            name = key.split("node_modules/")[-1]
            if not name:
                continue
            dev = bool(meta.get("dev") or meta.get("devOptional"))
            deps.append(_WebDep(name, version, "npm", "package-lock.json",
                                scope="dev" if dev else "runtime"))
        if deps:
            return deps
    # lockfileVersion 1: nested "dependencies" map.
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        for name, meta in dependencies.items():
            if isinstance(meta, dict) and meta.get("version"):
                deps.append(_WebDep(name, meta["version"], "npm", "package-lock.json",
                                    scope="dev" if meta.get("dev") else "runtime"))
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


# pnpm-lock.yaml `packages:` keys carry name@version; the leading "/" and a
# "(react@18)" peer suffix drift across lock versions, so match tolerantly.
_PNPM_PKG_KEY_RE = re.compile(r'^/?((?:@[^/@]+/)?[^/@][^@]*)@(\d[^()]*)')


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
    deps: List[_WebDep] = []
    for key in section:
        m = _PNPM_PKG_KEY_RE.match(str(key))
        if not m:
            continue
        name, version = m.group(1), m.group(2).strip()
        if (name, version) in seen:
            continue
        seen.add((name, version))
        deps.append(_WebDep(name, version, "npm", "pnpm-lock.yaml"))
    return deps


# yarn.lock header: comma-separated "name@range" entries ending in ':'. The version
# is on an indented `version "x"` (v1) or `version: x` (berry) line.
_YARN_VERSION_RE = re.compile(r'^\s+version:?\s+"?([0-9][^"\s]*)"?\s*$')


def _yarn_name_from_spec(spec: str) -> Optional[str]:
    """'@babel/code-frame@npm:^7.0.0' / 'js-tokens@^4.0.0' -> package name."""
    spec = spec.strip().strip('"').strip("'")
    if not spec:
        return None
    # rsplit on the last '@' drops the range while keeping a scoped '@scope/name'.
    name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
    return name or None


_YARN_RESOLUTION_RE = re.compile(r'^\s+resolution:\s+"?([^"]+?)"?\s*$')
# Berry resolutions that are not a registry package (the project's own
# workspaces, local folders, git checkouts): no advisory records can match them.
_YARN_NON_REGISTRY = ("workspace:", "link:", "portal:", "file:", "exec:", "git", "http:", "https:")


def _split_name_rest(spec: str) -> Tuple[Optional[str], str]:
    """'@scope/pkg@npm:1.2.3' -> ('@scope/pkg', 'npm:1.2.3'); keeps the scope's '@'."""
    idx = spec.find("@", 1 if spec.startswith("@") else 0)
    if idx <= 0:
        return None, ""
    return spec[:idx], spec[idx + 1:]


def _yarn_real_name(header_spec: str) -> Optional[str]:
    """Package name of a lock entry header, resolving an 'alias@npm:real@range' alias."""
    name, rest = _split_name_rest(header_spec.strip().strip('"').strip("'"))
    if rest.startswith("npm:") and "@" in rest[4:].lstrip("@"):
        real, _ = _split_name_rest(rest[4:])
        return real or name
    return name or _yarn_name_from_spec(header_spec)


def _yarn_entry(header: str, version: Optional[str], resolution: Optional[str]) -> Optional[Tuple[str, str]]:
    """(name, version) for one yarn.lock entry, or None when it is not a registry package."""
    if not version:
        return None
    if resolution:
        # berry: resolution names the real package: 'name@npm:1.2.3',
        # 'name@patch:name@npm%3A1.2.3#...' (a patched registry package).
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
    """Parse yarn.lock (v1 and berry) resolved versions for vulnerability lookup."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []
    deps: List[_WebDep] = []
    seen: Set[Tuple[str, str]] = set()
    entry: Optional[Dict[str, Optional[str]]] = None

    def _flush(e):
        if not e or e["header"].strip().strip('"') == "__metadata":
            return
        got = _yarn_entry(e["header"], e["version"], e["resolution"])
        if got and got not in seen:
            seen.add(got)
            deps.append(_WebDep(got[0], got[1], "npm", "yarn.lock"))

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
    return deps


def _collect_npm_deps(root_path: str) -> List[_WebDep]:
    # pnpm-lock.yaml is authoritative for pnpm workspaces; prefer it.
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


def _parse_poetry_lock(path: str) -> List[_WebDep]:
    """Parse poetry.lock (TOML [[package]] tables) for resolved Python deps."""
    try:
        import tomllib as _toml  # py3.11+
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
            deps.append(_WebDep(str(name), str(version), "PyPI", "poetry.lock"))
    return deps


def _collect_pypi_deps(root_path: str) -> List[_WebDep]:
    # poetry.lock is authoritative and carries the full resolved tree; prefer it.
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
    """(version, version_source) for a composer.json spec, None if not pinnable."""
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
                # composer.lock versions are sometimes prefixed "v".
                deps.append(_WebDep(name, str(version).lstrip("vV"), "Packagist", "composer.lock",
                                    scope="dev" if key == "packages-dev" else "runtime"))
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


# go.mod versions are always exact ("v" + semver), so no pinnability filtering.
_GO_REQUIRE_LINE_RE = re.compile(
    r'^\s*([A-Za-z0-9][\w.\-/]*)\s+(v[0-9][\w.+-]*)(?:\s*//.*)?$'
)


def _collect_go_deps(root_path: str) -> List[_WebDep]:
    path = os.path.join(root_path, "go.mod")
    if not os.path.isfile(path):
        return []
    deps: List[_WebDep] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except OSError:
        return []
    in_block = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        if line.startswith("//") or not line:
            continue
        m = _GO_REQUIRE_LINE_RE.match(line)
        if not m:
            continue
        module_path, version = m.group(1), m.group(2)
        deps.append(_WebDep(module_path, version, "Go", "go.mod"))
    return deps


# Gemfile.lock spec lines are 4-space-indented; 6-space are transitive ranges.
_GEMFILE_LOCK_SPEC_RE = re.compile(r'^ {4}([A-Za-z0-9][\w.-]*) \((\d[^)]*)\)\s*$')

# Strip Bundler's platform suffix ("1.16.0-x86_64-linux"); anchored on the CPU/OS
# token so a prerelease hyphen ("1.0.0-beta1") survives.
_GEM_PLATFORM_SUFFIX_RE = re.compile(
    r'-(?:x86_64|x86|x64|arm64|aarch64|arm|universal|riscv64|ppc64le|ppc64|s390x'
    r'|java|dalvik|mswin\d*|mingw\d*)'
    r'(?:[-_][\w.]+)*$'
)


# Exact Gemfile pins only (`gem 'rails', '8.1.3.1'`); ranges start with an
# operator and are skipped.
_GEMFILE_EXACT_RE = re.compile(
    r"""^\s*gem\s+['"]([A-Za-z0-9][\w.-]*)['"]\s*,\s*['"](\d[\w.]*)['"]"""
)


def _parse_gemfile(path: str) -> List[_WebDep]:
    """Best-effort: exact-pinned gems from a Gemfile (fallback when no Gemfile.lock)."""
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


def _collect_rubygems_deps(root_path: str) -> List[_WebDep]:
    """Gemfile.lock's `GEM ... specs:` section; fall back to exact-pinned Gemfile gems."""
    path = os.path.join(root_path, "Gemfile.lock")
    if not os.path.isfile(path):
        # No lockfile: resolve the exactly-pinned gems from the Gemfile instead.
        gemfile = os.path.join(root_path, "Gemfile")
        if os.path.isfile(gemfile):
            return _parse_gemfile(gemfile)
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []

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
        deps.append(_WebDep(name, version, "RubyGems", "Gemfile.lock"))
    return deps


# Cargo.lock is TOML but parsed line-wise (tomllib is 3.11+; this CLI supports 3.10+).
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
    """(version, version_source) for a Cargo.toml requirement.

    A bare Cargo version ("1.2.3") is a caret requirement (^1.2.3), so it is a
    range; only "=1.2.3" pins one version."""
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


# pubspec.lock (Dart / Flutter): YAML written by `dart pub get`, read line by
# line so a file PyYAML rejects still gives its packages. Only packages from
# the public registry are kept (source: hosted on pub.dev / pub.dartlang.org):
# an sdk (flutter), path or git package, or one from a private pub server,
# has no entry in the public advisory database under that name.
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
            # description: {name, sha256, url}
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
# `packages/` is walked: it holds the members of JS workspaces (npm, yarn,
# pnpm, Lerna, Nx, Turborepo), Python and Go monorepos. Only the classic NuGet
# restore folder of that name (one <Id>.<Version>/ folder per .nupkg) is pruned.


def _is_nuget_restore_dir(path: str) -> bool:
    """A NuGet packages.config restore folder: repositories.config, or
    sub-folders that hold a .nupkg (checks the first few only)."""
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


def _walk_manifests(root_path: str, matcher) -> List[str]:
    """Bounded, vendor-pruned walk for matching paths, sorted for a deterministic cap."""
    found: List[str] = []
    base_depth = root_path.rstrip(os.sep).count(os.sep)
    for cur_root, dirs, files in os.walk(root_path):
        depth = cur_root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _MANIFEST_WALK_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = _prune_dirs(cur_root, dirs)
        for f in files:
            if matcher(f):
                found.append(os.path.join(cur_root, f))
        if len(found) >= _MAX_MANIFEST_FILES:
            break
    return sorted(found)[:_MAX_MANIFEST_FILES]


# ElementTree has no namespace-agnostic search, so lookups go through _xml_local_name.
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
    """(properties, managed_versions, declared_dependencies) for one pom, versions raw."""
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
                # A `<scope>import</scope>` entry is a BOM, not a shipped dependency.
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
    """Concrete version for a raw `<version>`; ranges/SNAPSHOTs/unresolved `${...}` return None."""
    if not raw or depth > 5:
        return None
    raw = raw.strip()
    if not raw:
        return None
    if _MAVEN_PROPERTY_RE.search(raw):
        # `${project.*}` / `${pom.*}` refer to the module being built, not an artifact.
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


# Only the literal `group:artifact:version` form; catalogs/interpolation/BOMs are missed.
_GRADLE_DEP_RE = re.compile(
    r'''(?:^|\s)(?:api|implementation|compile|compileOnly|runtimeOnly|annotationProcessor'''
    r'''|kapt|ksp|testImplementation|testCompile|androidTestImplementation|classpath)'''
    r'''\s*[(\s]\s*["']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^"'$]+)["']'''
)


def _parse_gradle(path: str) -> List[Tuple[str, str, str]]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except OSError:
        return []
    out: List[Tuple[str, str, str]] = []
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        m = _GRADLE_DEP_RE.search(line)
        if m:
            out.append((m.group(1), m.group(2), m.group(3).strip()))
    return out


# Gradle version catalog (gradle/libs.versions.toml): parsed line-wise so no
# tomllib dependency is needed (this CLI supports Python 3.10+).
_TOML_SECTION_RE = re.compile(r'^\s*\[([A-Za-z0-9_.\-]+)\]')
_TOML_VERSION_RE = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*"([^"]+)"\s*$')
_CATALOG_STRING_DEP_RE = re.compile(
    r'^\s*[A-Za-z0-9_.\-]+\s*=\s*"([^:"]+):([^:"]+):([^"]+)"\s*$'
)
_CATALOG_GROUP_RE = re.compile(r'\bgroup\s*=\s*"([^"]+)"')
_CATALOG_NAME_RE = re.compile(r'\bname\s*=\s*"([^"]+)"')
_CATALOG_MODULE_RE = re.compile(r'\bmodule\s*=\s*"([^"]+)"')
_CATALOG_VERSION_REF_RE = re.compile(r'\bversion\.ref\s*=\s*"([^"]+)"')
_CATALOG_VERSION_LIT_RE = re.compile(r'\bversion\s*=\s*"([^"]+)"')


def _parse_gradle_version_catalog(path: str) -> List[Tuple[str, str, str]]:
    """Resolve [libraries] entries to (group, artifact, version); [plugins]/[bundles] are not runtime deps."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return []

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

    out: List[Tuple[str, str, str]] = []
    section = ""
    for line in lines:
        sec = _TOML_SECTION_RE.match(line)
        if sec:
            section = sec.group(1).lower()
            continue
        if section != "libraries" or line.lstrip().startswith("#"):
            continue

        sm = _CATALOG_STRING_DEP_RE.match(line)
        if sm:
            out.append((sm.group(1), sm.group(2), sm.group(3).strip()))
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
        if version:
            out.append((group.strip(), artifact.strip(), version.strip()))
    return out


def _collect_maven_deps(root_path: str) -> List[_WebDep]:
    """Collect Maven/Gradle deps: merge poms' properties repo-wide, then resolve each."""
    pom_paths = _walk_manifests(root_path, lambda f: f == "pom.xml")
    gradle_paths = _walk_manifests(
        root_path, lambda f: f in ("build.gradle", "build.gradle.kts")
    )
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
            continue
        deps.append(_WebDep(f"{group}:{artifact}", version, "Maven", source))

    for gradle_path in gradle_paths:
        source = os.path.relpath(gradle_path, root_path)
        for group, artifact, version in _parse_gradle(gradle_path):
            if _MAVEN_CONCRETE_VERSION_RE.match(version) and not version.upper().endswith("-SNAPSHOT"):
                deps.append(_WebDep(f"{group}:{artifact}", version, "Maven", source))

    for catalog_path in catalog_paths:
        source = os.path.relpath(catalog_path, root_path)
        for group, artifact, version in _parse_gradle_version_catalog(catalog_path):
            if _MAVEN_CONCRETE_VERSION_RE.match(version) and not version.upper().endswith("-SNAPSHOT"):
                deps.append(_WebDep(f"{group}:{artifact}", version, "Maven", source))

    return deps


_NUGET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".props", ".targets")
_MSBUILD_PROPERTY_RE = re.compile(r'\$\(([^)]+)\)')
# `[8.0.2]` pins one version; other bracket forms are intervals resolved at restore.
_NUGET_EXACT_PIN_RE = re.compile(r'^\[\s*([^,\[\]()]+?)\s*\]$')
_NUGET_CONCRETE_VERSION_RE = re.compile(r'^\d[\w.\-+]*$')


def _normalize_nuget_version(raw: Optional[str], properties: Dict[str, str],
                             depth: int = 0) -> Optional[str]:
    """Concrete version for a NuGet version string, or None for a range."""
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
    """(msbuild_properties, [(package_id, raw_version), ...]) for one project file."""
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
    """`packages.lock.json` entries, keyed {"dependencies": {tfm: {pkg: {resolved}}}}."""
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
    """Collect NuGet deps: lockfile-first per project, MSBuild properties merged first."""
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


# Sources that record the version actually installed. A manifest (package.json,
# composer.json, Cargo.toml...) only gives the floor of a range.
_RESOLVED_SOURCES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "composer.lock", "Gemfile.lock", "Cargo.lock", "go.mod", "go.sum", "packages.lock.json",
    "pubspec.lock",
})


def _is_resolved(dep: _WebDep) -> bool:
    return os.path.basename(dep.source.replace("\\", "/")) in _RESOLVED_SOURCES


def _source_dir(dep: _WebDep) -> str:
    """The manifest's directory, relative to the scan root ('' = the root)."""
    return os.path.dirname(dep.source.replace("\\", "/"))


def _rel_ancestors(rel_dir: str) -> List[str]:
    """'a/b' -> ['a/b', 'a', '']."""
    out = [rel_dir]
    while rel_dir:
        rel_dir = os.path.dirname(rel_dir)
        out.append(rel_dir)
    return out


# lockfile_parser._LOCKFILES_BY_ECO / _MANIFESTS on the platform: a declared
# range in one of these manifests, at or under a lockfile of its ecosystem,
# is never the installed version.
_RANGE_DROP_LOCKFILES = {
    "npm": frozenset({"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}),
    "Packagist": frozenset({"composer.lock"}),
    "RubyGems": frozenset({"Gemfile.lock"}),
}
_RANGE_DROP_MANIFESTS = frozenset({"package.json", "composer.json", "Gemfile"})


def _walk_order(dep: _WebDep) -> Tuple[str, ...]:
    """Top-down walk position of the manifest's directory: the root first,
    then each folder before its subfolders (os.walk order, siblings sorted)."""
    d = _source_dir(dep)
    return tuple(d.split("/")) if d else ()


def _dedupe(deps: List[_WebDep]) -> List[_WebDep]:
    """One entry per (ecosystem, name, version), the same choice as the
    hosted Narvy service's lockfile parser:

    * a manifest-only version is dropped when a lockfile in its directory or
      a parent one (a workspace root) resolves that package, or when it is a
      declared range under such a lockfile: the range floor is not what is
      installed;
    * then one package@version across all manifests: the first one met in a
      top-down walk (the root before its subfolders) is the primary, unless a
      later one carries a stronger version proof (lockfile > exact pin >
      range floor). Its path is the one reported.

    A lockfile often holds several versions of one package (lodash 4.17.21 at
    the top, 4.17.4 nested under an old dependency); every one is checked.
    """
    resolved = {(d.ecosystem, _source_dir(d), d.name) for d in deps if _is_resolved(d)}
    lock_dirs = {(d.ecosystem, _source_dir(d)) for d in deps
                 if os.path.basename(d.source) in _RANGE_DROP_LOCKFILES.get(d.ecosystem, ())}
    best: Dict[Tuple[str, str, str], _WebDep] = {}
    for dep in sorted(deps, key=_walk_order):
        if not _is_resolved(dep):
            above = _rel_ancestors(_source_dir(dep))
            if any((dep.ecosystem, a, dep.name) in resolved for a in above):
                continue
            if (os.path.basename(dep.source) in _RANGE_DROP_MANIFESTS
                    and version_source_for(dep.source, dep.version_source) == VERSION_SOURCE_DECLARED_RANGE
                    and any((dep.ecosystem, a) in lock_dirs for a in above)):
                continue
        key = (dep.ecosystem, dep.name, dep.version)
        # Same package@version from two manifests: the stronger version proof
        # is kept (an exact pin over a range floor); on a tie, the first one.
        # The broadest scope seen wins (a runtime copy is never dev-only).
        # Every manifest that carried it is listed (also_in), never counted twice.
        prev = best.get(key)
        if prev is None or (_VERSION_SOURCE_RANK.get(version_source_for(dep.source, dep.version_source), 0)
                            > _VERSION_SOURCE_RANK.get(version_source_for(prev.source, prev.version_source), 0)):
            best[key] = dep
        if prev is not None:
            scope = max((prev.scope, dep.scope), key=lambda sc: _SCOPE_RANK.get(sc, 2))
            sources = [s for s in (prev.source, *prev.also_in, dep.source, *dep.also_in)
                       if s != best[key].source]
            also_in = tuple(dict.fromkeys(sources))
            best[key] = replace(best[key], scope=scope, also_in=also_in)
    return list(best.values())


# lockfile_parser._SCOPE_RANK on the platform.
_SCOPE_RANK = {"dev": 0, "build": 1, "unknown": 2, "runtime": 3}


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
    recommendation = (
        f"Update {dep.name} to version {fixed_version} or later."
        if fixed_version
        else f"No fixed version is listed by the vulnerability database yet for {dep.name}. "
             f"Check its release notes / consider an alternative package."
    )

    rule_id = f"SCA-{cve_id}"
    version_source = version_source_for(dep.source, dep.version_source)
    if version_source == VERSION_SOURCE_DECLARED_RANGE:
        # Database summaries usually carry no final period ("Prototype Pollution in minimist").
        description = description.rstrip()
        if not description.endswith((".", "!", "?")):
            description += "."
        description += (f" {dep.version} is the lower bound of the range declared in {dep.source}; "
                        f"the installed version may be newer.")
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
        # Top level too: the platform keeps the short scalar fields of a large
        # finding, never its nested dicts.
        finding["version_source"] = version_source
        finding["sca"]["version_source"] = version_source
    return finding


def _calibrate(dep: _WebDep, vulndb_findings: List[Dict[str, Any]],
               go_imports: Optional[Set[str]]) -> Dict[str, Any]:
    """The hosted service's severity for this package@version (steps 1-5
    of severity_calibration): {"shown", "advisory": {id: sev}, "reasons",
    "advisory_worst"}. Advisory preconditions (npm proxy-addr / ws / nanoid)
    and the build-only scope are not ported (see CHANGELOG)."""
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
    """Severity of one advisory finding so that the worst one of the package
    equals the platform's single dependency finding (the ingest rolls them up
    on the worst): min(this advisory's own calibrated rating, the package's).
    The advisory's rating stays in severity_advisory, with the reasons."""
    if not calibrated:
        return
    own = calibrated["per"].get(id(vulndb_finding)) or calibrated["shown"]
    sev = own if _cal.rank(own) <= _cal.rank(calibrated["shown"]) else calibrated["shown"]
    sev = sev.upper()
    if sev != finding["severity"]:
        finding["severity_advisory"] = finding["severity"]
        finding["severity"] = sev
        if calibrated["reasons"]:
            finding["severity_calibration"] = list(calibrated["reasons"])
            notes = [_cal.REASON_NOTES_EN[r] for r in calibrated["reasons"] if r in _cal.REASON_NOTES_EN]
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


# Run a collector once per manifest-bearing directory, so monorepos and subdir
# backends are covered (scan()'s _dedupe collapses overlap).
def _collect_recursive(root_path: str, filenames, collector, members=None) -> List[_WebDep]:
    dirs = set()
    for fn in filenames:
        for p in _walk_manifests(root_path, lambda f, _fn=fn: f == _fn):
            dirs.add(os.path.dirname(p))
    # Workspace members the root declares are read even where the walk does
    # not go (a skipped folder name, deeper than the walk).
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
    """The manifest path as sent: relative to the scan root, '/' separators,
    never absolute and never outside the root (else the bare file name)."""
    p = str(source or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    parts = p.split("/")
    if (p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in parts or "" in parts):
        return parts[-1] if parts and parts[-1] not in ("", "..") else p.rsplit("/", 1)[-1]
    return p


# Manifest filenames per ecosystem, to tell "no manifest" ('none') from
# "manifest present but unresolved" ('partial').
_ECOSYSTEM_MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "npm": ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "package.json"),
    "PyPI": ("poetry.lock", "requirements.txt", "Pipfile", "Pipfile.lock", "setup.py", "pyproject.toml"),
    "Packagist": ("composer.lock", "composer.json"),
    "Go": ("go.mod",),
    "RubyGems": ("Gemfile.lock", "Gemfile"),
    "crates.io": ("Cargo.lock", "Cargo.toml"),
    "Pub": ("pubspec.lock", "pubspec.yaml"),
}
# Suffix-matched manifests (Maven/Gradle/NuGet project files).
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
    """Manifests that yielded no resolvable deps, plus a note for a Gemfile without a lock."""
    present = _present_manifest_ecosystems(source_dir)
    with_deps = {d.ecosystem for d in deps}
    gaps = sorted(present - with_deps)
    if _walk_manifests(source_dir, lambda f: f == "Gemfile") and \
       not _walk_manifests(source_dir, lambda f: f == "Gemfile.lock"):
        gaps.append("RubyGems:Gemfile-without-lock")
    return gaps


def _expand_member_globs(root_path: str, patterns) -> List[str]:
    """Directories under root_path matched by workspace globs ('packages/*',
    'apps/**', '!packages/legacy'); never outside the root, never node_modules."""
    import glob as _glob
    root = os.path.realpath(root_path)
    include: Set[str] = set()
    exclude: Set[str] = set()
    for pat in patterns or ():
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
    except Exception:  # noqa: BLE001 - no PyYAML, or a file it rejects: line read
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
    """Member dirs declared by package.json `workspaces` (npm, yarn, Nx,
    Turborepo), pnpm-workspace.yaml `packages` and lerna.json `packages`."""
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
    """Cargo.toml `[workspace] members = [...]` dirs."""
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
    """go.work `use` dirs (single line or block)."""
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


def collect_dependencies(source_dir: str) -> List[_WebDep]:
    deps: List[_WebDep] = []
    deps.extend(_collect_recursive(source_dir, ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "package.json"), _collect_npm_deps,
                                   members=_npm_workspace_members))
    deps.extend(_collect_recursive(source_dir, ("poetry.lock", "requirements.txt"), _collect_pypi_deps))
    deps.extend(_collect_recursive(source_dir, ("composer.lock", "composer.json"), _collect_packagist_deps))
    deps.extend(_collect_recursive(source_dir, ("go.mod",), _collect_go_deps, members=_go_work_members))
    deps.extend(_collect_recursive(source_dir, ("Gemfile.lock", "Gemfile"), _collect_rubygems_deps))
    deps.extend(_collect_recursive(source_dir, ("Cargo.lock", "Cargo.toml"), _collect_crates_deps,
                                   members=_cargo_workspace_members))
    deps.extend(_collect_recursive(source_dir, ("pubspec.lock",), _collect_pub_deps))
    deps.extend(_collect_maven_deps(source_dir))
    deps.extend(_collect_nuget_deps(source_dir))
    return [replace(d, source=_safe_rel_source(d.source)) for d in deps]


def scan(source_dir: str, vulndb_client: VulnDBClient = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Scan a source checkout's manifests: (findings, rule_defs, stats)."""
    client = vulndb_client or get_default_client()

    all_deps = collect_dependencies(source_dir)
    deduped = _dedupe(all_deps)

    # Manifests present but not (fully) resolved: reported so coverage never says
    # 'complete' over a Gemfile/lockfile whose deps never reached the vulnerability database.
    coverage_gaps = _coverage_gaps(source_dir, deduped)

    # "_detected" is the pre-cap count; "_checked" is what was actually queried.
    stats: Dict[str, Any] = {
        "total_dependencies_detected": len(all_deps),
        "unique_dependencies_detected": len(deduped),
        "unique_dependencies_checked": len(deduped),
        "dependencies_capped": False,
        "cves_found": 0,
        "vulnerable_dependencies": 0,
        "unparsed_manifests": coverage_gaps,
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
        stats["unique_dependencies_checked"] = len(deduped)

    # has_any_vuln_batch takes one ecosystem per call, so group first.
    by_ecosystem: Dict[str, List[_WebDep]] = {}
    for dep in deduped:
        by_ecosystem.setdefault(dep.ecosystem, []).append(dep)

    findings: List[Dict[str, Any]] = []
    rule_defs: List[Dict[str, Any]] = []
    vulnerable_coords: Set[str] = set()

    cov_before = coverage_before(client)
    _go_cache: Dict[str, Any] = {}

    def go_imports(dep: _WebDep):
        """First-party Go imports, read once and only for a Go dependency."""
        if dep.ecosystem != "Go":
            return None
        if "v" not in _go_cache:
            try:
                _go_cache["v"] = _cal.go_first_party_imports(source_dir)
            except Exception:  # noqa: BLE001 - reachability is best effort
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
            except TypeError:  # a duck-typed client without the platform grouping
                vulndb_findings = client.query_dict(dep.name, dep.version, ecosystem=ecosystem)
            calibrated = _calibrate(dep, vulndb_findings, go_imports(dep))
            for vulndb_finding in vulndb_findings:
                finding = _finding_from_vulndb(dep, vulndb_finding)
                _apply_calibration(finding, vulndb_finding, calibrated)
                findings.append(finding)
                rule_defs.append(_rule_def_from_finding(finding))
                stats["cves_found"] += 1
                vulnerable_coords.add(f"{dep.ecosystem}:{dep.name}")

    stats["vulnerable_dependencies"] = len(vulnerable_coords)
    # Distinct advisories (one CVE / GHSA id counted once however many
    # package versions it hits): the number the scan summary reports too.
    stats["advisories_found"] = len({f["rule_id"] for f in findings})
    stats.update(coverage_after(client, cov_before))
    return findings, rule_defs, stats
