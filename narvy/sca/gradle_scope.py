"""What each Gradle library is used for, and which ones have no version to check."""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

# Strings first: the // of a URL is not a comment.
_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', re.DOTALL)
_COORD_RE = re.compile(r'["\']([\w.\-]+):([\w.\-]+)(?::([^"\']*))?["\']')
_MAP_RE = re.compile(r'\bgroup\s*[:=]\s*["\']([\w.\-]+)["\']\s*,\s*name\s*[:=]\s*["\']([\w.\-]+)["\']'
                     r'(?:\s*,\s*version\s*[:=]\s*(?:["\']([^"\']*)["\']|[\w.]+))?')
_PATH_RE = re.compile(r'(?<![\w.$"\'/:\-])([A-Za-z_]\w*)\.((?:\w+\.)*\w+)')
_EACH_RE = re.compile(r'\blistOf\(([^()]*)\)\s*\.forEach\s*\{[^{}]*\bfind(Library|Bundle)\(\s*it\s*\)')
_FIND_RE = re.compile(r'\bfind(Library|Bundle)\(\s*["\']([\w.\-]+)["\']')
# The configuration just before a library.
_BEFORE_RE = re.compile(r'(?:^|[\s;{(])(?:add\s*\(\s*)?["\']?([A-Za-z]\w*)["\']?\s*[(,]?\s*'
                        r'(?P<bom>(?:platform|enforcedPlatform)\s*\(\s*)?$')

_CONFIGURATION_RE = re.compile(
    r'(?:\w+(?:Implementation|Api|CompileOnly|RuntimeOnly|Compile|AnnotationProcessor)'
    r'|implementation|api|compile|compileOnly|compileOnlyApi|runtimeOnly|provided|developmentOnly|classpath'
    r'|annotationProcessor|(?:kapt|ksp)(?:[A-Z]\w*)?|coreLibraryDesugaring|androidTestUtil'
    r'|lintChecks|lintPublish|detektPlugins|detekt|ktlint)')
# testFixtures* is left out: another module can ship it.
_NOT_SHIPPED_RE = re.compile(
    r'(?:(?:test(?!Fixtures)|androidTest)(?:[A-Z]\w*)?'
    r'(?:Implementation|Api|CompileOnly|RuntimeOnly|Compile|AnnotationProcessor)'
    r'|androidTestUtil|(?:kapt|ksp)(?:[A-Z]\w*)?|annotationProcessor|\w+AnnotationProcessor'
    r'|lintChecks|detektPlugins|detekt|ktlint|classpath)')
_EXTENDS_RE = re.compile(r'(\w+)["\']?\s*(?:\)|\]|\.get\(\))*\s*\.?\s*(?:\{\s*)?extendsFrom\b([^\n;]*)')
_LOCKED_RE = re.compile(r'^([\w.\-]+):([\w.\-]+):[^=\s]+=(.*)$')
_LOCKED_NOT_SHIPPED_RE = re.compile(
    r'^test(?!Fixtures)|UnitTest|AndroidTest|^kapt|^ksp|^detekt|^ktlint|^lint|[aA]nnotationProcessor')
_VERSION_RE = re.compile(r'^\d[\w.\-+]*$')
_NOT_A_LIBRARY = frozenset({"project", "projects", "rootProject", "sourceSets", "gradle", "this", "it"})


class CatalogLibrary(NamedTuple):
    alias: str
    group: str
    artifact: str
    version: Optional[str]


def strip_comments(text: str) -> str:
    return _COMMENT_RE.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else " ", text)


def exact_version(raw: Optional[str]) -> Optional[str]:
    """None when it does not name a single release."""
    version = (raw or "").split("@")[0].split(":")[0].split("!!")[0].strip()
    if not _VERSION_RE.match(version) or version.endswith("+") or version.upper().endswith("-SNAPSHOT"):
        return None
    return version


def not_shipped(configuration: str) -> bool:
    """Debug builds are installed: they count as shipped."""
    return bool(_NOT_SHIPPED_RE.fullmatch(configuration))


def _accessor(alias: str) -> str:
    return re.sub(r"[-_.]", ".", alias)


class GradleUses:
    """Every place that names a library, over all the build files of a project."""

    def __init__(self, catalog: Iterable[CatalogLibrary] = (), bundles: Optional[Dict[str, List[str]]] = None):
        self.uses: Dict[Tuple[str, str], Set[str]] = {}
        self.no_version: Dict[str, Tuple[str, str]] = {}
        self.unnamed: Set[str] = set()
        # A platform only lists versions.
        self.platforms: Set[str] = set()
        self.doubt = False
        self.libraries: Dict[str, List[CatalogLibrary]] = {}
        for lib in catalog:
            self.libraries.setdefault(_accessor(lib.alias), []).append(lib)
        for name, members in (bundles or {}).items():
            self.libraries["bundles." + _accessor(name)] = [
                lib for m in members for lib in self.libraries.get(_accessor(m), [])]

    def _use(self, group: str, artifact: str, configuration: str) -> None:
        self.uses.setdefault((group, artifact), set()).add(configuration)

    def _use_catalog(self, libraries: Iterable[CatalogLibrary], configuration: str) -> None:
        for lib in libraries:
            self._use(lib.group, lib.artifact, configuration)
            if exact_version(lib.version) is None:
                self.no_version[f"{lib.group}:{lib.artifact}"] = (lib.group, lib.artifact)

    def read(self, text: str, script: bool = True) -> List[Tuple[str, str, str]]:
        """With script=False (code of a build plugin), libraries are only noted as used."""
        text = strip_comments(text)
        out: List[Tuple[str, str, str]] = []

        def before(start: int) -> Tuple[str, bool]:
            m = _BEFORE_RE.search(text[max(0, start - 200):start])
            if script and m and _CONFIGURATION_RE.fullmatch(m.group(1)):
                return m.group(1), bool(m.group("bom"))
            return "", False

        for pattern in (_COORD_RE, _MAP_RE):
            for m in pattern.finditer(text):
                group, artifact, raw = m.groups()
                configuration, bom = before(m.start())
                self._use(group, artifact, configuration)
                if not configuration:
                    continue
                version = exact_version(raw)
                if bom:
                    self.platforms.add(f"{group}:{artifact}")
                elif version:
                    out.append((group, artifact, version))
                else:
                    self.no_version[f"{group}:{artifact}"] = (group, artifact)
        named = [(m.group(1), m.group(2)) for m in _FIND_RE.finditer(text)]
        named += [(m.group(2), n) for m in _EACH_RE.finditer(text) for n in re.findall(r'["\']([\w.\-]+)["\']', m.group(1))]
        for kind, alias in named:
            name = _accessor(alias)
            self._use_catalog(self.libraries.get(name if kind == "Library" else "bundles." + name, ()), "")
        for m in _PATH_RE.finditer(text):
            configuration, bom = before(m.start())
            parts = re.sub(r"\.(?:get|asProvider)$", "", m.group(2)).split(".")
            for end in range(len(parts), 0, -1):
                found = self.libraries.get(".".join(parts[:end]))
                if found:
                    self._use_catalog(found, configuration)
                    if bom:
                        self.platforms.update(f"{lib.group}:{lib.artifact}" for lib in found)
                    break
            else:
                called = text[m.end():m.end() + 1] == "("
                if configuration and not called and m.group(1) not in _NOT_A_LIBRARY:
                    self.unnamed.add(m.group(0))
        for m in _EXTENDS_RE.finditer(text):
            if not not_shipped(m.group(1)) and any(not_shipped(w) for w in re.findall(r"\w+", m.group(2))):
                self.doubt = True
        return out

    def read_lock(self, text: str) -> None:
        """gradle.lockfile names every classpath a library is on, also through another one."""
        for line in text.splitlines():
            m = _LOCKED_RE.match(line.strip())
            for classpath in m.group(3).split(",") if m else ():
                if not _LOCKED_NOT_SHIPPED_RE.search(classpath):
                    self._use(m.group(1), m.group(2), "")

    def only_for(self, group: str, artifact: str) -> str:
        """The configurations that take the library when none of them ships it, else ''."""
        used = self.uses.get((group, artifact)) or {""}
        if self.doubt or not all(c and not_shipped(c) for c in used):
            return ""
        return ", ".join(sorted(used))
