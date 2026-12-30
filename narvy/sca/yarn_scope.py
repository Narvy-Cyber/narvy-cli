"""Which packages of a yarn.lock are needed outside development."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

_FIELD_RE = re.compile(r"^  ([A-Za-z]+):?(?:\s+(.*))?$")
_ITEM_RE = re.compile(r'^    ("[^"]+"|[^\s":][^\s:]*):?\s+(.+)$')
# "a/**/@b/c" forces @b/c
_FORCED_RE = re.compile(r"(?:@[^/]+/)?[^/]+$")
_RUNTIME = ("dependencies", "optionalDependencies", "peerDependencies")


class _Entry(NamedTuple):
    patterns: List[Tuple[str, str]]
    fields: Dict[str, str]
    needs: Dict[str, Dict[str, str]]


def _unquote(text: str) -> str:
    return text.strip().strip('"').strip("'")


def _split(pattern: str) -> Tuple[str, str]:
    """'@a/b@npm:^1' -> ('@a/b', 'npm:^1')."""
    at = pattern.find("@", 1)
    return (pattern, "") if at < 0 else (pattern[:at], pattern[at + 1:])


def _entries(lines: Iterable[str]) -> List[_Entry]:
    out: List[_Entry] = []
    section = ""
    for raw in lines:
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            header = [_unquote(p) for p in line.rstrip(":").replace('"', "").split(", ")]
            out.append(_Entry([_split(p) for p in header], {}, {}))
            section = ""
            continue
        if not out:
            continue
        field, item = _FIELD_RE.match(line), _ITEM_RE.match(line)
        if field:
            section = field.group(1)
            if field.group(2):
                out[-1].fields[section] = _unquote(field.group(2))
        elif item and section in _RUNTIME:
            out[-1].needs.setdefault(section, {})[_unquote(item.group(1))] = _unquote(item.group(2))
    return [e for e in out if e.patterns[0][0] != "__metadata"]


def _package_json(folder: str) -> Optional[Dict[str, Any]]:
    try:
        with open(os.path.join(folder, "package.json"), encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _projects(root: str, members: Iterable[str], entries: List[_Entry]) -> Optional[List[Dict[str, Any]]]:
    """The package.json of every project the lock file serves, None when one cannot be read."""
    # A folder matched by "packages/*" without a package.json is not a project.
    folders = {os.path.realpath(root), *(os.path.realpath(m) for m in members
                                         if os.path.isfile(os.path.join(m, "package.json")))}
    for entry in entries:
        _name, where = _split(entry.fields.get("resolution", ""))
        if where.startswith("workspace:"):
            folders.add(os.path.realpath(os.path.join(root, where[len("workspace:"):])))
    found = [_package_json(f) for f in sorted(folders)]
    return None if any(p is None for p in found) else [p for p in found if p is not None]


class _Graph:
    def __init__(self, entries: List[_Entry], own: Set[str]):
        self.entries = entries
        self.own = own
        self.by_pattern: Dict[Tuple[str, str], int] = {}
        self.by_name: Dict[str, List[int]] = {}
        for i, entry in enumerate(entries):
            for name, spec in entry.patterns:
                self.by_pattern[(name, spec)] = i
                if i not in self.by_name.setdefault(name, []):
                    self.by_name[name].append(i)
        self.asked: Set[Tuple[str, str]] = set()

    def _is_project(self, i: int) -> bool:
        return "@workspace:" in self.entries[i].fields.get("resolution", "")

    def find(self, name: str, spec: str, peer: bool) -> Optional[List[int]]:
        """Every version of the name when the exact one is not there. None when the name is lost."""
        every = self.by_name.get(name, [])
        for wanted in ((name, spec), (name, "npm:" + spec)):
            if not peer and wanted in self.by_pattern:
                self.asked.add(wanted)
                patched = [i for i in every
                           if any(s.startswith("patch:") for _n, s in self.entries[i].patterns)]
                return [self.by_pattern[wanted], *patched]
        if every or peer or name in self.own:
            self.asked.update(p for i in every for p in self.entries[i].patterns if p[0] == name)
            return every
        return None

    def walk(self, projects: List[Dict[str, Any]], sections: Tuple[str, ...]) -> Optional[Set[int]]:
        """None when a path is lost."""
        seen: Set[int] = set()
        todo: List[Dict[str, Any]] = [{s: p.get(s) or {} for s in sections} for p in projects]
        while todo:
            for section, needs in todo.pop().items():
                if not isinstance(needs, dict):
                    return None
                for name, spec in needs.items():
                    hits = self.find(str(name), str(spec), section == "peerDependencies")
                    if hits is None:
                        return None
                    for i in hits:
                        if i not in seen and not self._is_project(i):
                            seen.add(i)
                            todo.append(dict(self.entries[i].needs))
        return seen


def first_pattern(header: str) -> str:
    """'"a@^1, a@^2"' -> 'a@^1'."""
    return header.replace('"', "").split(", ")[0].strip()


def shipped_entries(lines: Iterable[str], root: str, members: Iterable[str]) -> Optional[Set[str]]:
    """None when the files do not tell: nothing is then called development only."""
    entries = _entries(lines)
    projects = _projects(root, members, entries)
    if not entries or projects is None:
        return None
    graph = _Graph(entries, {str(p.get("name")) for p in projects if p.get("name")})
    shipped = graph.walk(projects, _RUNTIME)
    if shipped is None or graph.walk(projects, _RUNTIME + ("devDependencies",)) is None:
        return None
    forced = {_split(m.group(0))[0] for p in projects for k in (p.get("resolutions") or {})
              for m in [_FORCED_RE.search(str(k))] if m}
    unasked = [p for i, entry in enumerate(entries) if not graph._is_project(i) for p in entry.patterns
               if p not in graph.asked and p[0] not in forced and not p[1].startswith("patch:")]
    if unasked:
        # Yarn 1 does not list its projects: one is missing here.
        if not any("resolution" in e.fields for e in entries):
            return None
        more = graph.walk([{"dependencies": {name: spec}} for name, spec in unasked], _RUNTIME)
        if more is None:
            return None
        shipped |= more
    return {"@".join(entries[i].patterns[0]) for i in shipped}
