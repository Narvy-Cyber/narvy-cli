"""The version to advise for a dependency: one that closes all its known advisories."""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

from . import version_semantic as sem
from .vulndb_local import _matcher, compute_entities, normalize_name

_PRERELEASE_RE = re.compile(r"(?i)-|(?<![a-z])(?:a|b|rc|alpha|beta|dev|pre|preview|snapshot|m)(?=\d|[.\-_]|$)")


def other_go_module(name: str, installed: str, version: str) -> Optional[str]:
    """In Go a new major version is another module: its path, None when `name` holds `version`."""
    major = re.match(r"v?(\d+)\.", version)
    if not major:
        return None
    dotted = name.startswith("gopkg.in/")
    suffix = re.search(r"\.v(\d+)$" if dotted else r"/v(\d+)$", name)
    base = name[:suffix.start()] if suffix else name
    if suffix:
        same = major.group(1) == suffix.group(1)
    else:
        # Without a suffix, the path holds v0, v1 and the old "+incompatible" versions.
        same = int(major.group(1)) < 2 or "+incompatible" in version or not re.match(r"v?[01]\.", installed)
    return None if same else f"{base}{'.' if dotted else '/'}v{major.group(1)}"


def _stated_fixes(records: Iterable[Dict[str, Any]], ecosystem: str, name: str) -> List[str]:
    out = set()
    for record in records:
        for affected in record.get("affected") or []:
            pkg = affected.get("package") or {}
            if (sem.base_ecosystem(str(pkg.get("ecosystem") or "")) != sem.base_ecosystem(ecosystem)
                    or normalize_name(ecosystem, str(pkg.get("name") or "")) != name):
                continue
            for r in affected.get("ranges") or []:
                if str(r.get("type") or "").upper() in ("ECOSYSTEM", "SEMVER"):
                    out.update(str(e["fixed"]) for e in r.get("events") or [] if e.get("fixed"))
    return list(out)


def closes_all(ecosystem: str, name: str, installed: str, records: List[Dict[str, Any]]) -> Optional[str]:
    """Lowest fixed version that none of ``records`` affects, a pre-release only when no release does."""
    if not records or not sem.supports(ecosystem):
        return None
    name = normalize_name(ecosystem, name)
    rows = [row for record in records for row in compute_entities(record)
            if row[0] == ecosystem and row[1] == name]

    def above(version: str) -> bool:
        if ecosystem == "Go" and other_go_module(name, installed, version):
            return False
        try:
            return sem.compare_str(ecosystem, version, installed) > 0
        except ValueError:
            return False

    def closed(version: str) -> bool:
        affects: Callable[[int, str, str, str], bool] = _matcher(ecosystem, version, True)
        return not any(affects(*row[3:]) for row in rows)

    try:
        versions = sorted(filter(above, _stated_fixes(records, ecosystem, name)), key=sem.sort_key(ecosystem))
    except ValueError:
        return None
    if not _PRERELEASE_RE.search(installed):
        versions.sort(key=lambda v: bool(_PRERELEASE_RE.search(v)))
    return next((v for v in versions if closed(v)), None)


def advice(name: str, installed: str, advisory: Dict[str, Any], ecosystem: str = "") -> Optional[str]:
    """The sentence of one advisory, None when no fixed version is known."""
    own, best, count = (advisory.get(k) for k in ("fixed_version", "fix_all_version", "advisory_count"))
    if best and (count or 1) > 1:
        return f"Update {name} to version {best} or later: it closes the {count} known advisories of {name} {installed}."
    other = other_go_module(name, installed, own) if ecosystem == "Go" and own and not best else None
    if other:
        return (f"No fixed version of {name} is known. The fix is in {own}, which in Go is another module, "
                f"{other}: moving to it means changing the import paths.")
    if best or own:
        more = (f" Other known advisories of {name} {installed} stay open with it: no version that closes them all is known."
                if not best and (count or 1) > 1 else "")
        return f"Update {name} to version {best or own} or later.{more}"
    return None
