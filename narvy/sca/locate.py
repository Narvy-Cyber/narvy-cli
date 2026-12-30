"""Line of a dependency in its manifest or lock file."""
from __future__ import annotations

import os
from typing import Dict, List

_MAX_BYTES = 8_000_000
_NAME_CHARS = "-_."


def _is_token(text: str, idx: int, length: int) -> bool:
    before, after = text[idx - 1:idx], text[idx + length:idx + length + 1]
    return not ((after and (after.isalnum() or after in _NAME_CHARS))
                or (before and (before.isalnum() or before in _NAME_CHARS)))


def _has_name(text: str, name: str) -> bool:
    start = 0
    while True:
        idx = text.find(name, start)
        if idx < 0:
            return False
        if _is_token(text, idx, len(name)):
            return True
        start = idx + 1


def _has_version(text: str, version: str) -> bool:
    """``version`` as a whole token: 1.2.3 is not 1.2.30 nor 11.2.3."""
    start = 0
    while version:
        idx = text.find(version, start)
        if idx < 0:
            return False
        before, after = text[idx - 1:idx], text[idx + len(version):idx + len(version) + 1]
        if not (before and (before == "." or (before.isalnum() and before not in "vV"))) \
                and not (after and (after.isalnum() or after == ".")):
            return True
        start = idx + 1
    return False


def dependency_line(root: str, rel: str, name: str, version: str,
                    cache: Dict[str, List[str]]) -> int:
    """1-based line of ``name`` at ``version`` in ``rel``, 1 when not found."""
    if rel not in cache:
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="ignore") as fh:
                cache[rel] = fh.read(_MAX_BYTES).splitlines()
        except OSError:
            cache[rel] = []
    lines = cache[rel]
    if os.path.basename(rel) == "pubspec.lock":
        # The key ("  dio:"), not the "name: dio" of its description.
        key = f"{name}:"
        for i, ln in enumerate(lines):
            if ln.strip() == key and ln[:1].isspace():
                return i + 1
    if os.path.basename(rel) == "pom.xml" and ":" in name:
        name = name.split(":", 1)[1]
    hits = [i for i, ln in enumerate(lines) if _has_name(ln, name)]
    for i in hits:
        if _has_version(lines[i], version):
            return i + 1
    for n, i in enumerate(hits):
        end = min(i + 7, hits[n + 1] if n + 1 < len(hits) else len(lines))
        if any(_has_version(ln, version) for ln in lines[i:end]):
            return i + 1
    return hits[0] + 1 if hits else 1
