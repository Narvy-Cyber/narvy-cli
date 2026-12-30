"""Name the project files the scan has no rules for."""
from __future__ import annotations

import os
import re
from typing import Callable, Dict, List, Optional, Tuple

_KINDS = (
    ("Terraform", re.compile(r"\.(?:tf|tofu)(?:\.json)?$", re.I)),
    ("Bicep", re.compile(r"\.bicep$", re.I)),
    ("Dockerfile", re.compile(r"^(?:Dockerfile|Containerfile)(?:\..+)?$|\.dockerfile$", re.I)),
    ("shell script", re.compile(r"\.(?:sh|bash|zsh)$", re.I)),
    ("PowerShell", re.compile(r"\.psm?1$", re.I)),
    ("Scala", re.compile(r"\.scala$", re.I)),
    ("Groovy", re.compile(r"\.groovy$", re.I)),
    ("Elixir", re.compile(r"\.exs?$")),
    ("Erlang", re.compile(r"\.erl$", re.I)),
    ("Perl", re.compile(r"\.p[lm]$")),
    ("Lua", re.compile(r"\.lua$", re.I)),
    ("Solidity", re.compile(r"\.sol$", re.I)),
)
_OTHER_CODE = re.compile(
    r"\.(?:[cm]?[jt]s|[jt]sx|py|php|go|rb|rake|rs|java|kts?|cs|swift|mm?|dart|c|cc|cpp|cxx|vue|svelte)$", re.I)
_MAX_DIRS = 50000
_SHARE, _MIN_FILES, _MOST = 0.2, 3, 0.5


def _count(root: str, skip: Callable[[str], bool]) -> Tuple[Dict[str, int], int]:
    kinds: Dict[str, int] = {}
    total = 0
    for seen, (_dir, dirs, files) in enumerate(os.walk(root)):
        if seen >= _MAX_DIRS:
            break
        dirs[:] = [d for d in dirs if not skip(d)]
        for name in files:
            kind = next((label for label, pattern in _KINDS if pattern.search(name)), None)
            if kind:
                kinds[kind] = kinds.get(kind, 0) + 1
            total += bool(kind or _OTHER_CODE.search(name))
    return kinds, total


def _said(kinds: Dict[str, int]) -> str:
    return ", ".join(f"{n} {kind}{'' if kind in ('Dockerfile', 'shell script') else ' file'}{'s' if n > 1 else ''}"
                     for kind, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))


def gap(root: str, skip: Callable[[str], bool]) -> Optional[Tuple[str, str]]:
    """(short label, sentence), or None."""
    kinds, total = _count(root, skip)
    kinds = {k: n for k, n in kinds.items()
             if n >= total * _MOST or (n >= _MIN_FILES and n >= total * _SHARE)}
    if not kinds:
        return None
    return (_said(kinds), f"{_said(kinds)} not analysed: Narvy CLI has no rules for them, apart from known secret "
                          "formats. Their state is unknown, not clean.")


def refusal(root: str, skip: Callable[[str], bool]) -> str:
    kinds, _total = _count(root, skip)
    labels: List[str] = [label for label, _pattern in _KINDS]
    found = f"This folder holds {_said(kinds)}, which Narvy CLI does not analyse. " if kinds else ""
    return (f"{found}It can scan: an .apk, .aab or .ipa, an iOS Xcode/Swift project, an Android Gradle project, or a "
            "web/backend project with its manifest (package.json, requirements.txt, composer.json, go.mod, Gemfile, "
            "Cargo.toml, pom.xml, build.gradle, *.csproj, *.sln...). "
            f"It has no rules for: {', '.join(labels)}.")
