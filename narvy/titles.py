"""Title and advice taken from a rule message."""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

TITLE_MAX = 120

_SENTENCE_END = re.compile(r"\s+(?=[A-Z`(\[\"'])")


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit - 3]
    space = cut.rfind(" ")
    if space >= limit // 2:
        cut = cut[:space]
    return cut.rstrip(" ,;:-(/") + "..."


def rule_title(message: Optional[str], fallback: str = "",
               metadata: Optional[Mapping[str, Any]] = None, limit: int = TITLE_MAX) -> str:
    meta_title = (metadata or {}).get("title") if isinstance(metadata, Mapping) else None
    if isinstance(meta_title, str) and meta_title.strip():
        return _clip(" ".join(meta_title.split()), limit)
    text = " ".join(str(message or "").split())
    if not text:
        return _clip(str(fallback or ""), limit)
    parts = _sentences(text)
    if len(parts) == 1 and len(text) <= limit:
        return text.rstrip(".") if text.count(".") == 1 else text
    first = parts[0]
    if len(first) <= limit:
        return first.rstrip(".")
    return _clip(first, limit)


_ADVICE_START = re.compile(
    r"^(?:Use|Build|Pass|Validate|Avoid|Never|Do not|Don't|Set|Replace|Prefer|Remove|Enable|"
    r"Disable|Store|Load|Call|Restrict|Ensure|Sanitize|Sanitise|Escape|Rotate|Revoke|Keep|Move|Add|"
    r"Check|Generate|Require|Configure|Read|Verify|Parse|Apply|Bind|Limit|Encode|Switch|Migrate|"
    r"Upgrade|Update|Consider|Instead|Fix|Wrap|Compare|Treat|Make|Run|Hash|Derive|Pin|Drop|Mark|"
    r"Return|Resolve|Canonicali[sz]e|Normali[sz]e|Whitelist|Allow-list|Allowlist|Reject|Only|"
    r"Recommended|Remediation|Mitigation|To fix|Rebuild|Relink|Initiali[sz]e|Declare|Turn|Filter|"
    r"Strip|Cap|Look up|Map|Give|Gate|Specify|Delete|Regenerate|Put|Send|Serve|Hide|Protect|Sign|"
    r"Encrypt|Authenticate|Authori[sz]e|Review|Confirm|Assert|Throw|Catch)\b")


def _sentences(text: str):
    """Never split inside a `code span`."""
    out, start, in_code = [], 0, False
    for i, ch in enumerate(text):
        if ch == "`":
            in_code = not in_code
        elif not in_code and ch in ".!?" and _SENTENCE_END.match(text, i + 1):
            out.append(text[start:i + 1].strip())
            start = i + 1
    out.append(text[start:].strip())
    return [s for s in out if s]


def split_message(message: Optional[str]):
    """(description, recommendation), or (message, None) without an advice sentence."""
    text = " ".join(str(message or "").split())
    if not text:
        return "", None
    parts = _sentences(text)
    advice = [s for s in parts if _ADVICE_START.match(s)]
    if not advice or len(advice) == len(parts):
        return text, None
    rest = [s for s in parts if not _ADVICE_START.match(s)]
    return " ".join(rest), " ".join(advice)
