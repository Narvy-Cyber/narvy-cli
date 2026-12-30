"""Padding of an RSA cipher: with RSA, "ECB" is only a name."""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

RULE_ID = "android-ecb-mode"

_CALL = re.compile(r'[\w.\s]*\.\s*getInstance\s*\(\s*"RSA/(?:ECB|NONE)/([A-Za-z0-9-]+)"\s*\)', re.IGNORECASE)
_OAEP = re.compile(r"OAEP(?:Padding|With[A-Z0-9-]+AndMGF1Padding)", re.IGNORECASE)
_MAX_LINES = 6

_OTHER = {
    "pkcs1padding": {
        "name": "RSA encryption with PKCS#1 v1.5 padding",
        "severity": "MEDIUM",
        "description": ("RSA is used with the old PKCS#1 v1.5 padding. If this key decrypts data that an attacker can "
                        "send and the app shows whether the padding was right, the attacker can recover the plaintext."),
        "recommendation": ("Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding for new code. If PKCS#1 v1.5 is required by the "
                           "other side, never let a decryption error show that the padding was wrong."),
    },
    "nopadding": {
        "name": "RSA encryption without padding",
        "severity": "HIGH",
        "description": ("RSA is used without padding. The same plaintext always gives the same ciphertext, and a "
                        "ciphertext can be changed in a controlled way."),
        "recommendation": "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.",
    },
}


def is_reworded(finding: Dict[str, Any]) -> bool:
    return finding.get("rule_id") == RULE_ID and finding.get("name") in {o["name"] for o in _OTHER.values()}


def _call_text(result: Dict[str, Any], rel_path: str, read_line: Callable[[str, int], Optional[str]]) -> str:
    start, end = result.get("start") or {}, result.get("end") or {}
    first, last = start.get("line"), end.get("line")
    if not isinstance(first, int) or not isinstance(last, int) or not first <= last < first + _MAX_LINES:
        return ""
    lines = [read_line(rel_path, n) for n in range(first, last + 1)]
    if None in lines:
        return ""
    lines[-1] = lines[-1][:int(end.get("col") or 1) - 1]
    lines[0] = lines[0][int(start.get("col") or 1) - 1:]
    return "\n".join(lines)


def grade(finding: Dict[str, Any], result: Dict[str, Any], read_line) -> Optional[Dict[str, Any]]:
    """None for RSA with OAEP."""
    if finding.get("rule_id") != RULE_ID:
        return finding
    m = _CALL.fullmatch(_call_text(result, finding.get("file_path") or "", read_line))
    if not m:
        return finding
    if _OAEP.fullmatch(m.group(1)):
        return None
    other = _OTHER.get(m.group(1).lower())
    if other is None:
        return finding
    out = dict(finding, name=other["name"], severity=other["severity"], _identity_title=finding.get("name"))
    out["details"] = dict(finding.get("details") or {}, cwe="CWE-780", description=other["description"],
                          recommendation=other["recommendation"])
    return out
