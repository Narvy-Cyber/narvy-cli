"""Remove the confidence level from iOS findings in local reports."""
from __future__ import annotations

import re
from typing import Any, Dict

_IOS_FILE = re.compile(r"\.(?:swift|m|mm|plist|pbxproj|xcconfig|entitlements|storyboard|xib|xcprivacy)$"
                       r"|(?:^|/)(?:podfile|cartfile|package)\.(?:lock|resolved)$|(?:^|/)(?:podfile|cartfile)$", re.I)
_ANDROID_FILE = re.compile(r"\.(?:java|kt|gradle|gradle\.kts|smali)$|(?:^|/)androidmanifest\.xml$", re.I)
_TEXT = re.compile(r"\s*\b(?:Confidence: |Confiance\s:\s)(?:likely|potential|probable|potentiel) \([^()<>]{1,120}\)\.")
_TEXT_KEYS = ("description", "description_fr")


def is_ios(file_path: Any, scan_mode: str) -> bool:
    """In a source tree, the finding's own file decides."""
    if scan_mode == "ios-binary":
        return True
    if scan_mode in ("android", "android-bundle"):
        return False
    path = str(file_path or "").replace("\\", "/")
    if _IOS_FILE.search(path):
        return True
    return scan_mode == "ios-source" and not _ANDROID_FILE.search(path)


def plain_text(text: str) -> str:
    return _TEXT.sub("", text)


def _drop(props: Dict[str, Any]) -> None:
    for k in [k for k in props if "confidence" in k or k == "precision"]:
        del props[k]


def plain_json(report: Dict[str, Any], scan_mode: str) -> Dict[str, Any]:
    for f in report.get("findings") or []:
        if is_ios(f.get("file_path"), scan_mode):
            _drop(f)
            for k in _TEXT_KEYS:
                if isinstance(f.get(k), str):
                    f[k] = plain_text(f[k])
    return report


def plain_sarif(report: Dict[str, Any], scan_mode: str) -> Dict[str, Any]:
    """SARIF's `precision` repeats the confidence, so it goes too."""
    for run in report.get("runs") or []:
        ios_rules, other_rules = set(), set()
        for res in run.get("results") or []:
            locs = res.get("locations") or [{}]
            uri = ((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
            ios = is_ios(uri, scan_mode)
            (ios_rules if ios else other_rules).add(res.get("ruleId"))
            if ios:
                _drop(res.get("properties") or {})
                res["message"]["text"] = plain_text(res["message"].get("text") or "")
        for rule in run["tool"]["driver"].get("rules") or []:
            if rule.get("id") in other_rules:
                continue
            if scan_mode.startswith("ios") or rule.get("id") in ios_rules:
                _drop(rule.get("properties") or {})
    return report
