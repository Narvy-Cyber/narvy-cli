"""Look at the code around a match to confirm or re-grade it."""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Optional

from . import secret_presentation, secret_value_grade

# PendingIntent flags, decimal in decompiled code.
_FLAG_IMMUTABLE = 0x04000000
_FLAG_MUTABLE = 0x02000000

# Limit on how far to look for the closing parenthesis or tag.
_MAX_CALL_SPAN = 4000
_MAX_ELEMENT_SPAN = 20000

_LAUNCHER_CATEGORIES = (
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
)


# Broadcasts only the system can send.
_PROTECTED_BROADCAST_PREFIXES = (
    "android.media.tv.action.",
    "android.media.tv.ACTION_",
    "com.google.android.gms.",
)
_PROTECTED_BROADCAST_ACTIONS = frozenset([
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.MEDIA_BUTTON",
    "android.media.AUDIO_BECOMING_NOISY",
    "android.app.action.ENTER_KNOX_DESKTOP_MODE",
    "android.app.action.EXIT_KNOX_DESKTOP_MODE",
    "com.samsung.android.action.ENTER_KNOX_DESKTOP_MODE",
    "com.samsung.android.action.EXIT_KNOX_DESKTOP_MODE",
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.MY_PACKAGE_SUSPENDED",
    "android.intent.action.MY_PACKAGE_UNSUSPENDED",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.PACKAGE_REMOVED",
    "android.intent.action.PACKAGE_FULLY_REMOVED",
    "android.intent.action.PACKAGE_CHANGED",
    "android.intent.action.PACKAGE_DATA_CLEARED",
    "android.intent.action.PACKAGE_RESTARTED",
    "android.intent.action.PACKAGE_FIRST_LAUNCH",
    "android.intent.action.PACKAGES_SUSPENDED",
    "android.intent.action.EXTERNAL_APPLICATIONS_AVAILABLE",
    "android.accounts.LOGIN_ACCOUNTS_CHANGED",
    "android.accounts.action.ACCOUNT_REMOVED",
    "android.intent.action.TIME_SET",
    "android.intent.action.TIMEZONE_CHANGED",
    "android.intent.action.DATE_CHANGED",
    "android.intent.action.LOCALE_CHANGED",
    "android.intent.action.BATTERY_LOW",
    "android.intent.action.BATTERY_OKAY",
    "android.intent.action.BATTERY_CHANGED",
    "android.intent.action.POWER_CONNECTED",
    "android.intent.action.ACTION_POWER_CONNECTED",
    "android.intent.action.ACTION_POWER_DISCONNECTED",
    "android.intent.action.POWER_DISCONNECTED",
    "android.intent.action.DEVICE_STORAGE_LOW",
    "android.intent.action.DEVICE_STORAGE_OK",
    "android.net.conn.CONNECTIVITY_CHANGE",
    "android.intent.action.AIRPLANE_MODE",
    "android.intent.action.SCREEN_ON",
    "android.intent.action.SCREEN_OFF",
    "android.intent.action.USER_PRESENT",
    "android.intent.action.MEDIA_MOUNTED",
    "android.intent.action.MEDIA_UNMOUNTED",
    "android.intent.action.MEDIA_EJECT",
    "android.intent.action.MEDIA_REMOVED",
    "android.intent.action.MEDIA_BAD_REMOVAL",
    "android.intent.action.ACTION_SHUTDOWN",
    "android.app.action.DEVICE_ADMIN_ENABLED",
    "android.app.action.DEVICE_ADMIN_DISABLED",
    "android.bluetooth.adapter.action.STATE_CHANGED",
    "android.net.wifi.WIFI_STATE_CHANGED",
    "android.net.wifi.STATE_CHANGE",
    "android.location.PROVIDERS_CHANGED",
    "android.intent.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED",
    "android.app.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED",
    "android.appwidget.action.APPWIDGET_UPDATE",
    "android.appwidget.action.APPWIDGET_ENABLED",
    "android.appwidget.action.APPWIDGET_DISABLED",
    "android.appwidget.action.APPWIDGET_DELETED",
])
_ACTION_NAME_RE = re.compile(r'<action\b[^>]*?android:name\s*=\s*"([^"]+)"')
_COMPONENT_NAME_RE = re.compile(r'android:name\s*=\s*"([^"]+)"')
_COMPONENT_KIND_RE = re.compile(r"<(activity|service|receiver|provider)\b")


def _is_protected_action(action: str) -> bool:
    return (action in _PROTECTED_BROADCAST_ACTIONS
            or any(action.startswith(p) for p in _PROTECTED_BROADCAST_PREFIXES))


def _balanced_span(content: str, open_index: int, limit: int,
                   opener: str = "(", closer: str = ")") -> Optional[str]:
    """Text up to the matching closer, or None if unclosed."""
    depth = 1
    i = open_index
    end = min(len(content), open_index + limit)
    while i < end:
        ch = content[i]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return content[open_index:i]
        i += 1
    return None


def _split_top_level_args(args: str):
    parts, depth, cur = [], 0, ""
    for ch in args:
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        cur += ch
    parts.append(cur)
    return [p.strip() for p in parts]


def _pending_intent_gate(content: str, match: "re.Match",
                         finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    args = _balanced_span(content, match.end(), _MAX_CALL_SPAN)
    if args is None:
        return finding
    parts = _split_top_level_args(args)
    candidates = []
    if len(parts) >= 4:
        candidates.append(parts[3])
    if parts:
        candidates.append(parts[-1])

    for flag_arg in candidates:
        if not flag_arg:
            continue
        literals = [int(t) for t in re.findall(r"(?<![\w.])-?\d+(?![\w.])", flag_arg)]
        if "|" in flag_arg and any(v & _FLAG_IMMUTABLE for v in literals):
            return None
        if re.fullmatch(r"[A-Za-z_]\w*", flag_arg) and _is_guarded_passthrough(
                content, match.start(), flag_arg):
            return None
        if re.fullmatch(r"-?\d+", flag_arg):
            value = int(flag_arg)
            if value & _FLAG_IMMUTABLE:
                return None
            if value & _FLAG_MUTABLE:
                return _mark_explicit_mutable(finding)
            return finding
        if "FLAG_IMMUTABLE" in flag_arg:
            return None
        if "FLAG_MUTABLE" in flag_arg:
            return _mark_explicit_mutable(finding)
    return finding


_SDK_S_CHECK_RE = re.compile(
    r"SDK_INT\s*(?:<|<=|>=|>)\s*(?:30|31|Build\.VERSION_CODES\.S|VERSION_CODES\.S)\b")


def _is_guarded_passthrough(content: str, call_start: int, flag_var: str) -> bool:
    """A wrapper that forwards the caller's own flags."""
    window = content[max(0, call_start - 400):call_start + 400]
    if not _SDK_S_CHECK_RE.search(window):
        return False
    var = re.escape(flag_var)
    mutable = r"(?:PendingIntent\.)?(?:FLAG_MUTABLE|33554432)"
    mutable_test = re.search(
        rf"\(\s*(?:{var}\s*&\s*{mutable}|{mutable}\s*&\s*{var})\s*\)\s*[!=]=\s*0",
        window)
    immutable_path = re.search(
        rf"\b{var}\s*\|\s*(?:PendingIntent\.)?(?:FLAG_IMMUTABLE|67108864)\b", window)
    return bool(mutable_test and immutable_path)


def _mark_explicit_mutable(finding: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(finding)
    out["details"] = dict(finding.get("details") or {})
    out["name"] = "PendingIntent Explicitly Created as Mutable"
    out["details"]["description"] = (
        "This PendingIntent is created with FLAG_MUTABLE, so whoever holds it can "
        "fill in the unset parts of the wrapped Intent and have it sent with this "
        "app's identity and permissions. That is sometimes deliberate and necessary "
        "(inline notification replies, Wear OS complications, Slice/Bubble metadata), "
        "but it is the mutability that makes PendingIntent hijacking possible, so the "
        "wrapped Intent must have an explicit component or package set."
    )
    out["details"]["recommendation"] = (
        "Confirm the mutability is required. If it is, make the wrapped Intent "
        "explicit (setComponent/setPackage/setClass) so it cannot be redirected. If "
        "it is not, switch to FLAG_IMMUTABLE."
    )
    return out


def _component_element(content: str, start: int) -> str:
    tag_match = re.match(r"<([\w.\-]+)", content[start:])
    if not tag_match:
        return content[start:start + _MAX_ELEMENT_SPAN]
    tag = tag_match.group(1)
    window = content[start:start + _MAX_ELEMENT_SPAN]
    close = window.find(f"</{tag}>")
    self_close = window.find("/>")
    next_open = window.find("<", 1)
    if self_close != -1 and (next_open == -1 or self_close < next_open):
        return window[:self_close + 2]
    if close != -1:
        return window[:close + len(tag) + 3]
    return window


_EXPORTED_MEDIUM_KINDS = frozenset(("activity", "receiver"))


def _exported_component_gate(content: str, match: "re.Match",
                             finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    element = _component_element(content, match.start())
    if any(cat in element for cat in _LAUNCHER_CATEGORIES):
        return None
    kind_m = _COMPONENT_KIND_RE.match(element)
    kind = kind_m.group(1) if kind_m else "component"
    open_tag = element.split(">", 1)[0]
    name_m = _COMPONENT_NAME_RE.search(open_tag)
    actions = _ACTION_NAME_RE.findall(element)
    if kind == "receiver" and actions and all(_is_protected_action(a) for a in actions):
        return None
    out = dict(finding)
    if kind in _EXPORTED_MEDIUM_KINDS:
        out["severity"] = "MEDIUM"
    if not name_m:
        return out
    out["details"] = dict(finding.get("details") or {})
    out["details"]["description"] = (
        f'Exported {kind}: "{name_m.group(1)}". '
        + (out["details"].get("description") or "")
    )
    out["location_symbol"] = name_m.group(1)
    return out


_FIREBASE_KEY_RESOURCE_NAMES = (
    "google_api_key", "google_crash_reporting_api_key", "google_app_id",
    "google_maps_key", "com.google.android.geo.api_key",
    "com.google.android.maps.v2.api_key",
)


def _google_api_key_gate(content: str, match: "re.Match",
                         finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    path = (finding.get("file_path") or "").replace("\\", "/").lower()
    line_start = content.rfind("\n", 0, match.start()) + 1
    line_end = content.find("\n", match.end())
    line = content[line_start:line_end if line_end != -1 else len(content)]

    in_google_services = path.endswith("google-services.json")
    named_firebase = any(n in line for n in _FIREBASE_KEY_RESOURCE_NAMES)
    if not (in_google_services or named_firebase):
        return finding

    out = dict(finding)
    out["severity"] = "MEDIUM"
    out["details"] = dict(finding.get("details") or {})
    out["details"]["description"] = (
        "A Google API key generated by the Google Services plugin (google-services.json "
        "-> res/values/strings.xml) is embedded in the app. Google documents this key as "
        "an IDENTIFIER rather than a secret - authorization for Firebase services comes "
        "from Security Rules, IAM and App Check, not from key secrecy - so its mere "
        "presence in the APK is expected and is not by itself an exposure. It is reported "
        "at Medium rather than dropped because the one thing that does make it dangerous "
        "cannot be seen from the binary: if the key is not restricted to this app's "
        "package name and signing-certificate SHA-1, and not restricted to the specific "
        "APIs it needs, anyone can lift it out of the APK and burn quota or billing "
        "against your project (Maps/Places), or reach an unrestricted Identity Toolkit "
        "endpoint."
    )
    out["details"]["recommendation"] = (
        "Open Google Cloud Console -> APIs & Services -> Credentials and confirm this key "
        "has (1) an Android application restriction listing this package name plus the "
        "release signing certificate SHA-1, and (2) an API restriction limiting it to only "
        "the APIs the app actually calls. If both are in place, this is working as "
        "designed and can be accepted. Enable Firebase App Check for the backend services."
    )
    return out


_UNQUOTED_VALUE_RE = re.compile(r"[:=][\s\"']*([^\s\"',;<>)]+)")


def _name_only_secret_gate(content: str, match: "re.Match",
                           finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    line_end = content.find("\n", match.start())
    text = content[match.start():line_end if line_end != -1 else len(content)]
    value = secret_value_grade.literal_from_text(text)
    if value is None:
        m = _UNQUOTED_VALUE_RE.search(match.group(0))
        value = m.group(1) if m else None
    return secret_value_grade.apply(dict(finding), value)


_TEMPLATE_QUOTES = {".dart": "\"'", ".kt": '"', ".kts": '"'}


def _without_templates(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\":
            out.append(text[i:i + 2])
            i += 2
        elif text.startswith("${", i):
            inner = _balanced_span(text, i + 2, len(text), "{", "}")
            i = len(text) if inner is None else i + 3 + len(inner)
        else:
            m = re.compile(r"\$[A-Za-z_]\w*").match(text, i)
            if m:
                i = m.end()
            else:
                out.append(text[i])
                i += 1
    return "".join(out)


_EXAMPLE_USER_RE = re.compile(
    r"(?i)(?:(?:my|your)[_-]?)?(?:user(?:[_-]?(?:name|id))?|login|name|account|e?mail)|<[^>]*>|\{[^}]*\}")
_EXAMPLE_HOST_RE = re.compile(r"(?i)(?:[\w-]+\.)*example(?:\.\w+)?(?![\w.-])")


def _url_credentials_gate(content: str, match: "re.Match",
                          finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    quotes = _TEMPLATE_QUOTES.get(os.path.splitext(str(finding.get("file_path") or "").lower())[1])
    if not quotes:
        return finding
    line_start = content.rfind("\n", 0, match.start()) + 1
    opened = [c for c in content[line_start:match.start()] if c in quotes]
    literal = _without_templates(match.group(0).split("://", 1)[1])
    if opened and opened[-1] in literal:
        return None
    user, _, password = literal.partition(":")
    password = password.rstrip("@")
    if not password:
        return None
    if quotes == _TEMPLATE_QUOTES[".dart"] and secret_presentation._is_pw_placeholder(password) and (
            _EXAMPLE_USER_RE.fullmatch(user) or _EXAMPLE_HOST_RE.match(content, match.end())):
        return None
    return finding


RULE_GATES = {
    "AND-S-009": _url_credentials_gate,
    "AND-CONF-009": _pending_intent_gate,
    "AND-CONF-004": _exported_component_gate,
    "AND-S-005": _google_api_key_gate,
}
for _rid in ("AND-S-001", "AND-S-002", "AND-S-010", "IOS-OBJC-S-001", "IOS-OBJC-S-002"):
    RULE_GATES[_rid] = _name_only_secret_gate


def apply_gate(rule_id: str, content: str, match: "re.Match",
               finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The finding, possibly re-graded, or None to drop it. Never raises."""
    gate = RULE_GATES.get(rule_id)
    if gate is None:
        return finding
    try:
        return gate(content, match, finding)
    except Exception:
        return finding
