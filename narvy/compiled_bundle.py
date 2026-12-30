"""Flutter and React Native bundles in a package: coverage and strings-only findings."""
from __future__ import annotations

import re
import zipfile
from typing import Any, Dict, Iterable, List, Optional

PART_DART_AOT = "dart_aot"
PART_HERMES = "hermes_bytecode"
PART_JS_BUNDLE = "js_bundle"

READ_NOT_READ = "not_read"
READ_STRINGS = "strings"

# Little-endian Hermes magic, and the prefix some tools write.
_HERMES_MAGIC = (b"\xc6\x1f\xbc\x03", b"HBC")

STRINGS_ONLY_TAG = "bundle_strings_only"
STRINGS_ONLY_PREFIX = "[Strings only] "
SEVERITY_REASON_TEXT = (
    "Compiled Dart or Hermes code read as strings only: no call in the app's code proven. "
    "Lowered to LOW for review.")

_ANDROID_LIBAPP = re.compile(r"^(?:[^/]+/)?lib/[^/]+/libapp\.so$")
_ANDROID_LIBFLUTTER = re.compile(r"^(?:[^/]+/)?lib/[^/]+/libflutter\.so$")
_ANDROID_BUNDLE = re.compile(r"^(?:[^/]+/)?assets/[^/]+\.bundle$")
_ABI_PREFERENCE = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")


def _part(part: str, file: str, read: str) -> Dict[str, str]:
    return {"part": part, "file": file, "read": read, "note": _note(part, file, read)}


def _note(part: str, file: str, read: str) -> str:
    if part == PART_DART_AOT:
        if read == READ_STRINGS:
            return (f"Dart code ({file}) was read for strings only, not decompiled: Flutter "
                    "compiles the app's Dart code ahead of time. Findings resting only on "
                    "those strings are lowered to LOW for review.")
        return (f"Dart code ({file}) was NOT analysed: Flutter compiles the app's Dart code "
                "ahead of time and Narvy does not decompile it. Only the Java/Kotlin shell, "
                "the manifest and the native build flags were checked.")
    if part == PART_HERMES:
        if read == READ_STRINGS:
            return (f"React Native Hermes bytecode ({file}) was read for strings only, not "
                    "decompiled. Findings resting only on those strings are lowered to LOW "
                    "for review.")
        return (f"React Native Hermes bytecode ({file}) was NOT analysed: Narvy does not "
                "decompile Hermes bytecode. Only the native shell was checked.")
    return (f"React Native JavaScript bundle ({file}) was NOT analysed by this binary scan. "
            "Scan the project source to cover its JavaScript.")


def _pick_abi(paths: List[str]) -> Optional[str]:
    for abi in _ABI_PREFERENCE:
        for p in paths:
            if f"/{abi}/" in f"/{p}":
                return p
    return sorted(paths)[0] if paths else None


def _bundle_kind(zf: zipfile.ZipFile, member: str) -> str:
    try:
        with zf.open(member) as fh:
            head = fh.read(4)
    except Exception:  # noqa: BLE001
        return PART_JS_BUNDLE
    return PART_HERMES if head.startswith(_HERMES_MAGIC) else PART_JS_BUNDLE


def detect_android(paths: Iterable[Optional[str]]) -> List[Dict[str, str]]:
    names: List[str] = []
    bundles: Dict[str, str] = {}
    for path in dict.fromkeys(p for p in paths if p):
        try:
            with zipfile.ZipFile(path) as zf:
                nl = zf.namelist()
                names.extend(nl)
                for n in nl:
                    if _ANDROID_BUNDLE.match(n) and n not in bundles:
                        bundles[n] = _bundle_kind(zf, n)
        except Exception:  # noqa: BLE001
            continue
    parts: List[Dict[str, str]] = []
    libapp = [n for n in names if _ANDROID_LIBAPP.match(n)]
    has_engine = any(_ANDROID_LIBFLUTTER.match(n) for n in names) or any(
        "/flutter_assets/" in f"/{n}" for n in names)
    if libapp and has_engine:
        parts.append(_part(PART_DART_AOT, _pick_abi(libapp), READ_NOT_READ))
    for kind in (PART_HERMES, PART_JS_BUNDLE):
        members = sorted((n for n, k in bundles.items() if k == kind),
                         key=lambda n: (not n.endswith("index.android.bundle"), n))
        if members:
            parts.append(_part(kind, members[0], READ_NOT_READ))
    return parts


def detect_ios(ipa_path: str) -> List[Dict[str, str]]:
    parts: List[Dict[str, str]] = []
    try:
        with zipfile.ZipFile(ipa_path) as zf:
            names = zf.namelist()
            app_fw = [n for n in names if re.search(r"\.app/Frameworks/App\.framework/App$", n)]
            has_engine = any(re.search(r"\.app/Frameworks/Flutter\.framework/", n) for n in names)
            if app_fw and has_engine:
                parts.append(_part(PART_DART_AOT, "Frameworks/App.framework/App", READ_STRINGS))
            bundles = sorted(n for n in names
                             if re.search(r"\.app/[^/]+\.jsbundle$", n))
            seen = set()
            for n in bundles:
                kind = _bundle_kind(zf, n)
                if kind in seen:
                    continue
                seen.add(kind)
                parts.append(_part(kind, n.rsplit(".app/", 1)[-1], READ_NOT_READ))
    except Exception:  # noqa: BLE001
        return []
    return parts


def coverage_notes(parts: List[Dict[str, str]]) -> List[str]:
    return [p["note"] for p in parts or []]


def structural_coverage(base: Optional[Dict[str, Any]], parts: List[Dict[str, str]]) -> Optional[Dict[str, Any]]:
    if not parts:
        return base
    out = dict(base or {})
    if out.get("status") in (None, "complete"):
        out["status"] = "partial"
    notes = coverage_notes(parts)
    if out.get("note"):
        out["note"] = out["note"] + " " + " ".join(notes)
    else:
        out["note"] = " ".join(notes)
    out["compiled_bundles"] = [{k: p[k] for k in ("part", "file", "read")} for p in parts]
    return out


_EXEC_CWE = re.compile(r"\bCWE[-_ ]?(?:78|94|95|114)\b", re.I)
_SECRET_CWE = re.compile(r"\bCWE[-_ ]?(?:798|259|321)\b", re.I)
_TLS_CWE = re.compile(r"\bCWE[-_ ]?295\b", re.I)
_EXEC_NAME = re.compile(r"\beval\b|command (?:injection|execution)|code injection|dynamic code|"
                        r"process\.run|runtime\.exec", re.I)
_TLS_NAME = re.compile(r"certificate|hostname verif|trust ?manager|ssl bypass|tls bypass|pinning", re.I)
_SECRET_NAME = re.compile(r"secret|credential|api key|password|private key|token", re.I)


_HEADER_CHECK_RULE = re.compile(r"^(?:IOS-BIN-SEC-|AND-BIN-)\d+$")
_HEADER_CHECK_ENGINES = frozenset({"native-hardening"})


def is_header_check(f: Dict[str, Any]) -> bool:
    return (f.get("engine") in _HEADER_CHECK_ENGINES
            or bool(_HEADER_CHECK_RULE.match(str(f.get("rule_id") or ""))))


def _cwe(f: Dict[str, Any]) -> str:
    d = f.get("details") if isinstance(f.get("details"), dict) else {}
    return str(d.get("cwe") or f.get("cwe") or "")


def is_protected(f: Dict[str, Any]) -> bool:
    """Execution, secret value or TLS bypass: never lowered."""
    cwe = _cwe(f)
    name = str(f.get("name") or "")
    if _EXEC_CWE.search(cwe) or _EXEC_NAME.search(name):
        return True
    if _TLS_CWE.search(cwe) or _TLS_NAME.search(name):
        return True
    if _SECRET_CWE.search(cwe) or f.get("secret_presentation") or (
            _SECRET_NAME.search(name) and "hardcoded" in name.lower()):
        return True
    return False


def _in_part(file_path: str, parts: List[Dict[str, str]]) -> bool:
    fp = str(file_path or "").replace("\\", "/")
    if not fp:
        return False
    for p in parts:
        target = p["file"]
        if p["part"] == PART_DART_AOT:
            if fp == target or fp.startswith("Frameworks/App.framework") \
                    or fp.endswith("/libapp.so") or fp == "libapp.so":
                return True
        elif fp == target or fp.endswith("/" + target) or target.endswith("/" + fp):
            return True
    return False


def apply_strings_only(findings: List[Dict[str, Any]], parts: List[Dict[str, str]]) -> int:
    """A string alone proves no call: lower to LOW. Returns the number lowered."""
    if not parts:
        return 0
    n = 0
    for f in findings or []:
        try:
            if not isinstance(f, dict) or is_header_check(f):
                continue
            if not _in_part(f.get("file_path"), parts):
                continue
            sev = str(f.get("severity") or "").strip().upper()
            if sev in ("LOW", "INFO", ""):
                continue
            if is_protected(f):
                continue
            f.setdefault("original_severity", sev)
            f["severity"] = "LOW"
            f["review"] = True
            f["severity_reason"] = STRINGS_ONLY_TAG
            f["severity_reason_text"] = SEVERITY_REASON_TEXT
            name = str(f.get("name") or "")
            if not name.startswith(STRINGS_ONLY_PREFIX):
                f["name"] = STRINGS_ONLY_PREFIX + name
            d = f.get("details")
            if isinstance(d, dict):
                desc = str(d.get("description") or "").rstrip()
                d["description"] = (desc + " " if desc else "") + (
                    f"Severity lowered from {sev} to LOW: {SEVERITY_REASON_TEXT}")
            n += 1
        except Exception:  # noqa: BLE001
            continue
    return n
