"""Word and mask secret findings. Narvy never tests a secret."""
from __future__ import annotations

import base64
import functools
import hashlib
import json
import logging
import math
import re
import zlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

PRESENTATION_VERSION = 1
MASK_BASIS_SCHEME = "mask-v1"
# Not asterisks: "********" is Markdown.
MASK_FILL = "\u2022" * 8
_MIN_PARTIAL_LEN = 20
_MIN_SHORT_PARTIAL_LEN = 8


def mask_value(value: Any) -> str:
    """First and last characters only; short values show less or nothing."""
    v = str(value or "")
    if len(v) < _MIN_SHORT_PARTIAL_LEN:
        return MASK_FILL
    if len(v) < _MIN_PARTIAL_LEN:
        return v[:2] + MASK_FILL + v[-2:]
    return v[:4] + MASK_FILL + v[-4:]


def secret_sha256(value: Any) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", "surrogatepass")).hexdigest()


def _is_masked(value: str) -> bool:
    return MASK_FILL in value or bool(re.fullmatch(r"\s*.{0,4}\*{3,}.{0,4}\s*", value or "")
                                      and value.count("*") >= max(3, len(value.strip()) // 2))


# Prefixes are split so secret scanners do not flag this file.
_TOKEN_FORMATS: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("github_fine_grained_pat", re.compile(r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"), "structure"),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"), "checksum"),
    ("stripe_secret_key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{24,247}"), "structure"),
    ("stripe_test_key", re.compile(r"(?:sk|rk)_test_[0-9A-Za-z]{24,247}"), "structure"),
    ("stripe_publishable_key", re.compile(r"pk_(?:live|test)_[0-9A-Za-z]{24,247}"), "structure"),
    ("aws_access_key_id", re.compile(r"(?:AKIA|ASIA)[A-Z2-7]{16}"), "structure"),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}"), "structure"),
    ("discord_webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d{1,2})?/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,80}"), "structure"),
    ("slack_token", re.compile(r"xox[bpase]-(?:\d{6,15}-){1,3}[A-Za-z0-9]{24,64}"), "structure"),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "structure"),
    ("google_oauth_secret", re.compile(r"GOCSPX-[0-9A-Za-z_\-]{28}"), "structure"),
    ("sendgrid_api_key", re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"), "structure"),
    ("gitlab_pat", re.compile(r"glpat-[A-Za-z0-9_\-]{20}"), "structure"),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{36}"), "structure"),
    ("openai_api_key", re.compile(r"sk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"), "structure"),
    ("anthropic_api_key", re.compile(r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}"), "structure"),
    ("twilio_api_key", re.compile(r"SK[0-9a-f]{32}"), "structure"),
    ("square_token", re.compile(r"sq0(?:atp|csp)-[0-9A-Za-z_\-]{22,43}"), "structure"),
    ("telegram_bot_token", re.compile(r"\d{8,10}:AA[0-9A-Za-z_\-]{33}"), "structure"),
    ("mailchimp_api_key", re.compile(r"[0-9a-f]{32}-us\d{1,2}"), "structure"),
    ("mapbox_public_token", re.compile(r"pk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}"), "structure"),
    ("mapbox_secret_token", re.compile(r"sk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}"), "structure"),
    ("supabase_publishable_key", re.compile(r"sb_publishable_[A-Za-z0-9_\-]{20,}"), "structure"),
    ("supabase_secret_key", re.compile(r"sb_secret_[A-Za-z0-9_\-]{20,}"), "structure"),
]
_OPEN_END = {"stripe_secret_key", "stripe_test_key", "stripe_publishable_key", "openai_api_key",
             "anthropic_api_key", "square_token", "supabase_publishable_key", "supabase_secret_key",
             "mapbox_public_token", "mapbox_secret_token"}
_PUBLIC_PROVIDERS = {"stripe_publishable_key", "supabase_publishable_key", "mapbox_public_token"}

_PEM_RE = re.compile(
    r"(-----BEGIN (?P<label>(?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----)"
    r"(?P<body>.*?)(-----END (?P=label)-----)", re.DOTALL)
_PEM_HEADER_ONLY_RE = re.compile(
    r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
    r"((?:\\n|\\r|\s)*)([A-Za-z0-9+/=\\\s]{16,})")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
_URI_CRED_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|ftp|sftp|smtps?|https?|jdbc:[a-z]+)://"
    r"[^\s:@/'\"`]+:)([^\s@/'\"`]{3,})(@)")
_BEARER_RE = re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9_\-\.=+/]{20,})")
_CRED_NAME = (r"(?:pass(?:word|wd|phrase)?|pwd|secret(?:_?key)?|api[_\-]?key|apikey|access[_\-]?key|"
              r"auth[_\-]?token|token|private[_\-]?key|client[_\-]?secret|credentials?|"
              r"encryption[_\-]?key|crypto[_\-]?key|signing[_\-]?key|jwt[_\-]?secret|key)")
_ASSIGN_RE = re.compile(
    r"(?i)(?P<name>[A-Za-z0-9_\-.]*" + _CRED_NAME + r"[A-Za-z0-9_\-]*)[\"']?\s*(?:=|:|=>|,|\()\s*"
    r"(?:@|[a-z]\s*)?[\"'`](?P<v>[^\"'`\n]{4,512})[\"'`]")
_XML_VALUE_RE = re.compile(
    r"(?i)<(?:string|item)[^>]*name=\"[^\"]*" + _CRED_NAME + r"[^\"]*\"[^>]*>(?P<v>[^<]{4,512})</")
_DESC_VALUE_RE = re.compile(
    r"(?i)\b(?:key|secret|token|password|passwd|value|credential|found|match(?:ed)?)\s*[:=]\s*"
    r"[\"'`]?(?P<v>[^\s\"'`,;]{6,512})")
_QUOTED_RE = re.compile(r"[\"'`]([^\"'`\n]{8,512})[\"'`]")
# A `#` inside the value is part of it.
_UNQUOTED_ASSIGN_RE = re.compile(
    r"(?im)(?:^|[\s{,;(\"'`?&])(?P<name>[A-Za-z0-9_\-.]*" + _CRED_NAME + r"[A-Za-z0-9_\-]*)"
    r"[ \t]*(?::=|=|:)(?:(?=#+[^\s#{\"'`])|[ \t]*(?=[^\s\"'`,;#<>(){}\[\]]))"
    r"(?P<v>[^\s\"'`,;<>(){}\[\]][^\s\"'`,;<>(){}\[\]]{5,511})")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")
_CONFIG_PATH_RE = re.compile(r"(?i)(?:^|/)(?:\.env(?:\.[^/]+)?|[^/]+\.env|[^/]+\.ya?ml|[^/]+\.properties)(?::\d+)?$")
_CONFIG_LINE_RE = re.compile(
    r"(?im)^[ \t]*(?:-[ \t]*)?(?:export[ \t]+)?[\"']?(?P<name>[A-Za-z0-9_.\-]*" + _CRED_NAME
    + r"[A-Za-z0-9_.\-]*)[\"']?[ \t]*(?::=|=|:)[ \t]*(?P<v>[^\r\n]*?)[ \t]*$")


def _config_line_values(code: str, props: bool) -> List[str]:
    out: List[str] = []
    for m in _CONFIG_LINE_RE.finditer(code or ""):
        v = m.group("v")
        if not v:
            continue
        cands = [v]
        if not props:
            if v[:1] in "\"'" and len(v) >= 2:
                end = v.find(v[0], 1)
                inner = v[1:end] if end > 0 else v[1:]
                rest = v[end + 1:].strip() if end > 0 else ""
                cands = [inner] if (not rest or rest.startswith("#")) else [v, inner]
            else:
                cands = [re.split(r"[ \t]+#", v, 1)[0]]
        for c in cands:
            c = c.strip()
            if (re.search(r"(?i)(?:file|path|dir|directory|location|store|url|uri)$", m.group("name"))
                    and re.fullmatch(r"(?:/|\./|~/)[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*/?", c)
                    and not _random_looking(c)):
                continue
            if len(c) >= 4 and _plausible_value(c) and not c.lower().startswith(("http://", "https://")) \
                    and c not in out:
                out.append(c)
    return out


def _unquoted_value_ok(v: str, anchored: bool = False) -> bool:
    v = _strip_trunc(v)
    if len(v) < 6 or not _plausible_value(v) or v.endswith(":"):
        return False
    low = v.lower()
    if anchored and v.startswith("/") and _random_looking(v) and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v) \
            and not re.search(r"/[A-Za-z0-9_\-]+\.[A-Za-z0-9]{1,5}$", v):
        return True
    if low.startswith(("http://", "https://", "/", "./", "${", "%", "{{", "<", "process.env",
                       "os.environ", "getenv", "env.", "env(", "this.", "self.", "r.string",
                       "@string/", "secrets.", "vars.", "settings.", "config.")):
        return False
    if v.startswith("$") and not re.match(r"\$2[abxy]?\$", v):
        return False
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", v) and not any(
            c.isdigit() for c in v):
        return False
    if anchored:
        return True
    if v.isdigit():
        return False
    if _IDENT_RE.fullmatch(v) and not any(c.isdigit() for c in v):
        return False
    return _entropy(v) >= 2.5


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _github_checksum_ok(token: str) -> bool:
    m = re.fullmatch(r"gh[pousr]_([A-Za-z0-9]{30})([A-Za-z0-9]{6})", token or "")
    if not m:
        return False
    n = zlib.crc32(m.group(1).encode()) & 0xFFFFFFFF
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(6, "0") == m.group(2)


def find_provider_tokens(text: str) -> List[Tuple[str, str, str]]:
    """[(provider, token, strength)], non-overlapping."""
    out: List[Tuple[str, str, str]] = []
    taken: List[Tuple[int, int]] = []
    text = text or ""
    for provider, rx, strength in _TOKEN_FORMATS:
        for m in rx.finditer(text):
            s, e = m.span()
            if provider not in ("slack_webhook", "discord_webhook") and s > 0 and (text[s - 1].isalnum() or text[s - 1] == "_"):
                continue
            if provider not in _OPEN_END and e < len(text) and (text[e].isalnum() or text[e] == "_"):
                continue
            if any(not (e <= a or s >= b) for a, b in taken):
                continue
            taken.append((s, e))
            out.append((provider, m.group(0), strength))
    return out


def _jwt_role(token: str) -> Optional[str]:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        payload = json.loads(base64.urlsafe_b64decode(part.encode()).decode("utf-8", "ignore"))
        role = payload.get("role") if isinstance(payload, dict) else None
        return str(role) if role else None
    except Exception:  # noqa: BLE001
        return None


# Cheap filter: a text with none of these holds no token.
_QUICK_LITERALS = (
    "AKIA", "ASIA", "AIza", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "_live_",
    "_test_", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxe-", "hooks.slack", "/webhooks/", "GOCSPX-", "SG.",
    "glpat-", "npm_", "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-", "T3BlbkFJ", "sq0",
    ":AA", "k.eyJ", "sb_publishable_", "sb_secret_", "PRIVATE KEY", "eyJ",
    "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
)
_QUICK_REGEXES = (re.compile(r"SK[0-9a-f]{32}"), re.compile(r"[0-9a-f]{32}-us[0-9]"))


class _QuickRe:
    """Has .search(), like a compiled pattern."""

    @staticmethod
    def search(text: str) -> bool:
        if any(t in text for t in _QUICK_LITERALS):
            return True
        if "://" in text and "@" in text:
            return True
        if ("SK" in text or "-us" in text) and any(rx.search(text) for rx in _QUICK_REGEXES):
            return True
        return False


_QUICK_RE = _QuickRe()


_ELLIPSES = ("...", "…")
_MIN_TRUNC_PREFIX = 8


def _mask_fragments(text: str, raw: str, glued_ok: bool = False) -> str:
    """Mask the pieces of a value that was cut."""
    n = _MIN_TRUNC_PREFIX
    if len(raw) <= n or len(text) < n:
        return text
    grams: Dict[str, List[int]] = {}
    for k in range(len(raw) - n + 1):
        grams.setdefault(raw[k:k + n], []).append(k)
    if not any(g in text for g in grams):
        return text
    out, i, last = [], 0, 0
    while i <= len(text) - n:
        starts = grams.get(text[i:i + n])
        if not starts:
            i += 1
            continue
        best_len, best_k = 0, 0
        for k in starts:
            L = n
            while k + L < len(raw) and i + L < len(text) and text[i + L] == raw[k + L]:
                L += 1
            if L > best_len:
                best_len, best_k = L, k
        if best_len >= len(raw):  # the whole value: already masked
            i += best_len
            continue
        before_ok = i == 0 or not text[i - 1].isalnum()
        after_ok = i + best_len >= len(text) or not text[i + best_len].isalnum()
        if not glued_ok and not (before_ok and after_ok):
            i += 1
            continue
        out.append(text[last:i])
        out.append((raw[:4] + MASK_FILL) if best_k == 0 else MASK_FILL)
        i += best_len
        last = i
    out.append(text[last:])
    return "".join(out)


def _is_pw_placeholder(pw: str) -> bool:
    return bool(_FORMAT_PLACEHOLDER_RE.fullmatch(pw) or _PLACEHOLDER_RE.fullmatch(pw)
                or re.fullmatch(r"(?i)\$\w+|\$\{[^}]*\}|%\(?\w*\)?s|pass|passwd|pwd|secret", pw))


def _uri_cred_sub(m: "re.Match[str]") -> str:
    pw = m.group(2)
    if _is_masked(pw) or _DIGEST_AFTER_RE.match(m.string[m.end():m.end() + 8]) \
            or _is_pw_placeholder(pw):
        return m.group(0)
    return m.group(1) + MASK_FILL + m.group(3)


def _mask_formats(out: str) -> str:
    out = _PEM_RE.sub(lambda m: f"{m.group(1)}[private key material masked]{m.group(4)}", out)
    out = _PEM_HEADER_ONLY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[private key material masked]", out)
    for _provider, token, _s in find_provider_tokens(out):
        out = out.replace(token, mask_value(token))
    out = _JWT_RE.sub(lambda m: mask_value(m.group(0)), out)
    out = _URI_CRED_RE.sub(_uri_cred_sub, out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + mask_value(m.group(2))
                         if not _is_masked(m.group(2)) else m.group(0), out)
    return out


def _random_looking(v: str) -> bool:
    return (len(v) >= 16 and any(c.isdigit() for c in v) and any(c.islower() for c in v)
            and any(c.isupper() for c in v))


def _value_maskable(raw: str) -> bool:
    r = (raw or "").rstrip()
    return not (_PEM_MARK_RE.search(raw) or r.endswith(("...", "\u2026"))
                or r.startswith(("...", "\u2026")) or "\u2026" in raw)


_PEM_MARK_RE = re.compile(r"-----|PRIVATE KEY|BEGIN [A-Z]")

_CONN_PAIR_RE = re.compile(r"[ \t]*[A-Za-z][A-Za-z0-9 _.\-]{0,40}=(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|[^\"'`<>\r\n]*)")
_CONN_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_.\-])[A-Za-z][A-Za-z0-9 _.\-]{0,40}=(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|[^\"'`<>\r\n]*)\Z")
_CONN_LINE_MAX = 65536


def _conn_runs(s: str) -> Iterable[str]:
    for line in s.splitlines():
        if line.count(";") < 1 or "=" not in line or len(line) > _CONN_LINE_MAX:
            continue
        segs = line.split(";")
        run: List[str] = []
        for seg in segs + [None]:
            if run and seg is not None and _CONN_PAIR_RE.fullmatch(seg):
                run.append(seg)
                continue
            if len(run) >= 2:
                text = ";".join(run)
                yield text + ";" if seg is not None else text
            head = _conn_head(seg) if seg is not None else None
            run = [head] if head else []


def _conn_head(seg: str) -> Optional[str]:
    m = _CONN_HEAD_RE.search(seg[-160:])
    return m.group(0) if m else None


def _is_conn_str(v: str) -> bool:
    if ";" not in v or "\n" in v or "\r" in v or len(v) > _CONN_LINE_MAX:
        return False
    segs = v.split(";")
    if segs and segs[-1] == "":
        segs = segs[:-1]
    return len(segs) >= 2 and _conn_head(segs[0]) == segs[0] \
        and all(_CONN_PAIR_RE.fullmatch(x) for x in segs[1:])


_CONN_CRED_RE = re.compile(
    r"(?i)(?:^|;)[ \t]*(?:password|pwd|passwd|pass|account[ _]?key|shared[ _]?access[ _]?key|"
    r"shared[ _]?secret|client[ _]?secret|secret|access[ _]?key|api[ _]?key|token|sas[ _]?token)"
    r"[ \t]*=[ \t]*(?P<v>'[^']*'|\"[^\"]*\"|[^;]*)")


_JSON_CRED_RE = re.compile(
    r"(?i)\"(?:[a-z_]*(?:password|passwd|secret|token|api_?key|access_?key|private_?key_id|"
    r"client_?secret|account_?key)[a-z_]*)\"[ \t]*:[ \t]*\"(?P<v>[^\"\\\r\n]{4,4096})\"")


@functools.lru_cache(maxsize=4096)
def _conn_secrets_cached(v: str) -> Tuple[str, ...]:
    out = []
    rxs = (_CONN_CRED_RE,) + ((_JSON_CRED_RE,) if '"' in v else ())
    for m in (m for rx in rxs for m in rx.finditer(v)):
        c = m.group("v").strip()
        if len(c) >= 2 and c[0] == c[-1] and c[0] in "'\"":
            c = c[1:-1]
        if len(c) >= 4 and not _is_masked(c) and not _is_pw_placeholder(c) and _plausible_value(c):
            out.append(c)
    return tuple(out)


def _conn_secrets(v: str) -> List[str]:
    if not isinstance(v, str) or len(v) > 16384 or not ((";" in v and "=" in v) or ('"' in v and ":" in v)):
        return []
    return list(_conn_secrets_cached(v))


def mask_text(text: str, raw_values: Iterable[str] = (), fragments: bool = True) -> str:
    """Known formats first, then the given values."""
    if not text or not isinstance(text, str):
        return text
    raw_values = [r for r in raw_values if r and _value_maskable(r)]
    raw_values += [c for r in raw_values for c in _conn_secrets(r)
                   if c not in raw_values and (fragments or _strong_value(c))]
    if not raw_values and not _QUICK_RE.search(text):
        return text
    out = _mask_formats(text)
    for raw in sorted({r for r in raw_values if r and len(r) >= 4}, key=len, reverse=True):
        if raw in out:
            if len(raw) >= _MIN_TRUNC_PREFIX:
                for e in _ELLIPSES:
                    if raw + e in out:
                        out = out.replace(raw + e, raw[:4] + MASK_FILL + e)
            if _random_looking(raw):
                out = out.replace(raw, mask_value(raw))
            else:
                out = re.sub(r"(?<![A-Za-z0-9])" + re.escape(raw) + r"(?![A-Za-z0-9])",
                             lambda _m, _r=raw: mask_value(_r), out)
        if (fragments or _random_looking(raw)) and len(raw) > _MIN_TRUNC_PREFIX \
                and not _is_masked(raw) and not any(c.isspace() for c in raw):
            out = _mask_fragments(out, raw, glued_ok=_random_looking(raw))
    return out


# A backslash is part of the value, unless it escapes a quote.
_BS = r"(?:\\\\|\\(?![\"\\]))"
_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,15}://(?:[^\s'\"`<>\\]|" + _BS + r")+")
# The password is group 2.
_URL_USERINFO_RE = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*://[^\s:@/?#\\\"]*:)((?:[^\s@/?#\\\"]|"
                              + _BS + r")+)(@)")
# docker://python:3.12@sha256:... holds no password.
_IMAGE_REF_RE = re.compile(r"(?i)^(?:docker|oci|oci-archive|docker-archive|docker-daemon|containers-storage|"
                           r"registry|image)://|^[^@\s]*@sha(?:256|384|512):")
_FORMAT_PLACEHOLDER_RE = re.compile(r"%[@sdifu]|%\d*\$?[@sdifu]|\$?\{\{?[^}]*\}\}?|:[A-Za-z_]\w*|<[^>]*>")
_DIGEST_AFTER_RE = re.compile(r"(?i)^sha(?:256|384|512):")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&;#](?:[A-Za-z0-9_.\-]*[_.\-])?"
    r"(?:api[_\-]?key|apikey|key|access[_\-]?token|refresh[_\-]?token|id[_\-]?token|auth[_\-]?token|"
    r"auth|token|secret|client[_\-]?secret|password|passwd|pass|pwd|sig|signature|session|sessionid|"
    r"sid|jwt|private[_\-]?token|access[_\-]?key|secret[_\-]?key)=)((?:[^&#;\s'\"`<>\\]|" + _BS + r")+)")


def mask_url_secrets(text: Any) -> Any:
    """Mask the credentials of every URL in the text."""
    if not isinstance(text, str):
        return text
    if "://" in text:
        def _one(m: "re.Match[str]") -> str:
            u = m.group(0)
            if "@" in u and not _IMAGE_REF_RE.match(u):
                u = _URL_USERINFO_RE.sub(lambda c: c.group(1) + MASK_FILL + c.group(3)
                                     if not _is_masked(c.group(2)) and not _is_pw_placeholder(c.group(2))
                                     else c.group(0), u)
            if "=" in u:
                u = _QUERY_SECRET_RE.sub(lambda c: c.group(1) + MASK_FILL
                                         if not _is_masked(c.group(2)) and not _FORMAT_PLACEHOLDER_RE.fullmatch(c.group(2))
                                         else c.group(0), u)
            return u

        text = _URL_RE.sub(_one, text)
    if "=" in text and ("?" in text or "&" in text):
        text = _REL_QUERY_SECRET_RE.sub(_rel_query_sub, text)
    return text


_REL_QUERY_SECRET_RE = re.compile(
    r"(?i)((?<=[?&])(?:[A-Za-z0-9_.\-]*[_.\-])?"
    r"(?:api[_\-]?key|apikey|key|access[_\-]?token|refresh[_\-]?token|id[_\-]?token|auth[_\-]?token|"
    r"auth|token|secret|client[_\-]?secret|password|passwd|pass|pwd|sig|signature|session|sessionid|"
    r"sid|jwt|private[_\-]?token|access[_\-]?key|secret[_\-]?key)=)((?:[^&#;\s'\"`<>\\()]|" + _BS + r")+)")


def _rel_query_sub(c: "re.Match[str]") -> str:
    v = c.group(2)
    if (len(v) < 6 or _is_masked(v) or MASK_FILL in v or _FORMAT_PLACEHOLDER_RE.fullmatch(v)
            or _WEB_REF_RE.fullmatch(v)):
        return c.group(0)
    return c.group(1) + MASK_FILL


# Last pass over every output.
_RESIDUAL_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<name>[A-Za-z0-9_\-.]*(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|"
    r"access[_\-]?key|private[_\-]?key|credentials?)[A-Za-z0-9_\-]*)[\"']?[ \t]*(?:=>|=|:)[ \t]*@?[\"'`]?"
    r"(?P<v>[A-Za-z0-9+/_\-.=~]{16,512})")
_RESIDUAL_WORDS = ("key", "secret", "token", "passw", "pwd", "credential")


def _residual_value_ok(v: str) -> bool:
    core = v.rstrip("=.")
    if len(core) < 16 or _is_masked(core):
        return False
    if not (any(c.isdigit() for c in core) and any(c.isalpha() for c in core)):
        return False
    if core.lower().startswith(("http", "www.", "process.env", "os.environ", "env.", "self.", "this.",
                                "sha256", "sha1", "md5")):
        return False
    if re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*", core):
        return False
    if "/" in core and re.fullmatch(r"(?:\.{0,2}/)?[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+", core) \
            and not _random_looking(core):
        return False
    return _entropy(core) >= 3.0


_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_\-+/.]{20}")
_RESIDUAL_GATE_RE = re.compile(r"[=:>][ \t]*@?[\"'`]?[A-Za-z0-9+/_\-.=~]{16}")


def mask_residual_secrets(text: Any) -> Any:
    if not isinstance(text, str) or len(text) < 8:
        return text
    if len(text) > 20000:
        return _mask_residual(text)
    return _mask_residual_cached(text)


@functools.lru_cache(maxsize=8192)
def _mask_residual_cached(text: str) -> str:
    return _mask_residual(text)


def _mask_residual(text: str) -> str:
    out = mask_url_secrets(text)
    if ("PRIVATE KEY" in out or _TOKEN_RUN_RE.search(out)) and _QUICK_RE.search(out):
        out = _mask_formats(out)
    if len(out) >= 16 and ("=" in out or ":" in out):
        if _RESIDUAL_GATE_RE.search(out) and any(w in out.lower() for w in _RESIDUAL_WORDS):
            out = _RESIDUAL_ASSIGN_RE.sub(
                lambda m: (m.group(0)[: m.start("v") - m.start(0)] + mask_value(m.group("v")))
                if _residual_value_ok(m.group("v")) else m.group(0), out)
    return out


# Hashes and identities, never a value.
_GUARD_SKIP_KEYS = frozenset({"secret_sha256", "fingerprint", "fingerprint_mask_basis", "tracker_identity",
                              "binary_sha256", "sha256", "content_key", "ruleset_hash", "file_hash",
                              "partialFingerprints", "fingerprints"})


def mask_url_secrets_tree(node: Any, depth: int = 0) -> Any:
    if isinstance(node, str):
        return mask_residual_secrets(node)
    _guard_tree(node, depth)
    return node


def _guard_tree(node: Any, depth: int = 0) -> int:
    if depth > 60:
        return 0
    n = 0
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str):
                if k not in _GUARD_SKIP_KEYS:
                    new = mask_residual_secrets(v)
                    if new is not v and new != v:
                        node[k] = new
                        n += 1
            elif isinstance(v, (dict, list)) and k not in _GUARD_SKIP_KEYS:
                n += _guard_tree(v, depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                new = mask_residual_secrets(v)
                if new is not v and new != v:
                    node[i] = new
                    n += 1
            elif isinstance(v, (dict, list)):
                n += _guard_tree(v, depth + 1)
    return n


_WEB_CRED_NAME = (r"(?:pass(?:word|wd|phrase)?|pwd|secret(?:_?key)?|api[_\-]?key|apikey|access[_\-]?key|"
                  r"auth[_\-]?token|token|private[_\-]?key|client[_\-]?secret|credentials?|"
                  r"encryption[_\-]?key|crypto[_\-]?key|signing[_\-]?key|jwt[_\-]?secret|key|salt|"
                  r"session[_\-]?id|auth(?![a-z]))")
_HTTP_QUOTED_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-.])(?P<name>[A-Za-z0-9_\-.]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_\-]*)"
    r"\\?[\"']?\s*(?:=>|=|:|,|\()\s*@?(?P<obs>\\)?(?P<q>[\"'`])"
    r"(?P<v>(?:(?!(?P=q))[^\n\\]|(?P=q)(?![\s,;:)\]}>&|\\]|$)(?=[^\n]{0,512}(?P=q))|\\(?![\"'`nrt])|"
    r"(?(obs)(?!)|\\[\"'`])){1,512})"
    r"\\?(?P=q)(?!\s*\\?[\"']?\s*:(?!:))")
# `;`, `,`, brackets, `&` and `#` inside an unquoted value are part of it.
_UNQUOTED_HEAD = (r"(?i)(?:(?<![A-Za-z0-9_\-.])|(?<=\\[nrt]))(?P<name>[A-Za-z0-9_\-.]*?" + _WEB_CRED_NAME
                  + r"[A-Za-z0-9_\-]*)[ \t]*(?::=|=>|=|:(?!:))[ \t]*")
_UNQUOTED_BODY = r"(?!\\[nrt\"'])[^\s\"'`](?:(?!\\[nrt\"'])[^\s\"])*)"
_HTTP_UNQUOTED_ASSIGN_RE = re.compile(
    _UNQUOTED_HEAD + r"(?P<v>(?:(?P<lq>['`\"])(?![^\r\n]{0,512}(?P=lq)))?" + _UNQUOTED_BODY)
_HTTP_UNQUOTED_ASSIGN_STRICT_RE = re.compile(_UNQUOTED_HEAD + r"(?P<v>['`\"]?" + _UNQUOTED_BODY)
_CRED_LINE_RE = re.compile(
    r"(?im)^(?P<pre>[ \t]*(?:-[ \t]+)?(?:export[ \t]+|set[ \t]+|define\([ \t]*)?[\"']?)"
    r"(?P<name>[A-Za-z0-9_.\-/:@]*?" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)[\"']?"
    r"(?P<sep>[ \t]*(?::=|=>|=|:(?!:)|,)[ \t]*)(?P<v>[^\r\n]*[^\s])")
_ENV_LINE_RE = re.compile(
    r"(?im)^(?P<pre>[ \t]*ENV[ \t]+)(?P<name>[A-Za-z0-9_]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_]*)"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)(?P<v>[^\r\n]*[^\s])")
# <password>v</password>
_XML_CRED_RE = re.compile(
    r"(?i)<(?P<name>[A-Za-z0-9_:.\-]*?" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)(?:\s[^<>]*)?>"
    r"(?P<v>[^\r\n]*?)</(?P=name)\s*>")
_ELEM_CRED_NAME = r"(?!keywords?\b)(?P<name>[^\"'\s>]*?" + _WEB_CRED_NAME + r"[^\"'\s>]*)"
# Runs are bounded to keep the scan linear.
_ELEM_VALUE = (r"\b(?:value|content)\s*=\s*(?P<q>[\"'])?"
               r"(?P<v>(?(q)(?:(?!(?P=q))[^\n]){0,2048}|[^\s\"'`<>=]{1,2048}))(?(q)(?P=q))")
_ELEM_TAGS = r"(?P<tag>input|add|param|setting|property|entry|meta)"
_ELEM_NAME_ATTR = r"(?:name|key|property|itemprop)"
_ELEM_GAP = r"[^<>\n]{0,2048}?"
_INPUT_NAME_VALUE_RE = re.compile(
    r"(?i)<" + _ELEM_TAGS + r"\b" + _ELEM_GAP + r"\b" + _ELEM_NAME_ATTR + r"\s*=\s*[\"']?"
    + _ELEM_CRED_NAME + r"[\"']?(?:\s" + _ELEM_GAP + r")?" + _ELEM_VALUE)
_INPUT_VALUE_NAME_RE = re.compile(
    r"(?i)<" + _ELEM_TAGS + r"\b" + _ELEM_GAP + _ELEM_VALUE
    + _ELEM_GAP + r"\b" + _ELEM_NAME_ATTR + r"\s*=\s*[\"']?" + _ELEM_CRED_NAME)
_CLI_USER_RE = re.compile(
    r"(?i)\b(?:curl|wget|http|https|httpie|xh)\b[^\n|;&]{0,2048}?\s(?:-u|--user|--http-user)(?:[ \t]+|=)?[\"']?"
    r"[^\s:\"']+:(?P<name>)(?P<v>[^\s\"']+)")
_CLI_MYSQL_PW_RE = re.compile(
    r"(?i)\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|mysqlimport|mysqlshow)\b[^\n|;&]{0,2048}?"
    r"\s(?-i:-p)(?P<name>)(?P<v>[^\s\"']+)")
_BARE_P_RE = re.compile(r"(?:^|(?<=\s))-p(?P<name>)(?P<v>[^\s\"'`]{6,})")
_AUTHZ_IN_TEXT_RE = re.compile(
    r"(?i)\bauthorization[\"'\]]*\s*[:=]\s*[fbr]?[\"'`]?\s*(?:bearer|basic|token|apikey)\s+(?P<name>)"
    r"(?P<v>[^\s\"'`]+)")
# -p is a port for ssh and docker run, a password for docker login and mongo.
_CLI_LONG_OPT_RE = re.compile(
    r"(?<![\w-])(?:--(?:password|passwd|pass|auth|proxy-user|oauth2-bearer|http-password|"
    r"proxy-password|ftp-password|api-key|secret)|-(?:storepass|keypass|srcstorepass|deststorepass))"
    r"(?:[ \t]+|=)[\"']?(?P<name>)(?P<v>[^\s\"'-][^\s\"']*)")
_CLI_SHORT_OPT_RE = re.compile(r"(?<!\S)(?P<opt>-p|-a|-P|-w|-N)[ \t]*(?P<name>)(?P<v>[^\s\"'-][^\s\"']*)")
_CLI_CMD_RE = re.compile(
    r"\b(docker[ \t]+login|podman[ \t]+login|mongo|mongosh|mongodump|mongorestore|mongoexport|"
    r"mongoimport|az[ \t]+login|sshpass|redis-cli|http|https|zip|unzip|ssh-keygen|sqlcmd|bcp|ldapsearch|"
    r"ldapadd|ldapmodify|ldapdelete|ldappasswd)(?![\w-])")
_SHORT_OPT_OF = {"docker login": "-p", "podman login": "-p", "mongo": "-p", "mongosh": "-p",
                 "mongodump": "-p", "mongorestore": "-p", "mongoexport": "-p", "mongoimport": "-p",
                 "az login": "-p", "sshpass": "-p", "redis-cli": "-a", "http": "-a", "https": "-a",
                 "zip": "-P", "unzip": "-P", "ssh-keygen": "-P -N", "sqlcmd": "-P", "bcp": "-P", "ldapsearch": "-w", "ldapadd": "-w",
                 "ldapmodify": "-w", "ldapdelete": "-w", "ldappasswd": "-w"}
_SMB_USER_RE = re.compile(r"\b(?:smbclient|rpcclient|smbmap|smbget)\b[^\n|;&]{0,2048}?[ \t]-U[ \t]*[\"']?"
                          r"[^\s%\"']+%(?P<name>)(?P<v>[^\s\"']+)")
_POSITIONAL_PW_RE = re.compile(
    r"\b(?:htpasswd(?:[ \t]+-[a-zA-Z]+)*?[ \t]+-[a-zA-Z]*b[a-zA-Z]*(?:[ \t]+-[a-zA-Z]+)*[ \t]+\S+[ \t]+\S+|"
    r"net[ \t]+user[ \t]+\S+|rabbitmqctl[ \t]+(?:add_user|change_password)[ \t]+\S+)"
    r"[ \t]+[\"']?(?P<name>)(?P<v>[^\s\"'/][^\s\"']*)")
_PASSWORD_STDIN_RE = re.compile(
    r"\becho[ \t]+(?:-n[ \t]+)?[\"']?(?P<name>)(?P<v>[^\s\"'|]+)[\"']?[ \t]*\|[^\n|]{0,512}--password-stdin")
_INPUT_PASSWORD_TYPE_RE = re.compile(
    r"(?i)<(?P<tag>input)\b(?=[^<>\n]{0,2048}?\btype\s*=\s*[\"']?(?P<name>password)\b)" + _ELEM_GAP + _ELEM_VALUE)
_YAML_BLOCK_RE = re.compile(
    r"(?im)^(?P<ind>[ \t]*)(?:-[ \t]+)?[\"']?(?P<name>[A-Za-z0-9_.\-]*" + _WEB_CRED_NAME
    + r"[A-Za-z0-9_.\-]*)[\"']?[ \t]*:[ \t]*[|>][+\-]?[0-9]?[ \t]*(?:#[^\r\n]*)?\r?\n"
    r"(?P<v>(?:(?P=ind)[ \t]+[^\r\n]*(?:\r?\n|\Z))+)")
_ENV_SPACED_LINE_RE = re.compile(
    r"(?m)^(?P<pre>[ \t]*(?:export[ \t]+)?)(?=[A-Z0-9_]+=)(?P<name>[A-Z0-9_]*(?i:" + _WEB_CRED_NAME + r")[A-Z0-9_]*)="
    r"(?P<v>[^\s\"'`][^\r\n]*?[ \t][^\r\n]*?[^\s])(?=[ \t]+#|[ \t]*(?:\r?\n|\Z))")
_QUOTED_LINE_RE = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?(?P<name>[A-Za-z0-9_.\-]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)"
    r"[ \t]*[=:][ \t]*(?P<q>['\"`])(?P<v>[^\r\n]+)(?P=q)[ \t]*;?[ \t]*(?=\r?$)")
_SHOWN_SECRET_HEADER_RE = re.compile(
    r"(?im)^(?!access-control-)(?P<name>(?=[A-Za-z0-9]*-)[A-Za-z0-9\-]*(?:api-?key|token|secret|"
    r"passw(?:or)?d|pwd|credential|session-?id|(?<![a-z])auth(?![a-z])|private-key)[A-Za-z0-9\-]*)"
    r"[ \t]*:[ \t]*(?P<v>[^\r\n]*[^\s])")
_CODE_ATOM = (r"(?:'[^'\n]*'|\"[^\"\n]*\"|-?\d+(?:\.\d+)?|"
              r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*(?:\(\))?)")
_CODE_KW = r"(?:\*{0,2}[A-Za-z_]\w*[ \t]*=[ \t]*)?"
_CODE_ARGS1 = (r"\([ \t]*(?:" + _CODE_KW + _CODE_ATOM + r"(?:[ \t]*,[ \t]*" + _CODE_KW + _CODE_ATOM
               + r")*)?[ \t]*\)")
_CODE_ITEM = r"(?:" + _CODE_ATOM + r"(?:" + _CODE_ARGS1 + r")?)"
_CODE_ARGS = (r"\([ \t]*(?:" + _CODE_KW + _CODE_ITEM + r"(?:[ \t]*,[ \t]*" + _CODE_KW + _CODE_ITEM
              + r")*)?[ \t]*\)")
_CODE_INDEX = r"\[[ \t]*(?:'[^'\n]*'|\"[^\"\n]*\"|\d+)[ \t]*\]"
_CODE_SEG = r"(?:[a-z]{2,}(?:_[a-z]+)*|[a-z]+(?:[A-Z][a-z]+)+)"
_CODE_VALUE_RE = re.compile(
    r"(?:await\s+|new\s+)?(?:" + _CODE_SEG + r"(?:\??\." + _CODE_SEG + r")+|[a-z]{2,}(?:_[a-z]{2,})+)"
    r"(?:" + _CODE_ARGS + r"|" + _CODE_INDEX + r")"
    r"(?:\??\." + _CODE_SEG + r"|" + _CODE_ARGS + r"|" + _CODE_INDEX + r")*"
    r"[;,]?(?=[\s)\]}]|\Z)")
# The password runs to the last '@'.
_WEB_URI_CRED_RE = re.compile(
    r"(?i)\b(?P<pre>[a-z][a-z0-9+.\-]{1,15}://(?P<user>[^\s:@/'\"`<>]*):)(?P<v>[^\s\"]+)@"
    r"(?P<host>[^\s@'\"`<>/:?#]+)")
_STRONG_CRED_NAME_RE = re.compile(
    r"(?i)pass(?:word|wd|phrase)|^pass$|[_\-.]pass$|pwd|secret|token|credential|api[_\-]?key|apikey|"
    r"access[_\-]?key|private[_\-]?key|salt|session[_\-]?id|(?:^|[_\-.:/])auth$|(?-i:[A-Z0-9]_KEY$)")
_SECRET_HEADER_RE = re.compile(
    r"(?im)^(?!access-control-)((?:proxy-)?authorization|[A-Za-z0-9\-]*(?:api-?key|token|secret|passw(?:or)?d|"
    r"pwd|credential|session-?id|(?<![a-z])auth(?![a-z])|private-key|signature)[A-Za-z0-9\-]*)"
    r"([ \t]*:[ \t]*)([^\r\n]+)")
_COOKIE_HEADER_RE = re.compile(r"(?im)^(cookie|set-cookie)([ \t]*:[ \t]*)([^\r\n]+)")
_AUTHZ_HEADER_RE = re.compile(r"(?im)^((?:proxy-)?authorization)([ \t]*:[ \t]*)([^\r\n]+)")
_ASSIGN_QUICK = ("pass", "pwd", "secret", "token", "key", "credential", "auth", "salt", "session", "://")
_HEADER_QUICK = ("auth", "cookie", "key", "token", "secret", "passw", "pwd", "credential", "session",
                 "signature")
_ATTACK_RE = re.compile(
    r"(?i)(?:'|%27|\"|%22|`)(?:(?:\s|%20|\+)+(?:or|and|union|select|order(?:\s|%20|\+)+by)\b|"
    r"(?:or|and|union|select)(?=\s|%20|\+(?:['\"(]|\d+\s*=)|\(\s*(?:['\"\d(]|select\b|sleep\b|case\b|if\b)|['\"]\d+['\"]?\s*=|['\"]+\s*=))|"
    r"^[\w.\-]*(?:'|%27)(?:\s|%20|\+)*(?:;|\)|--|#|/\*|%23|%3b|%29|%2d%2d)(?:[\s);#\-*/]|%23|%2d|%3b|%29)*"
    r"(?:\s|%20|\+*$|(?=(?:or|and|waitfor|select|drop|insert|update|delete|exec|declare|union|"
    r"shutdown|having|group|order)\b|(?:alert|prompt|confirm|eval|print)\s*\())|"
    r"(?:'|\")\w{1,8}(?:'|\")\s*=\s*(?:'|\")\w|\bunion\b.{0,20}\bselect\b|"
    r"\b(?:sleep|benchmark|pg_sleep|dbms_pipe\.receive_message)\s*\(|waitfor\s+delay|(?:\.\./|\.\.\\){2,}|"
    r"\.\./(?:etc|windows|boot|proc)\b|(?:\.\.%2f|%2e%2e%2f){2,}|<\s*/?\s*(?:script|img|svg|iframe|body|details)(?=[\s/>])|%3c\s*(?:script|img|svg)|"
    r"\bon(?:error|load|mouseover|focus)\s*=|javascript:|\$\{jndi:|(?:^|(?<=[\s'\"$]))\{\{[^{}\n]{1,40}\}\}(?!\w)|(?<![\w$#])[$#]\{\s*\d+\s*[*+]\s*\d+\s*\}(?!\w)|"
    r"^[\w.\-:/'\" ]*(?:;|\||&&|`|\$\()\s*(?-i:id|ls|cat|whoami|sleep|ping|curl|wget|uname|nslookup)(?:\s|$|`|\))|"
    r"/etc/passwd|"
    r"win\.ini|\bor\s+\d+\s*=\s*\d+|\bxp_cmdshell\b|\[\$(?-i:ne|gt|gte|lt|regex|where|nin)\]|\\?\"\$(?-i:ne|gt|gte|lt|regex|where|nin)\\?\"")
_WEB_REF_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_.:\-]*(?::-[^}\s]*)?\}|\$[A-Z_][A-Z0-9_]*|%\([a-z_]+\)s|%[@sdifu]|"
    r"\{\{\s*[\w.|\s]+\}\}|<%=?\s*[\w.()\[\]'\" ]+%>|@[a-z][a-z0-9_.\-]*@|"
    r"(?:process\.env|os\.environ|getenv|env|config|settings|secrets|vars|this|self)[.\[(][\w.\[\]'\"()]*")
_WEB_PLACEHOLDER_RE = re.compile(
    r"(?i)#?(?:(?:your|my|the|some|enter|insert|replace)[_\-. ]?)?(?:pass(?:word)?|secret|token|api[_\-]?key|key|"
    r"value)?[_\-. ]?(?:here|goes[_\-. ]?here|placeholder|example|changeme|change[_\-]me|dummy|sample|redacted|"
    r"xxx+|todo|fixme)|#?change[_\-]?(?:me|it|this)|x{3,}|\*{3,}|\.{3,}|<[A-Za-z][\w \-]*>|"
    r"\[[A-Za-z][\w \-]*\]|\{[A-Za-z][\w \-]*\}|your[_\-][\w\-]+|[\w\-]*_here|true|false|null|none|nil|"
    r"undefined|string|password|secret|token|api_?key|key|value|required|optional")
_WEB_PATH_RE = re.compile(r"(?:\.{0,2}/[a-z0-9_.\-]+){2,}/?|"
                          r"(?:\.{0,2}/[A-Za-z0-9_.\-]+){2,}\.(?:pem|key|crt|cer|json|ya?ml|txt|conf|env|p12|jks|ini)")


def _fully_masked(v: str) -> bool:
    """`***` inside a value is not a mask."""
    if MASK_FILL not in v:
        return False
    core = v.strip(" \"'`,;")
    head, tail = core.find(MASK_FILL), len(core) - core.rfind(MASK_FILL) - len(MASK_FILL)
    return head <= 4 and tail <= 4 and len(core.replace(MASK_FILL, "")) <= 8


def _secret_head(h: str) -> bool:
    classes = sum((any(c.islower() for c in h), any(c.isupper() for c in h), any(c.isdigit() for c in h)))
    return (len(h) >= 12 and classes >= 2) or _random_looking(h) or (len(h) >= 24 and _entropy(h) >= 4.0)


_STRING_END_RE = re.compile(r"[=:\s]?([^'\"`\s]+)['\"`][;),\s]*$")
_LITERAL_END_RE = re.compile(r"[=:\s]?[^'\"`\s]+['\"`][;)]*\s*$")


def _attack_search(s: str) -> Any:
    m = _ATTACK_RE.search(s)
    if m:
        lit = _STRING_END_RE.match(s)
        if lit and (_secret_head(lit.group(1)) or _LITERAL_END_RE.match(s)):
            return None
    return m


_WRAPPED_RE = re.compile(r"<([^<>]+)>|\{\{([^{}]+)\}\}|\{([^{}]+)\}|\[([^\[\]]+)\]")
_PLACEHOLDER_WORDS_RE = re.compile(
    r"(?:[A-Z]?[a-z]+\d*(?:[a-z]+\d*)*|\d+[a-z]+\d*|[A-Z][A-Z0-9]*|\d+)(?:[-_ .](?:[A-Z]?[a-z]+\d*(?:[a-z]+\d*)*|\d+[a-z]*\d*|[A-Z][A-Z0-9]*|\d+))*")


def _wrapped_secret(core: str) -> bool:
    m = _WRAPPED_RE.fullmatch(core)
    inner = next((g for g in m.groups() if g), "") if m else ""
    if not inner or _PLACEHOLDER_WORDS_RE.fullmatch(inner.strip()):
        return False
    if not re.fullmatch(r"[A-Za-z0-9_\-.+]+", inner):
        return False
    return bool(inner) and (_secret_head(inner) or (
        len(inner) >= 6 and not re.search(r"[\s_\-]", inner)
        and any(c.isdigit() for c in inner) and any(c.isalpha() for c in inner)))


def _shown_value_ok(name: str, v: str) -> bool:
    v = v.strip()
    if len(v) < 6 or _fully_masked(v):
        return False
    core = v.lstrip("#")
    if not core or core[0].isspace():
        return False
    if _wrapped_secret(core):
        return True
    if _attack_search(v) or _WEB_REF_RE.fullmatch(v) or _WEB_PLACEHOLDER_RE.fullmatch(core):
        return False
    if re.match(r"(?i)https?://", v) and "@" not in v:
        return False
    if _WEB_PATH_RE.fullmatch(v):
        return False
    if _STRONG_CRED_NAME_RE.search(name):
        return True
    return _random_looking(v) or (len(v) >= 24 and _entropy(v) >= 4.0)


def _value_ok(name: str, v: str, strict: bool) -> bool:
    if strict:
        return bool(v.strip()) and not _fully_masked(v)
    return _shown_value_ok(name, v)


_CODE_WORDS = frozenset("""
get set has put pop add read load open dump dumps loads parse format join split strip lower upper
env environ getenv config settings conf options opts value values items item request req response
res resp form args params param query body json data headers header session sessions store storage
local cache vault manager client service provider encode decode encrypt decrypt sign verify hash
hashpw digest hmac gensalt random urandom uuid hex bytes urlsafe generate create make new build
fetch find lookup resolve require file files path write text content string str int float bool len
list dict map filter user users current self this window document process global globals app
application crypto cipher fernet jwt bcrypt argon hashlib base64 bin cleaned field fields attr
attrs getattr getitem name names default defaults safe raw input output os fs sys db item
""".split())
_CODE_ROOTS = frozenset("""
os fs sys request req response res resp window document self this config settings conf app current
process jwt bcrypt json crypto hashlib base64 fernet local session storage environ flask django
form args params data user cache client db
""".split())
_CODE_PIECE_RE = re.compile(r"[A-Z]?[a-z]+")
_CRED_PIECES = frozenset(("secret", "secrets", "password", "passwd", "pass", "pwd", "token", "tokens",
                          "key", "keys", "auth", "credential", "credentials", "apikey"))


def _code_words_ok(code: str) -> bool:
    callee = re.split(r"[(\[]", code, 1)[0]
    callee = re.sub(r"^(?:await|new)\s+", "", callee)
    pieces = [p.lower() for p in _CODE_PIECE_RE.findall(callee)]
    if sum(1 for p in pieces if p in _CODE_WORDS) < 2 or any(p in _CRED_PIECES for p in pieces):
        return False
    if "." in callee:
        root = _CODE_PIECE_RE.findall(callee.split(".", 1)[0])
        if not root or root[0].lower() not in _CODE_ROOTS:
            return False
    for ident in re.findall(r"(?<![\w'\"$])[A-Za-z_$][\w$]*", code[len(callee):]):
        if not re.fullmatch(r"[a-z]+(?:_[a-z]+)*|[a-z]+(?:[A-Z][a-z]+)+|[A-Z][A-Z_]*[A-Z]|True|False|None", ident):
            return False
    return True


_ENV_NAME_RE = re.compile(r"[A-Z0-9_]+")
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+")
_NUMERIC_ARG_RE = re.compile(r"[\[(][ \t]*-?\d+(?:\.\d+)?[ \t]*[\])]")
_ANY_ARG_RE = re.compile(r"[\[(]")


def _code_value(text: str, vs: int, ve: int, name: str, rx: "re.Pattern[str]") -> bool:
    if rx is _SHOWN_SECRET_HEADER_RE or _ENV_NAME_RE.fullmatch(name) or _HEADER_NAME_RE.fullmatch(name):
        return False
    m = _CODE_VALUE_RE.match(text, vs)
    if not m or m.end() < ve:
        return False
    code = m.group(0)
    if not _code_words_ok(code):
        return False
    n_args = len(_ANY_ARG_RE.findall(code))
    return n_args > len(_NUMERIC_ARG_RE.findall(code))


_ATTACK_WINDOW = 40
_QUOTED_RXS = (_HTTP_QUOTED_ASSIGN_RE, _QUOTED_LINE_RE, _XML_CRED_RE, _INPUT_NAME_VALUE_RE,
               _INPUT_VALUE_NAME_RE, _INPUT_PASSWORD_TYPE_RE)


def _attack_around(text: str, vs: int, ve: int, past: bool = True) -> bool:
    if _attack_search(text[max(0, vs - 1):ve + 1]):
        return True
    if not past:
        return False
    if not re.search(r"['\"`]|%27", text[vs:ve]):
        return False
    tail = text[vs:ve + _ATTACK_WINDOW].split("\n", 1)[0].split("\r", 1)[0]
    m = _attack_search(tail)
    if not (m and len(tail) > ve - vs and m.start() < ve - vs):
        return False
    head = re.split(r"['\"`;|&]|\$\(|\s", tail, 1)[0]
    return not _secret_head(head)


_PROSE_WORDS = frozenset((
    "a", "an", "the", "is", "are", "was", "not", "no", "in", "on", "of", "to", "for", "by", "at",
    "be", "must", "should", "required", "optional", "missing", "present", "set", "before", "after",
    "when", "if", "with", "without", "default", "characters", "chars", "seconds", "minutes",
    "hours", "days", "endpoint", "endpoints", "request", "requests", "header", "only"))


def _prose(v: str) -> bool:
    toks = v.split()
    if len(toks) < 3:
        return False
    if not all(re.fullmatch(r"[a-z]+[.,;:]?|\d+|/[\w/.\-{}]*", t) for t in toks):
        return False
    return any(t.strip(".,;:") in _PROSE_WORDS for t in toks)


def _mask_pass(text: str, rx: "re.Pattern[str]", strict: bool, label_spaces: bool = False,
               name_override: Optional[str] = None, gate: Any = None) -> str:
    out, last, pos = [], 0, 0
    while True:
        m = rx.search(text, pos)
        if not m:
            break
        v = m.group("v")
        vs, ve = m.span("v")
        name = name_override or m.group("name") or ""
        if gate is not None and not gate(v, m):
            pos = m.end()
            continue
        if name.lower() == "accesskey" and len(v.strip()) <= 3:
            pos = m.end()
            continue
        if not strict and _code_value(text, vs, ve, name, rx):
            pos = m.end()
            continue
        if not strict and not _wrapped_secret(v.strip()) and _attack_around(text, vs, ve, rx not in _QUOTED_RXS):
            pos = m.end()
            continue
        if not strict and rx in (_SHOWN_SECRET_HEADER_RE, _ENV_SPACED_LINE_RE) and _prose(v):
            pos = m.end()
            continue
        if label_spaces and not strict and any(c.isspace() for c in v.strip()):
            pos = m.end()
            continue
        if _value_ok(name, v, strict):
            out.append(text[last:vs])
            out.append(MASK_FILL if strict else mask_value(v))
            last = ve
        pos = max(ve, m.start("v") + 1, (m.start("name") + 1) if m.group("name") else 0)
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _yaml_block_pass(text: str, strict: bool) -> str:
    if "|" not in text and ">" not in text:
        return text

    def _one(m: "re.Match[str]") -> str:
        lines = m.group("v").splitlines(keepends=True)
        if not strict and not _shown_value_ok(m.group("name"), " ".join(x.strip() for x in lines)):
            return m.group(0)
        out = []
        for ln in lines:
            body = ln.rstrip("\r\n")
            core = body.strip()
            if core and not _fully_masked(core):
                body = body[:len(body) - len(body.lstrip())] + MASK_FILL
            out.append(body + ln[len(ln.rstrip("\r\n")):])
        return m.group(0)[:m.start("v") - m.start(0)] + "".join(out)

    return _YAML_BLOCK_RE.sub(_one, text)


def _uri_pass(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text

    def _one(m: "re.Match[str]") -> str:
        v = m.group("v")
        if _fully_masked(v) or _WEB_REF_RE.fullmatch(v) \
                or (_WEB_PLACEHOLDER_RE.fullmatch(v) and not _wrapped_secret(v)) \
                or _IMAGE_REF_RE.match(m.group(0)) \
                or _DIGEST_AFTER_RE.match(m.group("host") + ":"):
            return m.group(0)
        head = v.split("/", 1)[0]
        if "/" in v and head.isdigit() and len(head) <= 5 and "." in m.group("user"):
            return m.group(0)
        return m.group("pre") + MASK_FILL + "@" + m.group("host")

    return _WEB_URI_CRED_RE.sub(_one, text)


def _cli_value(v: str, m: Any = None) -> bool:
    core = v.strip().strip("\"'`")
    if not core or _fully_masked(core):
        return False
    if re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%|\$\(.*\)|\{\{[^{}]*\}\}", core):
        return False
    if re.fullmatch(r"[a-z]+|[A-Z][A-Z_]*[A-Z]", core):
        return False
    if (_WEB_PLACEHOLDER_RE.fullmatch(core) or _WEB_REF_RE.fullmatch(core)) and not _wrapped_secret(core):
        return False
    return True


def _cli_opt_value(v: str, m: Any = None) -> bool:
    """Not a word from a log, a key=value spec, a file or a port."""
    core = v.strip().strip("\"'")
    if core == "*" or re.fullmatch(r"[A-Z][a-z]+|\d{2,5}", core):
        return False
    if re.search(r"(?:^|,)(?:id|src|source|type|env|target)=", core):
        return False
    if "/" in core or re.search(r"\.(?:pem|crt|cer|key|p12|pfx|json|txt|jks|keystore)$", core, re.I):
        return False
    return _cli_value(core)


def _short_opt_value(v: str, m: Any) -> bool:
    """Every option of the command is checked: `ssh-keygen -P old -N new`."""
    text = m.string
    seg_start = max(text.rfind(c, 0, m.start()) for c in "\n|;&") + 1
    cmds = _CLI_CMD_RE.findall(text, max(seg_start, m.start() - 2048), m.start())
    if not cmds:
        return False
    cmd = re.sub(r"[ \t]+", " ", cmds[-1].lower())
    return m.group("opt") in _SHORT_OPT_OF.get(cmd, "").split() and _cli_opt_value(v)


def _cli_pass(text: str, strict: bool) -> str:
    low = text.lower()
    if "-u" in low or "--user" in low:
        text = _mask_pass(text, _CLI_USER_RE, strict, name_override="password", gate=_cli_value)
    if "-p" in low:
        text = _mask_pass(text, _CLI_MYSQL_PW_RE, strict, name_override="password", gate=_cli_value)
        text = _mask_pass(text, _BARE_P_RE, strict, name_override="password", gate=_bare_p_value)
    if "authorization" in low:
        text = _mask_pass(text, _AUTHZ_IN_TEXT_RE, strict, name_override="token", gate=_cli_value)
    if "-" in low:
        text = _mask_pass(text, _CLI_LONG_OPT_RE, strict, name_override="password", gate=_cli_opt_value)
        text = _mask_pass(text, _CLI_SHORT_OPT_RE, strict, name_override="password", gate=_short_opt_value)
        if "-u" in low:
            text = _mask_pass(text, _SMB_USER_RE, strict, name_override="password", gate=_cli_value)
    if "htpasswd" in low or "net user" in low or "rabbitmqctl" in low:
        text = _mask_pass(text, _POSITIONAL_PW_RE, strict, name_override="password", gate=_cli_opt_value)
    if "--password-stdin" in low:
        text = _mask_pass(text, _PASSWORD_STDIN_RE, strict, name_override="password", gate=_cli_value)
    return text


def _bare_p_value(v: str, m: Any = None) -> bool:
    core = v.strip()
    if re.search(r"[:/]", core) or re.fullmatch(r"[\d.\-]+|[A-Za-z]+", core):
        return False
    digits = sum(c.isdigit() for c in core)
    letters = sum(c.isalpha() for c in core)
    return _cli_value(core) and (_secret_head(core) or (letters >= 3 and digits >= 2))


_EXPLICIT_CRED_NAME_RE = re.compile(
    r"(?i)(?:passw(?:or)?d|pwd)(?:[-_.]?(?:confirm(?:ation)?|again|repeat|new|old|current|2))?\]?$"
    r"|(?:secret|token|api[-_]?key)\]?$")


def _elem_value(v: str, m: Any) -> bool:
    core = v.strip()
    if not core:
        return False
    if re.search(r"\s", core):
        name = (m.group("name") or "").lower() if "name" in m.groupdict() else ""
        return bool(name == "password" and m.re is _INPUT_PASSWORD_TYPE_RE
                    or _EXPLICIT_CRED_NAME_RE.search(name))
    if re.match(r"pk_(?:live|test)_|sb_publishable_|pk\.ey", core):  # rk_ is secret
        return False
    tag = (m.group("tag") or "").lower() if "tag" in m.groupdict() else ""
    if tag == "meta" and re.fullmatch(r"[a-z][a-z\-]*|\d+", core):
        return False
    return True


def mask_assignments(text: Any, strict: bool = False) -> Any:
    if not isinstance(text, str) or not text:
        return text
    text = _cli_pass(text, strict)
    low = text.lower()
    if not any(t in low for t in _ASSIGN_QUICK):
        return text
    out = _uri_pass(text)
    out = _yaml_block_pass(out, strict)
    if strict:
        out = _mask_pass(out, _CRED_LINE_RE, strict)
    else:
        out = _mask_pass(out, _ENV_SPACED_LINE_RE, strict)
        out = _mask_pass(out, _QUOTED_LINE_RE, strict, label_spaces=True)
    out = _mask_pass(out, _ENV_LINE_RE, strict)
    if "<" in out:
        out = _mask_pass(out, _XML_CRED_RE, strict)
        low_out = out.lower()
        if ("value" in low_out or "content" in low_out) and any(
                t in low_out for t in ("<input", "<add", "<param", "<setting", "<property", "<entry", "<meta")):
            egate = None if strict else _elem_value
            out = _mask_pass(out, _INPUT_NAME_VALUE_RE, strict, gate=egate)
            out = _mask_pass(out, _INPUT_VALUE_NAME_RE, strict, gate=egate)
            out = _mask_pass(out, _INPUT_PASSWORD_TYPE_RE, strict, gate=egate)
    out = _mask_pass(out, _HTTP_QUOTED_ASSIGN_RE, strict, label_spaces=True)
    return _mask_pass(out, _HTTP_UNQUOTED_ASSIGN_STRICT_RE if strict else _HTTP_UNQUOTED_ASSIGN_RE, strict)


def _mask_cookie_pairs(value: str, first_only: bool) -> str:
    parts = value.split(";")
    for i, p in enumerate(parts):
        if first_only and i > 0:
            break
        name, eq, v = p.partition("=")
        if eq and len(v.strip()) >= 4 and not _fully_masked(v):
            parts[i] = name + eq + MASK_FILL
    return ";".join(parts)


def mask_http_headers(text: Any, strict: bool = True) -> Any:
    if not isinstance(text, str) or not text:
        return text
    low = text.lower()
    if not any(t in low for t in _HEADER_QUICK):
        return text

    def _hdr(m: "re.Match[str]") -> str:
        v = m.group(3)
        if _fully_masked(v):
            return m.group(0)
        scheme, sp_, rest = v.partition(" ")
        if sp_ and m.group(1).lower().endswith("authorization") and rest.strip():
            return m.group(1) + m.group(2) + scheme + " " + MASK_FILL
        return m.group(1) + m.group(2) + MASK_FILL

    text = (_SECRET_HEADER_RE if strict else _AUTHZ_HEADER_RE).sub(_hdr, text)
    if not strict:
        text = _mask_pass(text, _SHOWN_SECRET_HEADER_RE, strict)
    return _COOKIE_HEADER_RE.sub(
        lambda m: m.group(1) + m.group(2) + _mask_cookie_pairs(m.group(3), m.group(1).lower() == "set-cookie"),
        text)


def mask_http_text(text: Any, strict: bool = False) -> Any:
    if not isinstance(text, str) or not text:
        return text
    return mask_text(mask_assignments(mask_http_headers(text, strict=strict), strict=strict))


_SECRET_ID_RE = re.compile(
    r"(?i)(?:^|[._\-/])secrets?[._\-/]|hard[-_ ]?coded[-_ ]?(?:secret|api[-_ ]?key|password|passwd|credential|"
    r"token|key|crypto|encryption|private|jwt|symmetric|aes|session)|generic[-_]high[-_]entropy|"
    r"credentials?[-_]in[-_]uri|detected[-_]private[-_]key|private[-_]key[-_](?:file|encrypted|block)|"
    r"pgp[-_]private[-_]key|aws[-_](?:secret|access)[-_]key|enhanced_auth_aws_key|"
    r"api[-_]?key[-_](?:exposed|leak|found)|exposed[-_](?:secret|api[-_]?key|credential|token)|"
    r"leaked[-_](?:secret|key|credential|token)|^and-s-0(?:09|10)$|^secret$|^hardcoded_credentials?$|"
    r"use_of_hard-coded_(?:credentials|cryptographic_key|password)|bcrypt[-_]hash[-_]hardcoded|"
    r"container_secret|cred_hardcoded")
_SECRET_TITLE_RE = re.compile(
    r"(?i)\b(?:hard-?coded|embedded|exposed|leaked|plaintext)\b[^.\n]{0,40}\b(?:secrets?|api[\s_-]?keys?|passwords?|"
    r"credentials?|tokens?|private keys?|access keys?|encryption keys?|crypto(?:graphic)? keys?|"
    r"jwt(?: sign(?:ing)?)? secrets?|symmetric (?:encryption )?keys?|secret keys?)\b|"
    r"^(?:potential )?(?:api key|secret|private key|access key|token) (?:found|detected)|"
    r"\b(?:api key|secret|token|private key|access key id?)\b[^.\n]{0,20}\b(?:found|detected) "
    r"(?:in|hardcoded)|^generic high entropy assignment$|^credentials embedded in url$|^potential secret")
_SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-547"}
_NOT_SECRET_RE = re.compile(
    r"(?i)^\.?env file|\bfile (?:in|committed to) (?:the )?repositor|\blog(?:s|ged|ging)?\b|logcat|password[- ]?hash|hash(?:ing|ed)? (?:of|for) password|"
    r"md5|sha-?1|login\.defs|sudo|\bssh\b|grub|bootloader|pam_|world-readable|permissions? on|"
    r"plaintext (?:password )?storage|stored in (?:plain|clear)|sharedpreferences|shared[-_ ]?prefs?\b|"
    r"userdefaults|keystore usage|"
    r"password (?:field|policy|strength|age|reset)|autocomplete|input type|keyboard cache|"
    r"secure ?text ?entry|clipboard|backup")


def _s(v: Any) -> str:
    return v if isinstance(v, str) else ("" if v is None else str(v))


def _ids_of(f: Dict[str, Any]) -> List[str]:
    out = []
    for k in ("rule_id", "check_id", "type", "vulnerability_type", "vuln_type", "vuln_id", "id",
              "template_id", "template-id", "category"):
        v = f.get(k)
        if isinstance(v, str) and v:
            out.append(v)
    return out


def _cwes_of(f: Dict[str, Any]) -> List[str]:
    vals: List[str] = []
    for k in ("cwe", "cwe_id", "cwe_ids", "cwes"):
        v = f.get(k)
        if isinstance(v, (list, tuple)):
            vals.extend(_s(x) for x in v)
        elif v:
            vals.append(_s(v))
    out = []
    for v in vals:
        for m in re.finditer(r"(?i)CWE[-_ ]?(\d+)", v):
            out.append("CWE-" + m.group(1))
        if v.strip().isdigit():
            out.append("CWE-" + v.strip())
    return out


_DETECTOR_SECRET_DESC_RE = re.compile(
    r"(?i)^found potential (?:api key|password|secret key|secret|token|access token|private key|"
    r"client secret|credentials?) in\b")
_DETECTOR_SECRET_TYPES = {"api key", "password", "secret key", "secret", "token", "access token",
                          "private key", "client secret", "credential", "credentials"}


_GLUED_CRED_RE = re.compile(
    r"(?i)(?:api[_\-]?key|apikey|secret[_\-]?key|secretkey|password|passwd|pwd|token)[A-Za-z0-9_\-]*"
    r"[ \t]*(?:[=:\"'][ \t]*)+(?P<v>[^\s\"'`,;&<>\\(){}\[\]]{6,512})")


_BARE_VALUE_RE = re.compile(r"[A-Za-z0-9+/_\-.!@#$%^&*~]+")


def _detector_says_secret(f: Dict[str, Any]) -> bool:
    if _DETECTOR_SECRET_DESC_RE.search(_s(f.get("description")).strip()):
        return True
    td = f.get("technical_details")
    dt = td.get("data_type") if isinstance(td, dict) else None
    return isinstance(dt, str) and dt.strip().lower() in _DETECTOR_SECRET_TYPES \
        and "exposure" in _s(f.get("type") or f.get("title")).lower()


def is_secret_finding(f: Any) -> bool:
    if not isinstance(f, dict):
        return False
    if f.get("secret_presentation") or f.get("secret_public_by_design"):
        return True
    if str(f.get("platform") or "").lower() == "host" or str(f.get("scan_mode") or "") == "ssh":
        return False
    title = _s(f.get("title") or f.get("name"))
    ids = _ids_of(f)
    ev = f.get("evidence")
    if isinstance(ev, dict) and ev.get("kind") == "secret":
        return True
    if any(_NOT_SECRET_RE.search(x) for x in [title] + ids):
        return False
    if any(_SECRET_ID_RE.search(x) for x in ids):
        return True
    if title and _SECRET_TITLE_RE.search(title):
        return True
    if _detector_says_secret(f):
        return True
    cwes = set(_cwes_of(f))
    if cwes & _SECRET_CWES and not re.search(r"(?i)\b(?:url|https?|cleartext|ssl|tls|certificate)\b", title):
        return True
    ev = f.get("evidence")
    if isinstance(ev, dict) and ev.get("kind") == "secret":
        return True
    return False


_VALUE_KEYS = ("secret_value", "matched_value", "matched_secret", "raw_value", "raw_secret",
               "secret", "Secret", "match", "Match", "matched", "matched_string", "key_value",
               "extracted_value", "secret_match", "value", "token", "literal", "string_value")
# Shown text that may hold the value.
_TEXT_KEYS = ("code_snippet", "snippet", "code", "vulnerable_code", "sink", "evidence",
              "evidence_text", "context", "line_content", "matched_line", "details", "detail",
              "proof", "message", "description", "title", "name", "extra", "matcher_name",
              "extracted_results", "extracted-results", "data", "value_preview", "raw",
              "remediation", "recommendation", "impact", "summary", "ai_explanation",
              "explanation", "customer_summary", "triage_reason", "reason", "notes", "Match",
              "match", "lines", "content", "request", "response", "curl_command", "location")
_IDENTITY_KEYS = {"file", "file_path", "path", "filename", "rule_id", "check_id", "id", "vuln_id",
                  "tracker_identity", "registry_rule", "references", "reference", "links", "link",
                  "see_also",
                  "type", "vulnerability_type", "vuln_type", "cwe", "cwe_id", "owasp", "masvs",
                  "masvs_id", "fingerprint", "secret_sha256", "fingerprint_mask_basis",
                  "fingerprint_basis", "line", "line_number", "start_line", "end_line", "severity",
                  "category", "platform", "component", "activity", "service", "class", "class_name",
                  "function", "function_name", "method", "url", "endpoint", "parameter", "param",
                  "template_id", "template-id", "host", "package", "package_name", "scan_id",
                  "secret_client_context", "secret_presentation", "secret_kind",
                  "secret_match_basis", "secret_confidence", "secret_masked", "secret_location"}


_SNIPPET_KEYS = ("code_snippet", "snippet", "code", "vulnerable_code", "sink", "evidence",
                 "evidence_text", "context", "context_lines", "line_content", "matched_line",
                 "lines", "content", "location", "match", "Match", "matched", "matched_string",
                 "raw", "detection_context", "match_info",
                 "technical_details", "sample_locations", "detected_instances")

# Prose, never read as "name: value".
_PROSE_KEYS = {"notes", "note", "proof", "reason", "why", "message", "description", "remediation",
               "recommendation", "refutations", "refuted_by", "preconditions", "scope", "provider",
               "validator", "masked_value", "kind", "engine", "engine_version", "title", "name",
               "detector_title", "title_fr", "description_fr", "remediation_fr",
               "recommendation_fr", "severity_rationale", "severity_rationale_fr", "secret_kind",
               "secret_match_basis", "secret_confidence", "secret_masked", "secret_location",
               "pattern_type", "pattern", "regex", "detection_method", "detection_methods",
               "data_type", "detected_patterns", "affected_components", "implementation_status",
               "exposure_analysis", "impact", "summary"}


def _code_strings(v: Any, depth: int = 0) -> Iterable[str]:
    if depth > 20:
        return
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            if k not in _PROSE_KEYS and (k not in _IDENTITY_KEYS or k == "location"):
                yield from _code_strings(x, depth + 1)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _code_strings(x, depth + 1)


_WORDING_KEYS = {"title_fr", "description_fr", "remediation_fr", "recommendation_fr",
                 "severity_rationale", "severity_rationale_fr", "detector_title",
                 "secret_tested", "is_secret", "secret_public_by_design", "original_severity",
                 "secret_length", "secret_masked", "secret_location"}


def _location_str(node: Dict[str, Any], k: str) -> bool:
    if k == "location" and isinstance(node.get(k), str):
        if "://" in node[k] and "@" in node[k]:
            node[k] = mask_url_secrets(node[k])
        return True
    return False


def _skip_key(k: str, v: Any) -> bool:
    if k == "location":
        return isinstance(v, str)
    return k in _IDENTITY_KEYS


def _strings(v: Any) -> Iterable[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            if k not in _IDENTITY_KEYS or k == "location":
                yield from _strings(x)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _strings(x)


def _strip_trunc(v: str) -> str:
    v = v.strip()
    for tail in ("...", "\u2026"):
        if v.endswith(tail) and len(v) > len(tail) + 3:
            v = v[: -len(tail)]
    return v


def _plausible_value(v: str) -> bool:
    v = v.strip()
    if len(v) < 4 or _is_masked(v):
        return False
    if re.fullmatch(r"(?i)(?:true|false|null|none|nil|undefined|string|password|secret|token|"
                    r"api_?key|key|value|\$\{?\w+\}?|%[sd@])", v):
        return False
    if _PLACEHOLDER_RE.fullmatch(v):
        return False
    if _PEM_MARK_RE.search(v):
        return False
    return True


_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:my|your|the|some|a|an|enter|insert|replace|put|add)?[_\-. ]?(?:own[_\-. ]?)?"
    r"(?:pass(?:word|wd|phrase)?s?|pwd|secret(?:[_\-]?key)?s?|tokens?|api[_\-]?keys?|keys?|credentials?)"
    r"(?:[_\-. ]?(?:here|goes[_\-. ]?here|placeholder|example|value))?"
    r"|change[_\-]?(?:me|it|this)|example|placeholder|dummy|sample|redacted|test(?:ing)?|"
    r"x{3,}|\*{3,}|\.{3,}|<[^>]*>|\[[^\]]*\]|\{[^}]*\}|your[_\-][\w\-]+|[\w\-]*_here")


_CODE_LITERAL_RE = re.compile(r"[\"'`]([^\"'`\n]{4,512})[\"'`]")
_NAME_LITERAL_RE = re.compile(
    r"[a-z]+(?:[_\-.][a-z]+)+|(?i:utf-?(?:8|16|32)|us-ascii|ascii|iso-8859-\d+|aes|des|desede|rsa|ec|"
    r"hmac[a-z0-9]*|sha-?\d+|md5|pbkdf2[a-z0-9]*|[a-z0-9]+/[a-z0-9]+/[a-z0-9]+)")


def _literal_is_value(lit: str, text: str, end: int, allow_space: bool = False) -> bool:
    v = lit.strip()
    if len(v) < 4 or (not allow_space and any(c.isspace() for c in v)) or not _plausible_value(v):
        return False
    if re.match(r"\s*:(?!:)", text[end:end + 4]):
        return False
    if _NAME_LITERAL_RE.fullmatch(v):
        return False
    return not re.match(r"(?i)[a-z][a-z0-9+.\-]*://", v)


def _code_literals(code: str) -> List[str]:
    return [m.group(1).strip() for m in _CODE_LITERAL_RE.finditer(code or "")
            if _literal_is_value(m.group(1), code, m.end())]


_STORED_CRED_FINDING_RE = re.compile(
    r"(?i)(?:clear-?text|plain-?text|unencrypted|insecure)[-_ .]*(?:\w+[-_ .]+){0,2}(?:credential|password|secret|token)|"
    r"(?:credential|password|secret|token)s?[-_ .]+(?:in|to)[-_ .]+(?:contentvalues|shared-?pref\w*|userdefaults|"
    r"plist|sqlite|database|logs?|logcat)|sensitive[-_ .]+data[-_ .]+(?:in[-_ .]+)?(?:logs?|logging|userdefaults|"
    r"shared-?pref\w*|nsuserdefaults)|userdefaults[-_ .]+sensitive|logging[-_ .]+sensitive|sensitive[-_ .]+logging|"
    r"sharedprefs[-_ .]+plaintext|(?:password|credential|secret)[-_ .]+(?:logged|stored)")
_CRED_KEY = r"[^\"'`\n]*(?:pass(?:word|wd|code|phrase)?|pwd|secret|token|api[_\-]?key|apikey|pin|credential|private[_\-]?key)[^\"'`\n]*"
_STORED_CRED_PAIR_RES = (
    re.compile(r"\(\s*@?[\"'`](?i:" + _CRED_KEY + r")[\"'`]\s*,\s*@?[\"'`](?P<v>[^\"'`\n]{4,512})[\"'`]"),
    re.compile(r"@?[\"'`](?P<v>[^\"'`\n]{4,512})[\"'`]\s*,?\s*forKey\s*:\s*@?[\"'`](?i:" + _CRED_KEY + r")[\"'`]"),
)


def _generated_token(v: str) -> bool:
    return (len(v) >= 8 and any(c.isdigit() for c in v) and any(c.islower() for c in v)
            and any(c.isupper() for c in v) and re.fullmatch(r"[A-Za-z0-9!@#$%^&*+=_\-./~]+", v) is not None)


def stored_credential_literals(f: Any) -> List[str]:
    """Literal credentials that the code stores or logs."""
    if not isinstance(f, dict):
        return []
    ident = " ".join(_ids_of(f) + [_s(f.get("title") or f.get("name"))])
    if not _STORED_CRED_FINDING_RE.search(ident):
        return []
    code = "\n".join(s for k in _SNIPPET_KEYS if k in f for s in _code_strings(f.get(k)))
    if not code:
        return []
    out: List[str] = []
    for rx in _STORED_CRED_PAIR_RES:
        for m in rx.finditer(code):
            v = m.group("v").strip()
            if _plausible_value(v) and not any(c.isspace() for c in v) and not _NAME_LITERAL_RE.fullmatch(v):
                out.append(v)
    for m in _CODE_LITERAL_RE.finditer(code):
        for tok in re.split(r"[\s=:,;]+", m.group(1)):
            tok = tok.strip(".")
            if _generated_token(tok) and _plausible_value(tok):
                out.append(tok)
    return list(dict.fromkeys(out))


def _own_words(f: Dict[str, Any]) -> set:
    global _LABEL_WORDS
    if _LABEL_WORDS is None:
        labs = [x for pair in _KIND_LABELS.values() for x in pair if x]
        _LABEL_WORDS = {w.lower() for w in re.findall(r"[^\W\d_]{4,}", " ".join(labs) + " potential")}
    words = {w.lower() for w in re.findall(r"[^\W\d_]{4,}", " ".join(_ids_of(f)))}
    return words | _LABEL_WORDS


_LABEL_WORDS: Optional[set] = None


def _raw_values(f: Dict[str, Any], fallback: bool = True,
                anchored_out: Optional[List[str]] = None) -> List[str]:
    """Never guess on a finding already presented."""
    vals: List[str] = []
    anchored: List[str] = []
    for k in _VALUE_KEYS:
        v = f.get(k)
        if isinstance(v, str) and _plausible_value(v) and len(v) >= 6:
            anchored.append(v.strip())
        elif isinstance(v, list):
            anchored.extend(x.strip() for x in v if isinstance(x, str) and _plausible_value(x) and len(x) >= 6)
    for k in ("metadata", "extra"):
        sub = f.get(k)
        if isinstance(sub, dict):
            for kk in ("secret", "secret_value", "matched_value", "match"):
                v = sub.get(kk)
                if isinstance(v, str) and _plausible_value(v) and len(v) >= 6:
                    anchored.append(v.strip())
    blob_parts = []
    for k in _TEXT_KEYS:
        if k in f:
            blob_parts.extend(_strings(f.get(k)))
    blob = "\n".join(blob_parts)
    wide = "\n".join(s for k, v in f.items()
                     if k not in _TEXT_KEYS and k not in _IDENTITY_KEYS and k not in _WORDING_KEYS
                     for s in _strings(v))
    for _p, tok, _s2 in find_provider_tokens(blob + "\n" + wide):
        anchored.append(tok)
    secret = is_secret_finding(f)
    snippets = [("\n".join(s2 for k in _SNIPPET_KEYS if k in f for s2 in _code_strings(f.get(k))), secret)]
    for mf in (f.get("merged_findings") or []) if isinstance(f.get("merged_findings"), list) else []:
        if isinstance(mf, dict):
            snippets.append(("\n".join(s2 for k in _SNIPPET_KEYS if k in mf
                                        for s2 in _code_strings(mf.get(k))),
                             secret or is_secret_finding(mf)))
    if _detector_says_secret(f):
        for code, _a in snippets:
            for m in _GLUED_CRED_RE.finditer(code):
                anchored.append(m.group("v"))
        td = f.get("technical_details")
        for s in (td.get("sample_locations") or []) if isinstance(td, dict) and \
                isinstance(td.get("sample_locations"), list) else []:
            for k in ("matched_string", "context"):
                v = (s.get(k) if isinstance(s, dict) else None)
                v = v.strip() if isinstance(v, str) else ""
                if (8 <= len(v) <= 512 and _BARE_VALUE_RE.fullmatch(v) and _plausible_value(v)
                        and any(c.isdigit() for c in v) and any(c.isalpha() for c in v)):
                    anchored.append(v)
    _fpath = str(f.get("file_path") or f.get("file") or (f.get("location") if isinstance(f.get("location"), str) else "") or "")
    if secret and _CONFIG_PATH_RE.search(_fpath):
        _props = ".properties" in _fpath.lower()
        for code, _a in snippets:
            anchored.extend(_config_line_values(code, _props))
    for code, anchored_code in snippets:
        for m in _ASSIGN_RE.finditer(code):
            v = m.group("v")
            if _plausible_value(v) and not v.lower().startswith(("http://", "https://")):
                anchored.append(v)
        for m in _UNQUOTED_ASSIGN_RE.finditer(code):
            if _unquoted_value_ok(m.group("v"), anchored=anchored_code):
                anchored.append(_strip_trunc(m.group("v")))
    snippet = snippets[0][0]
    for m in _ASSIGN_RE.finditer(blob):
        v = m.group("v")
        if _plausible_value(v) and not v.lower().startswith(("http://", "https://")):
            vals.append(v)
    for m in _URI_CRED_RE.finditer(blob + "\n" + snippet):
        if _plausible_value(m.group(2)) and not _DIGEST_AFTER_RE.match(
                (blob + "\n" + snippet)[m.end():m.end() + 8]):
            anchored.append(m.group(2))
    for m in _XML_VALUE_RE.finditer(blob):
        if _plausible_value(m.group("v")):
            anchored.append(m.group("v"))
    desc = _s(f.get("description")) + "\n" + _s(f.get("title"))
    for m in _DESC_VALUE_RE.finditer(desc):
        v = m.group("v").rstrip(".…")
        if v.endswith("..."):
            v = v[:-3]
        if _plausible_value(v) and (_entropy(v) >= 3.0 or any(c.isdigit() for c in v)) and "/" not in v[:1]:
            vals.append(v)
    _desc = _s(f.get("description"))
    for m in _QUOTED_RE.finditer(_desc):
        v = m.group(1).rstrip(".…")
        if _plausible_value(v) and _literal_is_value(m.group(1), _desc, m.end(), allow_space=True):
            vals.append(v)
    if fallback and secret:
        vals.extend(_code_literals(snippet))
    if not vals and not anchored and fallback:
        lits = [m.group(1) for m in _QUOTED_RE.finditer(blob)
                if _plausible_value(m.group(1)) and " " not in m.group(1).strip()
                and not m.group(1).lower().startswith(("http://", "https://"))
                and _literal_is_value(m.group(1), blob, m.end())]
        vals.extend(lits[:3])
    seen, out = set(), []
    anchored_set = {_strip_trunc(x) for x in anchored}
    own = _own_words(f)
    for v in (_strip_trunc(x) for x in anchored + vals):
        if v.lower() in own:
            continue
        if v not in seen and _plausible_value(v):
            seen.add(v)
            out.append(v)
            if anchored_out is not None and v in anchored_set:
                anchored_out.append(v)
    return out


_MASK44_RE = re.compile(r"([^\s\"'`=:<>•]{4})" + MASK_FILL + r"([^\s\"'`<>•]{4})")
_MASK22_RE = re.compile(r"(?:^|(?<=[\s\"'`=:(\[,]))([^\s\"'`=:<>•]{2})" + MASK_FILL
                        + r"([^\s\"'`<>•]{2})(?=$|[\s\"'`,;.)\]}])")
_TOKEN_RE = re.compile(r"[^\s\"'`<>]+")
_TOKEN_EDGE = "()[]{},;:="


# Written by this module: never holds a value.
_OWN_WORDING_KEYS = frozenset({"title", "name", "title_fr", "description", "description_fr",
                               "remediation", "remediation_fr", "recommendation", "recommendation_fr",
                               "severity_rationale", "severity_rationale_fr"})


def _finding_strings(f: Dict[str, Any]) -> List[str]:
    own = _OWN_WORDING_KEYS if f.get("secret_presentation") and not f.get("secret_public_by_design") else ()
    return [s for k, v in f.items() if k not in _IDENTITY_KEYS and k not in _WORDING_KEYS and k not in own
            for s in _strings(v)]


def _twin_values(f: Dict[str, Any], sha_out: Optional[List[str]] = None) -> Tuple[List[str], List[str]]:
    """Clear copies of a value shown masked elsewhere in the finding."""
    strings = _finding_strings(f)
    if not strings:
        return [], []
    joined = "\n".join(strings)
    whole: List[str] = []
    heads: List[str] = []
    pairs44 = set(_MASK44_RE.findall(joined)) if MASK_FILL in joined else set()
    pairs22 = set(_MASK22_RE.findall(joined)) if MASK_FILL in joined else set()
    target = f.get("secret_sha256") if isinstance(f.get("secret_sha256"), str) else None
    if not pairs44 and not pairs22 and not target:
        return [], []
    for s in strings:
        for m in _TOKEN_RE.finditer(s):
            tok = m.group(0)
            if MASK_FILL in tok:
                continue
            for pre, suf in pairs44:
                i = tok.find(pre)
                if i < 0:
                    continue
                rest = tok[i:]
                j = rest.rfind(suf)
                if j >= 8 and j + 4 >= 12:
                    whole.append(rest[: j + 4])
                for e in _ELLIPSES:
                    if rest.endswith(e) and len(rest) - len(e) >= _MIN_TRUNC_PREFIX:
                        heads.append(rest[: -len(e)])
            if pairs22:
                for core in dict.fromkeys((tok, tok.strip(_TOKEN_EDGE), tok.rstrip(".,;:)"))):
                    if 8 <= len(core) <= 19 and "/" not in core:
                        for pre, suf in pairs22:
                            if core.startswith(pre) and core.endswith(suf):
                                whole.append(core)
            if target:
                for cand in _sha_cands(tok):
                    if len(cand) >= 4 and secret_sha256(cand) == target:
                        whole.append(cand)
                        if sha_out is not None:
                            sha_out.append(cand)
                        break
        if ";" in s and "=" in s:
            _conn_twins(s, pairs44, target, whole, sha_out)
    sure = set(sha_out or ()) | {v for v in whole if target and secret_sha256(v) == target}
    out_w = [v for v in dict.fromkeys(whole) if _plausible_value(v) and (v in sure or _value_shaped(v))]
    out_h = [v for v in dict.fromkeys(heads) if _plausible_value(v) and _value_shaped(v) and v not in out_w]
    return out_w, out_h


def _sha_cands(tok: str) -> set:
    out = {tok, tok.strip(_TOKEN_EDGE), tok.rstrip(".,;:)")}
    for sep in ("=", ":"):
        if sep in tok:
            right = tok.split(sep, 1)[1]
            out.update((right, right.strip(_TOKEN_EDGE), right.rstrip(".,;:)")))
    return out


def _conn_twins(s: str, pairs44: Any, target: Optional[str], whole: List[str],
                sha_out: Optional[List[str]]) -> None:
    for run in _conn_runs(s):
        for pre, suf in pairs44:
            i = run.find(pre)
            if i < 0:
                continue
            rest = run[i:]
            j = rest.rfind(suf)
            if j >= 8 and any(c.isspace() for c in rest[: j + 4]):
                whole.append(rest[: j + 4])
        if target:
            first = run.split(";", 1)[0]
            starts = [0] + [k + 1 for k, c in enumerate(first) if c in " =:"]
            for a in starts[:32]:
                for cand in {run[a:], run[a:].rstrip(";"), run[a:].rstrip()}:
                    if len(cand) >= 4 and secret_sha256(cand) == target:
                        whole.append(cand)
                        if sha_out is not None:
                            sha_out.append(cand)


_CODE_CHARS_RE = re.compile(r"[(){}\[\]]|==+(?=[\w$\"'!])|&&|\|\|")  # '==' before an operand: base64 padding is not code
_CODE_DECL_RE = re.compile(r",[A-Za-z_$][\w$]*,[A-Za-z_$][\w$]*[,=]")
_CODE_MIN_LEN = 48


def _value_shaped(v: str) -> bool:
    if not v:
        return False
    if any(c.isspace() for c in v) and not _is_conn_str(v):
        return False
    return len(v) < _CODE_MIN_LEN or not (_CODE_CHARS_RE.search(v) or _CODE_DECL_RE.search(v))


def _mask_heads(obj: Any, heads: List[str]) -> Any:
    if not heads:
        return obj
    if isinstance(obj, str):
        out = obj
        for h in sorted(set(heads), key=len, reverse=True):
            for e in _ELLIPSES:
                if h + e in out:
                    out = out.replace(h + e, h[:4] + MASK_FILL + e)
        return out
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            if _location_str(obj, k) or _skip_key(k, obj[k]):
                continue
            obj[k] = _mask_heads(obj[k], heads)
        return obj
    if isinstance(obj, list):
        for i, x in enumerate(obj):
            obj[i] = _mask_heads(x, heads)
        return obj
    return obj


# Fingerprints are computed on the clear text, before masking.

_GENERIC_COMPONENTS = frozenset({
    'activity', 'activities', 'service', 'services', 'receiver', 'receivers',
    'broadcast_receiver', 'broadcast_receivers', 'provider', 'providers',
    'content_provider', 'content_providers', 'application', 'manifest',
    'component', 'components',
})


def _fp_normalize(value: str) -> str:
    if not value:
        return ''
    return re.sub(r'\s+', '_', value.lower().strip())


def _fp_sink(f: Dict[str, Any]) -> Optional[str]:
    ev = f.get('evidence')
    for c in (f.get('code_snippet'), f.get('sink'), f.get('vulnerable_code'),
              ev.get('code') if isinstance(ev, dict) and 'kind' not in ev else None):
        if c and len(str(c)) > 10:
            return re.sub(r'\s+', ' ', str(c).strip())[:200]
    comp = f.get('component')
    loc = f.get('location')
    if not comp and isinstance(loc, dict):
        comp = loc.get('component')
    if comp and _fp_normalize(str(comp)) in _GENERIC_COMPONENTS:
        if isinstance(loc, dict) and loc.get('line') is not None:
            ctx = str(loc.get('context') or '').strip()
            if len(ctx) > 10:
                return re.sub(r'\s+', ' ', ctx)[:200]
    return None


def fingerprint_basis_of(f: Dict[str, Any]) -> Dict[str, Any]:
    sink = _fp_sink(f)
    desc = f.get('description')
    return {
        "scheme": MASK_BASIS_SCHEME,
        "sink": hashlib.md5(sink.encode()).hexdigest()[:8] if sink else None,
        "desc": (hashlib.sha256(_fp_normalize(str(desc)).encode()).hexdigest()[:16]
                 if desc else None),
    }


def _stamp_basis(f: Dict[str, Any]) -> None:
    b = f.get("fingerprint_mask_basis")
    if isinstance(b, dict) and b.get("scheme") == MASK_BASIS_SCHEME:
        return  # the first basis wins
    f["fingerprint_mask_basis"] = fingerprint_basis_of(f)


# No em-dash in either language.

_PROVIDER_LABELS = {
    "github_fine_grained_pat": ("GitHub fine-grained access token", "jeton d'accès GitHub à granularité fine"),
    "github_token": ("GitHub token", "jeton GitHub"),
    "stripe_secret_key": ("Stripe live secret key", "clé secrète Stripe de production"),
    "stripe_test_key": ("Stripe test-mode secret key", "clé secrète Stripe de test"),
    "stripe_publishable_key": ("Stripe publishable key", "clé publiable Stripe"),
    "aws_access_key_id": ("AWS access key ID", "identifiant de clé d'accès AWS"),
    "slack_webhook": ("Slack webhook URL", "URL de webhook Slack"),
    "discord_webhook": ("Discord webhook URL", "URL de webhook Discord"),
    "slack_token": ("Slack token", "jeton Slack"),
    "google_api_key": ("Google API key", "clé d'API Google"),
    "google_oauth_secret": ("Google OAuth client secret", "secret client OAuth Google"),
    "sendgrid_api_key": ("SendGrid API key", "clé d'API SendGrid"),
    "gitlab_pat": ("GitLab access token", "jeton d'accès GitLab"),
    "npm_token": ("npm access token", "jeton d'accès npm"),
    "openai_api_key": ("OpenAI API key", "clé d'API OpenAI"),
    "anthropic_api_key": ("Anthropic API key", "clé d'API Anthropic"),
    "twilio_api_key": ("Twilio API key", "clé d'API Twilio"),
    "square_token": ("Square token", "jeton Square"),
    "telegram_bot_token": ("Telegram bot token", "jeton de bot Telegram"),
    "mailchimp_api_key": ("Mailchimp API key", "clé d'API Mailchimp"),
    "mapbox_public_token": ("Mapbox public token", "jeton public Mapbox"),
    "mapbox_secret_token": ("Mapbox secret token", "jeton secret Mapbox"),
    "supabase_publishable_key": ("Supabase publishable key", "clé publiable Supabase"),
    "supabase_secret_key": ("Supabase secret key", "clé secrète Supabase"),
    "supabase_anon_key": ("Supabase anon key", "clé anon Supabase"),
    "private_key": ("private key", "clé privée"),
    "jwt": ("JSON Web Token", "jeton JWT"),
}
_KIND_LABELS = {
    "password": ("hardcoded password", "mot de passe codé en dur"),
    "crypto_key": ("hardcoded encryption key", "clé de chiffrement codée en dur"),
    "jwt_secret": ("hardcoded token signing secret", "secret de signature de jetons codé en dur"),
    "uri_credentials": ("credentials in a URL", "identifiants dans une URL"),
    "password_hash": ("hardcoded password hash", "empreinte de mot de passe codée en dur"),
    "aws_secret": ("AWS secret access key", "clé d'accès secrète AWS"),
    "api_key": ("hardcoded API key", "clé d'API codée en dur"),
    "token": ("hardcoded access token", "jeton d'accès codé en dur"),
    "generic": (None, None),
}


def _subject(f: Dict[str, Any], lang: str) -> str:
    plat = str(f.get("platform") or "").lower()
    mode = str(f.get("scan_mode") or f.get("analysis_mode") or "").lower()
    if mode == "source" or plat in ("source", "source_code", "web_source"):
        return "source code" if lang == "en" else "code source"
    if plat in ("android", "ios"):
        return "app package" if lang == "en" else "paquet de l'application"
    if plat == "container":
        return "container image" if lang == "en" else "image de conteneur"
    return "analysed files" if lang == "en" else "fichiers analysés"


def _location(f: Dict[str, Any]) -> str:
    file_ = f.get("file") or f.get("file_path")
    loc = f.get("location")
    line = f.get("line") or f.get("line_number")
    if not file_ and isinstance(loc, dict):
        file_ = loc.get("file") or loc.get("file_path") or loc.get("path")
        line = line or loc.get("line")
    if not file_ and isinstance(loc, str):
        return loc
    if not file_:
        return ""
    try:
        if line and int(line) > 0:
            return f"{file_}:{int(line)}"
    except (TypeError, ValueError):
        pass
    meth = f.get("bytecode_method")
    if isinstance(meth, str) and meth.strip() and len(meth) <= 120:
        return f"{file_} {meth.strip()}"
    return str(file_)


def _where_parts(where: Optional[Dict[str, str]]) -> Tuple[str, str]:
    if not where:
        return "", ""
    en = fr = ""
    s = where.get("string")
    if s:
        en += f' Matched string: "{s}".'
        fr += f" Chaîne trouvée : « {s} »."
    parts_en, parts_fr = [], []
    if where.get("section"):
        parts_en.append(f"section {where['section']}")
        parts_fr.append(f"section {where['section']}")
    if where.get("offset"):
        parts_en.append(f"offset {where['offset']}")
        parts_fr.append(f"décalage {where['offset']}")
    if parts_en:
        en += " Location in the binary: " + ", ".join(parts_en) + "."
        fr += " Emplacement dans le binaire : " + ", ".join(parts_fr) + "."
    return en, fr


def _wording(kind: str, provider: Optional[str], basis: str, confidence: str,
             masked: Optional[str], f: Dict[str, Any],
             length: Optional[int] = None,
             place: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    if provider:
        lab_en, lab_fr = _PROVIDER_LABELS.get(provider, (provider, provider))
    else:
        lab_en, lab_fr = _KIND_LABELS.get(kind, (None, None))
    tag_en = "format match, not tested" if basis == "format" else "pattern match, not tested"
    tag_fr = ("correspondance de format, non testé" if basis == "format"
              else "correspondance de motif, non testé")
    title_en = (f"Potential secret: {lab_en} ({tag_en})" if lab_en
                else f"Potential secret ({tag_en})")
    title_fr = (f"Secret potentiel : {lab_fr} ({tag_fr})" if lab_fr
                else f"Secret potentiel ({tag_fr})")
    where = _location(f)
    art_en = _subject(f, "en")
    art_fr = _subject(f, "fr")
    if basis == "format":
        why_en = f"matches the published format of a {lab_en}"
        why_fr = f"correspond au format publié suivant : {lab_fr}"
        if provider == "github_token":
            why_en += " (checksum verified offline)"
            why_fr += " (somme de contrôle vérifiée hors ligne)"
        if provider == "private_key":
            why_en = "has the structure of a private key block"
            why_fr = "a la structure d'un bloc de clé privée"
    elif kind == "uri_credentials":
        why_en = "is a password written inside a URL"
        why_fr = "est un mot de passe écrit dans une URL"
    else:
        why_en = "is assigned to a credential-like name, or looks like key material"
        why_fr = "est affectée à un nom évoquant un identifiant, ou ressemble à une clé"
    loc_en = f" at {where}" if where else ""
    loc_fr = f" dans {where}" if where else ""
    val_en = f" Value (masked): {masked}." if masked else ""
    val_fr = f" Valeur (masquée) : {masked}." if masked else ""
    if masked and length:
        val_en = f" Value (masked): {masked}, {int(length)} characters long."
        val_fr = f" Valeur (masquée) : {masked}, longueur {int(length)} caractères."
    w_en, w_fr = _where_parts(place)
    val_en += w_en
    val_fr += w_fr
    conf_en = {"likely": "likely (the format is checked structurally)",
               "potential": "potential (no format check for this value)"}[confidence]
    conf_fr = {"likely": "probable (le format est vérifié structurellement)",
               "potential": "potentiel (aucune vérification de format pour cette valeur)"}[confidence]
    sev_en = ("Severity reflects the impact if this value is a real, active credential. Narvy "
              "did not test it.")
    sev_fr = ("La sévérité reflète l'impact si cette valeur est un identifiant réel et actif. "
              "Narvy ne l'a pas testée.")
    desc_en = (f"A value{loc_en} {why_en}.{val_en} Narvy did not test this value: it does not know "
               f"whether it is valid, active, revoked or restricted. Confidence: {conf_en}. If it is "
               f"a real credential, anyone who can read the {art_en} can read it too. {sev_en}")
    desc_fr = (f"Une valeur{loc_fr} {why_fr}.{val_fr} Narvy n'a pas testé cette valeur : il ne sait "
               f"pas si elle est valide, active, révoquée ou restreinte. Confiance : {conf_fr}. S'il "
               f"s'agit d'un véritable identifiant, toute personne pouvant lire le {art_fr} peut "
               f"aussi le lire. {sev_fr}")
    rem_en = ("Check whether this value is a real credential. If it is: remove it from the "
              f"{art_en} (keep it server-side, in a secrets manager, or inject it at build time "
              "from a protected store), then revoke it and issue a new one, because it may already "
              "have been copied. If it is not a credential (test value, identifier, public "
              "constant), mark the finding as a false positive.")
    rem_fr = ("Vérifiez s'il s'agit d'un véritable identifiant. Si oui : retirez-le du "
              f"{art_fr} (gardez-le côté serveur, dans un gestionnaire de secrets, ou injectez-le "
              "à la compilation depuis un stockage protégé), puis révoquez-le et émettez-en un "
              "nouveau, car il a pu être copié. Sinon (valeur de test, identifiant, constante "
              "publique), marquez le constat comme faux positif.")
    return {"title": title_en, "title_fr": title_fr, "description": desc_en,
            "description_fr": desc_fr, "remediation": rem_en, "remediation_fr": rem_fr,
            "severity_rationale": sev_en, "severity_rationale_fr": sev_fr}


def _public_wording(provider: str, masked: Optional[str], f: Dict[str, Any]) -> Dict[str, str]:
    lab_en, lab_fr = _PROVIDER_LABELS.get(provider, (provider, provider))
    where = _location(f)
    loc_en = f" at {where}" if where else ""
    loc_fr = f" dans {where}" if where else ""
    val_en = f" Value (masked): {masked}." if masked else ""
    val_fr = f" Valeur (masquée) : {masked}." if masked else ""
    return {
        "title": f"Public client key: {lab_en} (not a secret, check its restrictions)",
        "title_fr": f"Clé client publique : {lab_fr} (pas un secret, vérifiez ses restrictions)",
        "description": (f"A {lab_en}{loc_en} is designed to ship in client apps and web pages, so "
                        f"it is not reported as a secret.{val_en} What protects it is its "
                        "configuration on the provider side (allowed apps, referrers, APIs, "
                        "quotas). Narvy did not test it and cannot see those restrictions."),
        "description_fr": (f"Une {lab_fr}{loc_fr} est conçue pour être livrée dans les applications "
                           f"et pages web clientes : elle n'est donc pas signalée comme un secret."
                           f"{val_fr} Ce qui la protège est sa configuration chez le fournisseur "
                           "(applications, référents, API autorisés, quotas). Narvy ne l'a pas "
                           "testée et ne voit pas ces restrictions."),
        "remediation": ("In the provider console, check that this key is restricted to your "
                        "apps or domains and to the APIs it needs."),
        "remediation_fr": ("Dans la console du fournisseur, vérifiez que cette clé est limitée à "
                           "vos applications ou domaines et aux API nécessaires."),
        "severity_rationale": "Informational: public by design, not a secret.",
        "severity_rationale_fr": "Informatif : publique par conception, pas un secret.",
    }


_CLIENT_FILE_RE = re.compile(
    r"(?i)(?:^|/)(?:google-services\.json|googleservice-info\.plist|strings\.xml|androidmanifest\.xml|"
    r"info\.plist|[^/]*\.(?:html?|vue|svelte|jsx|tsx|swift|m|mm|kt|java|dart|plist|xml|smali|bundle)|"
    r"(?:public|static|assets|www|frontend|client|web|src/app|app/src|res)/[^/]*\.[jt]sx?|"
    r"[^/]*firebase[^/]*\.[jt]s|environment[^/]*\.ts|[^/]*\.bundle\.js|index\.android\.bundle|main\.jsbundle)$")
_SERVER_HINT_RE = re.compile(r"(?i)(?:^|/)(?:server|backend|api|functions|lambda|cmd|internal|"
                             r"terraform|infra|deploy|scripts?)/|\.(?:py|go|rb|php|cs|env|tf|sh|ya?ml|"
                             r"toml|ini|cfg|conf)$")


_FLUTTER_FIREBASE_CFG_RE = re.compile(
    r"(?i)(?:^|/)(?:lib/backend/firebase/[^/]*\.dart|[^/]*firebase_options\.dart|firebase_config\.dart)$")


def _is_client_context(f: Dict[str, Any]) -> bool:
    if f.get("secret_client_context") is True:
        return True
    plat = str(f.get("platform") or "").lower()
    mode = str(f.get("scan_mode") or "").lower()
    path = _location(f).rsplit(":", 1)[0].replace("\\", "/")
    if path and _FLUTTER_FIREBASE_CFG_RE.search(path):
        return True
    if path and _SERVER_HINT_RE.search(path):
        return False
    if plat in ("android", "ios", "flutter", "react_native") and mode != "source":
        return True
    if path and _CLIENT_FILE_RE.search(path):
        return True
    return plat in ("android", "ios")


def _detector_kind_words(f: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    td = f.get("technical_details")
    if isinstance(td, dict):
        if isinstance(td.get("data_type"), str):
            out.append(td["data_type"])
        pats = td.get("detected_patterns")
        if isinstance(pats, list):
            out.extend(p for p in pats[:5] if isinstance(p, str) and len(p) <= 40)
    return out


def _kind_of(f: Dict[str, Any]) -> str:
    text = " ".join(_ids_of(f) + [_s(f.get("title"))] + _detector_kind_words(f)).lower()
    cwes = set(_cwes_of(f))
    if re.search(r"bcrypt|password[-_ ]hash", text):
        return "password_hash"
    if re.search(r"jwt|session[-_ ](?:hardcoded[-_ ])?secret|signing", text):
        return "jwt_secret"
    if re.search(r"in[-_ ]ur[il]|embedded in url|connection string", text) or "and-s-009" in text:
        return "uri_credentials"
    if re.search(r"private[-_ ]key", text):
        return "private_key"
    if re.search(r"aws[-_ ]?secret|secret[-_ ]?access[-_ ]?key", text):
        return "aws_secret"
    if re.search(r"api[-_ ]?key|apikey", text):
        return "api_key"
    if re.search(r"access[-_ ]?token|auth[-_ ]?token|bearer[-_ ]?token", text):
        return "token"
    if ("CWE-321" in cwes and "CWE-798" not in cwes) \
            or re.search(r"encryption|crypto|symmetric|\baes\b|cipher", text) or "and-s-010" in text:
        return "crypto_key"
    if re.search(r"password|passwd|\bpwd\b", text) or "CWE-259" in cwes:
        return "password"
    return "generic"


def classify(f: Dict[str, Any]) -> Dict[str, Any]:
    """Needs the clear text."""
    blob = "\n".join(s for k in _TEXT_KEYS if k in f for s in _strings(f.get(k)))
    blob += "\n" + "\n".join(v for v in _raw_values(f))
    tokens = find_provider_tokens(blob)
    pem = bool(_PEM_RE.search(blob)) or bool(_PEM_HEADER_ONLY_RE.search(blob))
    jwts = _JWT_RE.findall(blob)
    kind = _kind_of(f)
    provider = None
    strength = None
    public = False
    secret_tokens = []
    public_tokens = []
    for p, tok, st in tokens:
        if "EXAMPLE" in tok.upper() and p == "aws_access_key_id":
            continue
        is_pub = p in _PUBLIC_PROVIDERS or (p == "google_api_key" and _is_client_context(f)
                                            and not f.get("paid_api_key"))
        (public_tokens if is_pub else secret_tokens).append((p, tok, st))
    if secret_tokens:
        provider, tok, strength = secret_tokens[0]
        if provider == "github_token" and not _github_checksum_ok(tok):
            strength = "failed_checksum"
    elif pem:
        provider, strength = "private_key", "structure"
    elif public_tokens and kind != "password":
        provider, _tok, strength = public_tokens[0]
        public = True
    elif jwts and all(_jwt_role(j) == "anon" for j in jwts) and kind in ("generic", "jwt_secret"):
        provider, strength, public = "supabase_anon_key", "structure", True
    basis = "format" if provider and strength in ("structure", "checksum") else "pattern"
    if provider == "github_token" and strength == "failed_checksum":
        basis = "pattern"
    confidence = "potential"
    if basis == "format" and provider not in ("stripe_test_key",):
        confidence = "likely"
    ev = f.get("evidence")
    if isinstance(ev, dict) and ev.get("kind") == "inventory" and (ev.get("secret") or {}).get("provider"):
        prov = ev["secret"]["provider"]
        if prov in ("google_api_key", "stripe_publishable_key", "supabase_publishable_key"):
            public, provider, basis = True, prov, "format"
    return {"provider": provider, "kind": kind, "basis": basis, "confidence": confidence,
            "public": public}


def _mask_container(obj: Any, raws: List[str]) -> Any:
    if isinstance(obj, str):
        return mask_text(obj, raws)
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            if _location_str(obj, k) or _skip_key(k, obj[k]):
                continue
            obj[k] = _mask_container(obj[k], raws)
        return obj
    if isinstance(obj, list):
        for i, x in enumerate(obj):
            obj[i] = _mask_container(x, raws)
        return obj
    return obj


def _deep_equal_json(a: Any, b: Any) -> bool:
    try:
        return json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        return False


def _view(f: Dict[str, Any], context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not context:
        return f
    v = dict(f)
    for k in ("platform", "scan_mode"):
        if not v.get(k) and context.get(k):
            v[k] = context[k]
    return v


def _masked_copy(v: Any, raws: List[str], heads: List[str]) -> Any:
    new = _mask_container(json.loads(json.dumps(v, default=str)), raws)
    new = _mask_heads(new, heads)
    return mask_url_secrets_tree(new)


def _feed(sink: Optional[List[str]], weak_sink: Optional[List[str]], anchored: List[str],
          twins: List[str], by_sha: List[str]) -> None:
    if sink is None:
        return
    sink.extend(v for v in anchored if not _is_masked(v))
    sink.extend(v for v in twins if v not in by_sha)
    sink.extend(v for v in by_sha if _sure_value(v))
    (weak_sink if weak_sink is not None else sink).extend(v for v in by_sha if not _sure_value(v))


def _sure_value(v: str) -> bool:
    return _random_looking(v) or (len(v) >= 8 and any(c.isdigit() for c in v)
                                  and any(c.isalpha() for c in v) and bool(re.search(r"[^\w.\-]", v)))


_TITLE_KEYS = frozenset({"title", "title_fr", "name"})
_LEGACY_STAR_MASK_RE = re.compile(r"(?<![A-Za-z0-9*])([^\s*'\"`=:<>]{4})(\*{4,})([^\s*'\"`<>.,;]{4})(?![A-Za-z0-9*])")
_OFFSET_RE = re.compile(r"0x[0-9A-Fa-f]{1,16}")
_SECTION_RE = re.compile(r"[A-Za-z0-9_.]{1,24}(?:,[A-Za-z0-9_.]{1,24})?")


def _producer_mask(f: Dict[str, Any]) -> Tuple[Optional[str], Optional[int]]:
    sm = f.get("secret_masked")
    ln = f.get("secret_length")
    ln = ln if isinstance(ln, int) and not isinstance(ln, bool) and 0 < ln < 100000 else None
    if isinstance(sm, str) and (_fully_masked(sm) or sm == "[private key material masked]") and len(sm) <= 40:
        return sm, ln
    texts = [_s(f.get("description")), _s(f.get("detector_title"))]
    td = f.get("technical_details")
    texts += list(_code_strings(td)) if isinstance(td, dict) else []
    texts += list(_code_strings(f.get("location"))) if isinstance(f.get("location"), dict) else []
    for t in texts:
        if "****" not in t:
            continue
        m = _LEGACY_STAR_MASK_RE.search(t)
        if m and len(m.group(0)) >= 12:
            return m.group(1) + MASK_FILL + m.group(3), len(m.group(0))
    return None, None


def _place_of(f: Dict[str, Any]) -> Dict[str, str]:
    loc = f.get("location") if isinstance(f.get("location"), dict) else {}
    out: Dict[str, str] = {}
    sect = loc.get("section") or f.get("binary_section")
    if isinstance(sect, str) and _SECTION_RE.fullmatch(sect.strip()):
        out["section"] = sect.strip()
    off = loc.get("offset") if loc.get("offset") is not None else loc.get("file_offset")
    if isinstance(off, int) and not isinstance(off, bool) and off >= 0:
        off = hex(off)
    if isinstance(off, str) and _OFFSET_RE.fullmatch(off.strip()):
        out["offset"] = off.strip()
    cands: List[Any] = [loc.get("matched_string"), loc.get("context"), f.get("matched_string")]
    td = f.get("technical_details")
    if isinstance(td, dict):
        for s in (td.get("sample_locations") or [])[:5] if isinstance(td.get("sample_locations"), list) else []:
            if isinstance(s, dict):
                cands += [s.get("matched_string"), s.get("context")]
    for c in cands:
        if isinstance(c, str) and MASK_FILL in c and "\n" not in c and len(c) <= 200:
            c = mask_residual_secrets(c.strip())
            if '"' not in c:
                out["string"] = c
                break
    return out


def _heal_presented(f: Dict[str, Any], context: Optional[Dict[str, Any]]) -> bool:
    if f.get("secret_public_by_design"):
        return False
    kind = _s(f.get("secret_kind"))
    provider = kind if kind in _PROVIDER_LABELS else None
    if not provider and kind not in _KIND_LABELS:
        return False
    title = _s(f.get("title"))
    sha = f.get("secret_sha256") if isinstance(f.get("secret_sha256"), str) else None
    bogus = None
    if sha:
        words = set()
        for lab in (_PROVIDER_LABELS.get(provider) if provider else _KIND_LABELS.get(kind)) or ():
            words.update(re.findall(r"[^\W\d_]{4,}", lab or ""))
        words.update(re.findall(r"[^\W\d_]{4,}", _s(f.get("detector_title")).replace(MASK_FILL, " ")))
        words.update(("Potential", "secret", "Secret", "potentiel", "pattern", "format", "match",
                      "tested", "hardcoded", "Hardcoded"))
        for w in words:
            for cand in {w, w.lower(), w.capitalize()}:
                if secret_sha256(cand) == sha:
                    bogus = cand
                    break
            if bogus:
                break
    desc = _s(f.get("description"))
    no_value = (not bogus and kind != "private_key" and desc.startswith("A value")
                and "Value (masked):" not in desc)
    found_raw = None
    if no_value:
        found_raw = next((r for r in _raw_values(f, fallback=False) if not _is_masked(r)), None)
        if not found_raw and not _producer_mask(f)[0]:
            no_value = False
    if not bogus and not no_value and MASK_FILL not in title and MASK_FILL not in _s(f.get("title_fr")):
        return False
    if no_value and kind == "generic":
        kind = _kind_of(dict(f, title=_s(f.get("detector_title"))))
        if kind in _KIND_LABELS:
            f["secret_kind"] = kind
        else:
            kind = "generic"
    basis = _s(f.get("secret_match_basis")) or "pattern"
    conf = _s(f.get("secret_confidence"))
    conf = conf if conf in ("likely", "potential") else "potential"
    fv = _view(f, context)
    if bogus:
        bad = mask_value(bogus)

        def _undo(n: Any, depth: int = 0) -> Any:
            if depth > 30:
                return n
            if isinstance(n, str):
                return n.replace(bad, bogus) if bad in n else n
            if isinstance(n, dict):
                for k2 in list(n.keys()):
                    if k2 not in ("secret_sha256", "fingerprint_mask_basis"):
                        n[k2] = _undo(n[k2], depth + 1)
                return n
            if isinstance(n, list):
                return [_undo(x, depth + 1) for x in n]
            return n

        for k in list(f.keys()):
            if k not in ("secret_sha256", "fingerprint_mask_basis") and isinstance(f[k], (dict, list)):
                f[k] = _undo(f[k])
        if isinstance(f.get("detector_title"), str):
            f["detector_title"] = f["detector_title"].replace(bad, bogus)
        for k in ("secret_sha256", "secret_length", "secret_masked"):
            f.pop(k, None)
        masked, length = None, None
    elif found_raw:
        masked, length = mask_value(found_raw), len(found_raw)
        f.setdefault("secret_sha256", secret_sha256(found_raw))
        f.setdefault("secret_length", length)
        f["secret_masked"] = masked
        for k in list(f.keys()):
            if not (_location_str(f, k) or _skip_key(k, f[k])) and isinstance(f[k], (str, dict, list)):
                f[k] = _masked_copy(f[k], [found_raw], [])
    else:
        masked, length = _producer_mask(f)
        if not masked:
            m = re.search(r"Value \(masked\): (.+?)(?:, (\d+) characters long)?\.", _s(f.get("description")))
            if m and _fully_masked(m.group(1)):
                masked, length = m.group(1), (int(m.group(2)) if m.group(2) else None)
    words = _wording(kind if not provider else "generic", provider, basis, conf, masked, fv,
                     length=length, place=_place_of(f))
    if masked and not found_raw and not bogus:
        f["secret_masked"] = masked
        if length:
            f.setdefault("secret_length", length)
    if not bogus and not no_value:
        words = {k: words[k] for k in ("title", "title_fr")}
    f.update(words)
    if "remediation" in words and not isinstance(f.get("recommendation"), dict):
        f["recommendation"] = words["remediation"]
        f["recommendation_fr"] = words["remediation_fr"]
    if f.get("name") and not isinstance(f.get("name"), dict):
        f["name"] = words["title"]
    return True


def _remask_presented(f: Dict[str, Any], sink: Optional[List[str]] = None,
                      weak_sink: Optional[List[str]] = None) -> bool:
    """Mask again a finding changed after its first pass."""
    anchored: List[str] = []
    raws = [r for r in _raw_values(f, fallback=False, anchored_out=anchored) if not _is_masked(r)]
    by_sha: List[str] = []
    twins, heads = _twin_values(f, by_sha)
    raws = list(dict.fromkeys(raws + twins))
    _feed(sink, weak_sink, anchored, twins, by_sha)
    changed = False
    for k in list(f.keys()):
        if _location_str(f, k) or _skip_key(k, f[k]):
            continue
        v = f[k]
        if not isinstance(v, (str, dict, list)):
            continue
        if k in _TITLE_KEYS and isinstance(v, str) and not f.get("secret_public_by_design"):
            continue
        try:
            new = _masked_copy(v, raws, heads)
        except Exception:  # noqa: BLE001
            continue
        if not _deep_equal_json(new, v):
            f[k] = new
            changed = True
    if raws and "secret_length" not in f and f.get("secret_sha256"):
        for r in raws:
            if secret_sha256(r) == f["secret_sha256"]:
                f["secret_length"] = len(r)
                changed = True
                break
    return changed


def present_finding(f: Any, context: Optional[Dict[str, Any]] = None,
                    sink: Optional[List[str]] = None, weak_sink: Optional[List[str]] = None) -> bool:
    """In place. True when it changed. The caller must never store what `sink` receives."""
    if not isinstance(f, dict):
        return False
    secret = is_secret_finding(_view(f, context))
    has_mask = False
    stored: List[str] = []
    if not secret:
        stored = stored_credential_literals(f)
        try:
            dumped = json.dumps(f, default=str, ensure_ascii=False)
            has_mask = MASK_FILL in dumped
            if not has_mask and not stored and not _QUICK_RE.search(dumped):
                return False
        except Exception:  # noqa: BLE001
            pass
    if not secret:
        by_sha: List[str] = []
        twins, heads = _twin_values(f, by_sha) if has_mask else ([], [])
        _feed(sink, weak_sink, [], twins, by_sha)
        twins = list(dict.fromkeys(twins + stored))
        updates = {}
        loc = f.get("location")
        if isinstance(loc, str) and "://" in loc and "@" in loc:
            new_loc = mask_url_secrets(loc)
            if new_loc != loc:
                updates["location"] = new_loc
        for k, v in f.items():
            if k == "location" and isinstance(v, str):
                continue
            if _skip_key(k, v):
                continue
            if isinstance(v, (str, dict, list)):
                try:
                    new = _masked_copy(v, twins, heads)
                except Exception:  # noqa: BLE001
                    continue
                if not _deep_equal_json(new, v):
                    updates[k] = new
        if not updates:
            return False
        if not isinstance(f.get("fingerprint_mask_basis"), dict):
            f["fingerprint_mask_basis"] = fingerprint_basis_of(f)
        f.update(updates)
        return True
    if f.get("secret_presentation") == PRESENTATION_VERSION:
        healed = False
        try:
            healed = _heal_presented(f, context)
        except Exception:  # noqa: BLE001
            healed = False
        return _remask_presented(f, sink, weak_sink) or healed
    fv = _view(f, context)
    info = classify(fv)
    anchored: List[str] = []
    raws = _raw_values(f, anchored_out=anchored)
    by_sha: List[str] = []
    twins, heads = _twin_values(f, by_sha)
    raws = list(dict.fromkeys(raws + [t for t in twins if t not in raws]))
    first_raw = next((r for r in raws if not _is_masked(r)), None)
    _feed(sink, weak_sink, anchored, twins, by_sha)
    _stamp_basis(f)
    if first_raw and "secret_sha256" not in f:
        f["secret_sha256"] = secret_sha256(first_raw)
    if first_raw and "secret_length" not in f:
        f["secret_length"] = len(first_raw)
    masked = mask_value(first_raw) if first_raw else None
    length = len(first_raw) if first_raw else None
    if not first_raw:
        masked, length = _producer_mask(f)
    if info["provider"] == "private_key":
        masked, length = "[private key material masked]", None
    if masked:
        f["secret_masked"] = masked
    if length and "secret_length" not in f:
        f["secret_length"] = length
    # Kept masked, never displayed.
    if f.get("title") and "detector_title" not in f:
        f["detector_title"] = mask_text(_s(f.get("title")), raws)
    f["secret_kind"] = info["provider"] or info["kind"]
    f["secret_match_basis"] = info["basis"]
    f["secret_tested"] = False
    for k in _VALUE_KEYS:
        if isinstance(f.get(k), str) and f.get(k).strip() in raws:
            f[k] = mask_value(f[k].strip())
    _mask_container(f, raws)
    _mask_heads(f, heads)
    for k in list(f.keys()):
        if not _skip_key(k, f[k]) and isinstance(f[k], (str, dict, list)):
            f[k] = mask_url_secrets_tree(f[k])
    # Built from the masked finding.
    if info["public"]:
        words = _public_wording(info["provider"], masked, fv)
        f["secret_public_by_design"] = True
        f["is_secret"] = False
        if "original_severity" not in f:
            f["original_severity"] = f.get("severity")
        f["severity"] = "info"
        f.pop("secret_confidence", None)
    else:
        words = _wording(info["kind"], info["provider"], info["basis"], info["confidence"],
                         masked, fv, length=length, place=_place_of(f))
        f["is_secret"] = True
        f["secret_confidence"] = info["confidence"]
        if not f.get("confidence"):
            f["confidence"] = info["confidence"]
    f.update(words)
    if not isinstance(f.get("recommendation"), dict):
        f["recommendation"] = words["remediation"]
        f["recommendation_fr"] = words["remediation_fr"]
    if f.get("name") and not isinstance(f.get("name"), dict):
        f["name"] = words["title"]
    f["secret_presentation"] = PRESENTATION_VERSION
    return True


def _strong_value(v: str) -> bool:
    return _entropy(v) >= 3.0 or (any(c.isdigit() for c in v) and any(c.isalpha() for c in v))


class SecretMaskingLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        masked = mask_text(msg)
        if masked != msg:
            record.msg = masked
            record.args = ()
        return True


_FACTORY_INSTALLED = False


def install_log_masking() -> None:
    """Covers loggers created later too."""
    global _FACTORY_INSTALLED
    if _FACTORY_INSTALLED:
        return
    old = logging.getLogRecordFactory()
    filt = SecretMaskingLogFilter()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        rec = old(*args, **kwargs)
        filt.filter(rec)
        return rec

    logging.setLogRecordFactory(factory)
    _FACTORY_INSTALLED = True
