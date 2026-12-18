"""Honest wording and masking of secret findings.

Narvy never tests a secret: no login, no API call, no revocation check. A
secret finding only says "this value has the shape of a credential". This
module is the one place that turns any detector's secret finding into what
the customer sees:

* wording: "Potential secret: <kind> (format match, not tested)" for a value
  that matches a provider's published format, "(pattern match, not tested)"
  for a name / entropy detection. EN and FR are stamped on the finding
  (``title`` / ``title_fr``, ``description`` / ``description_fr``,
  ``remediation`` / ``remediation_fr``, ``severity_rationale`` /
  ``severity_rationale_fr``). Severity is never changed for a secret.
* confidence: ``secret_confidence`` is "likely" only when a deterministic
  validator exists for the value (provider structure or checksum, PEM
  structure), "potential" otherwise. Never "confirmed". ``confidence`` is set
  to the same word only when the finding has none.
* public-by-design keys (Stripe / Supabase publishable keys, Mapbox public
  tokens, Supabase anon JWTs, Google AIza keys in client code) are not
  secrets: they become Info "Public client key ... check its restrictions".
* masking: every secret value is replaced by ``abcd\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022wxyz`` (first 4
  and last 4 characters) in every text field of the finding. A value of 8 to
  19 characters shows its first 2 and last 2 (``ab\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022yz``) and the
  description states its length; a shorter one is fully masked (a fully
  masked 9-character password cannot be triaged, so the 2 + 2 characters
  stay). File and line stay visible. A ``secret_sha256`` of the first raw
  value is kept for dedup.
* fingerprint stability: before any text field that feeds the vulnerability
  fingerprint (code snippet / sink / description) is changed, the hashes the
  fingerprint would have used are stamped in ``fingerprint_mask_basis``.
  website/vulnerability_fingerprint.py reads them, so a masked finding keeps
  the fingerprint it had when it was stored in clear (no migration).

Pure stdlib, no project import: the CLI ships a byte-identical copy
(narvy/secret_presentation.py). Idempotent: running it twice is a no-op.
Nothing here logs or returns a raw secret value.
"""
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
# Bullets, not asterisks: "********" is Markdown emphasis and vanished from
# rendered descriptions (the PDF showed "AIzad9Fg", which reads as a short key).
MASK_FILL = "\u2022" * 8
_MIN_PARTIAL_LEN = 20  # from this length: first 4 + last 4 (at least 12 chars hidden)
_MIN_SHORT_PARTIAL_LEN = 8  # 8..19: first 2 + last 2 (at least half hidden); below: fully masked

# ---------------------------------------------------------------------------
# Masking primitives
# ---------------------------------------------------------------------------


def mask_value(value: Any) -> str:
    """First 4 + last 4 characters, the rest replaced by a fixed-width fill
    (the masked string never reveals the length). A value of 8 to 19
    characters shows its first 2 and last 2 (at least half of it hidden), a
    shorter one is fully masked."""
    v = str(value or "")
    if len(v) < _MIN_SHORT_PARTIAL_LEN:
        return MASK_FILL
    if len(v) < _MIN_PARTIAL_LEN:
        return v[:2] + MASK_FILL + v[-2:]
    return v[:4] + MASK_FILL + v[-4:]


def masked_length(value: Any) -> Optional[int]:
    """The length a reader is told for a masked value: only for a value
    shorter than 20 characters (a long key's length says nothing useful and
    stays hidden)."""
    v = str(value or "")
    return len(v) if 0 < len(v) < _MIN_PARTIAL_LEN else None


def secret_sha256(value: Any) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", "surrogatepass")).hexdigest()


def _is_masked(value: str) -> bool:
    # A value merely CONTAINING "***" (`S&uN***U`, a value
    # the .properties rule reports) is not a mask; a legacy mask is stars
    # with at most 4 visible characters on each side.
    return MASK_FILL in value or bool(re.fullmatch(r"\s*.{0,4}\*{3,}.{0,4}\s*", value or "")
                                      and value.count("*") >= max(3, len(value.strip()) // 2))


# Provider formats: (provider, regex, strength). Specific prefixes first.
# Prefixes that GitHub push protection and secret scanners match are split so this
# file itself does not trip a secret scanner.
_TOKEN_FORMATS: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("github_fine_grained_pat", re.compile(r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"), "structure"),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"), "checksum"),
    ("stripe_secret_key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{24,247}"), "structure"),
    ("stripe_test_key", re.compile(r"(?:sk|rk)_test_[0-9A-Za-z]{24,247}"), "structure"),
    ("stripe_publishable_key", re.compile(r"pk_(?:live|test)_[0-9A-Za-z]{24,247}"), "structure"),
    ("aws_access_key_id", re.compile(r"(?:AKIA|ASIA)[A-Z2-7]{16}"), "structure"),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}"), "structure"),
    # backlog-1: the webhook token is the secret; the whole URL is masked.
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
# Formats that may run into a following word character (variable-length).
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
# Unquoted assignment (YAML, .env, .properties, "name: value" evidence text):
# `admin_password_hash: $2a$10$...`, `DB_PASSWORD=...`. A `#` inside the
# value is part of it (YAML / .env start a comment with `#` only after
# whitespace): `password: A#B` masks A#B, never A alone.
# A value glued to the separator may START with `#` (`API_SECRET=#k3...`,
# `app.api.key=#k3...`: python-dotenv, compose and java.util.Properties read
# it as the value): the whole `#k3...` is masked.
_UNQUOTED_ASSIGN_RE = re.compile(
    r"(?im)(?:^|[\s{,;(\"'`?&])(?P<name>[A-Za-z0-9_\-.]*" + _CRED_NAME + r"[A-Za-z0-9_\-]*)"
    r"[ \t]*(?::=|=|:)(?:(?=#+[^\s#{\"'`])|[ \t]*(?=[^\s\"'`,;#<>(){}\[\]]))"
    r"(?P<v>[^\s\"'`,;<>(){}\[\]][^\s\"'`,;<>(){}\[\]]{5,511})")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")
# The matched line of a secret finding in a configuration
# file (.env / .properties / YAML): its value is the whole right-hand side as
# the rule reads it (`k = ##v`, `k:##v`, `p@ss;wo(r)d`), never only the part
# the generic assignment pattern accepts (a fragment stayed in clear).
_CONFIG_PATH_RE = re.compile(r"(?i)(?:^|/)(?:\.env(?:\.[^/]+)?|[^/]+\.env|[^/]+\.ya?ml|[^/]+\.properties)(?::\d+)?$")
_CONFIG_LINE_RE = re.compile(
    r"(?im)^[ \t]*(?:-[ \t]*)?(?:export[ \t]+)?[\"']?(?P<name>[A-Za-z0-9_.\-]*" + _CRED_NAME
    + r"[A-Za-z0-9_.\-]*)[\"']?[ \t]*(?::=|=|:)[ \t]*(?P<v>[^\r\n]*?)[ \t]*$")


def _config_line_values(code: str, props: bool) -> List[str]:
    """Values of the credential lines of a config snippet: the right-hand
    side, quotes removed; outside .properties an unquoted value ends at a
    `#` that follows whitespace (a comment)."""
    out: List[str] = []
    for m in _CONFIG_LINE_RE.finditer(code or ""):
        v = m.group("v")
        if not v:
            continue
        cands = [v]  # .properties: no quoting, no inline comment: the whole side
        if not props:
            if v[:1] in "\"'" and len(v) >= 2:
                end = v.find(v[0], 1)
                inner = v[1:end] if end > 0 else v[1:]
                rest = v[end + 1:].strip() if end > 0 else ""
                # a well-quoted value (then nothing or a comment): its inside only
                cands = [inner] if (not rest or rest.startswith("#")) else [v, inner]
            else:
                cands = [re.split(r"[ \t]+#", v, 1)[0]]
        for c in cands:
            c = c.strip()
            if (re.search(r"(?i)(?:file|path|dir|directory|location|store|url|uri)$", m.group("name"))
                    and re.fullmatch(r"(?:/|\./|~/)[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*/?", c)
                    and not _random_looking(c)):
                continue  # a path setting (KEY_FILE=/etc/ssl/private/server.pem), never a value
            if len(c) >= 4 and _plausible_value(c) and not c.lower().startswith(("http://", "https://")) \
                    and c not in out:
                out.append(c)
    return out


def _unquoted_value_ok(v: str, anchored: bool = False) -> bool:
    """An unquoted right-hand side that is a value, not code / a reference /
    an Objective-C selector part / a placeholder. ``anchored``: the text is
    the matched line of a SECRET finding (its snippet / evidence): the value
    is the secret whatever its entropy or character classes (a letters-only
    POSTGRES_PASSWORD is still a password). Entropy and
    identifier gates only apply to values with no such anchor."""
    v = _strip_trunc(v)
    if len(v) < 6 or not _plausible_value(v) or v.endswith(":"):
        return False
    low = v.lower()
    # A base64 key (SESSION_KEY=/...) may start with "/" (one value
    # in 64): on a secret finding's own line it is the value, not a path.
    if anchored and v.startswith("/") and _random_looking(v) and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v) \
            and not re.search(r"/[A-Za-z0-9_\-]+\.[A-Za-z0-9]{1,5}$", v):
        return True
    if low.startswith(("http://", "https://", "/", "./", "${", "%", "{{", "<", "process.env",
                       "os.environ", "getenv", "env.", "env(", "this.", "self.", "r.string",
                       "@string/", "secrets.", "vars.", "settings.", "config.")):
        return False
    if v.startswith("$") and not re.match(r"\$2[abxy]?\$", v):
        return False  # shell / template variable (a bcrypt hash is kept)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", v) and not any(
            c.isdigit() for c in v):
        return False  # a dotted reference (config.db.password)
    if anchored:
        return True
    if v.isdigit():
        return False
    if _IDENT_RE.fullmatch(v) and not any(c.isdigit() for c in v):
        return False  # an identifier (camelCase / snake_case / dotted path)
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
    """[(provider, token, strength)] in `text`, non-overlapping."""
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


# Cheap prefilter: a text containing none of these cannot hold a token
# mask_text() would change. Plain substring tests (C speed): one big regex
# alternation cost ~65 us per 2 KB finding. '@' stands for the
# user:password@host URI form, checked precisely afterwards.
_QUICK_LITERALS = (
    "AKIA", "ASIA", "AIza", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "_live_",
    "_test_", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxe-", "hooks.slack", "/webhooks/", "GOCSPX-", "SG.",
    "glpat-", "npm_", "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-", "T3BlbkFJ", "sq0",
    ":AA", "k.eyJ", "sb_publishable_", "sb_secret_", "PRIVATE KEY", "eyJ",
    "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
)
_QUICK_REGEXES = (re.compile(r"SK[0-9a-f]{32}"), re.compile(r"[0-9a-f]{32}-us[0-9]"))


class _QuickRe:
    """Drop-in for the former regex prefilter (.search(text) -> truthy)."""

    @staticmethod
    def search(text: str) -> bool:
        if any(t in text for t in _QUICK_LITERALS):
            return True
        if "://" in text and "@" in text:  # user:password@host
            return True
        if ("SK" in text or "-us" in text) and any(rx.search(text) for rx in _QUICK_REGEXES):
            return True
        return False


_QUICK_RE = _QuickRe()


_ELLIPSES = ("...", "…")
_MIN_TRUNC_PREFIX = 8  # a clear prefix this long, cut by an ellipsis, is masked


def _mask_fragments(text: str, raw: str, glued_ok: bool = False) -> str:
    """Analyzers cut values: "api_key: AbCdEfGhIjKlMnOpQrSt..." keeps the
    head, a context window "...<tail of the secret> next = ..." keeps the
    tail (a context window of 40 characters before a match can start inside
    the neighbouring secret). The full value never
    matches, but any clear piece of it of 8+ characters is still the secret.
    Every maximal run of `text` that is a substring of `raw` (at least 8
    characters, shorter than raw) is masked: a head shows its first 4, any
    other piece shows nothing."""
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
        if best_len >= len(raw):  # the whole value: mask_value already ran
            i += best_len
            continue
        before_ok = i == 0 or not text[i - 1].isalnum()
        after_ok = i + best_len >= len(text) or not text[i + best_len].isalnum()
        if not glued_ok and not (before_ok and after_ok):
            i += 1  # a piece glued to other letters is another word, not a cut value
            continue
        out.append(text[last:i])
        out.append((raw[:4] + MASK_FILL) if best_k == 0 else MASK_FILL)
        i += best_len
        last = i
    out.append(text[last:])
    return "".join(out)


def _is_pw_placeholder(pw: str) -> bool:
    """<password>, ${MONGO_PW}, $PW, %s, password, changeme...: rule text, not a value."""
    return bool(_FORMAT_PLACEHOLDER_RE.fullmatch(pw) or _PLACEHOLDER_RE.fullmatch(pw)
                or re.fullmatch(r"(?i)\$\w+|\$\{[^}]*\}|%\(?\w*\)?s|pass|passwd|pwd|secret", pw))


def _uri_cred_sub(m: "re.Match[str]") -> str:
    pw = m.group(2)
    if _is_masked(pw) or _DIGEST_AFTER_RE.match(m.string[m.end():m.end() + 8]) \
            or _is_pw_placeholder(pw):
        return m.group(0)  # masked already, an image digest, or a placeholder (<password>, ${PW})
    return m.group(1) + MASK_FILL + m.group(3)


def _mask_formats(out: str) -> str:
    """Provider formats, PEM blocks, JWTs, URI passwords, bearer tokens."""
    out = _PEM_RE.sub(lambda m: f"{m.group(1)}[private key material masked]{m.group(4)}", out)
    out = _PEM_HEADER_ONLY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[private key material masked]", out)
    for _provider, token, _s in find_provider_tokens(out):
        out = out.replace(token, mask_value(token))
    out = _JWT_RE.sub(lambda m: mask_value(m.group(0)), out)
    out = _URI_CRED_RE.sub(_uri_cred_sub, out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + mask_value(m.group(2))
                         if not _is_masked(m.group(2)) else m.group(0), out)
    return out


def _any_piece_in(raw: str, text: str) -> bool:
    """Any 8-character piece of ``raw`` in ``text`` (a cut head or tail
    counts, not only the start of the value)."""
    n = _MIN_TRUNC_PREFIX
    if len(raw) <= n:
        return raw in text
    return any(raw[k:k + n] in text for k in range(len(raw) - n + 1))


def _random_looking(v: str) -> bool:
    """Letters of both cases and digits, 16+ characters: a generated key, not
    a word. Its pieces and glued copies are hunted everywhere; a word-like
    value's only inside secret findings and as whole tokens."""
    return (len(v) >= 16 and any(c.isdigit() for c in v) and any(c.islower() for c in v)
            and any(c.isupper() for c in v))


def _value_maskable(raw: str) -> bool:
    """A raw value this module may hunt in text. Never a PEM marker or a
    rule-text example ("'-----BEGIN ... PRIVATE KEY-----'" quoted by a rule
    description became a "value", its pieces broke the PEM header and the
    key body stayed in clear)."""
    # "..." INSIDE a value (`#5...*)|Qe`, a value a config
    # rule reports) is part of it; only a cut-short value ends with it.
    r = (raw or "").rstrip()
    return not (_PEM_MARK_RE.search(raw) or r.endswith(("...", "\u2026"))
                or r.startswith(("...", "\u2026")) or "\u2026" in raw)


_PEM_MARK_RE = re.compile(r"-----|PRIVATE KEY|BEGIN [A-Z]")

# A connection string (`Server=db;User Id=sa;Password=...;`): `name=value`
# pairs joined by ';', a name may hold spaces. Its credential parts are
# values of their own: the whole string (spaces in it) is not a token the
# document sweep or the twin search can hunt, the password alone is.
_CONN_PAIR_RE = re.compile(r"[ \t]*[A-Za-z][A-Za-z0-9 _.\-]{0,40}=(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|[^\"'`<>\r\n]*)")
_CONN_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_.\-])[A-Za-z][A-Za-z0-9 _.\-]{0,40}=(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|[^\"'`<>\r\n]*)\Z")
_CONN_LINE_MAX = 65536


def _conn_runs(s: str) -> Iterable[str]:
    """Each connection-string run of ``s``: two or more `name=value` pairs
    joined by ';' on one line (the first may follow other text: "uses
    Server=db;..."). Linear: the line is split on ';', never backtracked."""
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
    """The `name=value` pair a segment ends with (its last 160 characters
    at most: bounded work on a long line)."""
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


# The same in a JSON document a detector reported whole (a service-account
# key file: "private_key_id": "...").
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
    """The credential values of a connection string (Password=, Pwd=,
    AccountKey=, SharedAccessKey=...). Empty for anything else."""
    if not isinstance(v, str) or len(v) > 16384 or not ((";" in v and "=" in v) or ('"' in v and ":" in v)):
        return []
    return list(_conn_secrets_cached(v))


def mask_text(text: str, raw_values: Iterable[str] = (), fragments: bool = True) -> str:
    """Mask every provider-format / PEM / JWT / URI-password / bearer token
    in `text` FIRST, then every known raw value: whole, or any clear piece of
    8+ characters of it (a head or a tail cut by a context window).
    Idempotent."""
    if not text or not isinstance(text, str):
        return text
    raw_values = [r for r in raw_values if r and _value_maskable(r)]
    # A connection string's credential parts: a weak one ("admin",
    # "enabled") only where fragments are hunted (a secret finding, the
    # finding's own text), never in every field of the document.
    raw_values += [c for r in raw_values for c in _conn_secrets(r)
                   if c not in raw_values and (fragments or _strong_value(c))]
    if not raw_values and not _QUICK_RE.search(text):
        return text
    out = _mask_formats(text)
    for raw in sorted({r for r in raw_values if r and len(r) >= 4}, key=len, reverse=True):
        if raw in out:
            if len(raw) >= _MIN_TRUNC_PREFIX:
                # A value cut by an ellipsis may be only the head of the
                # secret: show its first 4, never its last 4.
                for e in _ELLIPSES:
                    if raw + e in out:
                        out = out.replace(raw + e, raw[:4] + MASK_FILL + e)
            if _random_looking(raw):
                # A random value glued to other characters is still the value.
                out = out.replace(raw, mask_value(raw))
            else:
                # Whole tokens only: a word-like value is never masked inside
                # a longer word ("entropy" in a rule id, "postgres" in
                # "postgresql").
                out = re.sub(r"(?<![A-Za-z0-9])" + re.escape(raw) + r"(?![A-Za-z0-9])",
                             lambda _m, _r=raw: mask_value(_r), out)
        if (fragments or _random_looking(raw)) and len(raw) > _MIN_TRUNC_PREFIX \
                and not _is_masked(raw) and not any(c.isspace() for c in raw):
            out = _mask_fragments(out, raw, glued_ok=_random_looking(raw))
    return out


# The masking runs on DECODED strings (a JSON tree, before
# json.dumps), where a backslash is a literal character of the value:
# "token=abc\def" used to come out "token=••••••••\def" (the end of the
# secret in clear). A backslash is now part of a URL / value, except one that
# escapes a following quote (a JSON text embedded in a string value: the
# masked value then never eats that escape); an escaped
# backslash pair stays one unit. The result is a Python string: json.dumps
# of the tree is always valid JSON.
_BS = r"(?:\\\\|\\(?![\"\\]))"   # \\ pair, or a lone \ not before " or \
_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,15}://(?:[^\s'\"`<>\\]|" + _BS + r")+")
# scheme://user:password@host, any scheme (the password is group 2).
_URL_USERINFO_RE = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*://[^\s:@/?#\\\"]*:)((?:[^\s@/?#\\\"]|"
                              + _BS + r")+)(@)")
# An image reference is not a URL with credentials: docker://python:3.12@sha256:...
# would otherwise read as user "python", password "3.12".
_IMAGE_REF_RE = re.compile(r"(?i)^(?:docker|oci|oci-archive|docker-archive|docker-daemon|containers-storage|"
                           r"registry|image)://|^[^@\s]*@sha(?:256|384|512):")
# A format / template placeholder, not a value: %@, %s, {token}, ${TOKEN}, {{t}}, :token
_FORMAT_PLACEHOLDER_RE = re.compile(r"%[@sdifu]|%\d*\$?[@sdifu]|\$?\{\{?[^}]*\}\}?|:[A-Za-z_]\w*|<[^>]*>")
_DIGEST_AFTER_RE = re.compile(r"(?i)^sha(?:256|384|512):")
# Query / fragment parameters whose VALUE is a credential.
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&;#](?:[A-Za-z0-9_.\-]*[_.\-])?"
    r"(?:api[_\-]?key|apikey|key|access[_\-]?token|refresh[_\-]?token|id[_\-]?token|auth[_\-]?token|"
    r"auth|token|secret|client[_\-]?secret|password|passwd|pass|pwd|sig|signature|session|sessionid|"
    r"sid|jwt|private[_\-]?token|access[_\-]?key|secret[_\-]?key)=)((?:[^&#;\s'\"`<>\\]|" + _BS + r")+)")


def mask_url_secrets(text: Any) -> Any:
    """``text`` with the credentials of every URL it contains masked: the
    password of ``scheme://user:password@host`` (user kept, as the results
    page / PDF / SARIF show it: ``adm:••••••••``) and the value of credential
    query parameters (``?api_key=••••••••``). Anything else unchanged;
    idempotent; non-strings returned as they are.

    A URL such as ``https://adm:pw1234@api.acmeco.io`` can sit in several
    fields (sample_locations, detected_instances, instances) of a finding
    that is not a secret finding (an iOS "Hardcoded URLs" finding), which
    present_result does not otherwise touch."""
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


# A query string with no scheme, as an app binary stores it
# ("?api_key=<value>", "/v1/feed?token=<value>&page=", "&secret=<value>"),
# carries its credential too, not only a full URL. After ? or & only (a `;` or `#` inside code is not a query).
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


# ---------------------------------------------------------------------------
# Output guard
# ---------------------------------------------------------------------------
# The last pass every customer copy goes through (results page payload, JSON /
# SARIF / GitLab exports, tracker rows, report trees: mask_url_secrets_tree).
# Whatever a detector or a finding shape the presentation does not know left in
# clear, a value with a provider format, a URL / query credential, or a
# generated value assigned to a strong credential name is masked here. A safety
# net, not the presentation: it never rewords and never guesses a word.
_RESIDUAL_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<name>[A-Za-z0-9_\-.]*(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|"
    r"access[_\-]?key|private[_\-]?key|credentials?)[A-Za-z0-9_\-]*)[\"']?[ \t]*(?:=>|=|:)[ \t]*@?[\"'`]?"
    r"(?P<v>[A-Za-z0-9+/_\-.=~]{16,512})")
_RESIDUAL_WORDS = ("key", "secret", "token", "passw", "pwd", "credential")


def _residual_value_ok(v: str) -> bool:
    """A generated value: 16+ characters, letters and digits, high entropy,
    not a reference / path / dotted name / hash label."""
    core = v.rstrip("=.")
    if len(core) < 16 or _is_masked(core):
        return False
    if not (any(c.isdigit() for c in core) and any(c.isalpha() for c in core)):
        return False
    if core.lower().startswith(("http", "www.", "process.env", "os.environ", "env.", "self.", "this.",
                                "sha256", "sha1", "md5")):
        return False
    if re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*", core):
        return False  # a dotted reference (com.example.Token2Provider)
    if "/" in core and re.fullmatch(r"(?:\.{0,2}/)?[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+", core) \
            and not _random_looking(core):
        return False  # a path
    return _entropy(core) >= 3.0


# Cheap gate before the residual pass: a credential word, a separator and 16
# value characters right after it (running the full pattern on every long
# prose string is about 45x slower than a URL-only pass).
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_\-+/.]{20}")
_RESIDUAL_GATE_RE = re.compile(r"[=:>][ \t]*@?[\"'`]?[A-Za-z0-9+/_\-.=~]{16}")


def mask_residual_secrets(text: Any) -> Any:
    """``text`` with every secret the output guard recognizes masked (see the
    section comment). Idempotent; non-strings returned as they are."""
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
    # Every provider token / JWT / bearer value is a run of 20+ token
    # characters; a PEM block names itself. Prose has neither (perf gate).
    if ("PRIVATE KEY" in out or _TOKEN_RUN_RE.search(out)) and _QUICK_RE.search(out):
        out = _mask_formats(out)
    if len(out) >= 16 and ("=" in out or ":" in out):
        if _RESIDUAL_GATE_RE.search(out) and any(w in out.lower() for w in _RESIDUAL_WORDS):
            out = _RESIDUAL_ASSIGN_RE.sub(
                lambda m: (m.group(0)[: m.start("v") - m.start(0)] + mask_value(m.group("v")))
                if _residual_value_ok(m.group("v")) else m.group(0), out)
    return out


# Keys the output guard leaves alone: hashes and identities, never a value.
_GUARD_SKIP_KEYS = frozenset({"secret_sha256", "fingerprint", "fingerprint_mask_basis", "tracker_identity",
                              "binary_sha256", "sha256", "content_key", "ruleset_hash", "file_hash",
                              "partialFingerprints", "fingerprints"})


def mask_url_secrets_tree(node: Any, depth: int = 0) -> Any:
    """In place over a JSON tree (dicts / lists): every string value through
    the output guard (``mask_residual_secrets``: URL / query credentials,
    provider formats, generated values of credential names). Returns ``node``
    (a bare string: its masked copy)."""
    if isinstance(node, str):
        return mask_residual_secrets(node)
    _guard_tree(node, depth)
    return node


def _guard_tree(node: Any, depth: int = 0) -> int:
    """mask_url_secrets_tree in place; returns the number of strings changed."""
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


# ---------------------------------------------------------------------------
# HTTP text at rest (web finding request / response / evidence)
# ---------------------------------------------------------------------------
# A stored HTTP response can hold an exposed .env
# (DB_PASSWORD=..., AWS_SECRET_ACCESS_KEY=..., "password": "...",
# spring.datasource.password=...): mask_text only knows provider formats, and
# a plain assignment has none. These helpers add the assignment forms for the
# HTTP text a web finding stores. They are NOT part of mask_text: the SAST
# paths keep their own, finding-anchored extraction (_raw_values).

# Quoted value: "password": "v", password = 'v', setPassword("v"), and the
# same inside a JSON-escaped string (\"password\":\"v\", evidence is often a
# json.dumps of the instances).
# Web credential names add
# `auth` (npmrc `_auth=`, `X-Auth`), `salt` (WordPress AUTH_SALT) and
# `session id`; a value is never cut at ; , ( ) [ ] { } < > and never let go
# because it starts with $ # % / < or holds ***.
_WEB_CRED_NAME = (r"(?:pass(?:word|wd|phrase)?|pwd|secret(?:_?key)?|api[_\-]?key|apikey|access[_\-]?key|"
                  r"auth[_\-]?token|token|private[_\-]?key|client[_\-]?secret|credentials?|"
                  r"encryption[_\-]?key|crypto[_\-]?key|signing[_\-]?key|jwt[_\-]?secret|key|salt|"
                  r"session[_\-]?id|auth(?![a-z]))")
# A quote of the same kind inside the value
# (`'Xk9'mQ2#pL7'`) is part of it when it is not followed by a delimiter and
# a later one closes the value on the same line; in a string that is not
# itself JSON-escaped, an escaped quote (`"\"abc"`) is part of the value.
_HTTP_QUOTED_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-.])(?P<name>[A-Za-z0-9_\-.]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_\-]*)"
    r"\\?[\"']?\s*(?:=>|=|:|,|\()\s*@?(?P<obs>\\)?(?P<q>[\"'`])"
    r"(?P<v>(?:(?!(?P=q))[^\n\\]|(?P=q)(?![\s,;:)\]}>&|\\]|$)(?=[^\n]{0,512}(?P=q))|\\(?![\"'`nrt])|"
    r"(?(obs)(?!)|\\[\"'`])){1,512})"
    r"\\?(?P=q)(?!\s*\\?[\"']?\s*:(?!:))")
# (the lookahead: a quoted string followed by ':' is the next JSON key, as
# in "parameter": "token", "method": ..., never the value of "token")
# Unquoted value: .env / .properties / YAML / INI / query and form pairs /
# connection strings / npmrc (`//registry/:_authToken=`). The name follows
# anything but a name character (or a JSON-escaped line break \n); the value
# runs to whitespace, a quote or an escaped line break: `;`, `,`, brackets,
# `&` and `#` inside it are part of it.
_UNQUOTED_HEAD = (r"(?i)(?:(?<![A-Za-z0-9_\-.])|(?<=\\[nrt]))(?P<name>[A-Za-z0-9_\-.]*?" + _WEB_CRED_NAME
                  + r"[A-Za-z0-9_\-]*)[ \t]*(?::=|=>|=|:(?!:))[ \t]*")
_UNQUOTED_BODY = r"(?!\\[nrt\"'])[^\s\"'`](?:(?!\\[nrt\"'])[^\s\"])*)"
_HTTP_UNQUOTED_ASSIGN_RE = re.compile(
    _UNQUOTED_HEAD + r"(?P<v>(?:(?P<lq>['`\"])(?![^\r\n]{0,512}(?P=lq)))?" + _UNQUOTED_BODY)
# Stored-only text: a value may start with any quote (what a quoted pass
# could not close cleanly, `'ab']>cd'`, is masked to the next whitespace).
_HTTP_UNQUOTED_ASSIGN_STRICT_RE = re.compile(_UNQUOTED_HEAD + r"(?P<v>['`\"]?" + _UNQUOTED_BODY)
# (' and ` inside an unquoted value are part of it, so
# `DB_PASSWORD=Xk9'mQ2#pL7` and `?password=Ab1'c9Zq7` are masked whole; a value
# may start with a quote that nothing closes on its line.)
# Stored-only text (request_raw / response_raw): a line that starts with a
# credential name (`DB_PASSWORD=`, `export X_SECRET=`, `  password: `,
# `"clientSecret": `, `//reg/:_password=`) keeps nothing of its right-hand
# side, to the end of the line, whatever its first character (same
# logic as _CONFIG_LINE_RE).
_CRED_LINE_RE = re.compile(
    r"(?im)^(?P<pre>[ \t]*(?:-[ \t]+)?(?:export[ \t]+|set[ \t]+|define\([ \t]*)?[\"']?)"
    r"(?P<name>[A-Za-z0-9_.\-/:@]*?" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)[\"']?"
    r"(?P<sep>[ \t]*(?::=|=>|=|:(?!:)|,)[ \t]*)(?P<v>[^\r\n]*[^\s])")
# Dockerfile: ENV POSTGRES_PASSWORD value (space separator) or ENV NAME=value.
_ENV_LINE_RE = re.compile(
    r"(?im)^(?P<pre>[ \t]*ENV[ \t]+)(?P<name>[A-Za-z0-9_]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_]*)"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)(?P<v>[^\r\n]*[^\s])")
# XML element: <password>v</password>, <db:secret attr="x">v</db:secret>.
_XML_CRED_RE = re.compile(
    r"(?i)<(?P<name>[A-Za-z0-9_:.\-]*?" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)(?:\s[^<>]*)?>"
    r"(?P<v>[^\r\n]*?)</(?P=name)\s*>")
# HTML form field / .NET config entry: <input name="api_key" value="v">,
# <add key="DbPassword" value="v"/> (either attribute order), and
# <input type="password" value="v"> without a credential name. The name
# must be a credential name, so a reflected <input name="q"
# value="x">, __VIEWSTATE or __EVENTVALIDATION stay as they are.
# Also <meta name="api-key" content="v"> too (name /
# property / itemprop, content attribute); `keywords` is not a credential.
_ELEM_CRED_NAME = r"(?!keywords?\b)(?P<name>[^\"'\s>]*?" + _WEB_CRED_NAME + r"[^\"'\s>]*)"
# Quoted or unquoted attribute value (`content=v>`). Every run is bounded
# (repeated name attributes would otherwise make the scan quadratic).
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
# Command lines: `curl -u user:password`, `mysql -p<password>`
# (glued to -p, case-sensitive: -P is the port), and an Authorization header
# value inside a string (`-H 'Authorization: Bearer v'`,
# `['Authorization']='Bearer v'`, `f'Bearer {v}'`).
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
# One rule for "credential option + value" on a command line:
# long options anywhere, short ones only after the command that gives them
# that meaning (-p is a port for ssh / docker run, a password for docker
# login / mongo / az / sshpass).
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
# YAML block scalar under a credential name (`password: |` / `secret_key: >`):
# the value is on the next, more indented lines.
_YAML_BLOCK_RE = re.compile(
    r"(?im)^(?P<ind>[ \t]*)(?:-[ \t]+)?[\"']?(?P<name>[A-Za-z0-9_.\-]*" + _WEB_CRED_NAME
    + r"[A-Za-z0-9_.\-]*)[\"']?[ \t]*:[ \t]*[|>][+\-]?[0-9]?[ \t]*(?:#[^\r\n]*)?\r?\n"
    r"(?P<v>(?:(?P=ind)[ \t]+[^\r\n]*(?:\r?\n|\Z))+)")
# Shown text: an upper-case .env name at the start of a line whose value holds
# a space (`SECRET_KEY=abc xyz`, dotenv reads the whole line) up to a ` #`
# comment.
_ENV_SPACED_LINE_RE = re.compile(
    r"(?m)^(?P<pre>[ \t]*(?:export[ \t]+)?)(?=[A-Z0-9_]+=)(?P<name>[A-Z0-9_]*(?i:" + _WEB_CRED_NAME + r")[A-Z0-9_]*)="
    r"(?P<v>[^\s\"'`][^\r\n]*?[ \t][^\r\n]*?[^\s])(?=[ \t]+#|[ \t]*(?:\r?\n|\Z))")
# A whole line `NAME='value'` (.env / YAML / shell): the value runs to the
# quote that ends the line, so `DB_PASSWORD='ab',cd'` is masked whole
# too.
_QUOTED_LINE_RE = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?(?P<name>[A-Za-z0-9_.\-]*" + _WEB_CRED_NAME + r"[A-Za-z0-9_.\-]*)"
    r"[ \t]*[=:][ \t]*(?P<q>['\"`])(?P<v>[^\r\n]+)(?P=q)[ \t]*;?[ \t]*(?=\r?$)")
# Shown text: a header named like a credential at the start of a line
# (X-Api-Key, X-Auth-Token, Private-Token): its whole value. The name holds a
# '-', so a YAML key (`secret: /etc/app/key.pem`) is not one; the shown-value
# gate still keeps references, placeholders and paths.
_SHOWN_SECRET_HEADER_RE = re.compile(
    r"(?im)^(?!access-control-)(?P<name>(?=[A-Za-z0-9]*-)[A-Za-z0-9\-]*(?:api-?key|token|secret|"
    r"passw(?:or)?d|pwd|credential|session-?id|(?<![a-z])auth(?![a-z])|private-key)[A-Za-z0-9\-]*)"
    r"[ \t]*:[ \t]*(?P<v>[^\r\n]*[^\s])")
# Shown text (evidence / AI text): a value that is code, a
# call or an attribute / index access (`os.getenv("API_KEY")`,
# `request.form['password']`, `os.urandom(32).hex()`, `jwt.encode(...)`), is
# not a secret. Arguments hold identifiers, literals and numbers only, and the
# expression ends the value, so a random value with a '(' is still masked.
_CODE_ATOM = (r"(?:'[^'\n]*'|\"[^\"\n]*\"|-?\d+(?:\.\d+)?|"
              r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*(?:\(\))?)")
_CODE_KW = r"(?:\*{0,2}[A-Za-z_]\w*[ \t]*=[ \t]*)?"
_CODE_ARGS1 = (r"\([ \t]*(?:" + _CODE_KW + _CODE_ATOM + r"(?:[ \t]*,[ \t]*" + _CODE_KW + _CODE_ATOM
               + r")*)?[ \t]*\)")
_CODE_ITEM = r"(?:" + _CODE_ATOM + r"(?:" + _CODE_ARGS1 + r")?)"
_CODE_ARGS = (r"\([ \t]*(?:" + _CODE_KW + _CODE_ITEM + r"(?:[ \t]*,[ \t]*" + _CODE_KW + _CODE_ITEM
              + r")*)?[ \t]*\)")
_CODE_INDEX = r"\[[ \t]*(?:'[^'\n]*'|\"[^\"\n]*\"|\d+)[ \t]*\]"
# The callee is made of words: a dotted chain of lower-case
# / camelCase / snake_case segments with no digit, starting lower-case
# (`os.getenv`, `request.cookies.get`, `localStorage.getItem`), or a
# snake_case name of words (`csrf_token()`). So `Summer.Sale(2024)`,
# `k9.Xq[7]`, `Xk9mQ2.pL7wZ(Rt5)` and `hunter_2024()` are values, not code.
_CODE_SEG = r"(?:[a-z]{2,}(?:_[a-z]+)*|[a-z]+(?:[A-Z][a-z]+)+)"
_CODE_VALUE_RE = re.compile(
    r"(?:await\s+|new\s+)?(?:" + _CODE_SEG + r"(?:\??\." + _CODE_SEG + r")+|[a-z]{2,}(?:_[a-z]{2,})+)"
    r"(?:" + _CODE_ARGS + r"|" + _CODE_INDEX + r")"
    r"(?:\??\." + _CODE_SEG + r"|" + _CODE_ARGS + r"|" + _CODE_INDEX + r")*"
    r"[;,]?(?=[\s)\]}]|\Z)")
# scheme://user:password@host: the password is everything up to the LAST
# '@' of the URL (a value may hold '/', ':', '@', ' or `).
_WEB_URI_CRED_RE = re.compile(
    r"(?i)\b(?P<pre>[a-z][a-z0-9+.\-]{1,15}://(?P<user>[^\s:@/'\"`<>]*):)(?P<v>[^\s\"]+)@"
    r"(?P<host>[^\s@'\"`<>/:?#]+)")
# A credential name: the value is the secret whatever its shape. A name that
# only holds "key" (keyword, keyCode, data-key, monkey) needs a value that
# looks generated; an upper-case environment name (APP_KEY, STRIPE_KEY) does not.
_STRONG_CRED_NAME_RE = re.compile(
    r"(?i)pass(?:word|wd|phrase)|^pass$|[_\-.]pass$|pwd|secret|token|credential|api[_\-]?key|apikey|"
    r"access[_\-]?key|private[_\-]?key|salt|session[_\-]?id|(?:^|[_\-.:/])auth$|(?-i:[A-Z0-9]_KEY$)")
# Any header whose name is a credential name (Authorization keeps its scheme).
_SECRET_HEADER_RE = re.compile(
    r"(?im)^(?!access-control-)((?:proxy-)?authorization|[A-Za-z0-9\-]*(?:api-?key|token|secret|passw(?:or)?d|"
    r"pwd|credential|session-?id|(?<![a-z])auth(?![a-z])|private-key|signature)[A-Za-z0-9\-]*)"
    r"([ \t]*:[ \t]*)([^\r\n]+)")
_COOKIE_HEADER_RE = re.compile(r"(?im)^(cookie|set-cookie)([ \t]*:[ \t]*)([^\r\n]+)")
_AUTHZ_HEADER_RE = re.compile(r"(?im)^((?:proxy-)?authorization)([ \t]*:[ \t]*)([^\r\n]+)")
_ASSIGN_QUICK = ("pass", "pwd", "secret", "token", "key", "credential", "auth", "salt", "session", "://")
_HEADER_QUICK = ("auth", "cookie", "key", "token", "secret", "passw", "pwd", "credential", "session",
                 "signature")
# Shown text only: an attack proof under a credential name stays readable
# (`password=1' AND SLEEP(5)--`, `token=../../etc/passwd`, `<script>`).
_ATTACK_RE = re.compile(
    r"(?i)(?:'|%27|\"|%22|`)(?:(?:\s|%20|\+)+(?:or|and|union|select|order(?:\s|%20|\+)+by)\b|"
    r"(?:or|and|union|select)(?=\s|%20|\+(?:['\"(]|\d+\s*=)|\(\s*(?:['\"\d(]|select\b|sleep\b|case\b|if\b)|['\"]\d+['\"]?\s*=|['\"]+\s*=))|"
    # a quote that closes the SQL string after a plain word, then ; ) -- # /*
    # ending the value or followed by a space (`admin'--`, `1'#`, `')--`,
    # `'; DROP`); a random value holding '# or '; is not one.
    r"^[\w.\-]*(?:'|%27)(?:\s|%20|\+)*(?:;|\)|--|#|/\*|%23|%3b|%29|%2d%2d)(?:[\s);#\-*/]|%23|%2d|%3b|%29)*"
    r"(?:\s|%20|\+*$|(?=(?:or|and|waitfor|select|drop|insert|update|delete|exec|declare|union|"
    r"shutdown|having|group|order)\b|(?:alert|prompt|confirm|eval|print)\s*\())|"
    # the tautology of an injected condition: '1'='1, "a"="a
    r"(?:'|\")\w{1,8}(?:'|\")\s*=\s*(?:'|\")\w|\bunion\b.{0,20}\bselect\b|"
    r"\b(?:sleep|benchmark|pg_sleep|dbms_pipe\.receive_message)\s*\(|waitfor\s+delay|(?:\.\./|\.\.\\){2,}|"
    r"\.\./(?:etc|windows|boot|proc)\b|(?:\.\.%2f|%2e%2e%2f){2,}|<\s*/?\s*(?:script|img|svg|iframe|body|details)(?=[\s/>])|%3c\s*(?:script|img|svg)|"
    r"\bon(?:error|load|mouseover|focus)\s*=|javascript:|\$\{jndi:|(?:^|(?<=[\s'\"$]))\{\{[^{}\n]{1,40}\}\}(?!\w)|(?<![\w$#])[$#]\{\s*\d+\s*[*+]\s*\d+\s*\}(?!\w)|"
    r"^[\w.\-:/'\" ]*(?:;|\||&&|`|\$\()\s*(?-i:id|ls|cat|whoami|sleep|ping|curl|wget|uname|nslookup)(?:\s|$|`|\))|"
    r"/etc/passwd|"
    r"win\.ini|\bor\s+\d+\s*=\s*\d+|\bxp_cmdshell\b|\[\$(?-i:ne|gt|gte|lt|regex|where|nin)\]|\\?\"\$(?-i:ne|gt|gte|lt|regex|where|nin)\\?\"")
# Shown text only: a reference / template / placeholder, never a value
# (full match only: a random value starting with $ % / < is still masked).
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
# A path: lower-case segments (/etc/app/secret) or a key / config file name
# (/run/secrets/Db.pem); a random value starting with '/' is not one.
_WEB_PATH_RE = re.compile(r"(?:\.{0,2}/[a-z0-9_.\-]+){2,}/?|"
                          r"(?:\.{0,2}/[A-Za-z0-9_.\-]+){2,}\.(?:pem|key|crt|cer|json|ya?ml|txt|conf|env|p12|jks|ini)")

# Web finding fields: strict = stored, never shown (every value of a
# credential name is masked whole); shown = evidence / payload / AI text
# (references, placeholders and attack proofs stay readable).
WEB_STRICT_FIELDS = frozenset({"request_raw", "response_raw"})
WEB_ASSIGN_FIELDS = frozenset({"evidence", "payload", "ai_analysis", "ai_impact_assessment",
                               "ai_remediation"})
# response_raw: headers + the first STORED_BODY_LIMIT characters of the body.
# Nothing reads the stored copy (finding_grouper / attack_chain_detector /
# the web scan wrapper work on the in-memory findings, before the persist).
STORED_BODY_LIMIT = 2048
STORED_HEADER_LIMIT = 8192
# Masked before the cut: a value across the cut is masked whole (a value is
# at most 512 characters; masking shrinks the text by far less than 8 KB
# before the cut). 64 KB cost ~110 ms per finding, 10 KB ~15 ms.
_MASK_WINDOW = STORED_BODY_LIMIT + 8192


def _fully_masked(v: str) -> bool:
    """A value this module masked already (MASK_FILL plus at most the
    first / last characters mask_value keeps). `***` inside a value is NOT a
    mask (a value holding *** is still a clear value)."""
    if MASK_FILL not in v:
        return False
    core = v.strip(" \"'`,;")
    # At most the 4 + 4 characters mask_value keeps around the fill
    # (`'••••••••']8L-J{#n` is a value whose tail is still in clear).
    head, tail = core.find(MASK_FILL), len(core) - core.rfind(MASK_FILL) - len(MASK_FILL)
    return head <= 4 and tail <= 4 and len(core.replace(MASK_FILL, "")) <= 8


def _secret_head(h: str) -> bool:
    """A generated-looking word: 12+ characters mixing letters and digits or
    cases, a _random_looking key, or 24+ characters of high entropy."""
    classes = sum((any(c.islower() for c in h), any(c.isupper() for c in h), any(c.isdigit() for c in h)))
    return (len(h) >= 12 and classes >= 2) or _random_looking(h) or (len(h) >= 24 and _entropy(h) >= 4.0)


_STRING_END_RE = re.compile(r"[=:\s]?([^'\"`\s]+)['\"`][;),\s]*$")
_LITERAL_END_RE = re.compile(r"[=:\s]?[^'\"`\s]+['\"`][;)]*\s*$")


def _attack_search(s: str) -> Any:
    """_ATTACK_RE.search, except that a generated value closed by a string
    end (`<secret>';`, `<secret>')`: the value of a JS / SQL string literal,
    as in `var u = '...?api_key=<secret>';`) is not an injection proof."""
    m = _ATTACK_RE.search(s)
    if m:
        lit = _STRING_END_RE.match(s)
        # Any value closed by a quote then only ; ) and
        # trailing spaces (`summer1234';`, `dragon2024')`) is a string
        # literal; a proof keeps its -- / # / , / words after the quote.
        if lit and (_secret_head(lit.group(1)) or _LITERAL_END_RE.match(s)):
            return None
    return m


_WRAPPED_RE = re.compile(r"<([^<>]+)>|\{\{([^{}]+)\}\}|\{([^{}]+)\}|\[([^\[\]]+)\]")
# A placeholder's words: lower-case or Capitalized words with optional digits
# (`base64-encoded-secret`, `Password1`, `v1beta2`, `abc123def`), or
# UPPER_CASE; tested BEFORE the generated-value rule.
_PLACEHOLDER_WORDS_RE = re.compile(
    r"(?:[A-Z]?[a-z]+\d*(?:[a-z]+\d*)*|\d+[a-z]+\d*|[A-Z][A-Z0-9]*|\d+)(?:[-_ .](?:[A-Z]?[a-z]+\d*(?:[a-z]+\d*)*|\d+[a-z]*\d*|[A-Z][A-Z0-9]*|\d+))*")


def _wrapped_secret(core: str) -> bool:
    """`<y0pWgKNZ8L>`: a generated value in brackets (letters and digits, no
    separator), not a placeholder such as `<your-password>` or `[API_KEY]`."""
    m = _WRAPPED_RE.fullmatch(core)
    inner = next((g for g in m.groups() if g), "") if m else ""
    if not inner or _PLACEHOLDER_WORDS_RE.fullmatch(inner.strip()):
        return False
    if not re.fullmatch(r"[A-Za-z0-9_\-.+]+", inner):
        return False  # `<svg/onload=alert(1)>`: markup, not a bracketed value
    return bool(inner) and (_secret_head(inner) or (
        len(inner) >= 6 and not re.search(r"[\s_\-]", inner)
        and any(c.isdigit() for c in inner) and any(c.isalpha() for c in inner)))


def _shown_value_ok(name: str, v: str) -> bool:
    """Shown text (evidence, payload, AI text): the value of a credential
    name is masked unless it is a reference, a placeholder, a path, a plain
    URL or an attack proof; a "key"-only name also needs a generated value."""
    v = v.strip()
    if len(v) < 6 or _fully_masked(v):
        return False
    core = v.lstrip("#")
    if not core or core[0].isspace():
        return False  # `# comment`
    if _wrapped_secret(core):
        return True  # `<y0pWgKNZ8L>`: a generated value in brackets, not `<your-password>`
    if _attack_search(v) or _WEB_REF_RE.fullmatch(v) or _WEB_PLACEHOLDER_RE.fullmatch(core):
        return False
    if re.match(r"(?i)https?://", v) and "@" not in v:
        return False
    if _WEB_PATH_RE.fullmatch(v):
        return False  # /etc/app/secret.pem
    if _STRONG_CRED_NAME_RE.search(name):
        return True
    # A "key"-only name: a page slug passed as ?key=<words and a hex id> stays.
    return _random_looking(v) or (len(v) >= 24 and _entropy(v) >= 4.0)


def _value_ok(name: str, v: str, strict: bool) -> bool:
    if strict:
        return bool(v.strip()) and not _fully_masked(v)
    return _shown_value_ok(name, v)


# Words of code a call / index chain is made of: at least one piece of the
# callee (split on '.', '_' and camelCase) must be one, so a random chain of
# letters (`vjc.fhi(...)`, `sififj_ji()`) is still a value.
# Credential names (secret, password, pass,
# token, key, auth, cookie...) are not code words, the callee needs 2+ words
# of this vocabulary, and a dotted callee starts with a known object
# (`os`, `request`, `window`, `jwt`...), so `getEnv.request(token)`,
# `cookies.encode(get)`, `secret.key(admin)`, `get_secret()` are values.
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
# A callee that names a credential (`config.secret(...)`, `get_secret()`)
# is read as a value.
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
    # Identifiers passed as arguments are words too (`algorithm`, `payload`,
    # `rounds`), never a generated string (`WOhccr`, `ErI1lo`).
    for ident in re.findall(r"(?<![\w'\"$])[A-Za-z_$][\w$]*", code[len(callee):]):
        if not re.fullmatch(r"[a-z]+(?:_[a-z]+)*|[a-z]+(?:[A-Z][a-z]+)+|[A-Z][A-Z_]*[A-Z]|True|False|None", ident):
            return False
    return True


_ENV_NAME_RE = re.compile(r"[A-Z0-9_]+")
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+")
_NUMERIC_ARG_RE = re.compile(r"[\[(][ \t]*-?\d+(?:\.\d+)?[ \t]*[\])]")
_ANY_ARG_RE = re.compile(r"[\[(]")


def _code_value(text: str, vs: int, ve: int, name: str, rx: "re.Pattern[str]") -> bool:
    """Shown text: the value at ``vs`` is code (a call / index chain of words)
    covering the whole value. Never on a .env line (`DB_PASSWORD=`) nor a
    header (`X-Api-Key:`), and never when every argument is a number
    (`summer.sale(2024)`, `hello.pass[24]`)."""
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
# Patterns whose value ends at a closing quote or tag: no look past it.
_QUOTED_RXS = (_HTTP_QUOTED_ASSIGN_RE, _QUOTED_LINE_RE, _XML_CRED_RE, _INPUT_NAME_VALUE_RE,
               _INPUT_VALUE_NAME_RE, _INPUT_PASSWORD_TYPE_RE)


def _attack_around(text: str, vs: int, ve: int, past: bool = True) -> bool:
    """Shown text: an attack proof that starts in the value and runs past it
    (`admin' OR '1'='1`: the unquoted value stops at `admin'`), or one that
    uses the quotes around a quoted value (`"or"1"="1`). The window stays on
    the value's line."""
    if _attack_search(text[max(0, vs - 1):ve + 1]):
        return True
    if not past:
        return False  # a quoted value ends at its quote (`define('X', 'v');`)
    # Look past the value only when a quote is IN the value (`admin'`,
    # `foobar';`): `hunter2024 | id`, `summer2024; curl ...` are a secret
    # then a command.
    if not re.search(r"['\"`]|%27", text[vs:ve]):
        return False
    tail = text[vs:ve + _ATTACK_WINDOW].split("\n", 1)[0].split("\r", 1)[0]
    # The proof must START inside the value: a secret
    # followed by `/etc/passwd`, `</script>` or `<img src=...>` later on the
    # line is still a secret.
    m = _attack_search(tail)
    if not (m and len(tail) > ve - vs and m.start() < ve - vs):
        return False
    # The word before the quote / shell operator is a login (`admin`,
    # `letmein`), not a generated value (`w9DjZxrEH3EU9UZA7F' OR '1'='1`).
    head = re.split(r"['\"`;|&]|\$\(|\s", tail, 1)[0]
    return not _secret_head(head)


_PROSE_WORDS = frozenset((
    "a", "an", "the", "is", "are", "was", "not", "no", "in", "on", "of", "to", "for", "by", "at",
    "be", "must", "should", "required", "optional", "missing", "present", "set", "before", "after",
    "when", "if", "with", "without", "default", "characters", "chars", "seconds", "minutes",
    "hours", "days", "endpoint", "endpoints", "request", "requests", "header", "only"))


def _prose(v: str) -> bool:
    """A header / .env value that is a sentence (`not present in the
    request`, `8 characters required`): 3+ words, every one a lower-case
    word, a number or a path, and at least one of them a function word. A
    passphrase of plain nouns (`correct horse battery staple`) is not prose."""
    toks = v.split()
    if len(toks) < 3:
        return False
    if not all(re.fullmatch(r"[a-z]+[.,;:]?|\d+|/[\w/.\-{}]*", t) for t in toks):
        return False
    return any(t.strip(".,;:") in _PROSE_WORDS for t in toks)


def _mask_pass(text: str, rx: "re.Pattern[str]", strict: bool, label_spaces: bool = False,
               name_override: Optional[str] = None, gate: Any = None) -> str:
    """Every match of ``rx`` (groups ``name`` and ``v``): ``v`` masked when
    the value rule says so. Overlapping later matches are found (search from
    the end of the masked value)."""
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
            continue  # HTML accesskey="S" (a keyboard shortcut)
        if not strict and _code_value(text, vs, ve, name, rx):
            pos = m.end()
            continue  # `api_key = os.getenv("API_KEY")`: code, not a value
        if not strict and not _wrapped_secret(v.strip()) and _attack_around(text, vs, ve, rx not in _QUOTED_RXS):
            pos = m.end()
            continue  # `password=admin' OR '1'='1`: the proof runs past the value
        if not strict and rx in (_SHOWN_SECRET_HEADER_RE, _ENV_SPACED_LINE_RE) and _prose(v):
            pos = m.end()
            continue  # `X-Auth-Token: not present in the request`
        if label_spaces and not strict and any(c.isspace() for c in v.strip()):
            pos = m.end()
            continue  # "password": "Mot de passe" (a label, not a value) in shown text
        if _value_ok(name, v, strict):
            out.append(text[last:vs])
            # Stored-only text keeps nothing of the value; shown text keeps
            # the product's usual first / last characters.
            out.append(MASK_FILL if strict else mask_value(v))
            last = ve
        pos = max(ve, m.start("v") + 1, (m.start("name") + 1) if m.group("name") else 0)
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _yaml_block_pass(text: str, strict: bool) -> str:
    """`password: |` + indented lines: every line of the block masked (its
    indentation kept)."""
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
            return m.group(0)  # https://host.tld:8443/path@x: a port and a path, no password
        return m.group("pre") + MASK_FILL + "@" + m.group("host")

    return _WEB_URI_CRED_RE.sub(_one, text)


def _cli_value(v: str, m: Any = None) -> bool:
    """A command-line / header value worth masking: not a reference
    (`$PASS`, `${API_PASSWORD}`, `%PW%`), not a placeholder (`<password>`,
    `YOUR_TOKEN`, `{{token}}`), not a plain lower-case word (`header`,
    `scheme`, `password`)."""
    core = v.strip().strip("\"'`")
    if not core or _fully_masked(core):
        return False
    if re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%|\$\(.*\)|\{\{[^{}]*\}\}", core):
        return False
    if re.fullmatch(r"[a-z]+|[A-Z][A-Z_]*[A-Z]", core):
        return False  # `header`, `scheme`, `YOUR_TOKEN`
    if (_WEB_PLACEHOLDER_RE.fullmatch(core) or _WEB_REF_RE.fullmatch(core)) and not _wrapped_secret(core):
        return False
    return True


def _cli_opt_value(v: str, m: Any = None) -> bool:
    """The value after a credential option: not a Capitalized word from a log
    (`--auth Kerberos enabled`, `--pass Through mode`), not a key=value spec
    (`docker build --secret id=npm,src=.npmrc`), not a file
    (`az login -p cert.pem`), not `*` (net user john * = prompt), not a
    port (`mongo -p 27017`)."""
    core = v.strip().strip("\"'")
    if core == "*" or re.fullmatch(r"[A-Z][a-z]+|\d{2,5}", core):
        return False
    if re.search(r"(?:^|,)(?:id|src|source|type|env|target)=", core):
        return False
    if "/" in core or re.search(r"\.(?:pem|crt|cer|key|p12|pfx|json|txt|jks|keystore)$", core, re.I):
        return False
    return _cli_value(core)


def _short_opt_value(v: str, m: Any) -> bool:
    """`-p v` is a password only after the command that gives -p that meaning,
    in the same command (`docker login -p`, not `docker run -p`); every option
    of the command is checked (`ssh-keygen -P old -N new`)."""
    text = m.string
    seg_start = max(text.rfind(c, 0, m.start()) for c in "\n|;&") + 1
    cmds = _CLI_CMD_RE.findall(text, max(seg_start, m.start() - 2048), m.start())
    if not cmds:
        return False
    cmd = re.sub(r"[ \t]+", " ", cmds[-1].lower())
    return m.group("opt") in _SHORT_OPT_OF.get(cmd, "").split() and _cli_opt_value(v)


def _cli_pass(text: str, strict: bool) -> str:
    """Credentials on a command line or in a header string."""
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
    """`-p<value>` with no known command on the line: a password only when it
    looks generated or holds 3+ letters and 2+ digits (`summer2024`);
    `-pthread`, `-p8080`, `-p2222:22`, `-pmyproj2`, `-pno:cacheprovider`
    stay."""
    core = v.strip()
    if re.search(r"[:/]", core) or re.fullmatch(r"[\d.\-]+|[A-Za-z]+", core):
        return False
    digits = sum(c.isdigit() for c in core)
    letters = sum(c.isalpha() for c in core)
    return _cli_value(core) and (_secret_head(core) or (letters >= 3 and digits >= 2))


# No separator required before the word (DbPassword,
# SmtpPassword, ClientSecret), confirmation fields count (password_confirm);
# token_type / secret_question / password_hint / auth_method do not.
_EXPLICIT_CRED_NAME_RE = re.compile(
    r"(?i)(?:passw(?:or)?d|pwd)(?:[-_.]?(?:confirm(?:ation)?|again|repeat|new|old|current|2))?\]?$"
    r"|(?:secret|token|api[-_]?key)\]?$")


def _elem_value(v: str, m: Any) -> bool:
    """An <input> / <meta> / <add> value worth masking: not a label with
    spaces (`3600 seconds`), not a publishable key (`pk_live_...`, read as
    public everywhere in the product), not a plain word or number in a
    <meta> (`google`, `3600`)."""
    core = v.strip()
    if not core:
        return False
    if re.search(r"\s", core):
        # A label with spaces stays, except in a password field or under an
        # explicit credential name: `<input
        # type="password" value="correct horse battery staple">`.
        name = (m.group("name") or "").lower() if "name" in m.groupdict() else ""
        return bool(name == "password" and m.re is _INPUT_PASSWORD_TYPE_RE
                    or _EXPLICIT_CRED_NAME_RE.search(name))
    if re.match(r"pk_(?:live|test)_|sb_publishable_|pk\.ey", core):  # rk_ = restricted = secret
        return False
    tag = (m.group("tag") or "").lower() if "tag" in m.groupdict() else ""
    if tag == "meta" and re.fullmatch(r"[a-z][a-z\-]*|\d+", core):
        return False
    return True


def mask_assignments(text: Any, strict: bool = False) -> Any:
    """``text`` with the value of every credential assignment masked:
    ``DB_PASSWORD=v``, ``"password": "v"``, ``spring.datasource.password=v``,
    ``//registry/:_authToken=v``, ``ENV POSTGRES_PASSWORD v``,
    ``<password>v</password>``, ``<input name="api_key" value="v">``,
    ``scheme://user:v@host``, ``?password=v``. ``strict`` (stored-only text):
    every value, and a line that starts with a credential name loses its whole
    right-hand side. Shown text keeps references, placeholders, paths and
    attack proofs. Idempotent."""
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
            # Stored text stays strict: a passphrase with spaces is masked too.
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
    """Credential headers of an HTTP message: Authorization (scheme kept),
    any header named like a credential (X-Api-Key, X-Auth, X-Session-Id,
    X-Secret, Api-Token...), and every Cookie / Set-Cookie value (an
    authenticated scan's request carries the customer's session)."""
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

    # Shown text: only Authorization is read as a header (a YAML line
    # `secret: /etc/app/key.pem` is not one; the assignment rules and their
    # gates handle it).
    text = (_SECRET_HEADER_RE if strict else _AUTHZ_HEADER_RE).sub(_hdr, text)
    if not strict:
        # X-Api-Key: v at the start of a line is a header in
        # shown text too (its whole value), under the shown-value gate.
        text = _mask_pass(text, _SHOWN_SECRET_HEADER_RE, strict)
    return _COOKIE_HEADER_RE.sub(
        lambda m: m.group(1) + m.group(2) + _mask_cookie_pairs(m.group(3), m.group(1).lower() == "set-cookie"),
        text)


def mask_http_text(text: Any, strict: bool = False) -> Any:
    """Credential headers, credential assignments, then mask_text (provider
    formats, PEM, JWT, URI passwords, bearer). Idempotent."""
    if not isinstance(text, str) or not text:
        return text
    return mask_text(mask_assignments(mask_http_headers(text, strict=strict), strict=strict))


# What a stored web finding field holds when its masking failed (never the
# text in clear), in the reader's language at render time.
MASKING_FAILED_TEXT = "[not stored: masking failed]"
MASKING_FAILED_TEXT_FR = "[non enregistré : échec du masquage]"


def localize_stored_marker(text: Any, lang: Any) -> Any:
    """``text`` in French when it is MASKING_FAILED_TEXT and ``lang`` is
    French; anything else unchanged (LLM text is never translated here)."""
    if (isinstance(text, str) and text.strip() == MASKING_FAILED_TEXT
            and str(lang or "").lower().startswith("fr")):
        return MASKING_FAILED_TEXT_FR
    return text


def _clip_note(n: int) -> str:
    return f"\n[{n} characters not stored]"


_CLIP_NOTE_RE = re.compile(r"\n\[\d+ characters not stored\]\Z")


def stored_http_response(text: Any) -> Any:
    """The response_raw a web finding stores: every header and the first
    STORED_BODY_LIMIT characters of the body, all masked (strict). The body
    is masked on a wide window BEFORE the cut, so a value across the cut is
    never left half in clear."""
    if not isinstance(text, str) or not text:
        return text
    sep = None
    for s in ("\r\n\r\n", "\n\n"):
        i = text.find(s)
        if i >= 0 and (sep is None or i < sep[0]):
            sep = (i, s)
    if sep is None or not re.match(r"HTTP/\d", text[:12]):
        head, glue, body = "", "", text
    else:
        head, glue, body = text[:sep[0]], sep[1], text[sep[0] + len(sep[1]):]
    if head:
        head = mask_http_text(head, strict=True)
        if len(head) > STORED_HEADER_LIMIT and not _CLIP_NOTE_RE.search(head):
            head = head[:STORED_HEADER_LIMIT] + _clip_note(len(head) - STORED_HEADER_LIMIT)
    note = _CLIP_NOTE_RE.search(body)
    if len(body) <= STORED_BODY_LIMIT or (note and note.start() <= STORED_BODY_LIMIT + len(MASK_FILL)):
        return head + glue + mask_http_text(body, strict=True)  # short, or clipped already
    clipped = mask_http_text(body[:_MASK_WINDOW], strict=True)[:STORED_BODY_LIMIT]
    if clipped.endswith("\u2022"):
        clipped = clipped.rstrip("\u2022") + MASK_FILL  # a fill cut short still reads as masked
    return head + glue + clipped + _clip_note(len(body) - STORED_BODY_LIMIT)


def mask_web_finding_field(key: str, value: Any) -> Any:
    """The one rule for a stored web finding text field."""
    if not isinstance(value, str) or not value:
        return value
    if key == "response_raw":
        return stored_http_response(value)
    if key in WEB_STRICT_FIELDS:
        return mask_http_text(value, strict=True)
    if key in WEB_ASSIGN_FIELDS:
        return mask_http_text(value, strict=False)
    return mask_text(value)


# ---------------------------------------------------------------------------
# Is this a secret finding?
# ---------------------------------------------------------------------------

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
# Same CWE family, different problem: these are NOT a secret value in code.
# A credential STORED in clear by the app (SharedPreferences,
# UserDefaults: `sharedprefs-plaintext-secret`, titled "Sharedprefs Plaintext
# Secret") is a storage weakness, not a secret to revoke; its literal value,
# if any, is still masked (stored_credential_literals).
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


# The iOS strings-table scanner names a
# credential "Sensitive Data Exposure" and says what it matched only in its
# description / technical_details.data_type ("Found potential api key in
# binary strings", data_type "API Key"). Not a secret finding before: its
# value stayed in clear in location.context.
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
    """A finding whose subject is a secret value present in the artifact."""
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
        # A validator / evidence contract says it is a secret: no title or
        # id wording (SharedPreferences, log...) takes its masking away.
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


# ---------------------------------------------------------------------------
# Raw values of one finding
# ---------------------------------------------------------------------------

# Keys whose value IS the secret.
_VALUE_KEYS = ("secret_value", "matched_value", "matched_secret", "raw_value", "raw_secret",
               "secret", "Secret", "match", "Match", "matched", "matched_string", "key_value",
               "extracted_value", "secret_match", "value", "token", "literal", "string_value")
# Keys whose text is shown to the customer and may carry the value.
_TEXT_KEYS = ("code_snippet", "snippet", "code", "vulnerable_code", "sink", "evidence",
              "evidence_text", "context", "line_content", "matched_line", "details", "detail",
              "proof", "message", "description", "title", "name", "extra", "matcher_name",
              "extracted_results", "extracted-results", "data", "value_preview", "raw",
              "remediation", "recommendation", "impact", "summary", "ai_explanation",
              "explanation", "customer_summary", "triage_reason", "reason", "notes", "Match",
              "match", "lines", "content", "request", "response", "curl_command", "location")
# Identity keys never rewritten (fingerprint / grouping / navigation).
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


# The matched code / line of a finding (not prose): an assignment there is
# the matched secret itself.
_SNIPPET_KEYS = ("code_snippet", "snippet", "code", "vulnerable_code", "sink", "evidence",
                 "evidence_text", "context", "context_lines", "line_content", "matched_line",
                 "lines", "content", "location", "match", "Match", "matched", "matched_string",
                 "raw", "detection_context", "match_info",
                 # Binary analyzers keep the
                 # matched C string in technical_details.sample_locations[]
                 # .matched_string / .context, never at the top level.
                 "technical_details", "sample_locations", "detected_instances")

# Prose inside a snippet-ish container (evidence.secret.notes, proofs...):
# never read as "name: value".
# An ingested CLI finding is kept whole
# in evidence.raw_finding, its title in `name` and its wording in the *_fr /
# rationale keys. "Potential secret: hardcoded token signing secret" read as
# `secret: hardcoded` and "hardcoded" became the masked value. Every wording
# key, and the detector's rule text (pattern_type), is prose.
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


# Wording this module writes itself (never a source of raw values).
_WORDING_KEYS = {"title_fr", "description_fr", "remediation_fr", "recommendation_fr",
                 "severity_rationale", "severity_rationale_fr", "detector_title",
                 "secret_tested", "is_secret", "secret_public_by_design", "original_severity",
                 "secret_length", "secret_masked", "secret_location"}


def _location_str(node: Dict[str, Any], k: str) -> bool:
    """A "file:line" / URL location string: identity (never rewritten),
    except the password of a URL in it."""
    if k == "location" and isinstance(node.get(k), str):
        if "://" in node[k] and "@" in node[k]:
            node[k] = mask_url_secrets(node[k])
        return True
    return False


def _skip_key(k: str, v: Any) -> bool:
    """Never rewritten: identity keys, and a "file:line" location string
    (a location DICT is rewritten: its code / context carry values)."""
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
    """Analyzers truncate long values with '...' / an ellipsis: the raw value
    is what precedes it."""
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
        return False  # a PEM header / rule-text example, never a value
    return True


# Obvious placeholders: never a secret, never masked.
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:my|your|the|some|a|an|enter|insert|replace|put|add)?[_\-. ]?(?:own[_\-. ]?)?"
    r"(?:pass(?:word|wd|phrase)?s?|pwd|secret(?:[_\-]?key)?s?|tokens?|api[_\-]?keys?|keys?|credentials?)"
    r"(?:[_\-. ]?(?:here|goes[_\-. ]?here|placeholder|example|value))?"
    r"|change[_\-]?(?:me|it|this)|example|placeholder|dummy|sample|redacted|test(?:ing)?|"
    r"x{3,}|\*{3,}|\.{3,}|<[^>]*>|\[[^\]]*\]|\{[^}]*\}|your[_\-][\w\-]+|[\w\-]*_here")


# A quoted literal in code (4+ characters, any name or none).
_CODE_LITERAL_RE = re.compile(r"[\"'`]([^\"'`\n]{4,512})[\"'`]")
# Literals that name something rather than hold a value: a snake / kebab /
# dotted lower-case word ("service_account", "private_key"), a charset, an
# algorithm or a cipher transformation.
_NAME_LITERAL_RE = re.compile(
    r"[a-z]+(?:[_\-.][a-z]+)+|(?i:utf-?(?:8|16|32)|us-ascii|ascii|iso-8859-\d+|aes|des|desede|rsa|ec|"
    r"hmac[a-z0-9]*|sha-?\d+|md5|pbkdf2[a-z0-9]*|[a-z0-9]+/[a-z0-9]+/[a-z0-9]+)")


def _literal_is_value(lit: str, text: str, end: int, allow_space: bool = False) -> bool:
    """A quoted literal that can be a secret value: not a JSON / YAML / dict
    key (followed by a colon), not a name or an algorithm, not a URL, no
    whitespace (in a GCP service-account JSON, the "private_key" key name
    and the "service_account" type are not values)."""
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


# Findings that are not secret findings but whose rule says a CREDENTIAL is
# stored or logged in clear (storage / logging titles _NOT_SECRET_RE keeps out
# of the secret wording): their literal credential value is still masked
# (cleartext-credential-in-contentvalues, the UserDefaults and logging rules
# quote the literal password).
_STORED_CRED_FINDING_RE = re.compile(
    r"(?i)(?:clear-?text|plain-?text|unencrypted|insecure)[-_ .]*(?:\w+[-_ .]+){0,2}(?:credential|password|secret|token)|"
    r"(?:credential|password|secret|token)s?[-_ .]+(?:in|to)[-_ .]+(?:contentvalues|shared-?pref\w*|userdefaults|"
    r"plist|sqlite|database|logs?|logcat)|sensitive[-_ .]+data[-_ .]+(?:in[-_ .]+)?(?:logs?|logging|userdefaults|"
    r"shared-?pref\w*|nsuserdefaults)|userdefaults[-_ .]+sensitive|logging[-_ .]+sensitive|sensitive[-_ .]+logging|"
    r"sharedprefs[-_ .]+plaintext|(?:password|credential|secret)[-_ .]+(?:logged|stored)")
_CRED_KEY = r"[^\"'`\n]*(?:pass(?:word|wd|code|phrase)?|pwd|secret|token|api[_\-]?key|apikey|pin|credential|private[_\-]?key)[^\"'`\n]*"
_STORED_CRED_PAIR_RES = (
    # put("password", "value"), putString("pwd", "value"), setValue("token", "value")
    re.compile(r"\(\s*@?[\"'`](?i:" + _CRED_KEY + r")[\"'`]\s*,\s*@?[\"'`](?P<v>[^\"'`\n]{4,512})[\"'`]"),
    # UserDefaults.set("value", forKey: "password"), [d setObject:@"value" forKey:@"password"]
    re.compile(r"@?[\"'`](?P<v>[^\"'`\n]{4,512})[\"'`]\s*,?\s*forKey\s*:\s*@?[\"'`](?i:" + _CRED_KEY + r")[\"'`]"),
)


def _generated_token(v: str) -> bool:
    """Letters of both cases and digits, 8+ characters, no separator run: a
    generated value, never a word or a format string."""
    return (len(v) >= 8 and any(c.isdigit() for c in v) and any(c.islower() for c in v)
            and any(c.isupper() for c in v) and re.fullmatch(r"[A-Za-z0-9!@#$%^&*+=_\-./~]+", v) is not None)


def stored_credential_literals(f: Any) -> List[str]:
    """The literal credential values of a storage / logging finding whose rule
    says a credential is stored or logged in clear: a literal paired with a
    credential key name in the call (``put("password", "...")``,
    ``set("...", forKey: "password")``), or a generated-looking token inside a
    string literal of the matched code. Never logged, never stored."""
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
    """Lower-case words (4+ letters) of the finding's rule ids and of this
    module's own labels. Never of a detector's free-text title: a detector
    may quote the value there ("Hardcoded password: hunter")."""
    global _LABEL_WORDS
    if _LABEL_WORDS is None:
        labs = [x for pair in _KIND_LABELS.values() for x in pair if x]
        _LABEL_WORDS = {w.lower() for w in re.findall(r"[^\W\d_]{4,}", " ".join(labs) + " potential")}
    words = {w.lower() for w in re.findall(r"[^\W\d_]{4,}", " ".join(_ids_of(f)))}
    return words | _LABEL_WORDS


_LABEL_WORDS: Optional[set] = None


def _raw_values(f: Dict[str, Any], fallback: bool = True,
                anchored_out: Optional[List[str]] = None) -> List[str]:
    """The clear secret values one finding carries. ``fallback``: when none
    is found, take the single quoted literal of the snippet (first
    presentation only; a presented finding never guesses).
    ``anchored_out``: receives the values found from an anchor (an explicit
    matched-value field, a provider format, a URI password, an assignment to
    a credential name in the matched code), never the guesses from prose or
    the fallback literal. Only those may be hunted elsewhere in the document."""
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
    # Every other non-identity field too (evidence_text, detection_context,
    # sample_locations, matched_string, merged copies...): a provider-format
    # token is wherever an analyzer put it.
    wide = "\n".join(s for k, v in f.items()
                     if k not in _TEXT_KEYS and k not in _IDENTITY_KEYS and k not in _WORDING_KEYS
                     for s in _strings(v))
    for _p, tok, _s2 in find_provider_tokens(blob + "\n" + wide):
        anchored.append(tok)
    secret = is_secret_finding(f)
    # The matched code / line (never prose): assignments to a credential name.
    # The findings a same-place merge folded into this one keep their own
    # matched line (a HARDCODED_SECRET row can absorb the
    # aws-secret-access-key and high-entropy engine rows, whose evidence
    # carries the 40-character key): their snippets are this finding's code
    # too.
    snippets = [("\n".join(s2 for k in _SNIPPET_KEYS if k in f for s2 in _code_strings(f.get(k))), secret)]
    for mf in (f.get("merged_findings") or []) if isinstance(f.get("merged_findings"), list) else []:
        if isinstance(mf, dict):
            snippets.append(("\n".join(s2 for k in _SNIPPET_KEYS if k in mf
                                        for s2 in _code_strings(mf.get(k))),
                             secret or is_secret_finding(mf)))
    if _detector_says_secret(f):
        # A strings-table hit: the key name may be glued to its value by a
        # quote (`apiKey"<v>`, `password'<v>`), as the detector's own
        # pattern accepts.
        for code, _a in snippets:
            for m in _GLUED_CRED_RE.finditer(code):
                anchored.append(m.group("v"))
        # A matched string that is the bare value (no name, one token).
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
    # Quoted literal in the description ("... appears to be hardcoded: \"...\"").
    _desc = _s(f.get("description"))
    for m in _QUOTED_RE.finditer(_desc):
        v = m.group(1).rstrip(".…")
        if _plausible_value(v) and _literal_is_value(m.group(1), _desc, m.end(), allow_space=True):
            vals.append(v)
    if fallback and secret:
        # The matched code of a secret finding: every quoted literal of 4+
        # characters that is a value (not a key name, an enum word, an
        # algorithm). The short-secret rules (unlock code, input compared to
        # a literal) match 4 to 7 character values that no other branch
        # extracts (_QUOTED_RE starts at 8, _ASSIGN_RE needs a credential
        # name).
        vals.extend(_code_literals(snippet))
    # A secret finding whose snippet has a single quoted literal: that literal.
    if not vals and not anchored and fallback:
        lits = [m.group(1) for m in _QUOTED_RE.finditer(blob)
                if _plausible_value(m.group(1)) and " " not in m.group(1).strip()
                and not m.group(1).lower().startswith(("http://", "https://"))
                and _literal_is_value(m.group(1), blob, m.end())]
        vals.extend(lits[:3])
    seen, out = set(), []
    anchored_set = {_strip_trunc(x) for x in anchored}
    # A word of the finding's own rule id / title is never its value
    # ("jsonwebtoken" of require('jsonwebtoken') under rule
    # js-jsonwebtoken-hardcoded-secret, "hardcoded" of a CLI title).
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


# A mask this module (or a validator using mask_value) wrote: 4 + fill + 4
# for a value of 20+ characters, 2 + fill + 2 for 8 to 19.
# A password may start or end with any punctuation ("Pa$$w0rd!;",
# "Xk9$pL2#q)", "Qw7;...;Ik2"): the shown characters are any but a quote,
# a space or '=' / ':' before the value.
_MASK44_RE = re.compile(r"([^\s\"'`=:<>•]{4})" + MASK_FILL + r"([^\s\"'`<>•]{4})")
_MASK22_RE = re.compile(r"(?:^|(?<=[\s\"'`=:(\[,]))([^\s\"'`=:<>•]{2})" + MASK_FILL
                        + r"([^\s\"'`<>•]{2})(?=$|[\s\"'`,;.)\]}])")
_TOKEN_RE = re.compile(r"[^\s\"'`<>]+")
_TOKEN_EDGE = "()[]{},;:="


# The wording keys of a presented secret finding: written by this module,
# never a place where a clear value sits (otherwise the secret_sha256 of a
# wrongly picked word would match that word in the title, and every re-mask
# would mask the title).
_OWN_WORDING_KEYS = frozenset({"title", "name", "title_fr", "description", "description_fr",
                               "remediation", "remediation_fr", "recommendation", "recommendation_fr",
                               "severity_rationale", "severity_rationale_fr"})


def _finding_strings(f: Dict[str, Any]) -> List[str]:
    own = _OWN_WORDING_KEYS if f.get("secret_presentation") and not f.get("secret_public_by_design") else ()
    return [s for k, v in f.items() if k not in _IDENTITY_KEYS and k not in _WORDING_KEYS and k not in own
            for s in _strings(v)]


def _twin_values(f: Dict[str, Any], sha_out: Optional[List[str]] = None) -> Tuple[List[str], List[str]]:
    """Clear copies of a value this finding already shows masked
    (``abcd<fill>wxyz`` somewhere, the clear ``abcd...wxyz`` elsewhere: a field
    an enricher added or rewrote after masking, or a validator masked one
    field and the snippet kept the value), and of the value its
    ``secret_sha256`` names. Returns (whole values, clear heads cut by an
    ellipsis). Only this finding's own strings are searched."""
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
    """A token's candidates for a secret_sha256 match: as is, edges
    stripped, and the right side of a glued `name=value` / `name:value`."""
    out = {tok, tok.strip(_TOKEN_EDGE), tok.rstrip(".,;:)")}
    for sep in ("=", ":"):
        if sep in tok:
            right = tok.split(sep, 1)[1]
            out.update((right, right.strip(_TOKEN_EDGE), right.rstrip(".,;:)")))
    return out


def _conn_twins(s: str, pairs44: Any, target: Optional[str], whole: List[str],
                sha_out: Optional[List[str]]) -> None:
    """Clear twins that hold spaces: a connection string (`User Id=sa;
    Password=...`) is no single token. Same 4 + 4 / secret_sha256 rules,
    over each connection-string run of `s`."""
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


# Code, never a key / token / password a masked twin stands for. Once,
# the 4 + 4 characters around the mask of a
# cookie in the request matched inside a minified script of the response,
# the whole stretch of code between them became a "value", and its
# 8-character pieces were masked in every field: "Public Swagger API was
# ••••••••." (detected), "(•••••••• webpack" (function). A call, a block, a
# comparison, or a list of bare names (`a,b,c=`: a declaration) in a long
# stretch is code. ';' and ',' alone are not: connection strings
# (`AccountName=x;AccountKey=...`), Redis options (`host:6380,password=...`)
# and passwords hold them. A short value may hold anything.
_CODE_CHARS_RE = re.compile(r"[(){}\[\]]|==+(?=[\w$\"'!])|&&|\|\|")  # '==' then an operand: base64 padding is no code
_CODE_DECL_RE = re.compile(r",[A-Za-z_$][\w$]*,[A-Za-z_$][\w$]*[,=]")
_CODE_MIN_LEN = 48


def _value_shaped(v: str) -> bool:
    """A twin / clear value that can be a secret: no whitespace (but in a
    connection string), and no code structure when it is long."""
    if not v:
        return False
    if any(c.isspace() for c in v) and not _is_conn_str(v):
        return False
    return len(v) < _CODE_MIN_LEN or not (_CODE_CHARS_RE.search(v) or _CODE_DECL_RE.search(v))


def _mask_heads(obj: Any, heads: List[str]) -> Any:
    """Replace each clear head (a value cut by an ellipsis) by its first 4
    characters and the fill. Identity keys untouched."""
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


# ---------------------------------------------------------------------------
# Fingerprint basis (mirror of website/vulnerability_fingerprint.py)
# ---------------------------------------------------------------------------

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
    """Exactly vulnerability_fingerprint._extract_sink_pattern (+ the
    generic-component manifest context fallback of generate_sast_fingerprint)."""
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
        return  # first (clear-text) basis wins
    f["fingerprint_mask_basis"] = fingerprint_basis_of(f)


# ---------------------------------------------------------------------------
# Wording (EN + FR). Zero em-dash in either language.
# ---------------------------------------------------------------------------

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
    # Without a type, two "Potential secret" cards cannot be told apart.
    "api_key": ("hardcoded API key", "clé d'API codée en dur"),
    "token": ("hardcoded access token", "jeton d'accès codé en dur"),
    "generic": (None, None),
}


def _subject(f: Dict[str, Any], lang: str) -> str:
    """What a reader of the value would have to read."""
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
    # A bytecode finding without a source line (R8 build, quick scan) names
    # its method (the bytecode analyzer's location fields).
    meth = f.get("bytecode_method")
    if isinstance(meth, str) and meth.strip() and len(meth) <= 120:
        return f"{file_} {meth.strip()}"
    return str(file_)


def _where_parts(where: Optional[Dict[str, str]]) -> Tuple[str, str]:
    """EN / FR sentences for the exact place of a value inside a binary or a
    file: the matched string (masked), the Mach-O / ELF section, the file
    offset. Only what the detector proved; nothing when it gave nothing."""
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


_SUBJECTS = (("source code", "code source"), ("app package", "paquet de l'application"),
             ("container image", "image de conteneur"), ("analysed files", "fichiers analysés"))
_STORED_FR: Optional[Dict[str, str]] = None
_STORED_RX: Optional[List[Tuple[Any, Dict[str, str], Dict[str, str], str]]] = None


def _stored_tables() -> None:
    """EN -> FR of every sentence this module stamps, built from the same
    wording functions (one source): the fixed ones in a dict, the ones that
    carry a location / masked value as regexes."""
    global _STORED_FR, _STORED_RX
    if _STORED_FR is not None:
        return
    fixed: Dict[str, str] = {}
    labels = [(k, None) for k in _KIND_LABELS] + [("generic", p) for p in _PROVIDER_LABELS]
    whys: Dict[str, str] = {}
    confs: Dict[str, str] = {}
    arts = {en: fr for en, fr in _SUBJECTS}
    plat_for = {"source code": {"scan_mode": "source"}, "app package": {"platform": "android"},
                "container image": {"platform": "container"}, "analysed files": {}}
    for kind, prov in labels:
        for basis in ("format", "pattern"):
            for conf in ("likely", "potential"):
                for art_en, f in plat_for.items():
                    w = _wording(kind, prov, basis, conf, None, f)
                    for k in ("title", "remediation", "severity_rationale"):
                        fixed[w[k]] = w[k + "_fr"]
                    # Decompose the description into its varying parts.
                    d_en, d_fr = w["description"], w["description_fr"]
                    why_en = d_en[len("A value "):d_en.index(". Narvy did not test")]
                    why_fr = d_fr[len("Une valeur "):d_fr.index(". Narvy n'a pas testé")]
                    whys[why_en] = why_fr
                    c_en = d_en.split("Confidence: ", 1)[1].split(". If it is", 1)[0]
                    c_fr = d_fr.split("Confiance : ", 1)[1].split(". S'il", 1)[0]
                    confs[c_en] = c_fr
    for prov in _PROVIDER_LABELS:
        w = _public_wording(prov, None, {})
        for k in ("title", "remediation", "severity_rationale"):
            fixed[w[k]] = w[k + "_fr"]
    w0 = _wording("generic", None, "pattern", "potential", None, {})
    sev_en, sev_fr = w0["severity_rationale"], w0["severity_rationale_fr"]

    def alt(d: Dict[str, str]) -> str:
        return "|".join(re.escape(k) for k in sorted(d, key=len, reverse=True))

    desc_rx = re.compile(
        r"^A value(?: at (?P<where>.+?))? (?P<why>" + alt(whys) + r")\."
        r"(?: Value \(masked\): (?P<masked>.+?)(?:, (?P<n>\d+) characters long)?\.)?"
        r"(?: Matched string: \"(?P<mstr>.*?)\"\.)?"
        r"(?: Location in the binary: (?:section (?P<sect>\S+?))?(?:, )?(?:offset (?P<off>\S+?))?\.)?"
        r" Narvy did not test this value: it does not "
        r"know whether it is valid, active, revoked or restricted\. Confidence: (?P<conf>"
        + alt(confs) + r")\. If it is a real credential, anyone who can read the (?P<art>"
        + alt(arts) + r") can read it too\. " + re.escape(sev_en) + r"$", re.S)
    desc_fr = ("Une valeur{loc} {why}.{val} Narvy n'a pas testé cette valeur : il ne sait pas si "
               "elle est valide, active, révoquée ou restreinte. Confiance : {conf}. S'il s'agit "
               "d'un véritable identifiant, toute personne pouvant lire le {art} peut aussi le "
               "lire. " + sev_fr)
    pub_labels = {en: fr for en, fr in _PROVIDER_LABELS.values()}
    pub_rx = re.compile(
        r"^A (?P<lab>" + alt(pub_labels) + r")(?: at (?P<where>.+?))? is designed to ship in "
        r"client apps and web pages, so it is not reported as a secret\."
        r"(?: Value \(masked\): (?P<masked>.+?)\.)? What protects it is its configuration on the "
        r"provider side \(allowed apps, referrers, APIs, quotas\)\. Narvy did not test it and "
        r"cannot see those restrictions\.$", re.S)
    fixed[MASKING_FAILED_TEXT] = MASKING_FAILED_TEXT_FR
    pub_fr = ("Une {lab}{loc} est conçue pour être livrée dans les applications et pages web "
              "clientes : elle n'est donc pas signalée comme un secret.{val} Ce qui la protège est "
              "sa configuration chez le fournisseur (applications, référents, API autorisés, "
              "quotas). Narvy ne l'a pas testée et ne voit pas ces restrictions.")
    _STORED_RX = [(desc_rx, {"why": whys, "conf": confs, "art": arts}, {}, desc_fr),
                  (pub_rx, {"lab": pub_labels}, {}, pub_fr)]
    _STORED_FR = fixed


def stored_text_fr(text: Any) -> Optional[str]:
    """French of a sentence this module wrote in English (title, description,
    remediation, severity rationale), or None when ``text`` is not one.

    A finding stored before ``*_fr`` keys existed, or a surface that only
    kept the English column (vulnerability tracker rows, dashboard top
    findings), still shows its French through this."""
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        _stored_tables()
        s = text.strip()
        hit = (_STORED_FR or {}).get(s)
        if hit is not None:
            return hit
        if not (s.startswith("A value") or s.startswith("A ")):
            return None
        for rx, maps, _unused, tpl in (_STORED_RX or []):
            m = rx.match(s)
            if not m:
                continue
            g = m.groupdict()
            vals = {k: maps[k][g[k]] for k in maps}
            vals["loc"] = f" dans {g['where']}" if g.get("where") else ""
            vals["val"] = f" Valeur (masquée) : {g['masked']}." if g.get("masked") else ""
            if g.get("masked") and g.get("n"):
                vals["val"] = f" Valeur (masquée) : {g['masked']}, longueur {g['n']} caractères."
            if "mstr" in g:
                vals["val"] += _where_parts({"string": g.get("mstr") or "", "section": g.get("sect") or "",
                                             "offset": g.get("off") or ""})[1]
            return tpl.format(**vals)
    except Exception:  # noqa: BLE001 - presentation never raises
        return None
    return None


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


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

_CLIENT_FILE_RE = re.compile(
    r"(?i)(?:^|/)(?:google-services\.json|googleservice-info\.plist|strings\.xml|androidmanifest\.xml|"
    r"info\.plist|[^/]*\.(?:html?|vue|svelte|jsx|tsx|swift|m|mm|kt|java|dart|plist|xml|smali|bundle)|"
    r"(?:public|static|assets|www|frontend|client|web|src/app|app/src|res)/[^/]*\.[jt]sx?|"
    r"[^/]*firebase[^/]*\.[jt]s|environment[^/]*\.ts|[^/]*\.bundle\.js|index\.android\.bundle|main\.jsbundle)$")
_SERVER_HINT_RE = re.compile(r"(?i)(?:^|/)(?:server|backend|api|functions|lambda|cmd|internal|"
                             r"terraform|infra|deploy|scripts?)/|\.(?:py|go|rb|php|cs|env|tf|sh|ya?ml|"
                             r"toml|ini|cfg|conf)$")


# Flutter Firebase client config: FlutterFire's firebase_options.dart and
# FlutterFlow's lib/backend/firebase/firebase_config.dart are compiled into the
# app. FlutterFlow's "backend/" folder made _SERVER_HINT_RE call it server code
# and its public apiKey stayed a High secret.
_FLUTTER_FIREBASE_CFG_RE = re.compile(
    r"(?i)(?:^|/)(?:lib/backend/firebase/[^/]*\.dart|[^/]*firebase_options\.dart|firebase_config\.dart)$")


def _is_client_context(f: Dict[str, Any]) -> bool:
    if f.get("secret_client_context") is True:
        return True  # set by the caller (web scanner: served to browsers)
    plat = str(f.get("platform") or "").lower()
    mode = str(f.get("scan_mode") or "").lower()
    path = _location(f).rsplit(":", 1)[0].replace("\\", "/")
    if path and _FLUTTER_FIREBASE_CFG_RE.search(path):
        return True
    if path and _SERVER_HINT_RE.search(path):
        return False
    if plat in ("android", "ios", "flutter", "react_native") and mode != "source":
        return True  # a mobile app package is client code by definition
    if path and _CLIENT_FILE_RE.search(path):
        return True
    return plat in ("android", "ios")


def _detector_kind_words(f: Dict[str, Any]) -> List[str]:
    """What the detector says it matched (technical_details.data_type /
    detected_patterns: "API Key", ["api_key"])."""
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
    # CWE-321 alone (generic secret rules list it next to CWE-798, which
    # does not make every secret an encryption key).
    if ("CWE-321" in cwes and "CWE-798" not in cwes) \
            or re.search(r"encryption|crypto|symmetric|\baes\b|cipher", text) or "and-s-010" in text:
        return "crypto_key"
    if re.search(r"password|passwd|\bpwd\b", text) or "CWE-259" in cwes:
        return "password"
    return "generic"


def classify(f: Dict[str, Any]) -> Dict[str, Any]:
    """Decide provider / kind / basis / confidence / public-by-design for a
    secret finding, from the clear-text finding. Pure."""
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
        # paid_api_key: the producer proved the key calls a paid API from client
        # code (narvy/baas_security.py): not public-by-design.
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


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------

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
    """The finding as the classifier sees it: result-level platform /
    scan mode filled in when the finding itself does not carry them."""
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
    """Values for the document-wide sweep: anchored values and the clear
    twins of a mask go to ``sink``; a secret_sha256 match goes to
    ``weak_sink`` (the stored sha may name a guessed value of an older
    version: masked in secret findings only)."""
    if sink is None:
        return
    sink.extend(v for v in anchored if not _is_masked(v))
    sink.extend(v for v in twins if v not in by_sha)
    sink.extend(v for v in by_sha if _sure_value(v))
    (weak_sink if weak_sink is not None else sink).extend(v for v in by_sha if not _sure_value(v))


def _sure_value(v: str) -> bool:
    """An exact secret_sha256 / mask-edge match that can never be a word an
    older version guessed: random-looking, or letters, digits and a symbol
    (`Pa$$w0rd!;`). Hunted everywhere in the document."""
    return _random_looking(v) or (len(v) >= 8 and any(c.isdigit() for c in v)
                                  and any(c.isalpha() for c in v) and bool(re.search(r"[^\w.\-]", v)))


_TITLE_KEYS = frozenset({"title", "title_fr", "name"})
# A detector that masked the value itself ("abcd****************wxyz", the
# iOS strings-table scanner): the masked form and the length it keeps.
_LEGACY_STAR_MASK_RE = re.compile(r"(?<![A-Za-z0-9*])([^\s*'\"`=:<>]{4})(\*{4,})([^\s*'\"`<>.,;]{4})(?![A-Za-z0-9*])")
_OFFSET_RE = re.compile(r"0x[0-9A-Fa-f]{1,16}")
_SECTION_RE = re.compile(r"[A-Za-z0-9_.]{1,24}(?:,[A-Za-z0-9_.]{1,24})?")


def _producer_mask(f: Dict[str, Any]) -> Tuple[Optional[str], Optional[int]]:
    """(masked value, length) a producer gave when the clear value is gone:
    ``secret_masked`` + ``secret_length`` (the CLI, a validator), or a
    detector's own star mask in the finding text. (None, None) otherwise."""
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
    """Where the value sits, from the MASKED finding: the matched string (only
    one that shows the mask, so it never carries the value in clear), the
    binary section and file offset a detector proved."""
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
    """A finding presented by a version that took a word of its own wording
    for the value (for example "hardcoded" from "Potential
    secret: hardcoded token signing secret", shown as ha<fill>ed, title
    masked too): the wrong value is dropped and the wording stamped again.
    A title showing the mask is stamped again. Returns True when it changed."""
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
        # Presented by a version that could not read the value (a binary
        # detector's sample_locations, a query string): read it now, else
        # take the masked form a producer gave.
        found_raw = next((r for r in _raw_values(f, fallback=False) if not _is_masked(r)), None)
        if not found_raw and not _producer_mask(f)[0]:
            no_value = False
    if not bogus and not no_value and MASK_FILL not in title and MASK_FILL not in _s(f.get("title_fr")):
        return False
    if no_value and kind == "generic":
        # Typed now from what the detector said (its own title, data_type).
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
        # The clear value is masked in every field before the wording quotes
        # the matched string (the re-mask runs after, for the rest).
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
        # Only the title is broken: the description (and its value) stay.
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
    """A presented finding met again (a later stage added or rewrote a field
    after masking, or it was masked by an older version of this module):
    mask its raw values again, found from its fields, from the masks it
    already shows and from its secret_sha256. Never guesses a literal.
    Returns True when a field changed. The fingerprint basis stamped at the
    first presentation stays (first basis wins)."""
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
            continue  # the title is this module's wording: never a value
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
    """Mask + reword one finding in place. Returns True when it changed.
    `context`: {platform, scan_mode} of the result the finding belongs to.
    `sink`: when given, the clear values found are appended to it (the caller
    masks them in the rest of the document, never stores them)."""
    if not isinstance(f, dict):
        return False
    secret = is_secret_finding(_view(f, context))
    has_mask = False
    stored: List[str] = []
    if not secret:
        stored = stored_credential_literals(f)
        # Fast path: nothing that looks like a secret format anywhere in it,
        # and no masked value whose clear twin could sit in another field.
        try:
            dumped = json.dumps(f, default=str, ensure_ascii=False)
            has_mask = MASK_FILL in dumped
            if not has_mask and not stored and not _QUICK_RE.search(dumped):
                return False
        except Exception:  # noqa: BLE001
            pass
    if not secret:
        # Not a secret finding: still never show a format-matched secret or
        # a URL credential, in any field (matched_string, detected_instances
        # and sample_locations of a "Hardcoded URLs" finding can carry a
        # scheme://user:password@host), nor the
        # clear twin of a value a validator masked in another field.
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
            f["fingerprint_mask_basis"] = fingerprint_basis_of(f)  # before the change
        f.update(updates)
        return True
    if f.get("secret_presentation") == PRESENTATION_VERSION:
        # Already presented: re-mask (idempotent, catches late copies). A
        # change counts, so a stored JSON is rewritten (present_result_json).
        healed = False
        try:
            healed = _heal_presented(f, context)
        except Exception:  # noqa: BLE001 - presentation never raises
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
        # The clear value is gone (a detector or the CLI masked it): the
        # masked form and length it gave, never a word of the text.
        masked, length = _producer_mask(f)
    if info["provider"] == "private_key":
        masked, length = "[private key material masked]", None
    if masked:
        f["secret_masked"] = masked
    if length and "secret_length" not in f:
        f["secret_length"] = length
    # Original wording kept (masked) for audit only, never displayed.
    if f.get("title") and "detector_title" not in f:
        f["detector_title"] = mask_text(_s(f.get("title")), raws)
    f["secret_kind"] = info["provider"] or info["kind"]
    f["secret_match_basis"] = info["basis"]
    f["secret_tested"] = False
    # Drop raw-value carrier keys outright (the masked text keeps the shape).
    for k in _VALUE_KEYS:
        if isinstance(f.get(k), str) and f.get(k).strip() in raws:
            f[k] = mask_value(f[k].strip())
    _mask_container(f, raws)
    _mask_heads(f, heads)
    for k in list(f.keys()):
        if not _skip_key(k, f[k]) and isinstance(f[k], (str, dict, list)):
            f[k] = mask_url_secrets_tree(f[k])
    # Worded from the MASKED finding: the matched string it quotes shows the mask.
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


_RESULT_LISTS = ("vulnerabilities", "hidden_findings", "review_findings", "infrastructure_findings",
                 "all_vulnerabilities", "findings", "actionable_findings",
                 "actionable_vulnerabilities", "downgraded_findings", "filtered_findings",
                 "secrets", "results", "web_findings", "dast_findings", "sast_findings",
                 "premium_findings", "locked_findings",
                 # Grouped views keep whole finding copies too (a PEM block
                 # can sit in grouped_vulnerabilities[]
                 # .instances[].match_info.detection_context).
                 "grouped_vulnerabilities", "grouped_findings", "instances")

# Keys of the stored document never rewritten by the document-wide sweep.
_SWEEP_SKIP_KEYS = {"secret_sha256", "fingerprint_mask_basis", "fingerprint", "tracker_identity",
                    "registry_rule", "references", "reference", "links", "link", "see_also",
                    "scan_id", "id", "file", "file_path", "path", "filename", "rule_id",
                    "check_id", "vuln_id", "cwe", "cwe_id", "masvs", "masvs_id", "package",
                    "package_name"}
_SWEEP_MIN_LEN = 6


def _sweep_raw_ok(v: str) -> bool:
    """A clear value to mask everywhere in the document. Every value reaching
    the sweep is anchored (a secret finding's matched value, the clear twin
    of a mask, a secret_sha256 match), so no entropy / character-class gate:
    only length, placeholders and URLs."""
    return (isinstance(v, str) and len(v) >= _SWEEP_MIN_LEN and " " not in v and "\n" not in v
            and not _is_masked(v) and _plausible_value(v)
            # A URL the detector quoted is not a value to hunt for in
            # other findings (its credentials are masked by mask_url_secrets).
            and not re.match(r"(?i)[a-z][a-z0-9+.\-]*://", v))


def _strong_value(v: str) -> bool:
    """Distinctive enough to hunt in every field of the document (random-
    looking, or letters mixed with digits). A weaker anchored value is still
    masked, but only inside secret findings."""
    return _entropy(v) >= 3.0 or (any(c.isdigit() for c in v) and any(c.isalpha() for c in v))


def _looks_like_finding(d: Dict[str, Any]) -> bool:
    return "severity" in d and any(k in d for k in ("title", "rule_id", "check_id", "type", "name"))


# In a finding dict: its identity / fingerprint inputs stay as they are
# (title / name feed some fingerprints; a secret finding's title is reworded
# by present_finding anyway). location is swept (its code carries values).
_SWEEP_FINDING_SKIP = (_SWEEP_SKIP_KEYS | _IDENTITY_KEYS | {"title", "name", "detector_title"}) - {"location"}


def _sweep_fields(node: Dict[str, Any], raws: List[str], skip: Any, depth: int,
                  weak: List[str] = (), in_secret: bool = False) -> Tuple[Dict[str, Any], int]:
    here = list(raws) + list(weak) if in_secret else raws
    changes = 0
    for k in list(node.keys()):
        if k in skip:
            continue
        v = node[k]
        if isinstance(v, str):
            if _location_str(node, k):
                continue  # a "file:line" location string is identity
            new = mask_text(v, here, fragments=in_secret)
            if new != v:
                node[k] = new
                changes += 1
        elif isinstance(v, (dict, list)):
            _new, c = _sweep(v, raws, None, depth + 1, weak, in_secret)
            changes += c
    return node, changes


def _sweep(node: Any, raws: List[str], finding: Optional[Dict[str, Any]], depth: int,
           weak: List[str] = (), in_secret: bool = False) -> Tuple[Any, int]:
    """Document-wide: every string leaf, at any depth, with the known clear
    values and every format-matched token masked. ``weak``: anchored values
    too common to hunt everywhere (letters only, low entropy: "postgres"):
    masked only inside secret findings. A finding dict gets its fingerprint
    basis stamped before its first change. Returns (node, changes)."""
    if depth > 60:
        return node, 0
    if isinstance(node, str):
        new = mask_text(node, list(raws) + list(weak) if in_secret else raws, fragments=in_secret)
        return new, (1 if new != node else 0)
    changes = 0
    if isinstance(node, dict):
        is_f = _looks_like_finding(node)
        if is_f and not in_secret and weak and is_secret_finding(node):
            in_secret = True
        here = list(raws) + list(weak) if in_secret else raws
        skip = _SWEEP_FINDING_SKIP if is_f else _SWEEP_SKIP_KEYS
        if is_f or depth == 0:
            # Cheap exit: nothing in this subtree that mask_text could change.
            try:
                dumped = json.dumps(node, default=str, ensure_ascii=False)
            except Exception:  # noqa: BLE001
                dumped = None
            if dumped is not None and not _QUICK_RE.search(dumped) and not any(
                    _any_piece_in(json.dumps(r, ensure_ascii=False)[1:-1], dumped)
                    for r in (list(raws) + list(weak) if (in_secret or depth == 0) else raws)):
                return node, 0
        if is_f and not isinstance(node.get("fingerprint_mask_basis"), dict):
            # Stamp the clear-text basis before the first change (a probe on
            # a copy decides whether anything will change).
            probe = json.loads(json.dumps(node, default=str))
            _p, c = _sweep_fields(probe, raws, skip, depth, weak, in_secret)
            if c:
                node["fingerprint_mask_basis"] = fingerprint_basis_of(node)
        changes += _sweep_fields(node, raws, skip, depth, weak, in_secret)[1]
        return node, changes
    if isinstance(node, list):
        for i, v in enumerate(node):
            new, c = _sweep(v, raws, finding, depth + 1, weak, in_secret)
            if c:
                node[i] = new
                changes += c
        return node, changes
    return node, 0


def clear_values(f: Any) -> List[str]:
    """The clear secret values of one finding (its raw values when it is a
    secret finding, plus the clear twins of masks it shows). For callers that
    mask other copies of the same finding (a stored occurrence row, a report
    file). Never logged, never stored."""
    if not isinstance(f, dict):
        return []
    vals: List[str] = []
    if is_secret_finding(f):
        vals.extend(r for r in _raw_values(f, fallback=not f.get("secret_presentation"))
                    if not _is_masked(r))
    else:
        vals.extend(stored_credential_literals(f))
    twins, heads = _twin_values(f)
    vals.extend(twins)
    vals.extend(heads)
    return list(dict.fromkeys(v for v in vals if v))


def mask_clues(result: Any) -> Tuple[set, set]:
    """(secret_sha256 values, (first 4, last 4) of every 4+4 mask) found in a
    stored result: what a report file rendered from the clear result can be
    matched against once the result itself is masked."""
    shas, pairs = set(), set()

    def _w(n: Any, depth: int = 0) -> None:
        if depth > 60:
            return
        if isinstance(n, dict):
            v = n.get("secret_sha256")
            if isinstance(v, str) and len(v) == 64:
                shas.add(v)
            for x in n.values():
                _w(x, depth + 1)
        elif isinstance(n, list):
            for x in n:
                _w(x, depth + 1)
        elif isinstance(n, str) and MASK_FILL in n:
            pairs.update(_MASK44_RE.findall(n))

    _w(result)
    return shas, pairs


def clear_values_in_text(text: str, shas: Iterable[str], pairs: Iterable[Tuple[str, str]]) -> List[str]:
    """Clear tokens of `text` whose SHA-256 is one of `shas`, or that start
    and end like one of the 4+4 masks `pairs` (at least 12 characters)."""
    shas = set(shas or ())
    pairs = set(pairs or ())
    if not text or (not shas and not pairs):
        return []
    out: List[str] = []
    for m in _TOKEN_RE.finditer(text):
        tok = m.group(0)
        if MASK_FILL in tok or len(tok) < 4:
            continue
        cands = _sha_cands(tok)
        if shas:
            for c in cands:
                if secret_sha256(c) in shas:
                    out.append(c)
        if pairs and len(tok) >= 12:
            for pre, suf in pairs:
                i = tok.find(pre)
                if i < 0:
                    continue
                rest = tok[i:]
                j = rest.rfind(suf)
                if j >= 8:
                    out.append(rest[: j + 4])
                for e in _ELLIPSES:
                    if rest.endswith(e) and len(rest) - len(e) >= _MIN_TRUNC_PREFIX:
                        out.append(rest[: -len(e)])
    if ";" in text and "=" in text:
        _conn_twins(text, pairs, None, out, None)
        for sha in shas:
            _conn_twins(text, (), sha, out, None)
    # An exact secret_sha256 match is the value whatever its shape; a mask-edge
    # match must look like one (never a stretch of code).
    return [v for v in dict.fromkeys(out)
            if _plausible_value(v) and (secret_sha256(v) in shas or _value_shaped(v))]


def mask_secrets_tree(node: Any, raw_values: Iterable[str] = ()) -> Any:
    """In place over a JSON tree: every string (any depth, identity keys
    excepted) through mask_text with ``raw_values``; a finding dict in it gets
    its fingerprint basis stamped before its first change. Returns ``node``
    (a bare string: its masked copy)."""
    raws = sorted({v for v in raw_values if isinstance(v, str) and v}, key=len, reverse=True)
    if isinstance(node, str):
        return mask_text(node, raws)
    try:
        return _sweep(node, raws, None, 0)[0]
    except Exception:  # noqa: BLE001
        return node


def present_result(result: Any, move_public: bool = False) -> int:
    """present_finding over every finding list of a result dict (and of the
    nested report dicts some analyzers keep), then a document-wide sweep: the
    clear values found in the secret findings, and every format-matched token,
    are masked wherever else the document copied them (grouped views,
    architecture quick wins, AI explanations, PoCs...). With
    move_public=True, a public-by-design key found in `vulnerabilities`
    moves to `hidden_findings` (Info is hidden by default) and the counters
    are fixed. Returns the number of findings (and swept fields) changed."""
    if not isinstance(result, dict):
        return 0
    n = 0
    seen: set = set()
    plat = str(result.get("platform") or "").lower()
    smode = str(result.get("scan_mode") or "").lower()
    if result.get("project_type") or smode == "source" or plat in ("source_code", "source"):
        smode = "source"
    context = {"platform": plat, "scan_mode": smode}
    found: List[str] = []
    weak_found: List[str] = []

    def _walk(d: Dict[str, Any], depth: int) -> None:
        nonlocal n
        if depth > 6:
            return
        for key, val in list(d.items()):
            if isinstance(val, list) and key in _RESULT_LISTS and id(val) not in seen:
                seen.add(id(val))
                for f in val:
                    if isinstance(f, dict):
                        try:
                            if present_finding(f, context, found, weak_found):
                                n += 1
                        except Exception:  # noqa: BLE001 - never lose a result
                            logging.getLogger(__name__).warning(
                                "secret presentation skipped one finding", exc_info=False)
                        # A group / instance list nested in the finding.
                        _walk(f, depth + 1)
            elif isinstance(val, dict) and key not in ("meta",):
                _walk(val, depth + 1)

    _walk(result, 0)
    try:
        # Values anchored by the scan's own secret_sha256 / 4+4 masks, wherever
        # they sit (a finding presented earlier keeps no raw value).
        shas, pairs = mask_clues(result)
        if shas or pairs:
            leaves: List[str] = []

            def _lv(node: Any, depth: int = 0) -> None:
                if depth > 60:
                    return
                if isinstance(node, str):
                    leaves.append(node)
                elif isinstance(node, dict):
                    for k, x in node.items():
                        if k not in _SWEEP_SKIP_KEYS:
                            _lv(x, depth + 1)
                elif isinstance(node, list):
                    for x in node:
                        _lv(x, depth + 1)

            _lv(result)
            for leaf in leaves:
                # sha / mask matches across the document: secret findings only
                weak_found.extend(clear_values_in_text(leaf, shas, pairs))
        # A connection string holds spaces: its credential parts are hunted.
        found.extend(c for v in found for c in _conn_secrets(v))
        weak_found.extend(c for v in weak_found for c in _conn_secrets(v))
        ok = {v for v in found if _sweep_raw_ok(v)}
        strong = sorted({v for v in ok if _strong_value(v)}, key=len, reverse=True)
        # A secret_sha256 / mask-edge match that looks generated (both cases
        # and digits, 16+) is certain: hunted everywhere. A word-like one may
        # name an older version's guess: secret findings only.
        sure = {v for v in weak_found if _sweep_raw_ok(v) and _sure_value(v)}
        strong = sorted(set(strong) | sure, key=len, reverse=True)
        weak = sorted(({v for v in weak_found if _sweep_raw_ok(v)} | ok) - set(strong),
                      key=len, reverse=True)
        _node, swept = _sweep(result, strong, None, 0, weak)
        n += swept
    except Exception:  # noqa: BLE001 - never lose a result
        logging.getLogger(__name__).warning("secret sweep skipped", exc_info=False)
    try:
        # Output guard over the whole document: whatever no finding list
        # carried (a raw analyzer section, a grouped copy). A finding the
        # guard rewrites gets its clear-text
        # fingerprint basis stamped first, so its tracker identity holds.
        def _guard_findings(d: Dict[str, Any], depth: int = 0) -> int:
            if depth > 6:
                return 0
            m = 0
            for key, val in list(d.items()):
                if isinstance(val, list) and key in _RESULT_LISTS:
                    for f in val:
                        if isinstance(f, dict):
                            basis = None if isinstance(f.get("fingerprint_mask_basis"), dict) \
                                else fingerprint_basis_of(f)
                            if _guard_tree(f, 1) and basis is not None:
                                f["fingerprint_mask_basis"] = basis
                                m += 1
                            m += _guard_findings(f, depth + 1)
                elif isinstance(val, dict) and key != "meta":
                    m += _guard_findings(val, depth + 1)
            return m
        n += _guard_findings(result)
        n += _guard_tree(result)
    except Exception:  # noqa: BLE001 - never lose a result
        logging.getLogger(__name__).warning("secret output guard skipped", exc_info=False)
    if move_public and isinstance(result.get("vulnerabilities"), list):
        keep, moved = [], []
        for f in result["vulnerabilities"]:
            if isinstance(f, dict) and f.get("secret_public_by_design"):
                f["default_view_hidden"] = "public_client_key"
                moved.append(f)
            else:
                keep.append(f)
        if moved:
            result["vulnerabilities"] = keep
            hidden = result.get("hidden_findings")
            hidden = list(hidden) if isinstance(hidden, list) else []
            hidden.extend(moved)
            result["hidden_findings"] = hidden
            if "vulnerabilities_count" in result:
                result["vulnerabilities_count"] = len(keep)
            if "actionable_findings_count" in result:
                result["actionable_findings_count"] = len(keep)
            if "hidden_findings_count" in result or moved:
                result["hidden_findings_count"] = len(hidden)
    return n


def present_result_json(text: Any) -> Any:
    """For a stored JSON string: mask + reword, re-serialize only when
    something changed (no format drift otherwise). Never raises."""
    if not isinstance(text, str) or len(text) < 2 or text[0] not in "{[":
        return text
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001
        return text
    try:
        if isinstance(obj, dict):
            changed = present_result(obj)
        elif isinstance(obj, list):
            changed = sum(1 for f in obj if isinstance(f, dict) and present_finding(f))
        else:
            return text
    except Exception:  # noqa: BLE001
        return text
    if not changed:
        return text
    return json.dumps(obj, default=str)


def localize_finding(f: Dict[str, Any], lang: str) -> Dict[str, Any]:
    """Copy of a presented finding with the FR wording in the display keys."""
    if lang != "fr" or not isinstance(f, dict) or not f.get("secret_presentation"):
        return f
    out = dict(f)
    for k in ("title", "description", "remediation", "recommendation", "severity_rationale"):
        if out.get(k + "_fr"):
            out[k] = out[k + "_fr"]
    return out


def localize_result(result: Any, lang: str) -> int:
    """In place: FR wording into the display keys of every presented finding
    of a result dict (call on a copy loaded for rendering only)."""
    if lang != "fr" or not isinstance(result, dict):
        return 0
    n = 0
    seen: set = set()

    def _walk(d: Dict[str, Any], depth: int) -> None:
        nonlocal n
        if depth > 3:
            return
        for key, val in list(d.items()):
            if isinstance(val, list) and key in _RESULT_LISTS and id(val) not in seen:
                seen.add(id(val))
                for f in val:
                    if isinstance(f, dict) and f.get("secret_presentation"):
                        for k in ("title", "description", "remediation", "recommendation",
                                  "severity_rationale"):
                            if f.get(k + "_fr"):
                                f[k] = f[k + "_fr"]
                        n += 1
            elif isinstance(val, dict) and key not in ("meta",):
                _walk(val, depth + 1)

    _walk(result, 0)
    return n


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

class SecretMaskingLogFilter(logging.Filter):
    """Masks provider-format tokens, PEM blocks, JWTs, URI passwords and
    bearer tokens in every log record that passes through."""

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
    """Mask secrets in every log record of the process (record factory, so
    it covers loggers and handlers created later, celery's included)."""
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
