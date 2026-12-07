"""Backend-as-a-service access-control checks (Supabase / Firebase apps).

Apps generated with AI app builders usually have no backend code to
taint-track: the browser or the phone talks to a hosted database with a
public key, and the only access control is a set of database policies or
security rules committed as SQL migrations or ``*.rules`` files. This pass
reads those files, plus the secrets such apps ship to the client and the
server functions that spend a paid AI API or write with the admin key.

Same checks, rule ids and English wording as the narvy.io source scan, so an
uploaded result matches the platform's own scan of the same repository.

Checks (one finding per file and kind, the affected objects listed):

* BAAS_SUPABASE_TABLE_NO_RLS       table created in the exposed schema, Row
                                   Level Security never enabled (or disabled)
* BAAS_SUPABASE_POLICY_ALWAYS_TRUE policy whose USING / WITH CHECK is `true`
                                   on a write, or on a read open to visitors
* BAAS_SUPABASE_ROLE_SELF_UPDATE   a user may update their own row and that
                                   row carries a privilege column (role,
                                   is_admin, plan, credits, ...)
* BAAS_FIREBASE_RULES_OPEN         Firestore / Storage / Realtime Database
                                   rules that allow access with `if true`,
                                   no condition, or the "test mode" date rule
* BAAS_SECRET_PUBLIC_ENV           secret (service_role, AI API, payment
                                   secret) read through a public env prefix
                                   (VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_, ...):
                                   the bundler copies it into the app
* BAAS_SUPABASE_SERVICE_ROLE_JWT   a Supabase JWT whose role is service_role
                                   committed in the repository
* BAAS_GOOGLE_KEY_PAID_API_CLIENT  Google API key used from client code to
                                   call a paid AI API (Vision, Gemini, ...)
* BAAS_FUNCTION_NO_AUTH            server function / API route that calls a
                                   paid AI API or writes with the admin key
                                   and never checks the caller

Not a finding (by design, tested): the Supabase anon / publishable key and
the Firebase web config in client code. They are public; what protects the
data is RLS / security rules, which is what the checks above read.

Pure stdlib, never raises (returns [] on any error), never executes or
imports repository code.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

SOURCE = "baas_security"

_SKIP_DIRS = {
    "node_modules", ".git", "dist", "build", ".next", ".nuxt", ".output", ".expo",
    ".dart_tool", "Pods", ".gradle", "vendor", "bower_components", "coverage",
    ".venv", "venv", "__pycache__", ".turbo", ".vercel", ".svelte-kit",
}
_MAX_FILE = 1_500_000
_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|e2e|fixtures?|mocks?|__mocks__|examples?|samples?|stubs?)(?:/|$)"
    r"|\.(?:test|spec)\.[jt]sx?$|_test\.(?:py|go|dart)$|(?:^|/)ci_[^/]*\.sql$",
    re.I)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _walk(root: str) -> Iterable[Tuple[str, str]]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".") or d in (".github",)]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            yield full, rel


def _read(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > _MAX_FILE:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _blank_keep_lines(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def _finding(rule: str, severity: str, title: str, description: str, rel: str, line: int,
             evidence: str, cwe: str, remediation: str, owasp: str = "A01:2021") -> Dict[str, Any]:
    return {
        "type": rule,
        "rule_id": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "location": f"{rel}:{line}",
        "file": rel,
        "line": line,
        "evidence": evidence[:300],
        "code_snippet": evidence[:300],
        "cwe": cwe,
        "owasp": owasp,
        "remediation": remediation,
        "confidence": "high",
        "source": SOURCE,
        "detected_by": SOURCE,
    }


def _join(names: List[str], limit: int = 12) -> str:
    names = list(dict.fromkeys(names))
    if len(names) <= limit:
        return ", ".join(names)
    return ", ".join(names[:limit]) + f" (+{len(names) - limit})"


# ---------------------------------------------------------------------------
# Supabase SQL
# ---------------------------------------------------------------------------

_DOLLAR_RE = re.compile(r"\$([A-Za-z_]*)\$.*?\$\1\$", re.S)
_SQL_LINE_COMMENT = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_IDENT = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
_QNAME = rf"(?:{_IDENT}\s*\.\s*)?{_IDENT}"
_CREATE_TABLE_RE = re.compile(
    rf"\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_QNAME})\s*\(", re.I)
_RLS_RE = re.compile(
    rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_QNAME})\s+(enable|disable|force)\s+row\s+level\s+security",
    re.I)
_DROP_TABLE_RE = re.compile(rf"\bdrop\s+table\s+(?:if\s+exists\s+)?({_QNAME}(?:\s*,\s*{_QNAME})*)", re.I)
_RENAME_RE = re.compile(rf"\balter\s+table\s+(?:if\s+exists\s+)?({_QNAME})\s+rename\s+to\s+({_IDENT})", re.I)
_REVOKE_RE = re.compile(
    rf"\brevoke\s+[^;]*?\bon\s+(?:table\s+)?({_QNAME}(?:\s*,\s*{_QNAME})*)\s+from\s+([^;]+)", re.I)
_DYNAMIC_RLS_RE = re.compile(r"enable\s+row\s+level\s+security", re.I)
_POLICY_RE = re.compile(
    rf"\bcreate\s+policy\s+({_IDENT}|'[^']*')\s+on\s+({_QNAME})(.*?)(?=;|\Z)", re.I | re.S)
_TRIGGER_ON_RE = re.compile(rf"\bcreate\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+{_IDENT}\s+[^;]*?\bon\s+({_QNAME})",
                            re.I | re.S)
_COL_GRANT_RE = re.compile(rf"\bgrant\s+update\s*\(([^)]*)\)\s*on\s+(?:table\s+)?({_QNAME})", re.I)
_SUPABASE_SQL_HINT = re.compile(
    r"\bauth\s*\.\s*(?:uid|jwt|role|users)\b|\bto\s+(?:anon|authenticated)\b|\bstorage\s*\.\s*(?:objects|buckets)\b"
    r"|\bsupabase_\w+|\brow\s+level\s+security\b", re.I)

_EXPOSED_SCHEMAS = {"public", ""}
_PRIV_COLS = re.compile(
    r"^(?:role|roles|user_role|app_role|is_admin|admin|is_superuser|is_staff|is_moderator|is_verified|verified|"
    r"plan|tier|subscription_tier|subscription_status|subscription_plan|is_premium|premium|is_pro|credits|"
    r"credit_balance|balance|wallet_balance|tokens|token_balance|quota|permissions|access_level|status_admin)$",
    re.I)
_SENSITIVE_COLS = re.compile(
    r"(?:^|_)(?:e?mail|phone|mobile|address|street|postcode|zip_code|birth|dob|date_of_birth|ssn|passport|"
    r"national_id|tax_id|iban|card|salary|income|symptom|diagnos|medical|health|vital|patient|allerg|"
    r"prescription|password|secret|api_key|token|ip_address|location|latitude|longitude|gender|religion|"
    r"ethnic)(?:_|$|s$)", re.I)


def _norm_name(q: str) -> Tuple[str, str]:
    parts = [p.strip().strip('"') for p in re.split(r"\s*\.\s*", q.strip())]
    if len(parts) == 1:
        return "", parts[0].lower()
    return parts[0].lower(), parts[1].lower()


def _strip_sql(text: str) -> str:
    """Remove comments and function bodies ($$...$$) keeping line numbers."""
    text = _SQL_BLOCK_COMMENT.sub(lambda m: _blank_keep_lines(m.group(0)), text)
    text = _SQL_LINE_COMMENT.sub(lambda m: " " * len(m.group(0)), text)
    return text


def _strip_bodies(text: str) -> str:
    return _DOLLAR_RE.sub(lambda m: _blank_keep_lines(m.group(0)), text)


def _table_columns(sql: str, open_paren: int) -> List[str]:
    depth, i, n = 0, open_paren, len(sql)
    while i < n:
        c = sql[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                break
        i += 1
    body = sql[open_paren + 1:i]
    cols, depth, cur = [], 0, ""
    for c in body:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == "," and depth == 0:
            cols.append(cur)
            cur = ""
        else:
            cur += c
    cols.append(cur)
    out = []
    for c in cols:
        c = c.strip()
        m = re.match(rf"({_IDENT})\s+\w", c)
        if not m:
            continue
        name = m.group(1).strip('"')
        if name.lower() in ("constraint", "primary", "unique", "foreign", "check", "exclude", "like"):
            continue
        out.append(name.lower())
    return out


def _policy_parts(body: str) -> Dict[str, Any]:
    b = " ".join(body.split())
    m_cmd = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", b, re.I)
    cmd = (m_cmd.group(1).lower() if m_cmd else "all")
    m_to = re.search(r"\bto\s+(.+?)(?=\s+using\b|\s+with\s+check\b|$)", b, re.I)
    roles = [r.strip().strip('"').lower() for r in (m_to.group(1).split(",") if m_to else ["public"])]
    restrictive = bool(re.search(r"\bas\s+restrictive\b", b, re.I))
    using = re.search(r"\busing\s*\((.*)", b, re.I)
    check = re.search(r"\bwith\s+check\s*\((.*)", b, re.I)

    def _expr(m):
        if not m:
            return None
        s, depth, out = m.group(1), 1, ""
        for c in s:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            out += c
        return " ".join(out.split()).strip()

    return {"cmd": cmd, "roles": roles, "restrictive": restrictive,
            "using": _expr(using), "check": _expr(check), "text": b}


def _is_true(expr: Optional[str]) -> bool:
    if expr is None:
        return False
    e = expr.strip().strip("()").strip().lower()
    return e in ("true", "1 = 1", "1=1", "'t'", "true::boolean")


def _sql_files(root: str) -> List[Tuple[str, str, str]]:
    out = []
    for full, rel in _walk(root):
        if not rel.lower().endswith(".sql") or _TEST_PATH_RE.search(rel):
            continue
        t = _read(full)
        if t:
            out.append((full, rel, t))
    # migrations apply in name order; keep that order so a later ALTER wins
    out.sort(key=lambda x: x[1])
    return out


def scan_supabase_sql(root: str) -> List[Dict[str, Any]]:
    files = _sql_files(root)
    if not files:
        return []
    tables: Dict[str, Dict[str, Any]] = {}      # name -> {rel, line, cols, schema}
    rls: Dict[str, str] = {}                    # name -> enable|disable
    dropped: Set[str] = set()
    revoked: Set[str] = set()
    triggers: Set[str] = set()
    col_grants: Set[str] = set()
    policies: List[Tuple[str, int, str, str, Dict[str, Any]]] = []
    dynamic_rls = False
    for _full, rel, raw in files:
        # per file: a Supabase path or Supabase SQL (auth.uid(), TO anon, RLS...).
        # A project-wide "uses Supabase" gate made every migration of an
        # unrelated monorepo backend (plain Postgres) a Supabase table.
        if not ("supabase" in rel.lower() or _SUPABASE_SQL_HINT.search(raw)):
            continue
        sql = _strip_sql(raw)
        flat = _strip_bodies(sql)
        if _DYNAMIC_RLS_RE.search(sql) and not _DYNAMIC_RLS_RE.search(flat):
            dynamic_rls = True      # RLS enabled from a DO block / function: can't resolve statically
        for m in _CREATE_TABLE_RE.finditer(flat):
            schema, name = _norm_name(m.group(1))
            if schema not in _EXPOSED_SCHEMAS:
                continue
            tables[name] = {"rel": rel, "line": _line_of(flat, m.start()),
                            "cols": _table_columns(flat, m.end() - 1)}
            dropped.discard(name)
        for m in _RLS_RE.finditer(flat):
            schema, name = _norm_name(m.group(1))
            if schema in _EXPOSED_SCHEMAS:
                act = m.group(2).lower()
                if act == "disable":
                    rls[name] = "disable"
                elif act == "enable":
                    rls[name] = "enable"
        for m in _DROP_TABLE_RE.finditer(flat):
            for q in m.group(1).split(","):
                dropped.add(_norm_name(q)[1])
        for m in _RENAME_RE.finditer(flat):
            old = _norm_name(m.group(1))[1]
            new = m.group(2).strip('"').lower()
            if old in tables:
                tables[new] = tables.pop(old)
            if old in rls:
                rls[new] = rls.pop(old)
        for m in _REVOKE_RE.finditer(flat):
            who = m.group(2).lower()
            if "anon" in who or "public" in who or "authenticated" in who:
                for q in m.group(1).split(","):
                    revoked.add(_norm_name(q)[1])
        for m in _TRIGGER_ON_RE.finditer(flat):
            triggers.add(_norm_name(m.group(1))[1])
        for m in _COL_GRANT_RE.finditer(flat):
            col_grants.add(_norm_name(m.group(2))[1])
        for m in _POLICY_RE.finditer(flat):
            schema, name = _norm_name(m.group(2))
            if schema not in _EXPOSED_SCHEMAS:
                continue
            policies.append((rel, _line_of(flat, m.start()), m.group(1).strip("\"'"), name,
                             _policy_parts(m.group(3))))
    findings: List[Dict[str, Any]] = []

    # 1. tables without RLS -------------------------------------------------
    if not dynamic_rls:
        no_rls: Dict[str, List[Tuple[str, int]]] = {}
        disabled: Dict[str, List[Tuple[str, int]]] = {}
        for name, t in tables.items():
            if name in dropped or name in revoked:
                continue
            state = rls.get(name)
            if state == "enable":
                continue
            (disabled if state == "disable" else no_rls).setdefault(t["rel"], []).append((name, t["line"]))
        for bucket, how in ((no_rls, "not enabled"), (disabled, "disabled")):
            for rel, items in sorted(bucket.items()):
                names = [n for n, _ in items]
                findings.append(_finding(
                    "BAAS_SUPABASE_TABLE_NO_RLS", "High",
                    "Database tables readable and writable by anyone (Row Level Security off)",
                    (f"Row Level Security is not enabled on these tables: {_join(names)}. " if how == "not enabled"
                     else f"Row Level Security is disabled on these tables: {_join(names)}. ")
                    + "The app's public key "
                    "lets any visitor call the database API directly, so without Row Level Security every "
                    "row of these tables can be read, changed or deleted by anyone.",
                    rel, min(l for _, l in items), f"tables without Row Level Security: {_join(names)}",
                    "CWE-284",
                    "Enable Row Level Security on each table (ALTER TABLE <table> ENABLE ROW LEVEL SECURITY) "
                    "and add policies that limit every operation to the rows the signed-in user owns.",
                ))

    # 2. policies always true ------------------------------------------------
    grouped: Dict[Tuple[str, str], List[Tuple[int, str, str, str]]] = {}
    for rel, line, pname, table, p in policies:
        if p["restrictive"]:
            continue
        cmd = p["cmd"]
        roles = set(p["roles"])
        visitor = bool(roles & {"public", "anon"})
        write = cmd in ("all", "insert", "update", "delete")
        expr_true = _is_true(p["using"]) if cmd != "insert" else _is_true(p["check"])
        if cmd in ("all", "update") and not expr_true:
            expr_true = _is_true(p["using"]) or (p["using"] is None and _is_true(p["check"]))
        if not expr_true:
            continue
        cols = tables.get(table, {}).get("cols", [])
        sensitive = [c for c in cols if _SENSITIVE_COLS.search(c)]
        if write:
            if cmd == "insert" and not visitor:
                continue        # signed-in users may add rows: normal for most apps
            sev = "High" if cmd in ("all", "update", "delete") else "Medium"
            kind = "write"
        else:
            if not visitor and not sensitive:
                continue        # every signed-in user reads a non-sensitive table: product choice
            sev = "High" if sensitive else "Medium"
            kind = "read"
        who = "anon" if visitor else "authenticated"
        detail = f"{table} ({cmd.upper()} {who}"
        if kind == "read" and sensitive:
            detail += f": {_join(sensitive, 5)}"
        detail += ")"
        grouped.setdefault((rel, kind), []).append((line, detail, sev, pname))
    for (rel, kind), items in sorted(grouped.items()):
        sev = "High" if any(s == "High" for _, _, s, _ in items) else "Medium"
        details = [d for _, d, _, _ in items]
        if kind == "write":
            title = "Database policy lets anyone change data (condition always true)"
            desc = (f"These policies accept every row because their condition is `true`: {_join(details, 8)}. "
                    "Anyone they apply to can modify or delete the data of all users.")
        else:
            title = "Database policy exposes every row (condition always true)"
            desc = (f"These read policies accept every row because their condition is `true`: {_join(details, 8)}. "
                    "Anyone they apply to can download the whole table.")
        findings.append(_finding(
            "BAAS_SUPABASE_POLICY_ALWAYS_TRUE", sev, title, desc, rel, min(l for l, _, _, _ in items),
            "; ".join(f'policy "{p}"' for _, _, _, p in items)[:300], "CWE-284",
            "Replace `true` with a condition on the owner (for example auth.uid() = user_id), restrict the "
            "policy to the authenticated role, and keep public read only for data meant to be public.",
        ))

    # 3. self-update of a privilege column ---------------------------------
    esc: Dict[str, List[Tuple[int, str]]] = {}
    for rel, line, pname, table, p in policies:
        if p["cmd"] not in ("update", "all") or p["restrictive"]:
            continue
        if table in triggers or table in col_grants:
            continue        # a trigger or column grant may guard the column: can't tell statically
        u = (p["using"] or "") + " " + (p["check"] or "")
        if not re.search(r"auth\s*\.\s*uid\s*\(\s*\)", u, re.I):
            continue
        # the row must BE the user (profiles.id = auth.uid()), not a row the user owns
        # (contacts.user_id = auth.uid(): a contact's "role" is a job title, not a privilege)
        own_row = re.search(r"auth\s*\.\s*uid\s*\(\s*\)\s*=\s*(?:\w+\.)?\"?id\"?\b|"
                            r"\b(?:\w+\.)?\"?id\"?\s*=\s*auth\s*\.\s*uid\s*\(\s*\)", u, re.I)
        user_table = re.search(r"(?:^|_)(?:profiles?|users?|accounts?|members?|user_profiles?)$", table)
        if not (own_row or (user_table and re.search(r"\buser_id\b", u, re.I))):
            continue
        if p["check"] and re.search(r"\b(?:role|is_admin|plan|credits|tier)\b", p["check"], re.I):
            continue        # WITH CHECK pins the privilege column
        cols = tables.get(table, {}).get("cols", [])
        priv = [c for c in cols if _PRIV_COLS.match(c)]
        if not priv:
            continue
        esc.setdefault(rel, []).append((line, f"{table}.{'/'.join(priv)}"))
    for rel, items in sorted(esc.items()):
        details = [d for _, d in items]
        findings.append(_finding(
            "BAAS_SUPABASE_ROLE_SELF_UPDATE", "High",
            "Users can grant themselves privileges (role column editable by its owner)",
            f"A policy lets each user update their own row, and that row holds a privilege column: "
            f"{_join(details)}. A user can call the database API and set their own role, plan or balance.",
            rel, min(l for l, _ in items), f"self-update policy on {_join(details)}", "CWE-269",
            "Move privilege columns to a table users cannot write, or block changes to them with a trigger "
            "or a column-level grant (GRANT UPDATE (allowed columns) ON <table> TO authenticated).",
        ))
    return findings


# ---------------------------------------------------------------------------
# Firebase rules
# ---------------------------------------------------------------------------

_FB_RULES_FILE = re.compile(r"(?:^|/)(?:firestore|storage)(?:\.[\w-]+)?\.rules$|(?:^|/)[\w.-]*\.rules$", re.I)
_FB_SERVICE = re.compile(r"service\s+(?:cloud\.firestore|firebase\.storage)", re.I)
_FB_ALLOW = re.compile(r"\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+))?;", re.I)
_FB_WRITE_OPS = {"write", "create", "update", "delete"}


def _fb_match_path(text: str, pos: int) -> str:
    stack = []
    for m in re.finditer(r"\bmatch\s+(/\S+)\s*\{|\{|\}", text[:pos]):
        tok = m.group(0)
        if tok.startswith("match"):
            stack.append(m.group(1))
        elif tok == "{":
            stack.append(None)
        else:
            if stack:
                stack.pop()
    parts = [p for p in stack if p]
    path = "".join(parts)
    return path.replace("/databases/{database}/documents", "") or "/"


def scan_firebase_rules(root: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for full, rel in _walk(root):
        low = rel.lower()
        if _TEST_PATH_RE.search(rel):
            continue
        if _FB_RULES_FILE.search(low):
            t = _read(full)
            if not t or not _FB_SERVICE.search(t):
                continue
            text = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), t)
            writes, reads, testmode, anyauth = [], [], [], []
            first = None
            for m in _FB_ALLOW.finditer(text):
                ops = {o.strip().lower() for o in m.group(1).split(",") if o.strip()}
                cond = (m.group(2) or "").strip()
                path = _fb_match_path(text, m.start())
                line = _line_of(text, m.start())
                c = " ".join(cond.split()).lower()
                open_ = (not cond) or c in ("true", "(true)")
                is_test = bool(re.search(r"request\.time\s*<\s*timestamp\.date\(", c)) and "auth" not in c
                wildcard = "=**}" in path
                auth_only = c in ("request.auth != null", "request.auth!=null", "request.auth.uid != null",
                                  "request.auth.uid!=null", "signedin()", "isauthenticated()", "isloggedin()",
                                  "issignedin()")
                label = f"{path} `allow {', '.join(sorted(ops))}" + (f": if {' '.join(cond.split())}`" if cond else "`")
                if open_ or is_test:
                    if ops & _FB_WRITE_OPS:
                        (testmode if is_test else writes).append(label)
                    else:
                        (testmode if is_test else reads).append(label)
                    first = first or line
                elif auth_only and wildcard and ops & _FB_WRITE_OPS:
                    anyauth.append(label)
                    first = first or line
            if writes or testmode or anyauth:
                items = writes + testmode + anyauth
                sev = "Critical" if any("=**}" in x for x in writes + testmode) else "High"
                findings.append(_finding(
                    "BAAS_FIREBASE_RULES_OPEN", sev,
                    "Security rules let anyone write to the database",
                    f"These security rules accept writes without checking who sends them: {_join(items, 8)}. "
                    "The app's public config is enough to call the database directly.",
                    rel, first or 1, "; ".join(items + reads)[:300], "CWE-284",
                    "Require an authenticated owner on every write (for example "
                    "`allow write: if request.auth != null && request.auth.uid == resource.data.owner`), "
                    "never use `if true` or the test-mode date rule, and deploy the rules again.",
                ))
            elif reads:
                findings.append(_finding(
                    "BAAS_FIREBASE_RULES_OPEN", "Medium",
                    "Security rules let anyone read collections",
                    f"These security rules allow reading without any condition: {_join(reads, 8)}. Anyone can "
                    "download these collections with the app's public config. Keep this only for data meant to "
                    "be public.",
                    rel, first or 1, "; ".join(reads)[:300], "CWE-284",
                    "Limit reads to the owner or to signed-in users "
                    "(`allow read: if request.auth != null`) unless the data is public by design.",
                ))
        elif low.endswith("database.rules.json") or (low.endswith(".json") and "rules" in os.path.basename(low)
                                                     and "firebase" in low):
            t = _read(full)
            if not t:
                continue
            try:
                d = json.loads(re.sub(r"//[^\n]*", "", t))
            except Exception:
                continue
            rules = d.get("rules") if isinstance(d, dict) else None
            if not isinstance(rules, dict):
                continue
            w, r = rules.get(".write"), rules.get(".read")
            if w is True or w == "true" or r is True or r == "true":
                sev = "Critical" if (w is True or w == "true") else "High"
                m = re.search(r'"\.(?:write|read)"', t)
                findings.append(_finding(
                    "BAAS_FIREBASE_RULES_OPEN", sev,
                    "Security rules let anyone write to the database" if sev == "Critical"
                    else "Security rules let anyone read collections",
                    "The root of the Realtime Database rules is open: "
                    + ", ".join(k for k, v in ((".read", r), (".write", w)) if v is True or v == "true")
                    + ". Anyone with the app's public config can access the whole database.",
                    rel, _line_of(t, m.start()) if m else 1, "root rules open", "CWE-284",
                    "Replace the root rules with per-path rules that check auth.uid, then deploy them again.",
                ))
    return findings


# ---------------------------------------------------------------------------
# Secrets that end up in the client
# ---------------------------------------------------------------------------

_PUBLIC_ENV_SECRET = re.compile(
    r"\b((?:VITE|NEXT_PUBLIC|EXPO_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP)_"
    r"[A-Z0-9_]*?(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|SECRET|OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|"
    r"DEEPSEEK|PERPLEXITY|COHERE|REPLICATE|ELEVENLABS|HUGGING|HF_TOKEN|OPENROUTER|TOGETHER|STRIPE_SK|STRIPE_SECRET|"
    r"PAYPAL_SECRET|RESEND|SENDGRID|TWILIO_AUTH|AWS_SECRET|PRIVATE_KEY)[A-Z0-9_]*)\b")
_NOT_SECRET_NAME = re.compile(r"PUBLISHABLE|PUBLIC_KEY|ANON|_URL$|_ID$|SITE_KEY|CLIENT_ID|_ENDPOINT$|_MODEL$|_REGION$")
# the variable must name a credential (VITE_OPENAI_MODEL, NEXT_PUBLIC_SENDGRID_SENDER_NAME are not)
_SECRET_SUFFIX = re.compile(r"(?:KEY|SECRET|TOKEN|PASSWORD|_SK)$|SERVICE_ROLE")
_CLIENT_EXT = (".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro", ".mjs", ".cjs", ".html")
_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$|(?:^|/)(?:app\.json|app\.config\.[jt]s|eas\.json)$")
_SERVER_PATH = re.compile(
    r"(?:^|/)(?:server|backend|api|functions|supabase/functions|netlify/functions|edge-functions|"
    r"scripts|lambda|cloud-functions|workers?)(?:/|$)|\.server\.[jt]sx?$|(?:^|/)route\.[jt]s$", re.I)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_TEXT_EXT = _CLIENT_EXT + (".json", ".dart", ".swift", ".kt", ".java", ".xml", ".plist", ".yaml", ".yml",
                           ".toml", ".env", ".py", ".rb", ".go", ".php", ".txt", ".md", ".sql", ".properties")


_GOOGLE_AI_API = re.compile(
    r"\b(vision|generativelanguage|translation|texttospeech|speech|language|documentai|aiplatform|"
    r"videointelligence)\.googleapis\.com")


def _jwt_role(tok: str) -> Optional[str]:
    try:
        pl = tok.split(".")[1]
        pl += "=" * (-len(pl) % 4)
        d = json.loads(base64.urlsafe_b64decode(pl.encode()))
        if not isinstance(d, dict):
            return None
        # iss=supabase-demo: the published local-development key of the
        # Supabase CLI / self-hosting template, valid only on a local stack.
        if str(d.get("iss") or "").lower() == "supabase-demo":
            return None
        return d.get("role")
    except Exception:
        return None


def _env_example(rel: str) -> bool:
    return bool(re.search(r"\.(?:example|sample|template|dist|defaults?)$", rel, re.I))


def scan_client_secrets(root: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    env_hits: Dict[str, List[Tuple[str, int]]] = {}
    jwt_hits: List[Tuple[str, int]] = []
    google_hits: Dict[str, Tuple[int, str]] = {}
    for full, rel in _walk(root):
        low = rel.lower()
        base = os.path.basename(low)
        is_env = bool(_ENV_FILE.search(low)) or base.startswith(".env")
        if not (is_env or low.endswith(_TEXT_EXT)):
            continue
        if _TEST_PATH_RE.search(rel):
            continue
        t = _read(full)
        if not t:
            continue
        # service_role JWT anywhere in the repo (templates such as
        # .env.example hold placeholders or the public demo key)
        for m in ([] if _env_example(low) else _JWT_RE.finditer(t)):
            if _jwt_role(m.group(0)) == "service_role":
                jwt_hits.append((rel, _line_of(t, m.start())))
        # secret behind a public env prefix
        if (low.endswith(_CLIENT_EXT) and not _SERVER_PATH.search(low)) or (is_env and not _env_example(low)):
            for m in _PUBLIC_ENV_SECRET.finditer(t):
                name = m.group(1)
                if _NOT_SECRET_NAME.search(name) or not _SECRET_SUFFIX.search(name):
                    continue
                if is_env:
                    # only a defined value counts (NAME=something), not a commented placeholder
                    lm = re.search(rf"^\s*(?:export\s+)?{re.escape(name)}\s*=\s*['\"]?([^\s'\"#]+)", t, re.M)
                    if not lm or re.fullmatch(r"(?:x+|your[_-].*|<.*>|changeme|todo|\.\.\.|placeholder.*)", lm.group(1),
                                              re.I):
                        continue
                env_hits.setdefault(name, []).append((rel, _line_of(t, m.start())))
        # Google key used against a paid AI endpoint from client code
        if low.endswith(_CLIENT_EXT + (".dart", ".swift", ".kt", ".java")) and not _SERVER_PATH.search(low):
            if re.search(r"AIza[0-9A-Za-z_\-]{35}", t) and re.search(_GOOGLE_AI_API, t):
                km = re.search(r"AIza[0-9A-Za-z_\-]{35}", t)
                api = re.search(_GOOGLE_AI_API, t)
                google_hits[rel] = (_line_of(t, km.start()) if km else 1, api.group(1) if api else "google")
    if jwt_hits:
        rel, line = jwt_hits[0]
        findings.append(_finding(
            "BAAS_SUPABASE_SERVICE_ROLE_JWT", "Critical",
            "Database admin key committed (service_role)",
            "A key with the service_role role is in the repository. It bypasses every Row Level Security "
            "policy: whoever reads it controls all the data.",
            rel, line, "JWT with role=service_role", "CWE-798",
            "Rotate the service_role key now, remove it from the repository and its history, and use it only "
            "in server code from a secret store. Client code must use the anon or publishable key.",
            owasp="A07:2021",
        ))
    for name, hits in sorted(env_hits.items()):
        rel, line = hits[0]
        sev = "Critical" if re.search(r"SERVICE_ROLE|SERVICE_KEY|STRIPE_S|SECRET_KEY|PRIVATE_KEY|AWS_SECRET", name) \
            else "High"
        files = sorted({r for r, _ in hits})
        findings.append(_finding(
            "BAAS_SECRET_PUBLIC_ENV", sev,
            "Secret shipped to the browser or the app (public environment variable)",
            f"{name} carries a secret but its prefix makes the build copy it into the code sent to users "
            f"({_join(files, 5)}). Anyone can read it from the published app and use it.",
            rel, line, name, "CWE-200",
            "Rename the variable without the public prefix, read it only in server code (API route, edge "
            "function), call that server code from the app, and rotate the key.",
            owasp="A02:2021",
        ))
    for rel, (line, api) in sorted(google_hits.items()):
        # paid_api_key: secret_presentation must not call this key public-by-
        # design; secret_presentation=1: the finding already carries its own
        # wording and never the raw value, so the generic secret rewording
        # ("Potential secret: ...") does not replace "calls the paid X API".
        findings.append(dict(paid_api_key=True, secret_presentation=1, **_finding(
            "BAAS_GOOGLE_KEY_PAID_API_CLIENT", "High",
            "Paid AI API key in client code",
            f"A Google API key in client code calls the paid {api} API. Anyone can take the key from the "
            "app and spend your quota.",
            rel, line, f"AIza... used with {api}.googleapis.com", "CWE-798",
            "Call the API from server code that keeps the key secret, restrict the key to the APIs and apps "
            "that need it, and rotate it.",
            owasp="A07:2021",
        )))
    for f in findings:
        if f.get("secret_presentation"):
            _stamp_fr(f)
    return findings


# French wording of the one finding the secret layer shows as already
# presented (it reads *_fr on French pages). Same text as the platform.
_FR = {
    "BAAS_GOOGLE_KEY_PAID_API_CLIENT": (
        "Clé d'API d'IA payante dans le code client",
        "Une clé d'API Google présente dans le code client appelle l'API payante {api}. N'importe qui peut "
        "récupérer la clé dans l'application et consommer votre quota.",
        "Appelez l'API depuis du code serveur qui garde la clé secrète, limitez la clé aux API et "
        "applications qui en ont besoin, et renouvelez-la."),
}


def _stamp_fr(f: Dict[str, Any]) -> None:
    fr = _FR.get(f.get("rule_id") or "")
    if not fr:
        return
    m = re.search(r"paid (\S+) API", f.get("description") or "")
    f["title_fr"] = fr[0]
    f["description_fr"] = fr[1].replace("{api}", m.group(1) if m else "Google")
    f["remediation_fr"] = fr[2]


# ---------------------------------------------------------------------------
# Server functions without caller check
# ---------------------------------------------------------------------------

_AI_CALL = re.compile(
    r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|vision\.googleapis\.com|"
    r"api\.groq\.com|api\.mistral\.ai|api\.deepseek\.com|openrouter\.ai/api|api\.together\.xyz|"
    r"api\.replicate\.com|api\.elevenlabs\.io|api\.perplexity\.ai|ai\.gateway\.lovable\.dev|"
    r"\bnew\s+OpenAI\s*\(|\bnew\s+Anthropic\s*\(|\bnew\s+GoogleGenerativeAI\s*\(|\bnew\s+Groq\s*\(|"
    r"ImageAnnotatorClient|['\"](?:openai|@anthropic-ai/sdk|@google/generative-ai|@google/genai|groq-sdk|"
    r"@google-cloud/vision|replicate)['\"]|"
    r"(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|LOVABLE|OPENROUTER|ELEVENLABS|REPLICATE)_API_KEY")
_SERVER_CRED = re.compile(
    r"(?:process\.env|Deno\.env\.get\(|import\.meta\.env|os\.environ|getenv\()[.\[('\"\s]*[A-Z0-9_]*"
    r"(?:API_KEY|_KEY|SECRET|TOKEN)\b|keyFilename|GOOGLE_APPLICATION_CREDENTIALS|credentials\s*:", re.I)
_ADMIN_KEY = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|SUPABASE_SECRET_KEY|firebase-admin|"
                        r"admin\.firestore\(\)|getFirestore\(\s*\)")
_DB_WRITE = re.compile(r"\.(?:insert|upsert|update|delete)\s*\(|\.set\s*\(|\.add\s*\(")
_AUTH_MARK = re.compile(
    r"auth\.getUser\s*\(|\.getUser\s*\(|getClaims\s*\(|jwtVerify\s*\(|jwt\.verify\s*\(|verifyIdToken\s*\(|"
    r"verify(?:Jwt|JWT|Token|Auth|User|Request|Signature|Webhook)\w*\s*\(|"
    r"(?:require|ensure|check|authorize|authenticate|validate)(?:d)?(?:Auth|User|Session|Admin|Caller|Request|"
    r"Scheduled|Cron|Api|Key|Token|Secret|Signature)\w*\s*\(|"
    r"headers\.get\(\s*['\"](?:authorization|x-cron[\w-]*|x-api-key|x-webhook-secret|x-signature[\w-]*|"
    r"stripe-signature|svix-signature|x-hub-signature[\w-]*)['\"]|"
    r"req(?:uest)?\.headers(?:\[|\.)\s*['\"]?(?:authorization|x-api-key|x-cron)|"
    r"constructEvent(?:Async)?\s*\(|timingSafeEqual|CRON_SECRET|WEBHOOK_SECRET|"
    r"getServerSession\s*\(|\bauth\s*\(\s*\)|currentUser\s*\(|clerkMiddleware|withAuth\s*\(|"
    r"passport\.authenticate|isAuthenticated|requireAuth|authMiddleware|"
    r"context\.auth\b|request\.auth\b|req\.user\b|\.middleware\(\s*\[",
    re.I)
_HANDLER = re.compile(
    r"\bDeno\.serve\s*\(|\bserve\s*\(\s*async|\bexport\s+(?:async\s+)?function\s+(?:POST|GET|PUT|PATCH|DELETE)\b|"
    r"\bexport\s+const\s+(?:POST|GET|PUT|PATCH|DELETE)\s*=|\bexport\s+default\s+(?:async\s+)?function\s+handler|"
    r"\b(?:app|router|server)\.(?:post|get|put|patch|delete|all)\s*\(|"
    r"functions\.https\.onRequest|onRequest\s*\(|createServerFn\s*\(")
_HANDLER_PATH = re.compile(
    r"(?:^|/)supabase/functions/[^/]+/index\.[jt]s$|(?:^|/)(?:netlify|vercel)?/?functions/[^/]+\.[jt]s$|"
    r"(?:^|/)(?:pages|app)/api/.+\.[jt]sx?$|(?:^|/)app/.+/route\.[jt]s$|(?:^|/)api/[^/]+\.[jt]s$|"
    r"(?:^|/)(?:server|backend)/[^/]+\.[jt]s$|(?:^|/)server\.[jt]s$|(?:^|/)index\.[jt]s$|"
    r"\.functions\.[jt]s$|(?:^|/)functions/(?:src/)?index\.[jt]s$", re.I)
_REL_IMPORT = re.compile(r"""(?:import\s[^'"]*?from\s*|import\s*\(\s*|require\s*\(\s*)['"](\.{1,2}/[^'"]+)['"]""")
_WEBHOOK_NAME = re.compile(r"webhook|stripe-hook|callback", re.I)


def _with_imports(full: str, text: str, depth: int = 2) -> str:
    seen = {os.path.abspath(full)}
    out = [text]
    frontier = [(full, text)]
    for _ in range(depth):
        nxt = []
        for f, t in frontier:
            for m in _REL_IMPORT.finditer(t):
                base = os.path.normpath(os.path.join(os.path.dirname(f), m.group(1)))
                for cand in (base, base + ".ts", base + ".js", base + ".tsx", base + ".mjs",
                             os.path.join(base, "index.ts"), os.path.join(base, "index.js")):
                    if os.path.isfile(cand) and os.path.abspath(cand) not in seen:
                        seen.add(os.path.abspath(cand))
                        ct = _read(cand) or ""
                        # only the auth-relevant part of an import matters
                        out.append(ct)
                        nxt.append((cand, ct))
                        break
        frontier = nxt
    return "\n".join(out)


def _supabase_verify_jwt_off(root: str) -> Set[str]:
    off: Set[str] = set()
    for full, rel in _walk(root):
        if rel.lower().endswith("supabase/config.toml"):
            t = _read(full) or ""
            for m in re.finditer(r"\[functions\.([\w-]+)\][^\[]*?verify_jwt\s*=\s*false", t, re.S):
                off.add(m.group(1))
    return off


def scan_server_functions(root: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    jwt_off = _supabase_verify_jwt_off(root)
    for full, rel in _walk(root):
        low = rel.lower()
        if not low.endswith((".ts", ".js", ".mjs", ".tsx")) or _TEST_PATH_RE.search(rel):
            continue
        if not _HANDLER_PATH.search(low) or "/_shared/" in low:
            continue
        t = _read(full)
        if not t or not _HANDLER.search(t):
            continue
        # the AI call must spend a credential the server holds (env key, service
        # account); a "bring your own key" proxy spends the caller's own key
        ai = bool(_AI_CALL.search(t)) and bool(_SERVER_CRED.search(t))
        admin_write = bool(_ADMIN_KEY.search(t)) and bool(_DB_WRITE.search(t))
        if not (ai or admin_write):
            continue
        whole = _with_imports(full, t)
        if _AUTH_MARK.search(whole):
            continue
        m_fn = re.search(r"supabase/functions/([^/]+)/", low)
        fn_name = m_fn.group(1) if m_fn else rel
        if _WEBHOOK_NAME.search(m_fn.group(1) if m_fn else os.path.basename(rel)):
            continue        # a webhook without signature check is a separate issue; not claimed here
        sev = "High" if admin_write else "Medium"
        if admin_write:
            desc = (f"The endpoint {fn_name} writes to the database with the admin key but never checks who is "
                    "calling. Anyone can call it and write data on behalf of any user.")
        else:
            desc = (f"The endpoint {fn_name} calls a paid AI API but never checks who is calling. Anyone can "
                    "call it in a loop and spend your AI credits.")
        if m_fn:
            desc += "\n" + ("JWT verification is turned off for this function." if fn_name in jwt_off else
                            "The default JWT check accepts the public key shipped in the app, so it does not "
                            "identify the caller.")
        m = _HANDLER.search(t)
        findings.append(_finding(
            "BAAS_FUNCTION_NO_AUTH", sev,
            "Server endpoint callable by anyone",
            desc,
            rel, _line_of(t, m.start()) if m else 1, (m.group(0) if m else fn_name), "CWE-306",
            "Verify the caller at the start of the handler (for example read the Authorization header and call "
            "auth.getUser, or check a shared secret for scheduled jobs), reject anonymous calls, and rate-limit "
            "the endpoint.",
            owasp="A07:2021",
        ))
    return findings


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def scan_baas_security(root_path: str, project_root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Run every check under ``root_path``. Never raises."""
    out: List[Dict[str, Any]] = []
    for fn in (scan_supabase_sql, scan_firebase_rules, scan_client_secrets, scan_server_functions):
        try:
            out.extend(fn(root_path))
        except Exception as e:  # noqa: BLE001 - one broken check never hides the others
            logger.warning("baas_security.%s failed: %s", fn.__name__, e)
    if out:
        logger.info("baas_security: %d findings", len(out))
    return out


# ---------------------------------------------------------------------------
# CLI finding shape
# ---------------------------------------------------------------------------

# Every rule of this pass (id, title, severity of its strongest case), for the
# SARIF rule table and the "rules executed" count.
RULES: Tuple[Tuple[str, str, str, str], ...] = (
    ("BAAS_SUPABASE_TABLE_NO_RLS", "Database tables readable and writable by anyone (Row Level Security off)",
     "HIGH", "CWE-284"),
    ("BAAS_SUPABASE_POLICY_ALWAYS_TRUE", "Database policy lets anyone change data (condition always true)",
     "HIGH", "CWE-284"),
    ("BAAS_SUPABASE_ROLE_SELF_UPDATE", "Users can grant themselves privileges (role column editable by its owner)",
     "HIGH", "CWE-269"),
    ("BAAS_FIREBASE_RULES_OPEN", "Security rules let anyone write to the database", "CRITICAL", "CWE-284"),
    ("BAAS_SECRET_PUBLIC_ENV", "Secret shipped to the browser or the app (public environment variable)",
     "CRITICAL", "CWE-200"),
    ("BAAS_SUPABASE_SERVICE_ROLE_JWT", "Database admin key committed (service_role)", "CRITICAL", "CWE-798"),
    ("BAAS_GOOGLE_KEY_PAID_API_CLIENT", "Paid AI API key in client code", "HIGH", "CWE-798"),
    ("BAAS_FUNCTION_NO_AUTH", "Server endpoint callable by anyone", "HIGH", "CWE-306"),
)
ENGINE = "baas"

# Keys a presented finding keeps at the top level (secret layer, JSON output).
_PRESENTED_KEYS = ("secret_presentation", "paid_api_key", "title_fr", "description_fr", "remediation_fr")


def to_cli_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """One finding of this module in the CLI shape (details nested, severity
    upper-case)."""
    out: Dict[str, Any] = {
        "rule_id": f["rule_id"],
        "file_path": f["file"],
        "name": f["title"],
        "severity": str(f["severity"]).upper(),
        "line": f["line"],
        "confidence": "HIGH",
        "engine": ENGINE,
        "details": {
            "cwe": f.get("cwe", ""),
            "owasp": f.get("owasp", ""),
            "description": f["description"],
            "recommendation": f["remediation"],
            "evidence": f.get("evidence", ""),
        },
    }
    for k in _PRESENTED_KEYS:
        if k in f:
            out[k] = f[k]
    if f.get("secret_presentation"):
        # the secret layer reads these at the top level on a presented finding
        out["title"] = f["title"]
        out["description"] = f["description"]
        out["remediation"] = f["remediation"]
    return out


def rule_defs() -> List[Dict[str, Any]]:
    return [{"id": rid, "name": title, "severity": sev,
             "details": {"cwe": cwe, "masvs": "", "description": title, "recommendation": ""}}
            for rid, title, sev, cwe in RULES]


def scan(root: str) -> List[Dict[str, Any]]:
    """CLI findings of every check under ``root``. Never raises."""
    try:
        return [to_cli_finding(f) for f in scan_baas_security(root)]
    except Exception as e:  # noqa: BLE001 - this pass never stops a scan
        logger.warning("baas_security failed: %s", e)
        return []
