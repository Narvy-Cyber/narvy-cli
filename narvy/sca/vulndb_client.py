"""Vulnerability database client: local database by default, network API only with --vulndb-api.

Default (LocalVulnDBClient): every lookup is answered from the vulnerability database
downloaded per ecosystem by vulndb_local; no package name leaves the machine.

With --vulndb-api (VulnDBClient): the previous behaviour. Package names, ecosystems
and versions are sent to Narvy's EU-hosted vulnerability database mirror, or to NARVY_VULNDB_API_URL
(never code, file paths or findings).

Endpoint configuration for --vulndb-api (environment):

- ``NARVY_VULNDB_API_URL``: either a base URL (``https://host/path``; ``/query`` and
  ``/querybatch`` are appended) or, as in earlier releases, the full single
  query URL ending in ``/query`` (used as-is; the batch URL is derived from
  the same base). Example: ``NARVY_VULNDB_API_URL=https://vulndb.example.com/v1``.
- ``NARVY_VULNDB_BATCH_API_URL``: optional explicit batch URL (full URL ending in
  ``/querybatch``, or a base that gets ``/querybatch`` appended). When unset
  the batch URL follows ``NARVY_VULNDB_API_URL``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

from .. import __version__

logger = logging.getLogger(__name__)

DEFAULT_VULNDB_BASE_URL = "https://narvy.io/api/v1/vulndb"
SNAPSHOT_HEADER = "X-Narvy-Vulndb-Snapshot"
SNAPSHOT_AGE_HEADER = "X-Narvy-Vulndb-Snapshot-Age-Hours"

# The mirror answers at most this many queries per /querybatch call.
MAX_BATCH_QUERIES = 1000
# Stay under the mirror's ~1 MB request body cap.
MAX_BATCH_BODY_BYTES = 900_000

# Most unique dependencies one scan sends to the database (same cap as the
# Narvy platform). The batch pre-filter carries them in MAX_BATCH_QUERIES
# chunks; anything over the cap is reported as a partial check, never dropped
# silently.
MAX_DEPENDENCIES_PER_SCAN = 20_000

# Client-side pacing under the Narvy endpoint's per-IP limits (600 /query and
# 30 /querybatch per minute, 20 requests/s at the front proxy), so a large
# scan slows down instead of tripping its own 429. Other servers are not paced.
_PACE_WINDOW_SECONDS = 60.0
_PACE_PER_WINDOW = {"query": 500, "batch": 25}
_PACE_MIN_INTERVAL_SECONDS = 0.06

# One bounded retry on 429, honouring Retry-After up to this many seconds.
_RETRY_AFTER_CAP_SECONDS = 10.0
# Reason carried by VulnDBUnavailable when no request was sent because the circuit is open.
_CIRCUIT_OPEN = "circuit_open"
_MAX_RETRIES_PER_CLIENT = 5


def _strip_suffix(url: str, suffix: str) -> Optional[str]:
    u = url.rstrip("/")
    if u.endswith(suffix):
        return u[: -len(suffix)]
    return None


def resolve_vulndb_endpoints(
    api_env: Optional[str] = None,
    batch_env: Optional[str] = None,
) -> Tuple[str, str]:
    """(query_url, batch_url) from NARVY_VULNDB_API_URL / NARVY_VULNDB_BATCH_API_URL values (None = unset)."""
    api_env = (api_env or "").strip()
    batch_env = (batch_env or "").strip()
    if not api_env:
        base = DEFAULT_VULNDB_BASE_URL
        query_url = base + "/query"
    else:
        stripped = _strip_suffix(api_env, "/query")
        if stripped is not None:
            base = stripped
            query_url = api_env.rstrip("/")
        else:
            base = api_env.rstrip("/")
            query_url = base + "/query"
    if batch_env:
        if _strip_suffix(batch_env, "/querybatch") is not None:
            batch_url = batch_env.rstrip("/")
        else:
            batch_url = batch_env.rstrip("/") + "/querybatch"
    else:
        batch_url = base + "/querybatch"
    return query_url, batch_url


def endpoints_from_env() -> Tuple[str, str]:
    return resolve_vulndb_endpoints(os.environ.get("NARVY_VULNDB_API_URL"), os.environ.get("NARVY_VULNDB_BATCH_API_URL"))


def is_narvy_endpoint(url: str) -> bool:
    """True when `url` is the default Narvy EU mirror."""
    return url.rstrip("/").startswith(DEFAULT_VULNDB_BASE_URL + "/") or url.rstrip("/") == DEFAULT_VULNDB_BASE_URL


def endpoint_host(url: str) -> str:
    try:
        return urlparse(url).netloc or url
    except ValueError:
        return url


LOCAL_QUERY_URL = "local:vulndb/query"
LOCAL_BATCH_URL = "local:vulndb/querybatch"


def egress_notice(url: Optional[str] = None) -> str:
    """The line printed when the dependency check starts, naming where it sends data."""
    url = url or endpoints_from_env()[0]
    if url == LOCAL_QUERY_URL:
        return "Checking dependencies against the local vulnerability database (nothing is sent)..."
    if is_narvy_endpoint(url):
        return ("Checking dependencies against Narvy's EU vulnerability database "
                "(sends package names and versions only, never code)...")
    return (f"Checking dependencies against the compatible server at {endpoint_host(url)} "
            f"(NARVY_VULNDB_API_URL; sends package names and versions only, never code)...")


# Module-level values kept for callers that read them; resolved at import.
VULNDB_API_URL, VULNDB_BATCH_URL = endpoints_from_env()

_DEFAULT_CACHE_PATH = Path.home() / ".narvy" / "vulndb_cache.db"

DEFAULT_TTL_SECONDS = 7 * 24 * 3600

# CVE ids older than modern mobile package managers are noise.
MIN_CVE_YEAR = 2010

# Ecosystems the Narvy mirror carries. The database has no "CocoaPods" ecosystem
# (rejected as invalid); Swift packages live under "SwiftURL", keyed by the
# bare `github.com/<owner>/<repo>` path. A query for any other ecosystem is
# not sent (the mirror would reject the whole batch) and the dependency is
# counted as unverified, never as clean.
ECOSYSTEMS = {
    "Maven",
    "PyPI",
    "npm",
    "Go",
    "RubyGems",
    "crates.io",
    "Packagist",
    "NuGet",
    "SwiftURL",
    "OSS-Fuzz",
}
# Answered by the local database only (downloaded from the public vulnerability database
# export). The Narvy EU mirror does not carry them, and a custom
# NARVY_VULNDB_API_URL may not either: with --vulndb-api they stay unverified and are
# never sent.
LOCAL_ONLY_ECOSYSTEMS = {"Pub"}


class VulnDBUnavailable(Exception):
    """The vulnerability database gave no usable answer (outage, stale mirror, rate limit, bad request)."""


class VulnDBTooLarge(VulnDBUnavailable):
    """HTTP 413: the request (body size or lookup cost) is too big; a smaller one may pass."""


_SEVERITY_BUCKETS = [
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
    (0.0, "INFO"),
]


# CWE of a vulnerable third-party dependency, the same pair as the hosted
# Narvy service:
# CWE-1395 "Dependency on Vulnerable Third-Party Component" (the MITRE
# weakness); CWE-1035 (OWASP Top Ten 2017 A9, a category) as the secondary
# for the compliance matrices keyed on it.
SCA_DEPENDENCY_CWE = "CWE-1395"
SCA_DEPENDENCY_CWE_SECONDARY = "CWE-1035"


@dataclass
class VulnDBFinding:
    """Normalized database record, ready to merge into the CLI finding schema."""

    rule_id: str = "SCA-VULNERABLE-LIBRARY"
    title: str = ""
    cve: str = ""
    advisory_id: str = ""
    cwe: str = SCA_DEPENDENCY_CWE
    severity: str = "MEDIUM"
    cvss_score: float = 0.0
    summary: str = ""
    details: str = ""
    fixed_version: Optional[str] = None
    references: List[str] = field(default_factory=list)
    aliases: List[str] = field(default_factory=list)
    published: str = ""
    modified: str = ""
    package_name: str = ""
    package_version: str = ""
    ecosystem: str = ""
    # SCA severity calibration inputs, read like the hosted service's:
    # the reviewed label when the record has one, the CVSS v3 vector (v4
    # when no v3) and the Go import paths the advisory lists.
    reviewed_severity: str = ""
    cvss_vector: str = ""
    affected_imports: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "cve": self.cve,
            "cve_id": self.cve,
            "advisory_id": self.advisory_id,
            "cwe": self.cwe,
            "reviewed_severity": self.reviewed_severity,
            "cvss_vector": self.cvss_vector,
            "affected_imports": list(self.affected_imports),
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "summary": self.summary,
            "details": self.details,
            "fixed_version": self.fixed_version,
            "recommendation": (
                f"Update {self.package_name} to version {self.fixed_version} or later"
                if self.fixed_version
                else "Update to the latest patched version (no fixed version listed)"
            ),
            "references": self.references,
            "aliases": self.aliases,
            "published": self.published,
            "modified": self.modified,
            "package": self.package_name,
            "version": self.package_version,
            "ecosystem": self.ecosystem,
            "source": "narvy-vulndb",
        }


class VulnDBCache:
    """Thread-safe SQLite cache for vulnerability database responses, opened per call."""

    _SCHEMA = """
        CREATE TABLE IF NOT EXISTS vulndb_cache (
            package TEXT NOT NULL,
            version TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            response TEXT NOT NULL,
            cached_at INTEGER NOT NULL,
            PRIMARY KEY (package, version, ecosystem)
        );
        CREATE INDEX IF NOT EXISTS idx_vulndb_cache_age ON vulndb_cache(cached_at);
    """

    def __init__(self, db_path: Optional[Path] = None, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self.ttl_seconds = ttl_seconds
        self.db_path = self._resolve_path(db_path)
        self._lock = threading.Lock()
        self._init_db()

        self.hits = 0
        self.misses = 0
        self.writes = 0

    @staticmethod
    def _resolve_path(db_path: Optional[Path]) -> Path:
        if db_path:
            db_path = Path(db_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            return db_path
        try:
            _DEFAULT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            return _DEFAULT_CACHE_PATH
        except (PermissionError, OSError):
            fallback = Path(tempfile.gettempdir()) / "narvy_vulndb_cache.db"
            fallback.parent.mkdir(parents=True, exist_ok=True)
            return fallback

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(self._SCHEMA)

    def get(self, package: str, version: str, ecosystem: str) -> Optional[List[Dict[str, Any]]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT response, cached_at FROM vulndb_cache "
                "WHERE package = ? AND version = ? AND ecosystem = ?",
                (package, version, ecosystem),
            ).fetchone()
        if not row:
            self.misses += 1
            return None
        if (time.time() - row["cached_at"]) > self.ttl_seconds:
            self.misses += 1
            return None
        try:
            self.hits += 1
            return json.loads(row["response"])
        except json.JSONDecodeError:
            self.misses += 1
            return None

    def get_stale(self, package: str, version: str, ecosystem: str) -> Optional[List[Dict[str, Any]]]:
        """Cached response ignoring the TTL, for the offline fallback path."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT response FROM vulndb_cache "
                "WHERE package = ? AND version = ? AND ecosystem = ?",
                (package, version, ecosystem),
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["response"])
        except json.JSONDecodeError:
            return None

    def put(self, package: str, version: str, ecosystem: str, vulns: List[Dict[str, Any]]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO vulndb_cache(package, version, ecosystem, "
                "response, cached_at) VALUES (?, ?, ?, ?, ?)",
                (package, version, ecosystem, json.dumps(vulns), int(time.time())),
            )
            conn.commit()
        self.writes += 1

    def stats(self) -> Dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "writes": self.writes}

    def size(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM vulndb_cache").fetchone()
        return int(row["n"]) if row else 0


def _vulndb_severity_to_ours(score: float) -> str:
    if score is None:
        return "MEDIUM"
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "MEDIUM"
    for threshold, label in _SEVERITY_BUCKETS:
        if score >= threshold:
            return label
    return "INFO"


def _cvss3_base_score(vector: str) -> float:
    """CVSS v3.x base score from a vector string (FIRST.org formula), 0.0 on error."""
    import math
    try:
        parts = vector.split("/")
        if len(parts) < 2 or not parts[0].startswith("CVSS:3"):
            return 0.0
        metrics: dict = {}
        for p in parts[1:]:
            if ":" in p:
                k, v = p.split(":", 1)
                metrics[k] = v

        _AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
        _AC = {"L": 0.77, "H": 0.44}
        _PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
        _PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
        _UI = {"N": 0.85, "R": 0.62}
        _CIA = {"N": 0.00, "L": 0.22, "H": 0.56}

        scope = metrics.get("S", "U")
        pr_table = _PR_C if scope == "C" else _PR_U

        av = _AV.get(metrics.get("AV", ""), None)
        ac = _AC.get(metrics.get("AC", ""), None)
        pr = pr_table.get(metrics.get("PR", ""), None)
        ui = _UI.get(metrics.get("UI", ""), None)
        c = _CIA.get(metrics.get("C", ""), None)
        i = _CIA.get(metrics.get("I", ""), None)
        a = _CIA.get(metrics.get("A", ""), None)

        if any(x is None for x in (av, ac, pr, ui, c, i, a)):
            return 0.0

        exploitability = 8.22 * av * ac * pr * ui  # type: ignore[operator]
        iss = 1 - ((1 - c) * (1 - i) * (1 - a))    # type: ignore[operator]

        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        if impact <= 0:
            return 0.0

        raw = min(exploitability + impact, 10) if scope == "U" else min(1.08 * (exploitability + impact), 10)
        return math.ceil(raw * 10) / 10
    except Exception:
        return 0.0


def _parse_cvss_score(vector_or_score: Any) -> float:
    if vector_or_score is None:
        return 0.0
    if isinstance(vector_or_score, (int, float)):
        return float(vector_or_score)
    if isinstance(vector_or_score, str):
        try:
            return float(vector_or_score)
        except ValueError:
            pass
        if vector_or_score.startswith("CVSS:3"):
            return _cvss3_base_score(vector_or_score)
        return 0.0
    return 0.0


def _highest_cvss(severity_entries: List[Dict[str, Any]]) -> float:
    best = 0.0
    for entry in severity_entries or []:
        score = _parse_cvss_score(entry.get("score"))
        if score > best:
            best = score
    return best


def _extract_year(cve_id: str) -> Optional[int]:
    if not cve_id or not cve_id.startswith(("CVE-", "GHSA-")):
        return None
    if cve_id.startswith("CVE-"):
        try:
            return int(cve_id.split("-")[1])
        except (IndexError, ValueError):
            return None
    return None


_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")

_PLATFORM_SUFFIX_RE = re.compile(
    r"-(?:x86_64|x86|aarch64|arm64|arm|amd64|i386|i686|"
    r"java|universal|mingw32|mswin32|"
    r"darwin|linux|linux-gnu|linux-musl|windows|win32|freebsd|solaris)\b.*$",
    re.IGNORECASE,
)


def _is_git_sha(value: str) -> bool:
    return bool(value) and bool(_GIT_SHA_RE.match(value.strip()))


def _strip_platform_suffix(version: str) -> str:
    if not version:
        return version
    return _PLATFORM_SUFFIX_RE.sub("", version.strip())


def _version_key(version: str):
    core = _strip_platform_suffix(version or "").lstrip("vV")
    m = re.match(r"^([0-9]+(?:\.[0-9]+)*)", core)
    if not m:
        return (0,)
    try:
        return tuple(int(p) for p in m.group(1).split("."))
    except ValueError:
        return (0,)


def _pick_fixed_version(
    raw: Dict[str, Any],
    package_name: str,
    installed_version: str,
) -> Optional[str]:
    """Lowest fixed version above the installed one (ECOSYSTEM then SEMVER, never GIT)."""
    inst_key = _version_key(installed_version)
    _TYPE_RANK = {"ECOSYSTEM": 0, "SEMVER": 1}
    candidates = []
    for affected in raw.get("affected", []) or []:
        for r in affected.get("ranges", []) or []:
            rtype = str(r.get("type", "")).upper()
            if rtype == "GIT":
                continue
            rank = _TYPE_RANK.get(rtype, 2)
            for evt in r.get("events", []) or []:
                fv = evt.get("fixed")
                if not fv or _is_git_sha(str(fv)):
                    continue
                candidates.append((rank, str(fv)))

    if not candidates:
        return None

    best_rank = min(c[0] for c in candidates)
    same_rank = [c[1] for c in candidates if c[0] == best_rank]
    greater = sorted(
        (v for v in same_rank if _version_key(v) > inst_key),
        key=_version_key,
    )
    if greater:
        return greater[0]
    return sorted(same_rank, key=_version_key)[-1]


def _parse_vulndb_vuln(
    raw: Dict[str, Any],
    package_name: str,
    package_version: str,
    ecosystem: str,
) -> Optional[VulnDBFinding]:
    """One raw database record as a VulnDBFinding, or None if it is filtered out."""
    advisory_id = raw.get("id", "")
    aliases = raw.get("aliases", []) or []

    cve_id = ""
    for alias in aliases:
        if alias.startswith("CVE-"):
            cve_id = alias
            break
    if not cve_id:
        cve_id = advisory_id

    year = _extract_year(cve_id)
    if year is not None and year < MIN_CVE_YEAR:
        logger.debug(f"vulndb: dropping pre-{MIN_CVE_YEAR} CVE {cve_id} on {package_name}@{package_version}")
        return None

    severity_label = "MEDIUM"
    cvss_score = 0.0

    sev_arr = raw.get("severity", []) or []
    if sev_arr:
        cvss_score = _highest_cvss(sev_arr)
        if cvss_score > 0:
            severity_label = _vulndb_severity_to_ours(cvss_score)

    if cvss_score == 0.0:
        db_specific = raw.get("database_specific", {}) or {}
        sev_str = db_specific.get("severity", "")
        _LABEL_NORM = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
                       "MEDIUM": "MEDIUM", "LOW": "LOW"}
        if isinstance(sev_str, str) and sev_str.upper() in _LABEL_NORM:
            severity_label = _LABEL_NORM[sev_str.upper()]
            cvss_score = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}[severity_label]

    if cvss_score == 0.0:
        eco_specific = raw.get("ecosystem_specific", {}) or {}
        sev_str = eco_specific.get("severity", "")
        _LABEL_NORM2 = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
                        "MEDIUM": "MEDIUM", "LOW": "LOW"}
        if isinstance(sev_str, str) and sev_str.upper() in _LABEL_NORM2:
            severity_label = _LABEL_NORM2[sev_str.upper()]
            cvss_score = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}[severity_label]

    fixed_version: Optional[str] = _pick_fixed_version(raw, package_name, package_version)

    # ---- Calibration inputs (same reading as the platform's vulndb_client) ----
    reviewed_severity = ""
    if str(advisory_id).startswith("GHSA-"):
        _lbl = str((raw.get("database_specific") or {}).get("severity") or "").upper()
        if _lbl in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
            reviewed_severity = "MEDIUM" if _lbl == "MODERATE" else _lbl
    cvss_vector = ""
    for _entry in sev_arr:
        _vec = str((_entry or {}).get("score") or "") if isinstance(_entry, dict) else ""
        if _vec.startswith("CVSS:3"):
            cvss_vector = _vec
            break
        if _vec.startswith("CVSS:4") and not cvss_vector:
            cvss_vector = _vec
    affected_imports: List[str] = []
    for _aff in raw.get("affected", []) or []:
        for _imp in (((_aff or {}).get("ecosystem_specific") or {}).get("imports") or []):
            _path = _imp.get("path") if isinstance(_imp, dict) else None
            if _path and _path not in affected_imports:
                affected_imports.append(str(_path))

    refs = []
    for ref in raw.get("references", []) or []:
        url = ref.get("url")
        if url:
            refs.append(url)
    refs = refs[:10]

    summary = raw.get("summary", "") or ""
    details = raw.get("details", "") or ""

    title = f"{package_name}@{package_version} affected by {cve_id}"
    if summary:
        title = f"{title}: {summary[:120]}"

    return VulnDBFinding(
        rule_id="SCA-VULNERABLE-LIBRARY",
        title=title,
        cve=cve_id,
        advisory_id=advisory_id,
        severity=severity_label,
        cvss_score=cvss_score,
        summary=summary,
        details=details,
        fixed_version=fixed_version,
        references=refs,
        aliases=aliases,
        published=raw.get("published", ""),
        modified=raw.get("modified", ""),
        package_name=package_name,
        package_version=package_version,
        ecosystem=ecosystem,
        reviewed_severity=reviewed_severity,
        cvss_vector=cvss_vector,
        affected_imports=affected_imports,
    )


class VulnDBClient:
    """Vulnerability database client with cache, offline fallback and a querybatch pre-filter.

    Any answer that is not a usable 200 (unreachable, 503 stale/unavailable
    mirror, 429 after one bounded retry, 400, malformed JSON) is a failure:
    the affected dependencies are counted as unresolved so the scan reports
    SCA as incomplete. Nothing here turns a failure into "no vulnerabilities".
    """

    def __init__(
        self,
        cache: Optional[VulnDBCache] = None,
        api_url: Optional[str] = None,
        batch_url: Optional[str] = None,
        timeout: float = 10.0,
        session: Optional[requests.Session] = None,
        sleep=None,
        clock=None,
    ):
        env_query, env_batch = endpoints_from_env()
        if api_url and not batch_url:
            # A caller-supplied query URL derives its batch URL from the same base.
            api_url, batch_url = resolve_vulndb_endpoints(api_url, None)
        self.api_url = api_url or env_query
        self.batch_url = batch_url or env_batch
        self.timeout = timeout
        self.cache = cache or VulnDBCache()
        # Coverage counters: tell "0 CVEs because the database said so" from
        # "0 because it could not answer".
        self.batch_failures = 0
        self.query_failures_no_cache = 0
        self.unsupported_ecosystem_skips = 0
        self.stale_cache_served = 0
        self.last_error: Optional[str] = None
        self.last_error_detail: Optional[str] = None
        self.snapshot_utc: Optional[str] = None
        self.snapshot_age_hours: Optional[float] = None
        # Once the server is down/stale/rate-limiting, stop asking for this run.
        self._circuit_open = False
        self._retries_used = 0
        # One log line per failure kind per run, not one per dependency.
        self._logged_kinds: set = set()
        self.skipped_after_circuit = 0
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic
        self._sent: Dict[str, deque] = {"query": deque(), "batch": deque()}
        self._last_sent: Optional[float] = None
        self.paced_seconds = 0.0
        self._session = session or requests.Session()
        self._session.headers.update(
            {
                "Content-Type": "application/json",
                "User-Agent": f"narvy-cli/{__version__} (dependency check; +https://narvy.io)",
            }
        )

    # -- transport -------------------------------------------------------

    def _fail(self, kind: str, detail: str = "", trip: bool = False) -> None:
        self.last_error = kind
        self.last_error_detail = detail[:300] if detail else None
        if trip and not self._circuit_open:
            self._circuit_open = True
            logger.warning(
                "vulndb: vulnerability database at %s unavailable (%s%s); no further "
                "lookups this run, remaining dependencies are left unverified and the "
                "dependency check is reported incomplete.",
                endpoint_host(self.api_url), kind,
                (": " + detail[:80]) if detail else "",
            )

    def _log_once(self, kind: str, message: str) -> None:
        """First occurrence of `kind` at WARNING, the rest at DEBUG (counted anyway)."""
        if kind in self._logged_kinds:
            logger.debug(message)
            return
        self._logged_kinds.add(kind)
        logger.warning(message + " (further occurrences not logged; see the coverage note)")

    def _record_snapshot(self, resp: Any) -> None:
        headers = getattr(resp, "headers", None) or {}
        try:
            snap = headers.get(SNAPSHOT_HEADER)
            age = headers.get(SNAPSHOT_AGE_HEADER)
        except AttributeError:
            return
        if snap:
            self.snapshot_utc = str(snap)
        if age is not None:
            try:
                self.snapshot_age_hours = float(age)
            except (TypeError, ValueError):
                pass

    @staticmethod
    def _error_json(resp: Any) -> Dict[str, Any]:
        try:
            data = resp.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _retry_after(self, resp: Any) -> float:
        headers = getattr(resp, "headers", None) or {}
        raw = headers.get("Retry-After") if hasattr(headers, "get") else None
        try:
            wait = float(raw) if raw is not None else 1.0
        except (TypeError, ValueError):
            wait = 1.0
        return max(0.0, min(wait, _RETRY_AFTER_CAP_SECONDS))

    def _pace(self, url: str) -> None:
        """Wait, if needed, so requests to the Narvy endpoint stay under its per-IP limits."""
        if not is_narvy_endpoint(url):
            return
        kind = "batch" if url.rstrip("/").endswith("/querybatch") else "query"
        sent = self._sent[kind]
        now = self._clock()
        wait = 0.0
        if self._last_sent is not None:
            wait = max(wait, _PACE_MIN_INTERVAL_SECONDS - (now - self._last_sent))
        while sent and now - sent[0] >= _PACE_WINDOW_SECONDS:
            sent.popleft()
        if len(sent) >= _PACE_PER_WINDOW[kind]:
            wait = max(wait, _PACE_WINDOW_SECONDS - (now - sent[0]))
        if wait > 0:
            if wait >= 1.0:
                self._log_once(f"pace:{kind}", f"vulndb: pacing requests to stay under the "
                               f"vulnerability database's rate limit (waiting {wait:.0f} s)")
            self._sleep(wait)
            self.paced_seconds += wait
            now = self._clock()
            while sent and now - sent[0] >= _PACE_WINDOW_SECONDS:
                sent.popleft()
        sent.append(now)
        self._last_sent = now

    def _post(self, url: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """POST and return the JSON body of a 200, else raise VulnDBUnavailable."""
        if self._circuit_open:
            raise VulnDBUnavailable(_CIRCUIT_OPEN)
        attempt = 0
        while True:
            self._pace(url)
            try:
                resp = self._session.post(url, json=body, timeout=self.timeout)
            except requests.RequestException as exc:
                self._fail("unreachable", str(exc), trip=True)
                raise VulnDBUnavailable("unreachable") from exc
            self._record_snapshot(resp)
            status = getattr(resp, "status_code", 200)
            if status == 429:
                if attempt == 0 and self._retries_used < _MAX_RETRIES_PER_CLIENT:
                    attempt += 1
                    self._retries_used += 1
                    self._sleep(self._retry_after(resp))
                    continue
                self._fail("rate_limited", "HTTP 429", trip=True)
                raise VulnDBUnavailable("rate_limited")
            if status == 503:
                err = self._error_json(resp)
                kind = err.get("error") if err.get("error") in ("mirror_stale", "mirror_unavailable") else "unavailable"
                if err.get("snapshot_utc"):
                    self.snapshot_utc = str(err["snapshot_utc"])
                self._fail(kind, str(err.get("message") or "HTTP 503"), trip=True)
                raise VulnDBUnavailable(kind)
            if status == 413:
                # Not a server outage: the batch is split and retried by the caller.
                err = self._error_json(resp)
                self._fail("too_large", str(err.get("message") or "HTTP 413"))
                raise VulnDBTooLarge("too_large")
            if status == 400:
                err = self._error_json(resp)
                self._fail("bad_request", str(err.get("message") or "HTTP 400"))
                raise VulnDBUnavailable("bad_request")
            if isinstance(status, int) and status >= 400:
                # 404 = no such endpoint (wrong NARVY_VULNDB_API_URL): every later call would fail too.
                self._fail(f"http_{status}", f"HTTP {status}", trip=True)
                raise VulnDBUnavailable(f"http_{status}")
            try:
                resp.raise_for_status()
                payload = resp.json()
            except (requests.RequestException, ValueError) as exc:
                self._fail("invalid_response", str(exc))
                raise VulnDBUnavailable("invalid_response") from exc
            if not isinstance(payload, dict):
                self._fail("invalid_response", "response is not a JSON object")
                raise VulnDBUnavailable("invalid_response")
            return payload

    # -- lookups ---------------------------------------------------------

    def supports_ecosystem(self, ecosystem: str) -> bool:
        return ecosystem in ECOSYSTEMS

    def _parse_all(self, raw_vulns, package_name, version, ecosystem) -> List[VulnDBFinding]:
        return [
            f
            for f in (_parse_vulndb_vuln(v, package_name, version, ecosystem) for v in raw_vulns)
            if f is not None
        ]

    def query(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "Maven",
        use_cache: bool = True,
    ) -> List[VulnDBFinding]:
        """Vulnerabilities for `package_name@version`; falls back to stale cache when offline."""
        if not package_name or not version:
            return []
        if not self.supports_ecosystem(ecosystem):
            # Not carried by the database: never sent, never reported clean.
            self._log_once(f"unsupported:{ecosystem}",
                           f"vulndb: ecosystem '{ecosystem}' is not covered by the vulnerability "
                           f"database; its dependencies are left unverified")
            self.unsupported_ecosystem_skips += 1
            return []

        if use_cache:
            cached = self.cache.get(package_name, version, ecosystem)
            if cached is not None:
                return self._parse_all(cached, package_name, version, ecosystem)

        body = {
            "package": {"name": package_name, "ecosystem": ecosystem},
            "version": version,
        }
        try:
            payload = self._post(self.api_url, body)
            raw_vulns = payload.get("vulns", []) or []
            if not isinstance(raw_vulns, list):
                self._fail("invalid_response", "'vulns' is not a list")
                raise VulnDBUnavailable("invalid_response")
        except VulnDBUnavailable as exc:
            if str(exc) == _CIRCUIT_OPEN:
                self.skipped_after_circuit += 1
            elif not self._circuit_open:
                # Per-dependency failure that did not take the database down (400, bad JSON).
                self._log_once(f"query:{exc}", f"vulnerability database query failed for {package_name}@{version}: {exc}")
            stale = self.cache.get_stale(package_name, version, ecosystem)
            if stale is not None:
                self._log_once("stale_cache", "vulndb: serving expired cached results for some "
                               "dependencies (vulnerability database unavailable)")
                self.stale_cache_served += 1
                return self._parse_all(stale, package_name, version, ecosystem)
            # Failed and nothing cached: this dependency is UNKNOWN, not clean.
            self.query_failures_no_cache += 1
            return []

        self.cache.put(package_name, version, ecosystem, raw_vulns)
        return self._parse_all(raw_vulns, package_name, version, ecosystem)

    def query_dict(self, package_name: str, version: str, ecosystem: str = "Maven",
                   platform_grouping: bool = False) -> List[Dict[str, Any]]:
        """One dict per CVE (the database lists one CVE under several advisory ids:
        GHSA / PYSEC / CVE).

        Default: the first record of each CVE. ``platform_grouping``: the
        record the platform keeps (web_sca._finding_from_vulndb_group): the
        reviewed one when there is one, else the highest CVSS; each
        dict then also carries ``mirror_worst_severity``, the worst rating
        across that CVE's records, and ``advisory_worst_severity``, the worst
        across every record of the package (the calibration's ceiling)."""
        found = list(self.query(package_name, version, ecosystem))
        if not platform_grouping:
            out: List[Dict[str, Any]] = []
            seen = set()
            for f in found:
                key = getattr(f, "cve", "") or getattr(f, "advisory_id", "") or id(f)
                if key in seen:
                    continue
                seen.add(key)
                out.append(f.to_dict())
            return out
        from . import severity_calibration as _cal
        advisory_worst = _cal.worst(_cal.canonical(f.severity) for f in found)
        by_key: Dict[Any, VulnDBFinding] = {}
        group_worst: Dict[Any, str] = {}
        for f in found:
            key = f.cve if (f.cve and f.cve.startswith("CVE-")) else f.advisory_id
            group_worst[key] = _cal.worst([group_worst.get(key, "Info"), _cal.canonical(f.severity)])
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = f
            elif bool(f.reviewed_severity) != bool(existing.reviewed_severity):
                if f.reviewed_severity:
                    by_key[key] = f
            elif f.cvss_score > existing.cvss_score:
                by_key[key] = f
        out = []
        for key, f in by_key.items():
            d = f.to_dict()
            d["mirror_worst_severity"] = group_worst[key]
            d["advisory_worst_severity"] = advisory_worst
            out.append(d)
        return out

    @staticmethod
    def _chunks(queries: List[Dict[str, Any]], pkgs: List[tuple], size: int):
        """Split into chunks of at most `size` queries and MAX_BATCH_BODY_BYTES of JSON."""
        size = max(1, min(size, MAX_BATCH_QUERIES))
        i = 0
        while i < len(queries):
            n = min(size, len(queries) - i)
            while n > 1 and len(json.dumps({"queries": queries[i:i + n]})) > MAX_BATCH_BODY_BYTES:
                n //= 2
            yield i, queries[i:i + n], pkgs[i:i + n]
            i += n

    def has_any_vuln_batch(
        self,
        packages: List[tuple],
        ecosystem: str = "Maven",
        batch_size: int = MAX_BATCH_QUERIES,
    ) -> Dict[tuple, bool]:
        """Pre-filter (name, version) tuples through the id-only batch endpoint.

        False means the database answered "no known vulnerability". Anything
        it did not answer is True, so query() runs and records the failure.
        """
        result = {pkg: False for pkg in packages}
        if not packages:
            return result
        if not self.supports_ecosystem(ecosystem):
            # Defer to query(), which counts them unverified without sending.
            return {pkg: True for pkg in packages}

        # Mark cached packages True so query() still runs (from cache); False would
        # silently drop their CVEs for the whole cache TTL.
        uncached = []
        for pkg in packages:
            if self.cache.get(pkg[0], pkg[1], ecosystem) is not None:
                result[pkg] = True
            else:
                uncached.append(pkg)
        if not uncached:
            return result

        queries = [
            {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
            for name, version in uncached
        ]
        for start, chunk_queries, chunk in self._chunks(queries, uncached, batch_size):
            self._batch_chunk(start, chunk_queries, chunk, result)

        return result

    def _batch_chunk(self, start: int, chunk_queries: List[Dict[str, Any]], chunk: List[tuple],
                     result: Dict[tuple, bool]) -> None:
        """One batch request; a 413 splits it in halves and retries, down to one query."""
        try:
            data = self._post(self.batch_url, {"queries": chunk_queries})
        except VulnDBTooLarge:
            if len(chunk) > 1:
                mid = len(chunk) // 2
                self._batch_chunk(start, chunk_queries[:mid], chunk[:mid], result)
                self._batch_chunk(start + mid, chunk_queries[mid:], chunk[mid:], result)
                return
            # A single query still too large: unanswered. query() decides, and
            # counts it unresolved if it also fails.
            self._log_once("batch:too_large", "vulnerability database batch query too large even alone")
            self.batch_failures += 1
            result[chunk[0]] = True
            return
        except VulnDBUnavailable as exc:
            if str(exc) != _CIRCUIT_OPEN and not self._circuit_open:
                self._log_once(f"batch:{exc}", f"vulnerability database batch query failed: {exc}")
            self.batch_failures += 1
            # Unknown for this chunk: defer to query() rather than under-report.
            for pkg in chunk:
                result[pkg] = True
            return
        results = data.get("results", []) or []
        if not isinstance(results, list):
            results = []
        # A short/empty results array leaves some queried deps unanswered:
        # mark each unresolved (defer to query()) so the coverage gate sees it.
        incomplete = False
        for idx in range(len(chunk)):
            r = results[idx] if idx < len(results) else None
            if not isinstance(r, dict):
                result[chunk[idx]] = True
                incomplete = True
            elif r.get("vulns"):
                result[chunk[idx]] = True
        if incomplete:
            self.batch_failures += 1

    def counters(self) -> Dict[str, int]:
        return {
            "unresolved": self.query_failures_no_cache,
            "unsupported": self.unsupported_ecosystem_skips,
            "stale": self.stale_cache_served,
        }

    def coverage_stats(self, before: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        """SCA stats fields for the lookups made since `before` (a counters() snapshot)."""
        before = before or {"unresolved": 0, "unsupported": 0, "stale": 0}
        now = self.counters()
        unresolved = now["unresolved"] - before.get("unresolved", 0)
        out: Dict[str, Any] = {
            "vulndb_dependencies_unresolved": unresolved,
            "vulndb_unreachable": unresolved > 0,
            "vulndb_unsupported_ecosystem": now["unsupported"] - before.get("unsupported", 0),
            "vulndb_stale_cache_served": now["stale"] - before.get("stale", 0),
            "vulnerability_db": {
                "endpoint_host": endpoint_host(self.api_url),
                "narvy_eu_mirror": is_narvy_endpoint(self.api_url),
            },
        }
        if self.snapshot_utc:
            out["vulnerability_db"]["snapshot_utc"] = self.snapshot_utc
        if self.snapshot_age_hours is not None:
            out["vulnerability_db"]["snapshot_age_hours"] = self.snapshot_age_hours
        if self.last_error:
            out["vulnerability_db"]["last_error"] = self.last_error
        return out


def coverage_before(client: Any) -> Dict[str, int]:
    """counters() for a real client, zeros for a duck-typed stub."""
    fn = getattr(client, "counters", None)
    if callable(fn):
        return fn()
    return {"unresolved": getattr(client, "query_failures_no_cache", 0), "unsupported": 0, "stale": 0}


def coverage_after(client: Any, before: Dict[str, int]) -> Dict[str, Any]:
    fn = getattr(client, "coverage_stats", None)
    if callable(fn):
        return fn(before)
    unresolved = getattr(client, "query_failures_no_cache", 0) - before.get("unresolved", 0)
    return {"vulndb_dependencies_unresolved": unresolved, "vulndb_unreachable": unresolved > 0}


class _NullCache:
    """No per-package response cache: the local database is the cache."""

    hits = misses = writes = 0

    def get(self, *a, **k):
        return None

    def get_stale(self, *a, **k):
        return None

    def put(self, *a, **k):
        return None

    def stats(self) -> Dict[str, int]:
        return {"hits": 0, "misses": 0, "writes": 0}

    def size(self) -> int:
        return 0


class _NoNetworkSession:
    """Stands in for requests.Session in local mode: any API call is a bug."""

    def __init__(self):
        self.headers: Dict[str, str] = {}

    def post(self, *a, **k):
        raise RuntimeError("local vulnerability database mode must not call a network API")


def _unpack_query(q: Dict[str, Any]) -> Tuple[str, str, str]:
    pkg = (q or {}).get("package") or {}
    return str(pkg.get("ecosystem") or ""), str(pkg.get("name") or ""), str((q or {}).get("version") or "")


class LocalVulnDBClient(VulnDBClient):
    """Same interface and coverage accounting as VulnDBClient, answered from the
    local per-ecosystem database. A missing database (offline, download failed)
    leaves the affected dependencies unresolved, never clean, and never falls
    back to a network API."""

    def __init__(self, store=None, offline: bool = False, notify=None, **kw):
        from . import vulndb_local
        super().__init__(cache=_NullCache(), api_url=LOCAL_QUERY_URL, batch_url=LOCAL_BATCH_URL,
                         session=_NoNetworkSession(), **kw)
        self.store = store or vulndb_local.LocalStore(offline=offline, notify=notify)
        self.offline = self.store.offline
        self._stale_keys: set = set()
        self._used_ecosystems: List[str] = []
        self._failed_ecosystems: List[str] = []

    def supports_ecosystem(self, ecosystem: str) -> bool:
        return ecosystem in ECOSYSTEMS or ecosystem in LOCAL_ONLY_ECOSYSTEMS

    def _db_error(self, eco: str, exc) -> None:
        if eco not in self._failed_ecosystems:
            self._failed_ecosystems.append(eco)
        self._fail(exc.kind, str(exc))
        self._log_once("localdb:%s" % eco, "vulndb: %s" % exc)
        # One line per ecosystem is enough; skip the generic per-batch/per-query ones.
        self._logged_kinds.update({"batch:%s" % exc.kind, "query:%s" % exc.kind})
        raise VulnDBUnavailable(exc.kind) from exc

    def _db(self, eco: str):
        from .vulndb_local import LocalDBError
        try:
            db = self.store.get(eco)
        except LocalDBError as exc:
            self._db_error(eco, exc)
        if eco not in self._used_ecosystems:
            self._used_ecosystems.append(eco)
        return db

    def _lookup(self, eco: str, name: str, version: str, records: bool):
        """(ids, records or {id: modified}). A damaged file is moved aside and
        downloaded again once; if that fails the lookup is unresolved."""
        from .vulndb_local import LocalDBError
        for attempt in (0, 1):
            db = self._db(eco)
            try:
                ids = db.match_ids(eco, name, version)
                extra = db.get_records(ids) if records else db.get_modified(ids)
            except LocalDBError as exc:
                if exc.kind == "local_db_corrupt" and attempt == 0:
                    try:
                        self.store.recover(eco, exc)
                    except LocalDBError as exc2:
                        self._db_error(eco, exc2)
                    continue
                self._db_error(eco, exc)
            if eco in self.store.stale:
                self._stale_keys.add((eco, name, version))
            return ids, extra
        raise VulnDBUnavailable("local_db_corrupt")

    def _post(self, url: str, body: Dict[str, Any]) -> Dict[str, Any]:
        if url == self.batch_url:
            results = []
            for q in (body or {}).get("queries") or []:
                eco, name, version = _unpack_query(q)
                if not name:
                    results.append({})
                    continue
                ids, mods = self._lookup(eco, name, version, records=False)
                results.append({"vulns": [{"id": i, "modified": mods.get(i, "")} for i in ids]} if ids else {})
            return {"results": results}
        eco, name, version = _unpack_query(body)
        if not name:
            return {"vulns": []}
        return {"vulns": self._lookup(eco, name, version, records=True)[1]}

    def counters(self) -> Dict[str, int]:
        c = super().counters()
        c["stale"] = len(self._stale_keys)
        return c

    def coverage_stats(self, before: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        out = super().coverage_stats(before)
        db: Dict[str, Any] = {
            "source": "local",
            "endpoint_host": str(self.store.directory),
            "narvy_eu_mirror": False,
            "offline": self.offline,
            "ecosystems": {},
        }
        for eco in self._used_ecosystems:
            info = self.store.info(eco)
            if info:
                db["ecosystems"][eco] = info
        if self._failed_ecosystems:
            db["failed_ecosystems"] = list(self._failed_ecosystems)
        if self.last_error:
            db["last_error"] = self.last_error
        out["vulnerability_db"] = db
        return out


_default_client: Optional[VulnDBClient] = None
_default_lock = threading.Lock()
_default_mode: Dict[str, Any] = {"api": False, "offline": False, "notify": None}


def configure(api: bool = False, offline: bool = False, notify=None) -> None:
    """Pick the backend of get_default_client(): local database (default) or network API."""
    global _default_client
    if api and offline:
        raise ValueError("--vulndb-api and --offline are mutually exclusive")
    with _default_lock:
        _default_mode.update(api=api, offline=offline, notify=notify)
        _default_client = None


def is_offline() -> bool:
    """True when the scan runs with --offline (no network call of any kind)."""
    return bool(_default_mode["offline"])


def get_default_client() -> VulnDBClient:
    global _default_client
    with _default_lock:
        if _default_client is None:
            if _default_mode["api"]:
                _default_client = VulnDBClient()
            else:
                _default_client = LocalVulnDBClient(offline=_default_mode["offline"],
                                                 notify=_default_mode["notify"])
        return _default_client
