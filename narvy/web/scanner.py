"""Web scanner. Passive (GET/HEAD only) by default."""

import json
import logging
import os
import re
import shutil
import subprocess
import signal
import tempfile
import threading
import time
from typing import Dict, List, Optional
from urllib.parse import urlparse

from narvy import externals

from .web_engine_binary import resolve_web_engine_binary, templates_config_path, templates_dir, web_engine_env
from .ssrf_guard import validate_url as _ssrf_validate, SSRFBlocked as _SSRFBlocked
from .throttle import (
    THROTTLE_RETRY_CONCURRENCY, THROTTLE_RETRY_MAX_SECONDS, THROTTLE_RETRY_ROUNDS,
    THROTTLE_STATUSES,
    AnswerDrain, AnswerLedger, coverage_notes, raw_answer_status as _raw_answer_status, read_error_log,
    recovered_note,
)

logger = logging.getLogger(__name__)

PASSIVE_TEMPLATES = [
    "http/technologies/",
    "http/misconfiguration/",
    "http/exposures/",
]

REQUEST_TIMEOUT = 7
RETRIES = 1
SUBPROCESS_TIMEOUT = 420
TEMPLATES_INSTALL_TIMEOUT = 600
TEMPLATES_MAX_AGE_DAYS = 7
TEMPLATES_STAMP = ".narvy-updated"
TEMPLATES_MAX_DOWNLOAD_BYTES = 300 * 1024 * 1024
# Fewer templates than this under http/ is an empty or broken install.
MIN_INSTALLED_TEMPLATES = 100

# Timeout budget must scale with template count / rate-limit or a low rate limit
# guarantees a timeout; the web engine's `-jle` writer flushes nothing on a kill.
TIMEOUT_SAFETY_FACTOR = 2.5
TIMEOUT_FIXED_OVERHEAD = 120
SUBPROCESS_TIMEOUT_CAP = 3600
# Rough request count of the full active set (about 10k templates). Sizes its time budget.
ACTIVE_REQUEST_ESTIMATE = 18000
MAX_RATE_LIMIT = 50
# Many sites throttle above about 20 req/s per client; 20 keeps most scans in one pass.
DEFAULT_RATE_LIMIT = 20
ENGINE_CONCURRENCY = 25


NO_RESOLVER_ERROR = (
    "no DNS resolver of this machine was found (no nameserver in /etc/resolv.conf), so nothing "
    "was scanned: web-scan only looks names up through this machine's resolvers. On Windows, "
    "run Narvy in WSL.")


def system_resolvers(resolv_conf: str = "/etc/resolv.conf") -> List[str]:
    """This machine's DNS resolvers as ip:port, from resolv.conf; empty when there is none."""
    import ipaddress
    out: List[str] = []
    try:
        with open(resolv_conf, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 2 or parts[0] != "nameserver":
                    continue
                addr, _, zone = parts[1].partition("%")
                try:
                    ip = ipaddress.ip_address(addr)
                except ValueError:
                    continue
                if ip.version == 6 and ip.is_link_local:
                    # A link-local address means nothing without its interface.
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", zone):
                        continue
                    entry = f"[{ip}%{zone}]:53"
                else:
                    entry = f"[{ip}]:53" if ip.version == 6 else f"{ip}:53"
                if entry not in out:
                    out.append(entry)
    except OSError:
        pass
    return out


def compute_subprocess_timeout(n_templates: int, rate_limit: int) -> int:
    rate = max(int(rate_limit or 1), 1)
    needed = (max(int(n_templates), 0) / rate) * TIMEOUT_SAFETY_FACTOR
    return int(min(max(SUBPROCESS_TIMEOUT, needed + TIMEOUT_FIXED_OVERHEAD),
                   SUBPROCESS_TIMEOUT_CAP))
def _exit_on_sigterm(signum, frame):
    raise SystemExit(128 + signum)


DEFAULT_SEVERITY = ["critical", "high", "medium", "low", "info"]
EXCLUDE_TAGS = ["dos"]


class WebEngineScanner:
    """Wrapper around the web engine binary; passive unless asked."""

    _ACTIVE_TEMPLATE_PREFIXES = (
        "dast/",
        "fuzzing/",
        "http/fuzzing/",
        "http/vulnerabilities/",
    )
    _ACTIVE_CVE_SUBSTRINGS = (
        "-rce", "-sqli", "-xss", "-ssrf", "-lfi", "-rfi",
        "-cmdi", "-ssti", "-injection",
    )

    # Template names that credit an outside product.
    _TITLE_BY_TEMPLATE = {"tech-detect": "Technology Detection"}

    def __init__(self, web_engine_bin: Optional[str] = None, notify=None):
        self.web_engine_bin = web_engine_bin or resolve_web_engine_binary(notify)
        self._notify = notify

    def _say(self, text: str) -> None:
        notify = getattr(self, "_notify", None)
        if notify:
            try:
                notify(text)
            except Exception:  # noqa: BLE001 - a progress line never breaks a scan
                pass

    @classmethod
    def _is_active_template(cls, template_path: str) -> bool:
        if not template_path:
            return False
        tp = template_path.lower()
        for prefix in cls._ACTIVE_TEMPLATE_PREFIXES:
            if tp.startswith(prefix):
                return True
        if tp.startswith(("cves/", "http/cves/")):
            for sub in cls._ACTIVE_CVE_SUBSTRINGS:
                if sub in tp:
                    return True
        return False

    # Passive safety = GET/HEAD only, no body; an omitted method defaults to GET.
    _SAFE_HTTP_METHODS = ("GET", "HEAD", "")

    # A request URL that keeps the scheme, host and port of the scanned URL. The engine reads
    # "{{BaseURL}}:4040/x" as port 4040 and "http://{{Host}}/" as port 80 of the same host, so
    # what follows the prefix must start a path, a query or a fragment.
    _ON_TARGET_PREFIX = re.compile(
        r"\s*(\{\{(?:BaseURL|RootURL)\}\}|\{\{Scheme\}\}://(?:\{\{Hostname\}\}|\{\{Host\}\}:\{\{Port\}\}))(.*)\Z",
        re.S)
    _VAR_AT_START = re.compile(r"\{\{\s*([A-Za-z0-9_-]+)\s*\}\}")
    # Protocol blocks of a template. Only http (and ssl on an https target, in active mode)
    # can be held to the target's scheme, host and port.
    _PROTOCOL_KEYS = ("http", "requests", "network", "tcp", "dns", "file", "headless", "ssl",
                      "websocket", "whois", "code", "javascript", "workflows")

    @classmethod
    def _values_of(cls, doc: dict, block: dict, name: str) -> Optional[List[str]]:
        """The values a template variable can take, when the template lists them; else None."""
        for scope, is_payload in ((block.get("payloads"), True), (doc.get("variables"), False),
                                  (block.get("variables"), False)):
            if not isinstance(scope, dict) or name not in scope:
                continue
            v = scope[name]
            if isinstance(v, list) and v:
                return [str(x) for x in v]
            # A payload given as a string names a wordlist file: its lines are not known here.
            if not is_payload and isinstance(v, (str, int, float)):
                return [str(v)]
            return None
        return None

    @classmethod
    def _rest_stays_on_target(cls, rest: str, doc: dict, block: dict, depth: int = 0) -> bool:
        """`rest` follows an on-target prefix: it may add a path, query or fragment, never a
        port, a userinfo or a host suffix. A leading variable is replaced by each of the values
        the template lists for it."""
        if rest == "" or rest[0] in "/?#":
            return True
        m = cls._VAR_AT_START.match(rest)
        if not m or depth >= 3:
            return False
        values = cls._values_of(doc, block, m.group(1))
        if values is None:
            return False
        tail = rest[m.end():]
        return all(cls._rest_stays_on_target(v + tail, doc, block, depth + 1) for v in values)

    @classmethod
    def _url_stays_on_target(cls, url: str, doc: dict, block: dict) -> bool:
        m = cls._ON_TARGET_PREFIX.match(str(url))
        return bool(m) and cls._rest_stays_on_target(m.group(2), doc, block)

    # The engine looks up the name in a Host header before sending the request (to this
    # machine's resolvers; the request itself still goes to the target). A Host that is the
    # target's name (with a port or not), localhost, an IP, a random name ({{randstr}} with at
    # most a TLD after it) or a word without a dot names no outside domain. An out-of-band
    # domain, any other dotted name, a URL ({{BaseURL}}: the scheme is looked up with it), or
    # a target name glued to more name characters ("{{Hostname}}.evil.example") is refused.
    _OAST_HOST = re.compile(
        r"interactsh|interact\.sh|oast\.(?:me|pro|live|site|online|fun)|oastify\.com|"
        r"burpcollaborator\.net|dnslog\.cn|canarytokens", re.I)
    _TARGET_NAME_VAR = r"\{\{\s*(?:Hostname|Host|FQDN|RDN|DN|SD|TLD)\s*\}\}?"
    _TARGET_HOST_ONLY = re.compile(
        r"\A" + _TARGET_NAME_VAR + r"(?::(?:\d{1,5}|\{\{\s*Port\s*\}\}))?\Z")
    _TARGET_HOST_VAR = re.compile(_TARGET_NAME_VAR + r"|\{\{\s*Port\s*\}\}")
    _URL_VAR = re.compile(r"\{\{\s*(?:BaseURL|RootURL|Scheme)\s*\}\}", re.I)
    _RANDOM_NAME = re.compile(r"(?<![\w.-])\{\{\s*randstr[^}]*\}\}(?:\.[A-Za-z]+)?(?![\w.-])")
    # Stands for a variable: no dot and no name character, so what is glued to it shows.
    _PLACEHOLDER = "\x00"
    _GLUED = re.compile(r"[\w.-]\x00|\x00[\w.-]")
    _DOTTED_NAME = re.compile(r"(?<![\w.-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")

    @classmethod
    def _host_header_is_target(cls, value, doc: Optional[dict] = None, block: Optional[dict] = None,
                               depth: int = 0) -> bool:
        import ipaddress
        v = str(value).strip()
        if cls._OAST_HOST.search(v) or cls._URL_VAR.search(v):
            return False
        if cls._TARGET_HOST_ONLY.match(v):
            return True
        v = cls._TARGET_HOST_VAR.sub(cls._PLACEHOLDER, v)
        v = cls._RANDOM_NAME.sub(cls._PLACEHOLDER, v)
        for m in cls._VAR_AT_START.finditer(v):
            values = cls._values_of(doc or {}, block or {}, m.group(1)) if depth < 3 else None
            if values is None or not all(cls._host_header_is_target(x, doc, block, depth + 1)
                                         for x in values):
                return False
        v = cls._VAR_AT_START.sub(cls._PLACEHOLDER, v)
        if cls._GLUED.search(v):
            return False
        for name in cls._DOTTED_NAME.findall(v.replace(cls._PLACEHOLDER, " ")):
            try:
                ipaddress.ip_address(name)
            except ValueError:
                return False
        return True

    @classmethod
    def _raw_stays_on_target(cls, raw: str, doc: dict, block: dict) -> bool:
        """A raw request goes to the scanned host and port unless an @Host annotation or an
        absolute request target moves it."""
        lines = [ln for ln in str(raw).replace("\r\n", "\n").split("\n")]
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and lines[0].lstrip().startswith("@"):
            if lines[0].lstrip().lower().startswith("@host"):
                return False
            lines.pop(0)
        if not lines:
            return False
        if any(ln.lstrip().lower().startswith("@host") for ln in lines):
            return False
        parts = lines[0].split()
        if len(parts) < 2:
            return False
        for ln in lines[1:]:
            if not ln.strip():
                break
            name, sep, value = ln.partition(":")
            if sep and name.strip().lower() == "host" and not cls._host_header_is_target(value, doc, block):
                return False
        target = parts[1]
        if target.startswith("/") and not target.startswith("//"):
            return True
        return cls._url_stays_on_target(target, doc, block)

    @classmethod
    def _requests_stay_on_target(cls, doc, active: bool, https_target: bool = True) -> bool:
        """True when every request of the template goes to the scanned scheme, host and port.
        Passive also needs bodyless GET/HEAD and no raw request."""
        if not isinstance(doc, dict) or doc.get("self-contained"):
            return False
        allowed = {"http", "requests"} | ({"ssl"} if active and https_target else set())
        present = [k for k in cls._PROTOCOL_KEYS if doc.get(k)]
        if not present or any(k not in allowed for k in present):
            return False
        for block in doc.get("ssl") or []:
            if not isinstance(block, dict):
                return False
            if str(block.get("address") or "").strip() not in ("{{Host}}:{{Port}}", "{{Hostname}}"):
                return False
        blocks = []
        for key in ("http", "requests"):
            part = doc.get(key)
            if part is None:
                continue
            if not isinstance(part, list):
                return False
            blocks.extend(part)
        for block in blocks:
            if not isinstance(block, dict):
                return False
            if not active:
                method = str(block.get("method") or "").upper()
                if method not in cls._SAFE_HTTP_METHODS or block.get("body") or block.get("raw"):
                    return False
            headers = block.get("headers") or {}
            if not isinstance(headers, dict):
                return False
            if any(str(k).strip().lower() == "host" and not cls._host_header_is_target(v, doc, block)
                   for k, v in headers.items()):
                return False
            # Every request goes to the target: a request to a fixed outside host (an API
            # that validates a key read from the target, say) would hand it target data.
            paths = block.get("path")
            raws = block.get("raw")
            if not paths and not raws:
                return False
            if paths is not None:
                if not isinstance(paths, list):
                    return False
                if any(not cls._url_stays_on_target(p, doc, block) for p in paths):
                    return False
            if raws is not None:
                if not isinstance(raws, list):
                    return False
                if any(not cls._raw_stays_on_target(r, doc, block) for r in raws):
                    return False
        return True

    # Verdict cache. Parsing every passive template (~2,700 YAML files) costs
    # seconds to minutes per scan; the verdict depends only on the file content
    # and on this filter's code, so that is the key: sha256(template bytes),
    # with the whole cache invalidated when the filter code changes. Path,
    # mtime or size are never trusted (a same-size rewrite with a preserved
    # mtime would keep a stale verdict). Only a literal JSON true is kept.
    # Passive verdicts are keyed by the bare hash, active ones by "<mode>:<hash>".
    _GET_ONLY_CACHE: Dict[str, bool] = {}
    _GET_ONLY_DISK_LOADED = False
    _GET_ONLY_DIRTY = False
    _GET_ONLY_CACHE_VERSION = 3
    _GET_ONLY_FILTER_SIG: Optional[str] = None
    _ACTIVE_MODES = ("active", "active-tls")

    @classmethod
    def _get_only_filter_signature(cls) -> str:
        if cls._GET_ONLY_FILTER_SIG is None:
            import hashlib
            import inspect
            h = hashlib.sha256()
            for fn in (cls._template_is_get_only_uncached, cls._template_on_target_uncached,
                       cls._requests_stay_on_target, cls._url_stays_on_target,
                       cls._rest_stays_on_target, cls._raw_stays_on_target, cls._values_of,
                       cls._host_header_is_target):
                try:
                    src = inspect.getsource(fn)
                except (OSError, TypeError):
                    code = getattr(fn, "__func__", fn).__code__
                    src = repr((code.co_code, code.co_consts, code.co_names))
                h.update(src.encode("utf-8", "replace"))
            h.update(repr((cls._SAFE_HTTP_METHODS, cls._ON_TARGET_PREFIX.pattern,
                           cls._PROTOCOL_KEYS, cls._OAST_HOST.pattern, cls._TARGET_HOST_VAR.pattern,
                           cls._TARGET_HOST_ONLY.pattern, cls._URL_VAR.pattern, cls._GLUED.pattern,
                           cls._RANDOM_NAME.pattern, cls._DOTTED_NAME.pattern)).encode())
            cls._GET_ONLY_FILTER_SIG = h.hexdigest()
        return cls._GET_ONLY_FILTER_SIG

    @classmethod
    def _get_only_cache_path(cls) -> str:
        return os.environ.get("NARVY_GET_ONLY_CACHE") or os.path.join(
            os.path.expanduser("~"), ".narvy", "web_engine_get_only_v%d.json" % cls._GET_ONLY_CACHE_VERSION)

    @classmethod
    def _valid_cache_key(cls, k) -> bool:
        if not isinstance(k, str):
            return False
        mode, _, digest = k.rpartition(":")
        return len(digest) == 64 and (mode == "" and ":" not in k or mode in cls._ACTIVE_MODES)

    @classmethod
    def _load_get_only_disk_cache(cls) -> None:
        if cls._GET_ONLY_DISK_LOADED:
            return
        cls._GET_ONLY_DISK_LOADED = True
        try:
            with open(cls._get_only_cache_path(), "r") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                return
            if raw.get("version") != cls._GET_ONLY_CACHE_VERSION or \
                    raw.get("filter_sig") != cls._get_only_filter_signature():
                return
            for k, v in (raw.get("entries") or {}).items():
                if cls._valid_cache_key(k):
                    cls._GET_ONLY_CACHE.setdefault(k, v is True)
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.info(f"web engine GET-only verdict cache unreadable, rebuilding: {e}")

    @classmethod
    def _save_get_only_disk_cache(cls) -> None:
        if not cls._GET_ONLY_DIRTY:
            return
        path = cls._get_only_cache_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
            with os.fdopen(fd, "w") as fh:
                json.dump({"version": cls._GET_ONLY_CACHE_VERSION,
                           "filter_sig": cls._get_only_filter_signature(),
                           "entries": dict(cls._GET_ONLY_CACHE)}, fh)
            os.replace(tmp, path)
            cls._GET_ONLY_DIRTY = False
        except Exception as e:
            logger.info(f"web engine GET-only verdict cache not saved (non-fatal): {e}")

    @classmethod
    def _template_is_get_only(cls, yaml_path: str) -> bool:
        """Cached front for _template_is_get_only_uncached, keyed by content."""
        return cls._cached_verdict(yaml_path, "")

    @classmethod
    def _template_runs_on_target(cls, yaml_path: str, https_target: bool) -> bool:
        """Cached front for _template_on_target_uncached (active mode)."""
        return cls._cached_verdict(yaml_path, "active-tls" if https_target else "active")

    @classmethod
    def _uncached_verdict(cls, yaml_path: str, mode: str, content: Optional[bytes] = None) -> bool:
        if not mode:
            return cls._template_is_get_only_uncached(yaml_path, content=content)
        return cls._template_on_target_uncached(yaml_path, content=content,
                                                https_target=(mode == "active-tls"))

    @classmethod
    def _cached_verdict(cls, yaml_path: str, mode: str) -> bool:
        import hashlib
        try:
            with open(yaml_path, "rb") as fh:
                content = fh.read()
        except OSError:
            return cls._uncached_verdict(yaml_path, mode)
        digest = hashlib.sha256(content).hexdigest()
        key = f"{mode}:{digest}" if mode else digest
        cached = cls._GET_ONLY_CACHE.get(key)
        if cached is not None:
            return cached
        verdict = cls._uncached_verdict(yaml_path, mode, content=content)
        cls._GET_ONLY_CACHE[key] = verdict
        cls._GET_ONLY_DIRTY = True
        return verdict

    @staticmethod
    def _load_template(yaml_path: str, content: Optional[bytes]):
        import yaml
        if content is None:
            with open(yaml_path, "rb") as fh:
                content = fh.read()
        return yaml.safe_load(content.decode("utf-8"))

    @classmethod
    def _template_is_get_only_uncached(cls, yaml_path: str, content: Optional[bytes] = None) -> bool:
        """True if every request is a bodyless GET or HEAD to the scanned scheme, host and
        port. Parse errors return False."""
        try:
            return cls._requests_stay_on_target(cls._load_template(yaml_path, content), active=False)
        except Exception as e:
            logger.warning(f"_template_is_get_only: failed to parse {yaml_path}, excluding from passive set: {e}")
            return False

    @classmethod
    def _template_on_target_uncached(cls, yaml_path: str, content: Optional[bytes] = None,
                                     https_target: bool = True) -> bool:
        """Active mode: any method, but every request to the scanned scheme, host and port."""
        try:
            return cls._requests_stay_on_target(cls._load_template(yaml_path, content), active=True,
                                                https_target=https_target)
        except Exception as e:
            logger.warning(f"_template_on_target: failed to parse {yaml_path}, excluding from active set: {e}")
            return False

    # Templates installed before Narvy's own copy existed.
    _WEB_ENGINE_TEMPLATES_ROOT_CANDIDATES = tuple(externals.WEB_TEMPLATES_DIRS)

    @staticmethod
    def _explicit_templates_root() -> str:
        return os.environ.get(externals.WEB_TEMPLATES_ENV, "").strip()

    @staticmethod
    def _templates_usable(path: str) -> bool:
        """A real install: an http/ tree with templates in it, not just the folders."""
        n = 0
        for _dirpath, _dirs, files in os.walk(os.path.join(path, "http")):
            n += sum(1 for f in files if f.endswith((".yaml", ".yml")))
            if n >= MIN_INSTALLED_TEMPLATES:
                return True
        return False

    @classmethod
    def _resolve_templates_root(cls) -> Optional[str]:
        """The folder set by the user, else Narvy's copy, else an older install; an empty or
        partial folder does not count."""
        for candidate in (cls._explicit_templates_root(), templates_dir(),
                          *(os.path.expanduser(d) for d in cls._WEB_ENGINE_TEMPLATES_ROOT_CANDIDATES)):
            if candidate and os.path.isdir(candidate) and cls._templates_usable(candidate):
                return candidate
        return None

    @staticmethod
    def _templates_age_days(root: str) -> float:
        """Days since Narvy or the engine last installed or updated `root`."""
        for name in (TEMPLATES_STAMP, ".checksum", "templates-checksum.txt"):
            try:
                return (time.time() - os.path.getmtime(os.path.join(root, name))) / 86400
            except OSError:
                continue
        try:
            return (time.time() - os.path.getmtime(root)) / 86400
        except OSError:
            return float("inf")

    @classmethod
    def _filter_get_only_templates(cls, template_paths: List[str], root: Optional[str] = None) -> List[str]:
        """Expand directories and keep the templates that only send GET/HEAD to the target.
        Empty when no templates folder is found: never the unfiltered set."""
        root = root or cls._resolve_templates_root()
        if root is None:
            logger.warning("_filter_get_only_templates: no web engine templates folder - nothing kept")
            return []

        cls._load_get_only_disk_cache()
        out: List[str] = []
        dropped = 0
        for t in template_paths:
            abs_path = os.path.join(root, t) if not os.path.isabs(t) else t
            if os.path.isdir(abs_path):
                for dirpath, _dirs, files in os.walk(abs_path):
                    for fname in sorted(files):
                        if not fname.endswith((".yaml", ".yml")):
                            continue
                        fpath = os.path.join(dirpath, fname)
                        if cls._template_is_get_only(fpath):
                            out.append(fpath)
                        else:
                            dropped += 1
            elif os.path.isfile(abs_path):
                if cls._template_is_get_only(abs_path):
                    out.append(abs_path)
                else:
                    dropped += 1
                    logger.warning(f"_filter_get_only_templates: dropped non-GET/HEAD template {abs_path}")
            else:
                logger.info(f"_filter_get_only_templates: {t} is not in {root}, skipped")
        if dropped:
            logger.info(f"_filter_get_only_templates: dropped {dropped} non-GET/HEAD/body template(s) from the passive set")
        cls._save_get_only_disk_cache()
        return out

    # Active mode runs the HTTP templates, and the TLS ones on an https target.
    _ACTIVE_TEMPLATE_DIRS = ("http",)
    _ACTIVE_TLS_TEMPLATE_DIRS = ("ssl",)

    @classmethod
    def _filter_active_templates(cls, root: str, https_target: bool) -> List[str]:
        """Every template under the active dirs whose requests all go to the scanned scheme,
        host and port."""
        cls._load_get_only_disk_cache()
        out: List[str] = []
        dropped = 0
        dirs = cls._ACTIVE_TEMPLATE_DIRS + (cls._ACTIVE_TLS_TEMPLATE_DIRS if https_target else ())
        for d in dirs:
            for dirpath, dirnames, files in os.walk(os.path.join(root, d)):
                dirnames.sort()
                for fname in sorted(files):
                    if not fname.endswith((".yaml", ".yml")):
                        continue
                    fpath = os.path.join(dirpath, fname)
                    if cls._template_runs_on_target(fpath, https_target):
                        out.append(fpath)
                    else:
                        dropped += 1
        if dropped:
            logger.info(f"_filter_active_templates: dropped {dropped} template(s) that leave the target")
        cls._save_get_only_disk_cache()
        return out

    # Redirects resolved here through ssrf_guard (IP-pins every hop); the web engine runs
    # with `-disable-redirects` and is handed the already-validated final URL.
    _REDIRECT_MAX_HOPS = 5

    @classmethod
    def _normalize_for_compare(cls, url: str) -> str:
        return (url or "").rstrip("/").lower()

    def _resolve_redirect_target(self, target: str) -> Dict:
        """Follow redirects through the SSRF guard. Returns {url, note, final_status}; never raises."""
        from .ssrf_guard import safe_get as _ssrf_safe_get, SSRFBlocked as _Blocked
        out = {"url": target, "note": None, "final_status": None, "coverage_incomplete": False}
        try:
            resp = _ssrf_safe_get(
                target, timeout=10, verify=False,
                max_redirects=self._REDIRECT_MAX_HOPS,
                headers={"User-Agent": self._BROWSER_UA},
            )
        except _Blocked as e:
            location = self._peek_redirect_location(target)
            where = f" to {location}" if location else ""
            out["note"] = (
                f"target redirects{where} which was not scanned (SSRF policy: {e}). "
                f"Only the redirect stub at {target} was scanned - treat these results "
                f"as incomplete."
            )
            out["coverage_incomplete"] = True
            logger.warning(f"_resolve_redirect_target: {out['note']}")
            return out
        except Exception as e:
            out["note"] = (
                f"could not pre-resolve redirects for {target} ({e}); scanned the URL "
                f"as given"
            )
            logger.warning(f"_resolve_redirect_target: {out['note']}")
            return out

        out["final_status"] = getattr(resp, "status_code", None)
        final_url = getattr(resp, "url", None) or target
        if self._normalize_for_compare(final_url) != self._normalize_for_compare(target):
            # Re-assert on the URL handed to an external process.
            try:
                _ssrf_validate(final_url)
            except _SSRFBlocked as e:
                out["note"] = (
                    f"target redirects to {final_url} which was not scanned "
                    f"(SSRF policy: {e}). Only the redirect stub at {target} was "
                    f"scanned - treat these results as incomplete."
                )
                out["coverage_incomplete"] = True
                logger.warning(f"_resolve_redirect_target: {out['note']}")
                return out
            out["url"] = final_url
            out["note"] = (
                f"{target} redirects to {final_url} (HTTP {out['final_status']}); scanned "
                f"the resolved URL instead of the redirect stub"
            )
            logger.info(f"_resolve_redirect_target: {out['note']}")
        return out

    def _peek_redirect_location(self, target: str) -> Optional[str]:
        """Best-effort read of the first hop's Location header for the report."""
        try:
            from urllib.parse import urljoin
            from .ssrf_guard import safe_get as _ssrf_safe_get
            resp = _ssrf_safe_get(
                target, timeout=10, verify=False, max_redirects=0,
                headers={"User-Agent": self._BROWSER_UA},
            )
            loc = resp.headers.get("Location")
            return urljoin(target, loc) if loc else None
        except Exception:
            return None

    # A throttled target yields zero findings, indistinguishable from clean unless probed.
    _RATE_LIMIT_STATUSES = (429, 503)
    _RATE_LIMIT_PROBES = 3
    _RATE_LIMIT_PROBE_DELAY = 1.0

    def _probe_rate_limited(self, target: str) -> Dict:
        """Report whether the target is answering 429/503 (only on a zero-finding scan)."""
        import time as _time
        from .ssrf_guard import safe_get as _ssrf_safe_get
        statuses: List[int] = []
        for i in range(self._RATE_LIMIT_PROBES):
            if i:
                _time.sleep(self._RATE_LIMIT_PROBE_DELAY)
            try:
                resp = _ssrf_safe_get(
                    target, timeout=10, verify=False,
                    headers={"User-Agent": self._BROWSER_UA},
                )
                statuses.append(int(resp.status_code))
            except Exception as e:
                logger.debug(f"_probe_rate_limited: probe {i} failed: {e}")
        blocked = [s for s in statuses if s in self._RATE_LIMIT_STATUSES]
        limited = bool(statuses) and len(blocked) * 2 > len(statuses)
        # No status at all = never answered; `limited` needs a code to compare.
        return {"limited": limited, "statuses": statuses, "blocked": blocked,
                "unreachable": not statuses}

    _TEMPLATES_TAG = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

    @classmethod
    def _latest_templates_tag(cls) -> str:
        """Tag of the latest templates release, read from GitHub."""
        import requests
        from narvy.useragent import with_ua
        resp = requests.get(externals.WEB_TEMPLATES_LATEST_URL, timeout=30,
                            headers=with_ua({"Accept": "application/vnd.github+json"}))
        if resp.status_code != 200:
            raise RuntimeError(f"templates release lookup: HTTP {resp.status_code}")
        tag = str((resp.json() or {}).get("tag_name") or "")
        if not cls._TEMPLATES_TAG.match(tag):
            raise RuntimeError("templates release lookup: unexpected release name")
        return tag

    @classmethod
    def _download_templates(cls, tag: str, dest: str) -> None:
        """Download the templates release `tag` from GitHub and put it at `dest` atomically.
        Raises on any failure; `dest` is then left as it was."""
        import requests
        from narvy import tool_downloads
        from narvy.useragent import with_ua
        parent = os.path.dirname(dest)
        os.makedirs(parent, exist_ok=True)
        fd, part = tempfile.mkstemp(prefix=".dl-", suffix=".part", dir=parent)
        os.close(fd)
        staging = old = None
        try:
            got = 0
            with requests.get(externals.web_templates_tarball_url(tag), stream=True,
                              timeout=TEMPLATES_INSTALL_TIMEOUT, headers=with_ua()) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"templates download: HTTP {resp.status_code}")
                with open(part, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1 << 20):
                        got += len(chunk)
                        if got > TEMPLATES_MAX_DOWNLOAD_BYTES:
                            raise RuntimeError("templates download: larger than expected, refused")
                        fh.write(chunk)
            staging = tempfile.mkdtemp(prefix=".inst-", dir=parent)
            # Refuses entries and links that would land outside `staging`.
            tool_downloads._extract(part, "tar.gz", staging)
            tops = [n for n in os.listdir(staging) if not n.startswith(".")]
            if len(tops) != 1 or not os.path.isdir(os.path.join(staging, tops[0])):
                raise RuntimeError("templates download: unexpected archive layout")
            tree = os.path.join(staging, tops[0])
            if not cls._templates_usable(tree):
                raise RuntimeError("templates download: no templates in the archive")
            cls._write_templates_stamp(tree, tag)
            if os.path.exists(dest):
                old = tempfile.mkdtemp(prefix=".old-", dir=parent)
                os.rmdir(old)
                os.replace(dest, old)
            try:
                os.replace(tree, dest)
            except OSError:
                if old and not os.path.exists(dest):
                    os.replace(old, dest)
                    old = None
                raise
        finally:
            for path in (part,):
                try:
                    os.remove(path)
                except OSError:
                    pass
            for d in (staging, old):
                if d:
                    shutil.rmtree(d, ignore_errors=True)

    @staticmethod
    def _write_templates_stamp(root: str, tag: str) -> None:
        with open(os.path.join(root, TEMPLATES_STAMP), "w") as fh:
            fh.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + tag + "\n")

    @staticmethod
    def _installed_templates_tag(root: str) -> Optional[str]:
        try:
            with open(os.path.join(root, TEMPLATES_STAMP), encoding="utf-8") as fh:
                parts = fh.read().split()
        except OSError:
            return None
        return parts[1] if len(parts) > 1 else None

    @staticmethod
    def _install_ignore_file(root: str) -> None:
        """The engine reads its default ignore list from its config folder."""
        src = os.path.join(root, externals.WEB_ENGINE_IGNORE_FILE)
        if not os.path.isfile(src):
            return
        cfg = os.path.dirname(templates_config_path())
        try:
            os.makedirs(cfg, exist_ok=True)
            shutil.copyfile(src, os.path.join(cfg, externals.WEB_ENGINE_IGNORE_FILE))
        except OSError as e:
            logger.info(f"web templates ignore list not copied: {e}")

    def _install_templates(self) -> bool:
        """Install or update the templates in Narvy's folder, from GitHub only. No target is
        involved. True when the folder is usable afterwards."""
        dest = templates_dir()
        try:
            tag = self._latest_templates_tag()
            if self._templates_usable(dest) and self._installed_templates_tag(dest) == tag:
                self._write_templates_stamp(dest, tag)
            else:
                self._download_templates(tag, dest)
        except Exception as e:
            # A network error message carries the download URL; say only what failed.
            reason = str(e) if isinstance(e, RuntimeError) else type(e).__name__
            logger.warning(f"Web templates install failed: {reason}")
            return False
        if not self._templates_usable(dest):
            logger.warning(f"Web templates install left no templates in {dest}")
            return False
        self._install_ignore_file(dest)
        return True

    def _prepare_templates(self):
        """(templates root or None, warning or None). Installs the templates when none are
        usable; refreshes them in Narvy's folder when older than TEMPLATES_MAX_AGE_DAYS.
        A folder the user set is used as it is."""
        root = self._resolve_templates_root()
        if root is None:
            return (templates_dir() if self._install_templates() else None), None
        if root == self._explicit_templates_root():
            return root, None
        age = self._templates_age_days(root)
        if age <= TEMPLATES_MAX_AGE_DAYS:
            return root, None
        if self._install_templates():
            return templates_dir(), None
        return root, (f"The web templates could not be updated; this scan used the installed "
                      f"templates, last updated {int(age)} days ago.")

    def scan(
        self,
        target: str,
        rate_limit: int = DEFAULT_RATE_LIMIT,
        timeout: int = REQUEST_TIMEOUT,
        retries: int = RETRIES,
        severity: Optional[List[str]] = None,
        active: bool = False,
    ) -> Dict:
        """Run a web engine scan. Active mode sends real payloads: only use it on targets you may test."""
        # Without the machine's resolvers the engine falls back to public ones and sends them
        # the target's name: no scan then.
        resolvers = system_resolvers()
        if not resolvers:
            return {"success": False, "findings": [], "error": NO_RESOLVER_ERROR}
        try:
            _ssrf_validate(target)
        except _SSRFBlocked as e:
            logger.warning(f"SSRF guard blocked target {target}: {e}")
            return {"success": False, "error": f"ssrf-blocked: {e}", "findings": []}

        redirect = self._resolve_redirect_target(target)
        scan_target = redirect["url"]
        redirect_note = redirect["note"]

        templates_root, templates_note = self._prepare_templates()
        if templates_root is None:
            return {"success": False, "findings": [],
                    "error": ("the web templates could not be installed, so nothing was scanned. "
                              "Check that github.com is reachable and run web-scan again.")}

        if active:
            # Never the engine's whole set: it holds templates for other ports and protocols.
            https_target = urlparse(scan_target).scheme.lower() == "https"
            templates = self._filter_active_templates(templates_root, https_target)
            sev = severity or ["info", "low", "medium", "high", "critical"]
            if not templates:
                return {"success": False, "findings": [],
                        "error": (f"no template was found in {templates_root}, so nothing "
                                  f"was scanned. Delete that folder and run web-scan again.")}
        else:
            templates = [t for t in PASSIVE_TEMPLATES if not self._is_active_template(t)]
            templates = self._filter_get_only_templates(templates, templates_root)
            sev = severity or DEFAULT_SEVERITY
            if not templates:
                # No -t would make the engine run every template, active ones included.
                return {"success": False, "findings": [],
                        "error": (f"no passive template was found in {templates_root}, so nothing "
                                  f"was scanned. Delete that folder and run web-scan again.")}

        # The engine's own resolvers are public ones: it would send the target's name (and any
        # name it looks up) to them. The machine's resolvers are used instead.
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("".join(r + "\n" for r in resolvers))
            resolvers_file = f.name

        def build_cmd(templates_list, output_file, rate, concurrency, resp_dir, error_log):
            cmd = [
                self.web_engine_bin,
                "-u", scan_target,
                "-jle", output_file,
                "-rate-limit", str(rate),
                "-timeout", str(timeout),
                "-retries", str(retries),
                "-c", str(concurrency),
                "-silent",
                "-no-interactsh",
                # Never follow a redirect to a new host.
                "-disable-redirects",
                "-severity", ",".join(sev),
                "-exclude-tags", ",".join(EXCLUDE_TAGS + (["fuzzing", "brute-force", "intrusive"] if active else [])),
                # Every answer and every failed request, so throttled or unanswered checks are
                # known: the engine itself treats a 429 as an answer and a timeout as no match.
                "-store-resp", "-store-resp-dir", resp_dir,
                "-elog", error_log,
            ]
            cmd.extend(["-t", templates_list])
            if resolvers_file:
                cmd.extend(["-r", resolvers_file])
            # Its config lives under Narvy's folder, so name the templates dir every run.
            cmd.extend([externals.WEB_ENGINE_TEMPLATES_DIR_FLAG, templates_root,
                        externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG])
            return cmd

        def run_round(round_templates, rate, concurrency, budget):
            """One engine run. (round dict, error dict or None)."""
            with tempfile.NamedTemporaryFile(mode="w+", suffix=".json", delete=False) as f:
                output_file = f.name
            with tempfile.NamedTemporaryFile(mode="w+", suffix=".elog", delete=False) as f:
                error_log = f.name
            # One template per line: thousands of paths do not fit a command line everywhere.
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as f:
                f.write("".join(t + "\n" for t in round_templates))
                templates_list = f.name
            resp_dir = tempfile.mkdtemp(prefix="narvy-web-resp-")
            cmd = build_cmd(templates_list, output_file, rate, concurrency, resp_dir, error_log)
            logger.info(f"Web engine {'active' if active else 'passive'} scan: {' '.join(cmd[1:])}")
            drain = AnswerDrain(resp_dir)
            stop = threading.Event()
            drainer = threading.Thread(target=drain.run, args=(stop,), daemon=True)
            try:
                drainer.start()
                try:
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=budget, env=web_engine_env(),
                    )
                except subprocess.TimeoutExpired:
                    logger.error(f"Web engine scan timed out after {budget}s")
                    return None, {"timeout": budget, "n": len(round_templates), "rate": rate}
                except Exception as e:
                    return None, {"error": "the web engine could not run", "stderr": repr(e)}
                raws = []
                if os.path.exists(output_file) and os.path.getsize(output_file) > 0:
                    with open(output_file, "r") as fh:
                        for line in fh:
                            if not line.strip():
                                continue
                            try:
                                raws.append(json.loads(line))
                            except json.JSONDecodeError:
                                logger.warning(f"Failed to parse web engine output line: {line[:100]}")
                stop.set()
                drainer.join()
                return {
                    "raws": raws,
                    "returncode": proc.returncode,
                    "stderr": proc.stderr,
                    "answers": drain.finish(),
                    "errors": read_error_log(error_log),
                }, None
            finally:
                stop.set()
                if drainer.is_alive():
                    drainer.join(timeout=10)
                logger.info(f"stored answers peaked at {drain.peak_bytes} bytes")
                self._safe_unlink(output_file)
                self._safe_unlink(templates_list)
                self._safe_unlink(error_log)
                shutil.rmtree(resp_dir, ignore_errors=True)

        # Active templates send several requests each: size the timeout off a set estimate.
        subprocess_timeout = compute_subprocess_timeout(ACTIVE_REQUEST_ESTIMATE if active else len(templates), rate_limit)
        if subprocess_timeout > SUBPROCESS_TIMEOUT:
            logger.info(
                f"Web engine subprocess budget raised to {subprocess_timeout}s "
                f"({len(templates)} templates at {rate_limit} req/s needs at least "
                f"{len(templates) // max(rate_limit, 1)}s; the {SUBPROCESS_TIMEOUT}s "
                f"default would have guaranteed a timeout)"
            )

        # A SIGTERM ends the scan through the cleanup below (engine killed, stored answers and
        # temp files removed) instead of leaving them behind.
        term_installed, previous_term = False, None
        if threading.current_thread() is threading.main_thread():
            previous_term = signal.signal(signal.SIGTERM, _exit_on_sigterm)
            term_installed = True
        try:
            first, failure = run_round(templates, rate_limit, ENGINE_CONCURRENCY, subprocess_timeout)
            if failure is not None:
                if "timeout" in failure:
                    return {
                        "success": False,
                        "error": (
                            f"scan timed out after {subprocess_timeout}s "
                            f"({str(len(templates)) + (' active' if active else ' passive') + ' templates'} "
                            f"at --rate-limit {rate_limit} req/s)."
                            + (" Raise --rate-limit if the target can take it." if rate_limit < MAX_RATE_LIMIT else "")
                        ),
                        "findings": [],
                    }
                return {"success": False, "findings": [], **failure}

            # A failed run with nothing written must not read as a clean target.
            if first["returncode"] != 0 and not first["raws"]:
                return {"success": False,
                        "error": f"the web engine stopped with exit code {first['returncode']}",
                        "stderr": first["stderr"], "findings": []}

            rounds = [first]
            ledger = AnswerLedger()
            ledger.record(first, templates)
            rate = rate_limit
            for _ in range(THROTTLE_RETRY_ROUNDS):
                again = ledger.to_rerun(templates)
                if not again:
                    break
                next_rate = ledger.next_rate(rate)
                est_requests = int(len(again) * ledger.requests_per_check()) + 1
                if est_requests / next_rate > THROTTLE_RETRY_MAX_SECONDS:
                    logger.info(f"scan: {len(again)} check(s) still throttled or unanswered; a re-run "
                                f"at {next_rate} req/s would take over {THROTTLE_RETRY_MAX_SECONDS}s, "
                                f"not done")
                    break
                rate = next_rate
                wait = ledger.wait_seconds()
                logger.info(f"scan: {len(again)} check(s) were throttled or unanswered; waiting "
                            f"{wait}s, then running them again at {rate} req/s")
                self._say(f"The target {ledger.lost_kind()} part of the scan: running {len(again)} check"
                          f"{'s' if len(again) != 1 else ''} again at {rate} req/s "
                          f"(about {max(1, round((wait + est_requests / rate) / 60))} min).")
                time.sleep(wait)
                budget = compute_subprocess_timeout(est_requests, rate)
                nxt, failure = run_round(again, rate, THROTTLE_RETRY_CONCURRENCY, budget)
                if failure is not None:
                    logger.warning(f"scan: re-run of throttled checks failed: {failure}")
                    break
                rounds.append(nxt)
                ledger.record(nxt, again)
        finally:
            self._safe_unlink(resolvers_file)
            if term_installed:
                signal.signal(signal.SIGTERM, previous_term if previous_term is not None else signal.SIG_DFL)

        findings = []
        for rnd in rounds:
            for raw in rnd["raws"]:
                template_id = (raw.get("template-id") or "").lower()
                matcher_name = (raw.get("matcher-name") or "").lower()
                if (template_id == "http-missing-security-headers"
                        and matcher_name in self._IGNORED_HEADER_MATCHERS):
                    continue
                # A match on a throttle page is about the throttle, not the site: dropped. A 503
                # page counts as one when the target throttles with 503s, or when the check
                # got a real answer later.
                status = _raw_answer_status(raw)
                if ledger.throttle_answer(status) or (
                        status in THROTTLE_STATUSES and ledger.answered(template_id)):
                    continue
                findings.append(self._parse_web_engine_finding(raw))
        result = rounds[-1]
        throttle = ledger.summary(len(rounds) - 1, rate_limit, rate)
        findings = self._validate_missing_header_findings(scan_target, findings)
        findings = self._dedup_findings(findings)
        findings = self._suppress_stale_eol_fp(findings)
        findings = self._suppress_uncorroborated_tech_eol(findings)

        notes = coverage_notes(throttle)
        out = {
            "success": True,
            "findings": findings,
            "total_findings": len(findings),
            "stderr": result["stderr"],
            "returncode": result["returncode"],
            "target": target,
            "scanned_url": scan_target,
            "redirect_note": redirect_note,
            "coverage_incomplete": bool(redirect.get("coverage_incomplete", False) or notes),
            "coverage_notes": notes,
            "throttle": throttle,
            "throttle_note": recovered_note(throttle),
            "degraded": False,
            "degraded_reason": None,
            "templates_note": templates_note,
        }

        # A zero-finding result is the only one a rate-limiter can fake.
        if not findings:
            probe = self._probe_rate_limited(scan_target)
            if probe["limited"]:
                reason = (
                    f"target is rate-limiting/blocking the scanner - {len(probe['blocked'])} "
                    f"of {len(probe['statuses'])} verification requests to {scan_target} came "
                    f"back HTTP {'/'.join(str(s) for s in sorted(set(probe['blocked'])))}. "
                    f"This run could not reach real content, so it is inconclusive. Run it "
                    f"from the Narvy platform (allowlisted egress + the full active engine), "
                    f"or re-run with a lower --rate-limit."
                )
                out["degraded"] = True
                out["degraded_reason"] = reason
                out["success"] = False
                out["error"] = reason
                logger.warning(f"scan: {reason}")
            elif probe["unreachable"]:
                reason = (
                    f"target never answered - all {self._RATE_LIMIT_PROBES} verification "
                    f"requests to {scan_target} failed to get any HTTP response at all "
                    f"(connection refused/timed out/DNS or TLS failure). The web engine's requests "
                    f"were dropped the same way, so nothing was scanned and this run is "
                    f"inconclusive. Run it from the Narvy platform (different network "
                    f"egress), or check the host is up and reachable from this machine "
                    f"(proxy/firewall/egress rules), and that the scheme and port are right."
                )
                out["degraded"] = True
                out["degraded_reason"] = reason
                out["success"] = False
                out["error"] = reason
                logger.warning(f"scan: {reason}")
        return out

    @staticmethod
    def _safe_unlink(path):
        if not path:
            return
        try:
            os.unlink(path)
        except OSError:
            pass

    _EOL_CURRENT_FLOOR = {
        "nginx": (1, 24),
        "apache": (2, 4),
        "httpd": (2, 4),
        "openssh": (9, 0),
        "php": (8, 1),
        "openssl": (3, 0),
    }

    @staticmethod
    def _suppress_stale_eol_fp(findings: List[Dict]) -> List[Dict]:
        kept: List[Dict] = []
        for f in findings:
            tag_blob = " ".join([
                str(f.get("title", "")), str(f.get("template_id", "")),
                " ".join(f.get("tags", []) or []),
            ]).lower()
            is_eol = ("end of life" in tag_blob or "end-of-life" in tag_blob
                      or "eol" in tag_blob)
            if is_eol and not f.get("cve_id"):
                text = " ".join([
                    str(f.get("title", "")), str(f.get("description", "")),
                    " ".join(str(x) for x in (f.get("evidence") or [])),
                ]).lower()
                soft = next((s for s in WebEngineScanner._EOL_CURRENT_FLOOR if s in text), None)
                m = re.search(r"(\d+)\.(\d+)", text)
                if soft and m:
                    ver = (int(m.group(1)), int(m.group(2)))
                    if ver >= WebEngineScanner._EOL_CURRENT_FLOOR[soft]:
                        continue
            kept.append(f)
        return kept

    # Require independent evidence of the technology before reporting an EOL finding.
    _EOL_REQUIRES_EVIDENCE = {
        "wordpress-eol": (
            "wp-content", "wp-includes", "wp-json", "/wp-admin",
            'content="wordpress', "content='wordpress",
        ),
    }

    @classmethod
    def _suppress_uncorroborated_tech_eol(cls, findings: List[Dict]) -> List[Dict]:
        """Drop EOL findings when the response shows no evidence the technology is present."""
        kept: List[Dict] = []
        for f in findings:
            required = cls._EOL_REQUIRES_EVIDENCE.get((f.get("template_id") or "").lower())
            if required:
                haystack = " ".join([
                    str(f.get("response_raw", "")), str(f.get("request_raw", "")),
                    str(f.get("description", "")),
                    " ".join(str(x) for x in (f.get("evidence") or [])),
                ]).lower()
                if not any(token in haystack for token in required):
                    continue
            kept.append(f)
        return kept

    @staticmethod
    def _dedup_findings(findings: List[Dict]) -> List[Dict]:
        seen = set()
        deduped: List[Dict] = []
        for f in findings:
            key = (
                (f.get("template_id") or "").lower(),
                (f.get("matcher_name") or "").lower(),
                f.get("url") or "",
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(f)
        return deduped

    _IGNORED_HEADER_MATCHERS = {
        "clear-site-data",
        "x-permitted-cross-domain-policies",
        "cross-origin-embedder-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "missing-content-type",
        "content-type-charset-specification",
    }

    _MATCHER_TO_HEADER = {
        "strict-transport-security": "Strict-Transport-Security",
        "content-security-policy": "Content-Security-Policy",
        "permissions-policy": "Permissions-Policy",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "referrer-policy": "Referrer-Policy",
    }

    @classmethod
    def missing_header_name(cls, finding: Dict) -> Optional[str]:
        """Name of the header a missing-security-header finding is about, else None."""
        if (finding.get("template_id") or "").lower() != "http-missing-security-headers":
            return None
        matcher = (finding.get("matcher_name") or "").strip().lower()
        if not matcher:
            return None
        return cls._MATCHER_TO_HEADER.get(matcher) or "-".join(
            w.upper() if w in ("xss", "dns", "csp") else w.capitalize() for w in matcher.split("-"))

    _WAF_CHALLENGE_HEADERS = {
        "x-vercel-mitigated", "x-vercel-challenge-token", "cf-mitigated",
        "cf-chl-bypass", "x-amz-cf-id", "x-akamai-edgescape",
        "x-akamai-bot-manager-action", "server-timing",
    }

    _BROWSER_UA = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/16.0 Safari/605.1.15"
    )

    @classmethod
    def _is_waf_challenge(cls, status_code: int, headers: Dict, body: str = "") -> bool:
        try:
            hkeys = {k.lower() for k in headers.keys()}
        except Exception:
            return False
        for marker in ("x-vercel-mitigated", "cf-mitigated", "x-vercel-challenge-token",
                       "cf-chl-bypass", "x-akamai-bot-manager-action"):
            if marker in hkeys:
                return True
        # A 429 is always an edge response, never the origin page; no body heuristic needed.
        if status_code == 429:
            return True
        if status_code in (403, 503):
            body_lc = (body or "").lower()
            if any(token in body_lc for token in (
                    "vercel security checkpoint", "attention required", "just a moment",
                    "cloudflare", "access denied", "cf-browser-verification",
                    "challenge-platform")):
                return True
            if len(body or "") < 200 and ("server" in hkeys):
                return True
        return False

    @staticmethod
    def _parse_raw_http_response(raw: str):
        if not raw or not isinstance(raw, str):
            return None, {}, ""
        sep = "\r\n\r\n" if "\r\n\r\n" in raw else ("\n\n" if "\n\n" in raw else None)
        if sep is None:
            head, body = raw, ""
        else:
            head, _, body = raw.partition(sep)
        head = head.replace("\r\n", "\n")
        lines = head.split("\n")
        if not lines:
            return None, {}, body
        status_line = lines[0]
        status_code = None
        try:
            parts = status_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
        except Exception:
            status_code = None
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
        return status_code, headers, body

    def _validate_missing_header_findings(self, target: str, findings: List[Dict]) -> List[Dict]:
        """Re-check missing-header findings; drop them if the header is there or it's a WAF page."""
        if not findings:
            return findings
        header_findings = [
            f for f in findings
            if (f.get("template_id") or "").lower() == "http-missing-security-headers"
        ]
        if not header_findings:
            return findings

        live_fetch_done = False
        live_status = None
        live_headers: Dict = {}
        live_body = ""
        live_failed = False

        def _do_live_fetch():
            nonlocal live_fetch_done, live_status, live_headers, live_body, live_failed
            if live_fetch_done:
                return
            live_fetch_done = True
            try:
                # `target` may be re-pointed since scan() entry, so re-guard this fetch.
                from .ssrf_guard import safe_get as _ssrf_safe_get
                resp = _ssrf_safe_get(
                    target, timeout=10, verify=False,
                    headers={
                        "User-Agent": self._BROWSER_UA,
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        "Accept-Language": "en-US,en;q=0.9",
                    },
                )
                live_status = resp.status_code
                live_headers = dict(resp.headers)
                live_body = (resp.text or "")[:4096]
            except Exception as e:
                live_failed = True
                logger.warning(f"Header re-validation live fetch failed for {target}: {e}")

        kept: List[Dict] = []
        for f in findings:
            tid = (f.get("template_id") or "").lower()
            if tid != "http-missing-security-headers":
                kept.append(f)
                continue

            matcher = (f.get("matcher_name") or "").lower()
            header_name = self._MATCHER_TO_HEADER.get(matcher)
            if not header_name:
                kept.append(f)
                continue

            web_engine_resp_raw = f.get("response_raw") or ""
            n_status, n_headers, n_body = self._parse_raw_http_response(web_engine_resp_raw)

            if n_status is not None:
                if self._is_waf_challenge(n_status, n_headers, n_body):
                    continue
                hl = {k.lower(): v for k, v in n_headers.items()}
                if hl.get(header_name.lower(), ""):
                    continue
                kept.append(f)
                continue

            _do_live_fetch()
            if live_failed:
                kept.append(f)
                continue
            if self._is_waf_challenge(live_status or 0, live_headers, live_body):
                continue
            hl_live = {k.lower(): v for k, v in live_headers.items()}
            if hl_live.get(header_name.lower(), ""):
                continue
            kept.append(f)

        return kept

    def _parse_web_engine_finding(self, raw: Dict) -> Dict:
        info = raw.get("info", {})
        matched_at = raw.get("matched-at", raw.get("matched", ""))

        severity_map = {
            "critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "info", "unknown": "info",
        }
        severity = severity_map.get(info.get("severity", "unknown").lower(), "info")

        title = info.get("name", "").lower()
        template_id = raw.get("template-id", "").lower()
        matcher_name = raw.get("matcher-name", "").lower()
        cwe_id = None
        cve_id = None
        classification = info.get("classification", {})
        if classification:
            cwe_id = classification.get("cwe-id", [None])[0] if classification.get("cwe-id") else None
            cve_id = classification.get("cve-id", [None])[0] if classification.get("cve-id") else None

        tags = info.get("tags", [])
        category = self._determine_category(tags)

        extracted = raw.get("extracted-results") or []
        severity = self._upgrade_severity_if_needed(
            severity,
            title,
            template_id,
            matcher_name,
            tags=tags,
            template_path=str(raw.get("template") or raw.get("template-path") or ""),
            has_evidence=bool(extracted),
        )

        return {
            "source": "narvy-web",
            "template_id": raw.get("template-id", "unknown"),
            "template": raw.get("template", "unknown"),
            "title": self._TITLE_BY_TEMPLATE.get(template_id) or info.get("name", "Unknown Vulnerability"),
            "description": info.get("description", ""),
            "severity": severity,
            "category": category,
            "cwe_id": cwe_id,
            "cve_id": cve_id,
            "url": matched_at,
            "method": raw.get("type", "http").upper(),
            "request_raw": raw.get("request", ""),
            "response_raw": raw.get("response", ""),
            "evidence": raw.get("extracted-results", []),
            "matcher_name": raw.get("matcher-name", ""),
            "references": info.get("reference", []) if isinstance(info.get("reference"), list) else (
                [info.get("reference")] if info.get("reference") else []),
            "tags": tags,
            "remediation": info.get("remediation", ""),
            "metadata": raw.get("meta", {}),
        }

    def _determine_category(self, tags: List[str]) -> str:
        category_map = {
            "injection": ["sqli", "xss", "xxe", "ssti", "idor", "lfi", "rfi", "cmdi"],
            "broken_access_control": ["idor", "traversal", "auth-bypass", "unauth"],
            "cryptographic_failures": ["ssl", "tls", "weak-crypto", "exposed-keys"],
            "security_misconfiguration": ["misconfig", "default-login", "exposure", "config"],
            "vulnerable_components": ["cve", "outdated", "eol"],
            "auth_failures": ["auth", "authentication", "session", "jwt"],
            "ssrf": ["ssrf"],
            "information_disclosure": ["disclosure", "exposure", "sensitive-data", "debug"],
            "api_security": ["api", "graphql", "rest"],
        }
        tags_lower = [t.lower() for t in tags]
        for category, keywords in category_map.items():
            if any(keyword in tag for keyword in keywords for tag in tags_lower):
                return category
        return "other"

    # Secret-finding promotion needs a secret word and is vetoed by a public-identifier word.
    _SECRET_WORDS = (
        "secret", "password", "passwd", "credential",
        "token", "api key", "api-key", "apikey",
        "access key", "access-key", "accesskey",
        "private key", "private-key", "privatekey",
    )
    _PUBLIC_IDENTIFIER_WORDS = (
        "client id", "client-id", "clientid",
        "account id", "account-id", "accountid",
        "public key", "public-key", "publickey",
        "key id", "key-id", "keyid",
    )

    @classmethod
    def _is_credential_exposure(cls, title: str, template_id: str) -> bool:
        """True iff the template reports secret material, not a public identifier (title lowercase)."""
        blob = f"{title} {template_id}".lower().replace("_", "-")
        if any(w in blob for w in cls._PUBLIC_IDENTIFIER_WORDS):
            return False
        return any(w in blob for w in cls._SECRET_WORDS)

    @staticmethod
    def _is_exposure_finding(title: str, tags, template_path: str) -> bool:
        """True iff the finding exposes something not meant to be public (judged on tags/path/title)."""
        if "exposed" in title or "exposure" in title:
            return True
        try:
            tag_blob = " ".join(str(t).lower() for t in (tags or []))
        except Exception:
            tag_blob = ""
        if "exposure" in tag_blob or "disclosure" in tag_blob:
            return True
        return "/exposures/" in (template_path or "").lower()

    def _upgrade_severity_if_needed(
        self,
        severity: str,
        title: str,
        template_id: str,
        matcher_name: str,
        tags=None,
        template_path: str = "",
        has_evidence: bool = False,
    ) -> str:
        """Raise 'info' exposure findings that carry real risk."""
        if severity != "info":
            return severity

        if ("missing" in title and "header" in title) or template_id == "http-missing-security-headers":
            blob = f"{title} {matcher_name} {template_id}"
            if "strict-transport" in blob or "hsts" in blob:
                return "medium"
            if "content-security-policy" in blob or "csp" in blob:
                return "low"
            if "x-frame" in blob or "frame-options" in blob:
                return "low"
            if "content-type-options" in blob or "nosniff" in blob:
                return "low"
            if "referrer-policy" in blob:
                return "low"
            if "permissions-policy" in blob or "feature-policy" in blob:
                return "low"
            return "low"

        is_exposure = self._is_exposure_finding(title, tags, template_path)

        if is_exposure and has_evidence and self._is_credential_exposure(title, template_id):
            return "high"

        if "exposed" in title or "exposure" in title:
            if ".git" in title or "git" in template_id:
                return "high"
            # The dot is required: a bare "env" matches unrelated templates.
            if ".env" in title or ".env" in template_id or "dotenv" in template_id:
                return "critical"
            if "backup" in title or "backup" in template_id:
                return "medium"
            if "config" in title or "phpinfo" in title:
                return "medium"
            return "low"

        # Tag/path-detected exposure whose title never says "exposed".
        if is_exposure:
            if "backup" in title or "backup" in template_id:
                return "medium"
            if "config" in title or "phpinfo" in title:
                return "medium"
            return "low"

        if "default" in title and ("login" in title or "credential" in title or "password" in title):
            return "high"

        if "version" in title or "server" in title:
            return "info"

        if "cookie" in title:
            if "samesite" in title or "secure" in title or "httponly" in title:
                return "low"

        return severity
