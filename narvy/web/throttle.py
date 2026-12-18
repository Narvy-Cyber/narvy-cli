"""Which web checks got a real answer from the target.

The engine counts an HTTP 429 as an answer and a timed-out request as "no match", so a
throttled or unreachable target loses findings without any error. Every answer (stored by
the engine) and every failed request (its error log) is read here, per check, so the scan
can run the throttled checks again more slowly and say which ones never got a real answer.
"""

import json
import os
import re
import time
from typing import Dict, Iterable, List, Optional

# 429 is a throttle. 503 is the other answer rate limiters use, but a page can also really
# answer 503, so a few of them do not mark a scan incomplete (same floor as the platform).
THROTTLE_STATUSES = (429, 503)
SERVICE_UNAVAILABLE_MIN = 10

THROTTLE_RETRY_ROUNDS = 2
# A re-run goes at 80% of the rate the target really answered at in the run before (the rate
# times the share of real answers), at most half the previous rate, at least a tenth of it.
THROTTLE_RETRY_HEADROOM = 0.8
# The rate limit sets the pace; fewer checks in parallel would only add the target's latency.
THROTTLE_RETRY_CONCURRENCY = 25
# A re-run slower than this is not started; what it would have covered is reported instead.
THROTTLE_RETRY_MAX_SECONDS = 600
THROTTLE_WAIT_DEFAULT = 10
THROTTLE_WAIT_CAP = 60
# The engine stops scanning a host after this many failed requests (its default).
ENGINE_MAX_HOST_ERRORS = 30

_RESPONSE_DUMP = re.compile(
    r"^\[([^\]\r\n]+)\] Dumped HTTP response[^\r\n]*\r?\n(?:[ \t]*\r?\n)*HTTP/[0-9.]+ (\d{3})",
    re.M)
_RETRY_AFTER = re.compile(r"^Retry-After:[ \t]*(\d{1,6})[ \t]*\r?$", re.M | re.I)
_TEMPLATE_ID = re.compile(r"^id:[ \t]*['\"]?([A-Za-z0-9_.-]+)", re.M)
_STATUS_LINE = re.compile(r"\AHTTP/[0-9.]+ (\d{3})")


def _parse_dumps(text: str, by_id: Dict[str, Dict[int, int]], retry_after: Optional[int]) -> Optional[int]:
    """Count the answers dumped in `text` into `by_id`; the largest Retry-After seen."""
    matches = list(_RESPONSE_DUMP.finditer(text))
    for i, m in enumerate(matches):
        tid = m.group(1).strip().lower()
        status = int(m.group(2))
        counts = by_id.setdefault(tid, {})
        counts[status] = counts.get(status, 0) + 1
        if status in THROTTLE_STATUSES:
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            head = text[m.end():end].split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
            ra = _RETRY_AFTER.search(head)
            if ra:
                retry_after = max(retry_after or 0, int(ra.group(1)))
    return retry_after


def read_stored_answers(resp_dir: str) -> Dict:
    """{"by_id": {template_id: {status: count}}, "retry_after": max seconds or None}."""
    drain = AnswerDrain(resp_dir, delete=False)
    return drain.finish()


class AnswerDrain:
    """Reads the answers the engine stores, and deletes each file once read, so the folder
    never holds more than a few seconds of answers."""

    INTERVAL = 2.0
    # A file written less than this long ago may still be being written: left for later.
    MIN_AGE = 1.0

    def __init__(self, resp_dir: str, delete: bool = True):
        self.resp_dir = resp_dir
        self.delete = delete
        self.by_id: Dict[str, Dict[int, int]] = {}
        self.retry_after: Optional[int] = None
        self.peak_bytes = 0

    def drain(self, min_age: float = 0.0) -> None:
        now = time.time()
        held = 0
        for dirpath, _dirs, files in os.walk(self.resp_dir or ""):
            for name in files:
                path = os.path.join(dirpath, name)
                try:
                    st = os.stat(path)
                    held += st.st_size
                    if min_age and now - st.st_mtime < min_age:
                        continue
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    if self.delete:
                        os.unlink(path)
                except OSError:
                    continue
                self.retry_after = _parse_dumps(text, self.by_id, self.retry_after)
        self.peak_bytes = max(self.peak_bytes, held)

    def run(self, stop) -> None:
        """Drain every INTERVAL seconds until `stop` (a threading.Event) is set."""
        while not stop.wait(self.INTERVAL):
            self.drain(self.MIN_AGE)

    def finish(self) -> Dict:
        self.drain(0.0)
        return {"by_id": self.by_id, "retry_after": self.retry_after}


# Error log entries of these protocols are about HTTP requests; a refused TLS handshake of a
# TLS check is that check's answer, not a lost request.
_HTTP_ERROR_TYPES = ("http", "")


def read_error_log(path: str) -> Dict[str, int]:
    """{template path: failed HTTP request count} from the engine's error log."""
    out: Dict[str, int] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    tpl = str(entry.get("template") or "")
                    kind = str(entry.get("type") or "").lower()
                except (ValueError, AttributeError):
                    tpl, kind = "", ""
                if kind not in _HTTP_ERROR_TYPES:
                    continue
                out[tpl] = out.get(tpl, 0) + 1
    except OSError:
        pass
    return out


_PROTOCOL_KEY = re.compile(r"^([a-z]+):", re.M)
_HTTP_KEYS = {"http", "requests"}
_OTHER_PROTOCOL_KEYS = {"ssl", "network", "tcp", "dns", "file", "headless", "websocket", "whois",
                        "code", "javascript", "workflows"}


def template_is_http(path: str) -> bool:
    """The template sends HTTP requests only (its answers are what the ledger can see)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            keys = set(_PROTOCOL_KEY.findall(fh.read()))
    except OSError:
        return True
    return bool(keys & _HTTP_KEYS) and not (keys & _OTHER_PROTOCOL_KEYS)


def raw_answer_status(raw: Dict) -> Optional[int]:
    """HTTP status of the answer a finding was matched on, when the engine kept it."""
    m = _STATUS_LINE.match(str(raw.get("response") or "").lstrip())
    return int(m.group(1)) if m else None


def template_id(path: str) -> str:
    """The `id:` of a template file; the file name when it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            m = _TEMPLATE_ID.search(fh.read(8192))
        if m:
            return m.group(1).lower()
    except OSError:
        pass
    return os.path.splitext(os.path.basename(path))[0].lower()


class AnswerLedger:
    """Per check: what the target answered in the last run of that check."""

    def __init__(self):
        self._ids: Dict[str, str] = {}
        self._state: Dict[str, Dict] = {}
        self._retry_after: Optional[int] = None
        self.first_round_throttled = 0
        self.last_real_share = 1.0
        self.lost_per_round: List[int] = []
        self._shared = {"answers": 0, "429": 0, "503": 0, "errors": 0}
        self._http: Dict[str, bool] = {}
        self.last_round_errors = 0
        self.first_round_503 = 0

    def _id(self, path: str) -> str:
        key = os.path.realpath(path)
        if key not in self._ids:
            self._ids[key] = template_id(path)
        return self._ids[key]

    def _is_http(self, path: str) -> bool:
        key = os.path.realpath(path)
        if key not in self._http:
            self._http[key] = template_is_http(path)
        return self._http[key]

    def record(self, rnd: Dict, round_templates: Iterable[str]) -> None:
        # Only HTTP checks: a TLS or other non-HTTP check has no stored HTTP answer, and a
        # refused handshake is its answer.
        round_templates = [p for p in round_templates if self._is_http(p)]
        answers = (rnd.get("answers") or {}).get("by_id") or {}
        errors = rnd.get("errors") or {}
        known = {self._id(p) for p in round_templates}
        errors_by_id: Dict[str, int] = {}
        # The engine sends one request for checks that would send the same one, and files the
        # answer (or the failure) under the group, not under a check.
        shared = {"answers": 0, "429": 0, "503": 0, "errors": 0}
        for path, n in errors.items():
            tid = self._id(path) if path else ""
            if tid in known:
                errors_by_id[tid] = errors_by_id.get(tid, 0) + n
            else:
                shared["errors"] += n
        for tid, codes in answers.items():
            if tid not in known:
                shared["answers"] += sum(codes.values())
                shared["429"] += codes.get(429, 0)
                shared["503"] += codes.get(503, 0)
        shared_trouble = bool(shared["429"] or shared["503"] or shared["errors"])
        first = not self._state
        # Past its error budget the engine skips the host: checks with no answer never ran.
        stopped = sum(errors.values()) >= ENGINE_MAX_HOST_ERRORS
        silent = 0
        for path in round_templates:
            tid = self._id(path)
            codes = answers.get(tid) or {}
            n_answers = sum(codes.values())
            n_errors = errors_by_id.get(tid, 0)
            if not n_answers and not n_errors:
                silent += 1
                if stopped:
                    n_errors = 1
            self._state[tid] = {
                "path": path,
                "answers": n_answers,
                "429": codes.get(429, 0),
                "503": codes.get(503, 0),
                "errors": n_errors,
                # Its answer may be one of the shared ones that was throttled or failed.
                "shared": shared_trouble and not n_answers and not n_errors,
                # Answered through a shared request, every one of which got a real answer.
                "shared_ok": (not shared_trouble and bool(shared["answers"])
                              and not n_answers and not n_errors),
            }
        if silent:
            self._shared = shared
        self._retry_after = (rnd.get("answers") or {}).get("retry_after")
        self.last_round_errors = sum(errors.values())
        if first:
            self.first_round_503 = shared["503"] + sum(
                self._state[self._id(p)]["503"] for p in round_templates)
        sent = shared["answers"] + shared["errors"]
        real = shared["answers"] - shared["429"] - shared["503"]
        for path in round_templates:
            st = self._state[self._id(path)]
            sent += st["answers"] + st["errors"]
            real += st["answers"] - st["429"] - st["503"]
        self.last_real_share = (real / sent) if sent else 0.0
        self.lost_per_round.append(len(self._lost()))
        if first:
            self.first_round_throttled = len(self._lost())
            self.first_round_kind = self.lost_kind()

    @staticmethod
    def _is_lost(s: Dict) -> bool:
        return bool(s["429"] or s["503"] or s["errors"] or s["shared"])

    def lost_kind(self) -> str:
        """How the checks still without a real answer lost it: throttled, dropped or both."""
        lost = [x for x in self._state.values() if self._is_lost(x)]
        throttled = any(x["429"] or x["503"] for x in lost) or (
            any(x["shared"] for x in lost) and bool(self._shared["429"] or self._shared["503"]))
        dropped = any(x["errors"] for x in lost) or (
            any(x["shared"] for x in lost) and bool(self._shared["errors"]))
        if throttled and dropped:
            return "throttled or dropped"
        return "throttled" if throttled else "dropped"

    def _lost(self) -> List[str]:
        return [tid for tid, s in self._state.items() if self._is_lost(s)]

    def to_rerun(self, templates: Iterable[str]) -> List[str]:
        lost = set(self._lost())
        return [p for p in templates if self._id(p) in lost]

    def answered(self, tid: str) -> bool:
        """The check's last run got real answers only (no throttle, no failure)."""
        s = self._state.get((tid or "").lower())
        return bool(s) and (s["answers"] > 0 or s["shared_ok"]) and not self._is_lost(s)

    def next_rate(self, rate: int) -> int:
        """The rate of the next re-run, from the share of real answers in the last run."""
        rate = max(1, int(rate))
        measured = int(rate * self.last_real_share * THROTTLE_RETRY_HEADROOM)
        return max(1, rate // 10, min(rate // 2, measured))

    def requests_per_check(self) -> float:
        """Answers plus failures per check, over every check run so far (at least 1)."""
        s = list(self._state.values())
        if not s:
            return 1.0
        return max(1.0, sum(x["answers"] + x["errors"] for x in s) / len(s))

    def wait_seconds(self) -> int:
        ra = self._retry_after if self._retry_after is not None else THROTTLE_WAIT_DEFAULT
        return max(1, min(int(ra), THROTTLE_WAIT_CAP))

    def is_503_limiter(self) -> bool:
        """The target answered 503 to many checks of the first run: its 503s are throttling,
        not pages that really answer 503."""
        return self.first_round_503 >= SERVICE_UNAVAILABLE_MIN

    def throttle_answer(self, status: Optional[int]) -> bool:
        return status == 429 or (status == 503 and self.is_503_limiter())

    def summary(self, reruns: int, first_rate: int, last_rate: int) -> Dict:
        s = list(self._state.values())
        total_checks = len(s)
        sh = self._shared
        n429 = sum(x["429"] for x in s) + sh["429"]
        n503 = sum(x["503"] for x in s) + sh["503"]
        shared_checks = sum(1 for x in s if x["shared"])
        shared_throttled = bool(sh["429"] or sh["503"])
        return {
            "checks": int(total_checks),
            "first_pass_lost_checks": self.first_round_throttled,
            "first_pass_lost_kind": getattr(self, "first_round_kind", "throttled"),
            "lost_checks_per_run": list(self.lost_per_round),
            "reruns": int(reruns),
            "first_rate": int(first_rate),
            "last_rate": int(last_rate),
            "throttled_responses": n429 + n503,
            "responses_429": n429,
            "responses_503": n503,
            "throttled_checks": sum(1 for x in s if x["429"] or x["503"]),
            "failed_requests": sum(x["errors"] for x in s) + sh["errors"],
            "unanswered_checks": sum(1 for x in s if x["errors"] and not (x["429"] or x["503"])),
            # Checks that shared a request with others whose answer was lost: maybe affected.
            "shared_checks": shared_checks if shared_throttled else 0,
            "shared_unanswered_checks": 0 if shared_throttled else shared_checks,
            # Only when the last run stopped and checks are still without an answer.
            "engine_stopped": (self.last_round_errors >= ENGINE_MAX_HOST_ERRORS
                               and bool(self._lost())),
            "rate_limited": (n429 > 0 or n503 >= SERVICE_UNAVAILABLE_MIN
                             or (n503 > 0 and self.is_503_limiter())),
            "answers_seen": sum(x["answers"] for x in s) + sh["answers"],
        }


def coverage_notes(summary: Dict) -> List[Dict]:
    """Coverage gaps left after the re-runs, worded like the platform's coverage notes."""
    notes: List[Dict] = []
    total = summary.get("checks") or 0
    reruns = summary.get("reruns") or 0
    after = (f", even after {reruns} slower re-run{'s' if reruns != 1 else ''} "
             f"(down to {summary.get('last_rate')} req/s)") if reruns else ""
    if summary.get("rate_limited"):
        n = summary["throttled_responses"]
        k = summary["throttled_checks"] + (summary.get("shared_checks") or 0)
        upto = "Up to " if summary.get("shared_checks") else ""
        notes.append({
            "code": "rate_limited_by_target",
            "n": n,
            "checks": k,
            "message": (
                f"Incomplete coverage: the target rate-limited the scanner ({n} HTTP 429/503 "
                f"responses), so coverage is reduced. {upto}{k} of {total} checks got no real answer"
                f"{after}; for those checks, no finding does not mean clean. Run the scan again "
                f"later with a lower --rate-limit, or allow this machine's IP on the target."),
        })
    if summary.get("unanswered_checks") or summary.get("shared_unanswered_checks") \
            or summary.get("engine_stopped"):
        k = (summary.get("unanswered_checks") or 0) + (summary.get("shared_unanswered_checks") or 0)
        upto = "Up to " if summary.get("shared_unanswered_checks") else ""
        stopped = (" The target stopped answering, so the scanner skipped the checks left "
                   "after that point." if summary.get("engine_stopped") else "")
        notes.append({
            "code": "checks_unanswered",
            "n": summary.get("failed_requests") or 0,
            "checks": k,
            "message": (
                f"Incomplete coverage: {upto}{k} of {total} checks got no answer from the target "
                f"(timeouts or connection errors){after}; for those checks, no finding does "
                f"not mean clean.{stopped}"),
        })
    if total and not summary.get("answers_seen") and not notes:
        notes.append({
            "code": "answers_unverified",
            "n": 0,
            "checks": total,
            "message": ("Incomplete coverage: the scanner recorded no answer from the target, "
                        "so whether the checks reached it cannot be confirmed; no finding does "
                        "not mean clean."),
        })
    return notes


def recovered_note(summary: Dict) -> Optional[str]:
    """Said when throttled checks were run again and all got a real answer."""
    lost = summary.get("first_pass_lost_checks") or 0
    if not lost or any(summary.get(k) for k in (
            "rate_limited", "throttled_checks", "shared_checks", "unanswered_checks",
            "shared_unanswered_checks", "engine_stopped")):
        return None
    kind = summary.get("first_pass_lost_kind") or "throttled"
    if lost == 1:
        return (f"The target {kind} part of the scan; the check involved was run again at "
                f"{summary.get('last_rate')} req/s and got a real answer.")
    return (f"The target {kind} part of the scan; the {lost} checks involved were run again "
            f"at {summary.get('last_rate')} req/s and all got a real answer.")
