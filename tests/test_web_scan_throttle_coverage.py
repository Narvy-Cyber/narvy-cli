"""A throttled or unanswering target: throttled checks run again more slowly, and what never
got a real answer is reported as incomplete coverage, never as a complete scan."""
import argparse
import json
import os
import subprocess

import pytest

from narvy import main as cli_main
from narvy.web import scanner as web_scanner
from narvy.web import throttle
from narvy.web.scanner import WebEngineScanner

from narvy import externals as _ext

# Third-party tool names come from narvy.externals (the one file that must name
# them to download them), never spelled out here.
ENGINE_NAMES = (_ext.WEB_ENGINE_EXE.lower(), _ext.ENGINE_EXE.lower(),
                _ext.web_engine_url("x").split("/")[3].lower())


def _dump(tid, url, status, extra_headers=""):
    return (f"[{tid}] Dumped HTTP request for {url}\n\nGET / HTTP/1.1\nHost: example.com\n\n\n"
            f"[{tid}] Dumped HTTP response {url}\n\nHTTP/1.1 {status} X\r\n"
            f"Server: nginx\r\n{extra_headers}\r\n<html>body {status}</html>\n")


def _template(tmp_path, tid):
    p = tmp_path / "tpl" / f"{tid}.yaml"
    p.parent.mkdir(exist_ok=True)
    p.write_text(f"id: {tid}\n\ninfo:\n  name: {tid}\n\nhttp:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}\"\n")
    return str(p)


# --- parsing --------------------------------------------------------------------------------

def test_stored_answers_are_counted_per_check_with_retry_after(tmp_path):
    d = tmp_path / "resp" / "http"
    d.mkdir(parents=True)
    (d / "example_com_a.txt").write_text(
        _dump("check-a", "https://example.com/", 200) + _dump("check-a", "https://example.com/x", 429,
                                                              "Retry-After: 7\r\n"))
    (d / "example_com_b.txt").write_text(_dump("check-b", "https://example.com/b", 503))
    got = throttle.read_stored_answers(str(tmp_path / "resp"))
    assert got["by_id"] == {"check-a": {200: 1, 429: 1}, "check-b": {503: 1}}
    assert got["retry_after"] == 7


def test_error_log_is_counted_per_check(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("\n".join(json.dumps({"template": t, "kind": "network-temporary-error"})
                           for t in ("/t/a.yaml", "/t/a.yaml", "/t/b.yaml")) + "\n")
    assert throttle.read_error_log(str(p)) == {"/t/a.yaml": 2, "/t/b.yaml": 1}
    assert throttle.read_error_log(str(tmp_path / "missing")) == {}


def test_answer_status_of_a_finding():
    assert throttle.raw_answer_status({"response": "HTTP/1.1 429 Too Many Requests\r\n"}) == 429
    assert throttle.raw_answer_status({"response": ""}) is None
    assert throttle.raw_answer_status({}) is None


# --- ledger ----------------------------------------------------------------------------------

def _round(by_id, errors=None, retry_after=None):
    return {"answers": {"by_id": by_id, "retry_after": retry_after}, "errors": errors or {}}


def test_ledger_reruns_only_throttled_or_failed_checks(tmp_path):
    a, b, c = (_template(tmp_path, t) for t in ("a", "b", "c"))
    led = throttle.AnswerLedger()
    led.record(_round({"a": {200: 2}, "b": {429: 1, 200: 1}}, errors={c: 1}, retry_after=12), [a, b, c])
    assert led.to_rerun([a, b, c]) == [b, c]
    assert led.wait_seconds() == 12
    assert led.answered("a") and not led.answered("b")
    led.record(_round({"b": {200: 2}, "c": {200: 1}}), [b, c])
    assert led.to_rerun([a, b, c]) == []
    s = led.summary(1, 50, 10)
    assert s["rate_limited"] is False and s["unanswered_checks"] == 0
    assert s["first_pass_lost_checks"] == 2
    assert throttle.coverage_notes(s) == []
    assert throttle.recovered_note(s) == ("The target throttled or dropped part of the scan; the 2 checks involved "
                                          "were run again at 10 req/s and all got a real answer.")


def test_rerun_rate_follows_the_rate_the_target_really_answered_at(tmp_path):
    paths = [_template(tmp_path, f"t{i}") for i in range(10)]
    led = throttle.AnswerLedger()
    # The narvy.io case: 20 req/s allowed, 50 sent, about 42% real answers.
    led.record(_round({f"t{i}": {429 if i < 6 else 200: 1} for i in range(10)}), paths)
    assert led.next_rate(50) == 16
    led.record(_round({f"t{i}": {200: 1} for i in range(10)}), paths)
    assert led.next_rate(50) == 25
    led.record(_round({f"t{i}": {429: 1} for i in range(10)}), paths)
    assert led.next_rate(50) == 5
    assert led.next_rate(1) == 1


def test_wait_is_capped_and_defaulted(tmp_path):
    a = _template(tmp_path, "a")
    led = throttle.AnswerLedger()
    led.record(_round({"a": {429: 1}}, retry_after=3600), [a])
    assert led.wait_seconds() == throttle.THROTTLE_WAIT_CAP
    led.record(_round({"a": {429: 1}}), [a])
    assert led.wait_seconds() == throttle.THROTTLE_WAIT_DEFAULT


def test_a_few_real_503_pages_do_not_mark_the_scan_incomplete(tmp_path):
    a = _template(tmp_path, "a")
    led = throttle.AnswerLedger()
    led.record(_round({"a": {503: throttle.SERVICE_UNAVAILABLE_MIN - 1}}), [a])
    assert led.summary(2, 50, 2)["rate_limited"] is False
    led.record(_round({"a": {503: throttle.SERVICE_UNAVAILABLE_MIN}}), [a])
    assert led.summary(2, 50, 2)["rate_limited"] is True


def test_engine_stopping_on_the_host_marks_unanswered_checks(tmp_path):
    paths = [_template(tmp_path, f"t{i}") for i in range(40)]
    led = throttle.AnswerLedger()
    led.record(_round({"t0": {200: 1}}, errors={paths[1]: throttle.ENGINE_MAX_HOST_ERRORS}), paths)
    s = led.summary(0, 50, 50)
    assert s["engine_stopped"] is True
    assert s["unanswered_checks"] == 39
    notes = throttle.coverage_notes(s)
    assert [n["code"] for n in notes] == ["checks_unanswered"]
    assert "stopped answering" in notes[0]["message"]


def test_no_answer_recorded_at_all_is_not_complete(tmp_path):
    a = _template(tmp_path, "a")
    led = throttle.AnswerLedger()
    led.record(_round({}), [a])
    notes = throttle.coverage_notes(led.summary(0, 50, 50))
    assert [n["code"] for n in notes] == ["answers_unverified"]


def test_rate_limited_wording_matches_the_platform_and_names_no_engine(tmp_path):
    a, b = _template(tmp_path, "a"), _template(tmp_path, "b")
    led = throttle.AnswerLedger()
    led.record(_round({"a": {429: 3}, "b": {200: 1}}, errors={b: 1}), [a, b])
    notes = throttle.coverage_notes(led.summary(2, 50, 2))
    assert [n["code"] for n in notes] == ["rate_limited_by_target", "checks_unanswered"]
    # Same sentence as the platform's webRateLimited coverage notice.
    assert notes[0]["message"].startswith(
        "Incomplete coverage: the target rate-limited the scanner (3 HTTP 429/503 responses), "
        "so coverage is reduced.")
    assert "after 2 slower re-runs (down to 2 req/s)" in notes[0]["message"]
    for n in notes:
        assert not any(e in n["message"].lower() for e in ENGINE_NAMES)


# --- scan(): rounds against a fake engine ----------------------------------------------------

class FakeEngine:
    """Answers each run from `plan`: one dict per run, {template id: [statuses]}; a finding is
    written for each id in `matches` on every answer it gets."""

    def __init__(self, plan, matches=(), errors=None, clusters=None, error_types=None, after=None):
        self.plan = list(plan)
        self.error_types = error_types or {}
        self.after = after
        # {"cluster-<hash>": [member ids]}: one request for all, filed under the cluster.
        self.clusters = clusters or {}
        self.matches = set(matches)
        self.errors = errors or [{}] * len(self.plan)
        self.calls = []
        self.ran = []

    def __call__(self, cmd, **kw):
        n = len(self.calls)
        self.calls.append(cmd)
        templates = open(cmd[cmd.index("-t") + 1]).read().split()
        self.ran.append(templates)
        ids = {throttle.template_id(t): t for t in templates}
        resp_dir = cmd[cmd.index("-store-resp-dir") + 1]
        os.makedirs(os.path.join(resp_dir, "http"), exist_ok=True)
        lines = []
        for tid, statuses in self.plan[n].items():
            members = [m for m in self.clusters.get(tid, [tid]) if m in ids]
            if not members:
                continue
            with open(os.path.join(resp_dir, "http", f"example_com_{tid}.txt"), "w") as fh:
                for st in statuses:
                    fh.write(_dump(tid, "https://example.com", st, "Retry-After: 1\r\n" if st == 429 else ""))
            for member in (m for m in members if m in self.matches):
                for st in statuses:
                    lines.append({"template-id": member, "matcher-name": f"m{st}",
                                  "matched-at": "https://example.com",
                                  "response": f"HTTP/1.1 {st} X\r\n\r\n",
                                  "info": {"name": tid, "severity": "info", "tags": ["tech"]}})
        with open(cmd[cmd.index("-elog") + 1], "w") as fh:
            for tid, k in self.errors[n].items():
                for _ in range(k):
                    fh.write(json.dumps({"template": ids.get(tid, tid), "type": self.error_types.get(tid, "http"),
                                         "kind": "network-temporary-error"}) + "\n")
        with open(cmd[cmd.index("-jle") + 1], "w") as fh:
            fh.write("".join(json.dumps(x) + "\n" for x in lines))
        if self.after:
            self.after(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def fake_scan(monkeypatch, tmp_path):
    paths = [_template(tmp_path, t) for t in ("tech", "csp", "git")]
    monkeypatch.setattr(web_scanner, "system_resolvers", lambda: ["127.0.0.1:53"])
    monkeypatch.setattr(web_scanner, "_ssrf_validate", lambda t: None)
    monkeypatch.setattr(WebEngineScanner, "_resolve_redirect_target",
                        lambda self, t: {"url": t, "note": None, "coverage_incomplete": False})
    monkeypatch.setattr(WebEngineScanner, "_prepare_templates", lambda self: (str(tmp_path / "tpl"), None))
    monkeypatch.setattr(WebEngineScanner, "_filter_get_only_templates",
                        classmethod(lambda cls, t, root=None: list(paths)))
    monkeypatch.setattr(WebEngineScanner, "_validate_missing_header_findings", lambda self, t, f: f)
    monkeypatch.setattr(WebEngineScanner, "_probe_rate_limited",
                        lambda self, t: {"limited": False, "unreachable": False, "statuses": [200], "blocked": []})
    sleeps = []
    monkeypatch.setattr(web_scanner.time, "sleep", sleeps.append)

    def run(engine):
        monkeypatch.setattr(web_scanner.subprocess, "run", engine)
        out = WebEngineScanner(web_engine_bin="/bin/false").scan("https://example.com", rate_limit=50)
        return out, sleeps

    return run


def _rates(engine):
    return [int(c[c.index("-rate-limit") + 1]) for c in engine.calls]


def test_throttled_checks_are_rerun_slower_and_the_finding_comes_back(fake_scan):
    # The run of 2026-12-17: the CSP check hit the target's limit and its finding vanished.
    engine = FakeEngine([{"tech": [200], "csp": [429], "git": [404]},
                         {"csp": [200]}], matches=("tech", "csp"))
    out, sleeps = fake_scan(engine)
    # 2 of 3 answers were real: 80% of 50 * 2/3 = 26, at most half of 50.
    assert _rates(engine) == [50, 25]
    assert len(engine.calls) == 2
    assert sorted(f["template_id"] for f in out["findings"]) == ["csp", "tech"]
    assert out["coverage_incomplete"] is False
    assert out["coverage_notes"] == []
    assert out["throttle"]["first_pass_lost_checks"] == 1
    assert out["throttle_note"] == ("The target throttled part of the scan; the check involved was run "
                                    "again at 25 req/s and got a real answer.")
    assert out["throttle"]["lost_checks_per_run"] == [1, 0]
    assert sleeps == [1]


def test_the_rerun_is_announced(fake_scan, monkeypatch):
    said = []
    monkeypatch.setattr(WebEngineScanner, "_say", lambda self, t: said.append(t))
    fake_scan(FakeEngine([{"tech": [200], "csp": [429], "git": [404]}, {"csp": [200]}]))
    assert said and said[0].startswith("The target throttled part of the scan: running 1 check again at 25 req/s")


def test_a_match_on_a_throttle_page_is_replaced_by_the_real_answer(fake_scan):
    engine = FakeEngine([{"tech": [429], "csp": [200], "git": [404]},
                         {"tech": [200]}], matches=("tech",))
    out, _ = fake_scan(engine)
    assert [f["matcher_name"] for f in out["findings"]] == ["m200"]


def test_a_target_that_keeps_throttling_is_reported_incomplete(fake_scan):
    engine = FakeEngine([{"tech": [200], "csp": [429], "git": [429]},
                         {"csp": [429], "git": [429]},
                         {"csp": [429], "git": [200]}], matches=("tech",))
    out, sleeps = fake_scan(engine)
    # 1 of 3 real answers: 80% of 50 / 3 = 13; then none: a tenth of 13, at least 1.
    assert _rates(engine) == [50, 13, 1]
    assert out["success"] is True
    assert out["coverage_incomplete"] is True
    assert [n["code"] for n in out["coverage_notes"]] == ["rate_limited_by_target"]
    note = out["coverage_notes"][0]
    assert note["n"] == 1 and note["checks"] == 1
    assert "1 of 3 checks got no real answer" in note["message"]
    assert out["throttle_note"] is None
    assert len(sleeps) == 2


def test_requests_that_fail_are_rerun_and_reported(fake_scan):
    engine = FakeEngine([{"tech": [200], "csp": [200]}, {}, {}], matches=(),
                        errors=[{"git": 2}, {"git": 1}, {"git": 1}])
    out, _ = fake_scan(engine)
    assert len(engine.calls) == 3
    assert out["coverage_incomplete"] is True
    assert [n["code"] for n in out["coverage_notes"]] == ["checks_unanswered"]
    assert "1 of 3 checks got no answer" in out["coverage_notes"][0]["message"]


def test_a_clean_answering_target_runs_once_and_is_complete(fake_scan):
    engine = FakeEngine([{"tech": [200], "csp": [200], "git": [404]}], matches=("tech",))
    out, sleeps = fake_scan(engine)
    assert len(engine.calls) == 1 and sleeps == []
    assert out["coverage_incomplete"] is False and out["throttle_note"] is None
    cmd = engine.calls[0]
    assert "-store-resp" in cmd and "-elog" in cmd


def test_the_stored_answers_are_deleted_after_the_scan(fake_scan):
    engine = FakeEngine([{"tech": [200], "csp": [429], "git": [404]}, {"csp": [200]}])
    fake_scan(engine)
    for cmd in engine.calls:
        assert not os.path.exists(cmd[cmd.index("-store-resp-dir") + 1])
        assert not os.path.exists(cmd[cmd.index("-elog") + 1])


# --- CLI output ------------------------------------------------------------------------------

def _cli(monkeypatch, tmp_path, result, fmt="text", fail_on=None):
    monkeypatch.setattr(cli_main, "web_validate_url", lambda u: None)
    monkeypatch.setattr(cli_main, "check_blocklist", lambda u: None)
    monkeypatch.setattr(WebEngineScanner, "__init__", lambda self, notify=None: None)
    monkeypatch.setattr(WebEngineScanner, "scan", lambda self, **kw: dict(result))
    out = tmp_path / f"r.{fmt}"
    code = 0
    try:
        cli_main.cmd_web_scan(argparse.Namespace(url="https://example.com/", rate_limit=50, active=False,
                                                 format=fmt, output_file=str(out), fail_on=fail_on,
                                                 verbose=False))
    except SystemExit as e:
        code = e.code
    return out.read_text(), code


_PARTIAL = {"success": True, "findings": [], "coverage_incomplete": True,
            "coverage_notes": [{"code": "rate_limited_by_target", "n": 40, "checks": 12,
                                "message": "Incomplete coverage: the target rate-limited the scanner "
                                           "(40 HTTP 429/503 responses), so coverage is reduced."}]}


def test_text_report_says_coverage_is_incomplete(monkeypatch, tmp_path):
    text, code = _cli(monkeypatch, tmp_path, _PARTIAL)
    flat = " ".join(text.split())
    assert "WARNING: Incomplete coverage: the target rate-limited the scanner (40 HTTP 429/503" in flat
    assert all(len(ln) <= 72 for ln in text.split("No issues found")[-1].splitlines())
    assert code == 0


def test_fail_on_cannot_pass_a_build_on_a_throttled_scan(monkeypatch, tmp_path):
    _, code = _cli(monkeypatch, tmp_path, _PARTIAL, fail_on="any")
    assert code == 2


def test_json_and_sarif_carry_the_coverage_notes(monkeypatch, tmp_path):
    text, _ = _cli(monkeypatch, tmp_path, _PARTIAL, fmt="json")
    data = json.loads(text)
    assert data["coverage_incomplete"] is True
    assert data["coverage_notes"][0]["code"] == "rate_limited_by_target"
    text, _ = _cli(monkeypatch, tmp_path, _PARTIAL, fmt="sarif")
    props = json.loads(text)["runs"][0]["properties"]
    assert props["coverage"] == "partial"
    assert props["coverageNotes"][0].startswith("Incomplete coverage")


def test_recovered_throttle_is_said_in_the_text_report(monkeypatch, tmp_path):
    res = {"success": True, "findings": [], "coverage_incomplete": False, "coverage_notes": [],
           "throttle_note": "The target throttled part of the scan; the 3 checks involved were run again at "
                            "10 req/s and all got a real answer."}
    text, _ = _cli(monkeypatch, tmp_path, res)
    assert "all got a real answer" in " ".join(text.split())
    assert "WARNING" not in text


def test_a_rerun_too_slow_to_finish_is_not_started_and_the_gap_is_reported(fake_scan, monkeypatch):
    monkeypatch.setattr(web_scanner, "THROTTLE_RETRY_MAX_SECONDS", 0)
    engine = FakeEngine([{"tech": [200], "csp": [429], "git": [404]}])
    out, sleeps = fake_scan(engine)
    assert len(engine.calls) == 1 and sleeps == []
    assert out["coverage_incomplete"] is True
    note = out["coverage_notes"][0]
    assert note["code"] == "rate_limited_by_target"
    assert "re-run" not in note["message"]


# --- checks that share one request ------------------------------------------------------------

def test_a_throttled_shared_request_reruns_the_checks_that_had_no_answer_of_their_own(fake_scan):
    # The engine sends one GET / for csp and git and files the answer as cluster-x.
    engine = FakeEngine([{"tech": [200], "cluster-x": [429]}, {"cluster-x": [200]}],
                        matches=("csp",), clusters={"cluster-x": ["csp", "git"]})
    out, _ = fake_scan(engine)
    assert len(engine.calls) == 2
    assert sorted(os.path.basename(p) for p in engine.ran[1]) == ["csp.yaml", "git.yaml"]
    assert [f["matcher_name"] for f in out["findings"]] == ["m200"]
    assert out["coverage_incomplete"] is False
    assert out["throttle_note"].startswith("The target throttled part of the scan; the 2 checks involved")


def test_a_shared_request_still_throttled_is_reported_as_up_to(fake_scan):
    engine = FakeEngine([{"tech": [200], "cluster-x": [429]}, {"cluster-x": [429]}, {"cluster-x": [429]}],
                        clusters={"cluster-x": ["csp", "git"]})
    out, _ = fake_scan(engine)
    assert out["coverage_incomplete"] is True
    note = out["coverage_notes"][0]
    assert note["code"] == "rate_limited_by_target" and note["n"] == 1
    assert "Up to 2 of 3 checks got no real answer" in note["message"]


def test_a_clean_shared_request_reruns_nothing(fake_scan):
    engine = FakeEngine([{"tech": [200], "cluster-x": [200]}], clusters={"cluster-x": ["csp", "git"]})
    out, sleeps = fake_scan(engine)
    assert len(engine.calls) == 1 and sleeps == []
    assert out["coverage_incomplete"] is False


def test_a_failed_shared_request_is_reported_unanswered(fake_scan):
    engine = FakeEngine([{"tech": [200]}, {}, {}], errors=[{"cluster-x": 1}, {"cluster-x": 1}, {"cluster-x": 1}],
                        clusters={"cluster-x": ["csp", "git"]})
    out, _ = fake_scan(engine)
    assert len(engine.calls) == 3
    note = out["coverage_notes"][0]
    assert note["code"] == "checks_unanswered"
    assert "Up to 2 of 3 checks got no answer" in note["message"]


# --- 1.3.18 review fixes --------------------------------------------------------------------

def _ssl_template(tmp_path, tid):
    p = tmp_path / "tpl" / f"{tid}.yaml"
    p.parent.mkdir(exist_ok=True)
    p.write_text(f"id: {tid}\n\ninfo:\n  name: {tid}\n\nssl:\n  - address: \"{{{{Host}}}}:{{{{Port}}}}\"\n")
    return str(p)


def test_template_protocol_is_read_from_the_template(tmp_path):
    assert throttle.template_is_http(_template(tmp_path, "h")) is True
    assert throttle.template_is_http(_ssl_template(tmp_path, "s")) is False


def test_a_refused_tls_handshake_is_not_a_lost_answer(fake_scan, monkeypatch, tmp_path):
    # A TLS 1.2+ site refuses the deprecated-TLS checks: that refusal is their answer.
    ssl_paths = [_ssl_template(tmp_path, t) for t in ("deprecated-tls", "weak-cipher-suites")]
    monkeypatch.setattr(WebEngineScanner, "_filter_get_only_templates",
                        classmethod(lambda cls, t, root=None: [_template(tmp_path, x) for x in ("tech", "csp", "git")]
                                    + ssl_paths))
    engine = FakeEngine([{"tech": [200], "csp": [200], "git": [404]}],
                        errors=[{"deprecated-tls": 1, "weak-cipher-suites": 1}],
                        error_types={"deprecated-tls": "ssl", "weak-cipher-suites": "ssl"})
    said = []
    monkeypatch.setattr(WebEngineScanner, "_say", lambda self, t: said.append(t))
    out, sleeps = fake_scan(engine)
    assert len(engine.calls) == 1 and sleeps == [] and said == []
    assert out["coverage_incomplete"] is False and out["coverage_notes"] == []
    assert out["throttle"]["checks"] == 3


def test_error_log_keeps_http_errors_only(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in (
        {"template": "/t/a.yaml", "type": "http"}, {"template": "/t/s.yaml", "type": "ssl"},
        {"template": "/t/n.yaml", "type": "network"}, {"template": "/t/b.yaml"})) + "\n")
    assert throttle.read_error_log(str(p)) == {"/t/a.yaml": 1, "/t/b.yaml": 1}


def test_an_engine_stop_that_fully_recovers_is_complete(tmp_path):
    paths = [_template(tmp_path, f"t{i}") for i in range(40)]
    led = throttle.AnswerLedger()
    led.record(_round({"t0": {200: 1}}, errors={paths[1]: throttle.ENGINE_MAX_HOST_ERRORS}), paths)
    led.record(_round({f"t{i}": {200: 1} for i in range(1, 40)}), paths[1:])
    s = led.summary(1, 50, 25)
    assert s["engine_stopped"] is False
    assert throttle.coverage_notes(s) == []


def test_a_503_limiter_is_decided_on_the_first_run(tmp_path):
    paths = [_template(tmp_path, f"t{i}") for i in range(60)]
    led = throttle.AnswerLedger()
    led.record(_round({f"t{i}": {503 if i < 30 else 200: 1} for i in range(60)}), paths)
    assert led.is_503_limiter()
    # The re-runs leave 2 checks on 503: fewer than 10, but this target throttles with 503.
    led.record(_round({f"t{i}": {503 if i < 2 else 200: 1} for i in range(30)}), paths[:30])
    s = led.summary(1, 50, 25)
    assert s["rate_limited"] is True
    notes = throttle.coverage_notes(s)
    assert notes[0]["code"] == "rate_limited_by_target"
    assert "2 of 60 checks got no real answer" in notes[0]["message"]


def test_a_match_on_a_429_page_is_dropped_even_without_a_real_answer(fake_scan):
    engine = FakeEngine([{"tech": [429], "csp": [200], "git": [404]}, {"tech": [429]}, {"tech": [429]}],
                        matches=("tech",))
    out, _ = fake_scan(engine)
    assert out["findings"] == []
    assert out["coverage_incomplete"] is True


def test_stored_answers_are_drained_and_deleted_while_the_engine_runs(tmp_path):
    d = tmp_path / "resp" / "http"
    d.mkdir(parents=True)
    old = d / "a.txt"
    old.write_text(_dump("check-a", "https://example.com/", 429, "Retry-After: 4\r\n"))
    os.utime(old, (1, 1))
    fresh = d / "b.txt"
    fresh.write_text(_dump("check-b", "https://example.com/b", 200))
    drain = throttle.AnswerDrain(str(tmp_path / "resp"))
    drain.drain(min_age=throttle.AnswerDrain.MIN_AGE)
    assert not old.exists() and fresh.exists()
    assert drain.peak_bytes > 0
    got = drain.finish()
    assert not fresh.exists()
    assert got == {"by_id": {"check-a": {429: 1}, "check-b": {200: 1}}, "retry_after": 4}


def test_sigterm_during_a_scan_removes_the_stored_answers(fake_scan):
    seen = []

    def killed(cmd):
        seen.append(cmd[cmd.index("-store-resp-dir") + 1])
        raise SystemExit(143)

    engine = FakeEngine([{"tech": [200], "csp": [200], "git": [404]}], after=killed)
    with pytest.raises(SystemExit):
        fake_scan(engine)
    assert seen and not os.path.exists(seen[0])


def test_sigterm_handler_is_restored_after_the_scan(fake_scan):
    import signal
    before = signal.getsignal(signal.SIGTERM)
    fake_scan(FakeEngine([{"tech": [200], "csp": [200], "git": [404]}]))
    assert signal.getsignal(signal.SIGTERM) == before


def test_default_rate_is_20_and_can_be_raised_to_50():
    import re
    import sys
    env = dict(os.environ, NARVY_TELEMETRY="0", COLUMNS="200")
    r = subprocess.run([sys.executable, "-c", "from narvy.main import cli; cli()", "web-scan", "--help"],
                       capture_output=True, text=True, env=env, timeout=120)
    text = " ".join(re.sub(r"\x1b\[[0-9;]*m", "", r.stdout).split())
    assert "default 20, max 50" in text
    assert cli_main.WEB_DEFAULT_RATE_LIMIT == 20 and cli_main.WEB_MAX_RATE_LIMIT == 50
    assert web_scanner.DEFAULT_RATE_LIMIT == 20


def test_dropped_answers_are_not_called_throttling(fake_scan, monkeypatch):
    said = []
    monkeypatch.setattr(WebEngineScanner, "_say", lambda self, t: said.append(t))
    engine = FakeEngine([{"tech": [200], "csp": [200]}, {"git": [404]}], errors=[{"git": 1}, {}])
    out, _ = fake_scan(engine)
    assert said[0].startswith("The target dropped part of the scan: running 1 check again")
    assert out["throttle_note"].startswith("The target dropped part of the scan; the check involved")
