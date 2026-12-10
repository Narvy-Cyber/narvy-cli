"""1.3.14: APK library at a vulnerable version is Low and listed; upload help."""
from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys

import pytest
from rich.console import Console

from narvy import main as cli_main
from narvy.reporter import generate_sarif_report
from narvy.sca import android_deps

_DEP = android_deps._Dep("com.example", "lib", "1.0.0", "pom.properties")
_REASON = "Vulnerable version present, call not verified."


def _finding(severity):
    rec = {"cve": "CVE-2099-0001", "severity": severity, "fixed_version": "1.0.1", "summary": "x"}
    return android_deps._finding_from_vulndb(_DEP, rec)


@pytest.mark.parametrize("sev", ["CRITICAL", "HIGH", "MEDIUM"])
def test_vulnerable_library_is_low_with_the_reason(sev):
    f = _finding(sev)
    assert f["severity"] == "LOW"
    assert f["original_severity"] == sev
    assert f["severity_reason"] == "vulnerable_version_no_call"
    assert f["severity_reason_text"] == _REASON
    assert f["details"]["description"].endswith(f"x. Severity lowered from {sev} to LOW: {_REASON}")


def _gate(findings, fail_on, monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(cli_main, "console", Console(file=buf, width=400, no_color=True))
    monkeypatch.setattr(cli_main.telemetry, "note", lambda **_k: None)
    try:
        cli_main._exit_on_fail_on(findings, fail_on)
    except SystemExit as exc:
        return exc.code, buf.getvalue()
    return None, buf.getvalue()


@pytest.mark.parametrize("fail_on", ["critical", "high", "medium", "low", "any"])
def test_fail_on_gates_a_lowered_critical_library_at_critical(monkeypatch, fail_on):
    f = _finding("CRITICAL")
    assert f["severity"] == "LOW"
    code, out = _gate([f], fail_on, monkeypatch)
    assert code == cli_main.EXIT_FAIL_ON
    assert "1 critical" in out


def test_fail_on_gates_a_lowered_medium_library_at_medium(monkeypatch):
    f = _finding("MEDIUM")
    assert _gate([f], "high", monkeypatch)[0] is None
    assert _gate([f], "medium", monkeypatch)[0] == cli_main.EXIT_FAIL_ON


def test_fail_on_other_lowered_findings_use_the_shown_severity(monkeypatch):
    f = {"severity": "LOW", "original_severity": "HIGH", "severity_reason": "other"}
    assert _gate([f], "high", monkeypatch)[0] is None


def test_low_advisory_is_unchanged():
    f = _finding("LOW")
    assert f["severity"] == "LOW"
    assert "original_severity" not in f and "severity_reason" not in f
    assert _REASON not in f["details"]["description"]


def test_scan_keeps_every_vulnerable_library(monkeypatch, tmp_path):
    deps = [android_deps._Dep("com.example", f"lib{i}", "1.0.0", "pom.properties") for i in range(3)]
    monkeypatch.setattr(android_deps, "extract_dependencies", lambda _p: deps)

    class _Client:
        def has_any_vuln_batch(self, pairs, ecosystem):
            return {p: True for p in pairs}

        def query_dict(self, name, version, ecosystem):
            return [{"cve": f"CVE-2099-{name[-1]}", "severity": "HIGH", "fixed_version": "2.0"}]

    monkeypatch.setattr(android_deps, "coverage_before", lambda _c: None)
    monkeypatch.setattr(android_deps, "coverage_after", lambda _c, _b: {})
    findings, rule_defs, _stats = android_deps.scan(str(tmp_path / "x.apk"), vulndb_client=_Client())
    assert len(findings) == 3
    assert {f["severity"] for f in findings} == {"LOW"}
    assert {r["severity"] for r in rule_defs} == {"LOW"}


def test_sarif_is_note_with_the_reason():
    f = _finding("HIGH")
    sarif = generate_sarif_report([f], [android_deps._rule_def_from_finding(f)])
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "note"
    assert res["properties"]["originalSeverity"] == "HIGH"
    assert res["properties"]["severityReason"] == "vulnerable_version_no_call"
    assert res["properties"]["severityReasonText"] == _REASON
    assert _REASON in res["message"]["text"]


def test_json_carries_the_reason():
    out = cli_main._scan_to_json([_finding("CRITICAL")], [], "android", "x.apk", False)
    f = out["findings"][0]
    assert f["severity"] == "LOW"
    assert f["original_severity"] == "CRITICAL"
    assert f["severity_reason"] == "vulnerable_version_no_call"
    assert f["severity_reason_text"] == _REASON
    assert out["summary"]["by_severity"] == {"LOW": 1}


def test_console_panel_shows_the_reason():
    buf = io.StringIO()
    Console(file=buf, width=400, no_color=True).print(cli_main._render_finding_panel(_finding("HIGH")))
    assert _REASON in buf.getvalue()


def _help(*args):
    root = os.path.join(os.path.dirname(__file__), "..")
    p = subprocess.run([sys.executable, "-m", "narvy", *args, "--help"], cwd=root, capture_output=True,
                       text=True, env=dict(os.environ, NARVY_TELEMETRY="0", COLUMNS="400"))
    assert p.returncode == 0, p.stderr
    return " ".join(p.stdout.split())


@pytest.mark.parametrize("args", [("scan",), ("upload-all",)])
def test_upload_help_says_3_free_uploads(args):
    out = _help(*args)
    assert "Free accounts include 3 uploads." in out
    assert "Needs `narvy login`." in out
    assert "login` and a paid plan" not in out


@pytest.mark.parametrize("plan,free", [("community", True), ("pro", False)])
def test_scans_empty_message_says_3_free_uploads_to_free_accounts(monkeypatch, plan, free):
    buf = io.StringIO()
    cap = Console(file=buf, width=240, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", cap)
    monkeypatch.setattr(cli_main, "out_console", cap, raising=False)
    monkeypatch.setattr(cli_main.auth, "load_credentials", lambda: {"token": "t", "plan": plan})
    monkeypatch.setattr(cli_main.uploader, "list_scans", lambda token, limit=20, status=None: (200, {"scans": []}))
    cli_main.cmd_scans(argparse.Namespace(limit=20, status=None, format="text"))
    out = buf.getvalue()
    assert ("Free accounts include 3 uploads." in out) is free
    assert "paid plan" not in out


def test_ci_templates_say_3_free_uploads():
    base = os.path.join(os.path.dirname(cli_main.__file__), "ci_templates")
    for n in ("github", "gitlab", "bitbucket"):
        t = " ".join(open(os.path.join(base, n + ".yml")).read().replace("#", " ").split())
        assert "A Community account includes 3 uploads" in t, n
