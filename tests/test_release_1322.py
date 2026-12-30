"""Interrupted scans, the incomplete verdict, iOS findings without a confidence level, the closing line."""
import argparse
import io
import json
import os
import re
import signal
import subprocess
import sys
import textwrap
import time

import pytest
from rich.console import Console

from narvy import __version__, main as cli_main
from narvy.gitlab_report import gitlab_sast_from_cli_sarif
from narvy.ios import no_confidence

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET_TEXT = ("A value is a key. Narvy did not test this value: it does not know whether it is valid, active, "
               "revoked or restricted. Confidence: likely (the format is checked structurally). If it is a real "
               "credential, anyone can read it.")


def _read(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as fh:
        return fh.read()


def test_version_everywhere():
    assert __version__ == "1.3.22"
    assert "rev: v1.3.22" in _read(".pre-commit-hooks.yaml")
    log = _read("CHANGELOG.md")
    assert re.search(r"^## \[1\.3\.22\] - \d{4}-\d\d-\d\d$", log, re.M)
    assert "[Unreleased]" not in log
    assert log.index("## [1.3.22]") < log.index("## [1.3.21]")


def _finding(path, severity="MEDIUM"):
    return {"rule_id": "R-" + path, "name": "Rule " + path, "file_path": path, "line": 3, "severity": severity,
            "confidence": "HIGH", "details": {"description": SECRET_TEXT, "recommendation": "r", "cwe": "CWE-1",
                                              "masvs": "M"}}


def _rule(path):
    return {"id": "R-" + path, "name": "Rule " + path, "severity": "MEDIUM", "confidence": "HIGH",
            "details": {"description": "d", "recommendation": "r", "cwe": "CWE-1", "masvs": "M"}}


def _scan(monkeypatch, tmp_path, mode, paths=(), meta=None, output="console", tty=False, **extra):
    target = tmp_path / "src"
    target.mkdir(exist_ok=True)
    buf = io.StringIO()
    con = Console(file=buf, width=220, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", con)
    monkeypatch.setattr(cli_main, "out_console", con)
    monkeypatch.setattr(cli_main, "_STDERR_IS_TTY", tty)
    monkeypatch.setattr(cli_main, "_detect_scan_mode", lambda p: mode)
    monkeypatch.setattr(cli_main.code_engine, "is_available", lambda: True)
    monkeypatch.setattr(cli_main.code_engine, "degraded_coverage_note", lambda: None)
    result = ([_finding(p) for p in paths], [_rule(p) for p in paths], dict(meta or {}))
    for fn in ("_run_local_scan", "_run_ios_binary_scan", "_run_android_source_scan", "_run_ios_source_scan",
               "_run_web_source_scan"):
        monkeypatch.setattr(cli_main, fn, lambda *a, **k: result)
    if mode == "ios-binary":
        import zipfile
        target = tmp_path / "App.ipa"
        with zipfile.ZipFile(target, "w") as z:
            z.writestr("stub", "stub")
    out = tmp_path / "out"
    cli_main.cmd_scan(argparse.Namespace(apk_path=str(target), max_mem="auto", force=False, upload=False,
                                         output=output, file=str(out), **extra))
    text = " ".join(buf.getvalue().split())
    return text, (out.read_text(encoding="utf-8") if out.exists() else "")


PARTIAL = {"sca_coverage": {"status": "partial"}}


def test_complete_scan(monkeypatch, tmp_path):
    text, _ = _scan(monkeypatch, tmp_path, "web-source")
    assert "Local Analysis Complete" in text and "No issues found based on the current rule set." in text
    _, out = _scan(monkeypatch, tmp_path, "web-source", output="json")
    assert json.loads(out)["summary"]["scan_status"] == "complete"


def test_incomplete_scan_with_findings(monkeypatch, tmp_path):
    text, _ = _scan(monkeypatch, tmp_path, "web-source", ["a.py"], PARTIAL)
    assert "Local Analysis Incomplete" in text and "Local Analysis Complete" not in text
    assert "Incomplete scan, not covered: part of the dependency check. The parts not covered are UNKNOWN" in text


def test_incomplete_scan_whose_findings_are_all_ignored(monkeypatch, tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / ".narvyignore").write_text("* ** accepted for the test\n")
    text, _ = _scan(monkeypatch, tmp_path, "web-source", ["a.py"], PARTIAL)
    assert "No issues found" not in text and "Incomplete scan, not covered" in text


@pytest.mark.parametrize("mode,meta,part", [
    ("web-source", PARTIAL, "part of the dependency check"),
    ("ios-binary", {"encrypted": True}, "the app's own code (encrypted)")])
def test_incomplete_in_every_report(monkeypatch, tmp_path, mode, meta, part):
    def run(output):
        return _scan(monkeypatch, tmp_path, mode, (), meta, output)[1]
    summary = json.loads(run("json"))["summary"]
    assert summary["scan_status"] == "incomplete" and summary["not_covered"] == [part]
    props = json.loads(run("sarif"))["runs"][0]["properties"]
    assert props["scanStatus"] == "incomplete" and props["notCovered"] == [part]
    page = run("html")
    assert "Incomplete scan: this is not a clean result." in page and "No issues found" not in page
    assert any("Incomplete" in m["value"] or "encrypted" in m["value"]
               for m in json.loads(run("gitlab"))["scan"]["messages"])


@pytest.mark.parametrize("path,mode,ios", [
    ("App", "ios-binary", True), ("a/A.swift", "ios-source", True), ("config.json", "ios-source", True),
    ("ios/App/Info.plist", "android-source", True), ("app/A.kt", "ios-source", False),
    ("app/A.kt", "android-source", False), ("AndroidManifest.xml", "android", False), ("a.py", "web-source", False),
    (r"ios\Podfile", "web-source", True)])
def test_which_finding_is_ios(path, mode, ios):
    assert no_confidence.is_ios(path, mode) is ios


@pytest.mark.parametrize("output", ["console", "json", "sarif", "html", "gitlab"])
def test_ios_findings_state_no_confidence(monkeypatch, tmp_path, output):
    text, out = _scan(monkeypatch, tmp_path, "ios-source", ["A.swift", "Info.plist"], output=output)
    shown = text if output == "console" else out
    assert "Rule A.swift" in shown
    assert not re.search("confiden|precision", shown, re.I)
    assert "revoked or restricted. If it is a real" in " ".join(shown.split())


def test_mixed_repository_keeps_it_on_android(monkeypatch, tmp_path):
    paths = ["A.kt", "ios/A.swift"]
    _, out = _scan(monkeypatch, tmp_path, "android-source", paths, output="json")
    kt, swift = json.loads(out)["findings"]
    assert kt["confidence"] == "HIGH" and "Confidence: likely" in kt["description"]
    assert "confidence" not in swift and "Confidence" not in swift["description"]
    _, out = _scan(monkeypatch, tmp_path, "android-source", paths, output="sarif")
    run = json.loads(out)["runs"][0]
    assert ["confidence" in r["properties"] for r in run["results"]] == [True, False]
    assert ["precision" in r["properties"] for r in run["tool"]["driver"]["rules"][:2]] == [True, False]
    text, _ = _scan(monkeypatch, tmp_path, "android-source", paths)
    assert text.count("Confidence: HIGH") == 1


def test_a_french_description_loses_it_too():
    fr = "restreinte. Confiance : probable (le format est vérifié structurellement). S'il"
    assert no_confidence.plain_text(fr) == "restreinte. S'il"
    assert no_confidence.plain_text(fr.replace("Confiance :", "Confiance\u00a0:")) == "restreinte. S'il"


_BODY_KEYS = {"app_name", "platform", "scan_mode", "version", "findings", "cli_version", "summary"}
_FINDING_KEYS = {"confidence", "details", "end_line", "engine", "file_path", "line", "name", "rule_id", "severity"}
_SECRET_KEYS = {
    "cwe", "description", "description_fr", "fingerprint_mask_basis", "is_secret", "recommendation",
    "recommendation_fr", "remediation", "remediation_fr", "secret_confidence", "secret_kind", "secret_length",
    "secret_masked", "secret_match_basis", "secret_presentation", "secret_sha256", "secret_tested",
    "severity_rationale", "severity_rationale_fr", "title", "title_fr"}


def _captured_upload(target):
    """The bodies a real `narvy scan --upload` posts, received by a local server."""
    import http.server
    import threading
    bodies = []

    class Server(http.server.BaseHTTPRequestHandler):
        def _answer(self, obj):
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._answer({"email": "t@example.org", "plan": "starter"})

        def do_POST(self):
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self._answer({"scan_id": "x"})

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = subprocess.run([sys.executable, "-m", "narvy", "scan", str(target), "--upload"], capture_output=True,
                           text=True, timeout=300, cwd=REPO,
                           env=dict(os.environ, NARVY_URL=f"http://127.0.0.1:{srv.server_port}", NARVY_TOKEN="x",
                                    NARVY_TELEMETRY="0", COLUMNS="300",
                                    NARVY_VULNDB_EXPORT_URL="http://127.0.0.1:9",
                                    NARVY_VULNDB_DIR=str(target) + "-vulndb"))
    finally:
        srv.shutdown()
    assert r.returncode == 0, r.stderr[-2000:]
    return bodies, r.stderr


@pytest.mark.skipif(not cli_main.code_engine.is_available(), reason="structural engine not installed")
def test_an_upload_has_the_keys_of_1_3_21(tmp_path):
    key = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcQx"
    app = tmp_path / "demo"
    for rel, text in {
        "pubspec.yaml": "name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n",
        "lib/main.dart": f"const k = '{key}';\n",
        "android/app/build.gradle": 'plugins { id "com.android.application" }\n',
        "android/app/src/main/AndroidManifest.xml":
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">'
            '<application android:debuggable="true"/></manifest>',
        "android/app/src/main/java/com/acme/app/A.kt":
            "package com.acme.app\nval v = HostnameVerifier { _, _ -> true }\n",
    }.items():
        (app / rel).parent.mkdir(parents=True, exist_ok=True)
        (app / rel).write_text(text)
    bodies, err = _captured_upload(app)
    assert len(bodies) == 1
    body = bodies[0]
    assert set(body) == _BODY_KEYS
    assert set(body["summary"]) == {"sca_coverage"} and isinstance(body["summary"]["sca_coverage"], str)
    found = {f["rule_id"]: f for f in body["findings"]}
    assert {"AND-S-007", "android-trust-all-hostname-verifier-kotlin"} <= set(found)
    for f in body["findings"]:
        extra = set(f) - _FINDING_KEYS - (_SECRET_KEYS if f.get("secret_presentation") else set())
        assert not extra, (f["rule_id"], extra)
    assert key not in json.dumps(body)
    assert err.count("Incomplete scan: the dashboard does not show what was not covered (") == 1


LINE = "The site checks more things: https://narvy.io"
CI_VARS = cli_main.telemetry._CI_ENV_VARS


def test_closing_line_once_in_a_terminal(monkeypatch, tmp_path):
    for v in CI_VARS:
        monkeypatch.delenv(v, raising=False)
    text, _ = _scan(monkeypatch, tmp_path, "web-source", ["a.py"], tty=True)
    assert text.count(LINE) == 1 and text.endswith(LINE)
    for kw in ({"tty": False}, {"tty": True, "in_batch": True}):
        assert LINE not in _scan(monkeypatch, tmp_path, "web-source", **kw)[0]
    for output in ("json", "sarif", "html", "gitlab"):
        assert LINE not in "".join(_scan(monkeypatch, tmp_path, "web-source", output=output, tty=True))
    monkeypatch.setenv("CI", "true")
    assert LINE not in _scan(monkeypatch, tmp_path, "web-source", tty=True)[0]


def test_closing_line_replaces_the_framework_checks_note(monkeypatch, tmp_path):
    for v in CI_VARS:
        monkeypatch.delenv(v, raising=False)
    key = next(iter(cli_main.web_source_analyzer.ONLINE_CHECKS))
    monkeypatch.setattr(cli_main.web_source_analyzer, "detect_online_checks", lambda p: {key: 3})
    text, _ = _scan(monkeypatch, tmp_path, "web-source", tty=True)
    assert LINE in text and "more checks for" not in text
    assert "more checks for" in _scan(monkeypatch, tmp_path, "web-source")[0]
    _, out = _scan(monkeypatch, tmp_path, "web-source", output="json", tty=True)
    assert json.loads(out)["summary"]["checks_not_run"] == {key: 3}


_SCRIPT = textwrap.dedent("""
    import sys, tempfile, time
    from concurrent.futures import ThreadPoolExecutor
    from narvy import main, proc
    TOOL = "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print(1); time.sleep(90)"
    def scan(args):
        with tempfile.TemporaryDirectory() as d:
            print("DIR", d, flush=True)
            tool = lambda n: proc.run_tree([sys.executable, "-c", TOOL], timeout=80)
            with ThreadPoolExecutor(2) as pool:
                futures = [pool.submit(tool, n) for n in range(4)]
                while len(proc._live) < 2: time.sleep(.05)
                print("PIDS", *[p.pid for p in list(proc._live)], flush=True)
                [f.result() for f in futures]
    main.cmd_scan = scan
    sys.argv = ["narvy", "scan", "."]
    main.cli()
""")


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
@pytest.mark.parametrize("sig,again", [("SIGINT", False), ("SIGTERM", False), ("SIGINT", True)])
def test_an_interrupted_scan_leaves_nothing(sig, again):
    p = subprocess.Popen([sys.executable, "-c", _SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         env=dict(os.environ, NARVY_TELEMETRY="0", PYTHONPATH=REPO),
                         preexec_fn=lambda: signal.signal(signal.SIGINT, signal.default_int_handler))
    try:
        folder = p.stdout.readline().split()[1]
        pids = [int(x) for x in p.stdout.readline().split()[1:]]
        assert len(pids) == 2
        p.send_signal(getattr(signal, sig))
        if again:
            time.sleep(0.5)
            p.send_signal(signal.SIGINT)
        _, err = p.communicate(timeout=40)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 130 and "Aborted." in err and "Traceback" not in err, err
    assert not os.path.exists(folder)
    for pid in pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
