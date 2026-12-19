"""1.3.21: --baseline, .narvyignore and `-o html`.

A CI gate on an existing project must fail only on new findings, a line shift
must not make a finding new, an accepted finding needs a written reason and
stays visible, and the HTML report is safe to hand over (escaped, masked,
relative paths, coverage gaps stated).
"""
import argparse
import copy
import io
import json
import os

import pytest
from rich.console import Console

from narvy import baseline as bl
from narvy import html_report
from narvy import main as cli_main


SRC_V1 = (
    "const express = require('express');\n"
    "const app = express();\n"
    "app.get('/x', (req, res) => { eval(req.query.code); });\n"
    "const h = require('crypto').createHash('md5');\n"
)


def _f(rule, line, sev="HIGH", path="src/app.js", name=None, **extra):
    return {"rule_id": rule, "name": name or rule, "severity": sev, "file_path": path,
            "line": line, "confidence": "MEDIUM",
            "details": {"description": f"{rule} description", "recommendation": "fix it"},
            **extra}


@pytest.fixture
def env(monkeypatch, tmp_path):
    buf = io.StringIO()
    monkeypatch.setattr(cli_main, "console", Console(file=buf, width=240, no_color=True, highlight=False))
    monkeypatch.setattr(cli_main, "out_console", Console(file=buf, width=240, no_color=True, highlight=False))
    monkeypatch.setattr(cli_main, "_detect_scan_mode", lambda p: "web-source")
    monkeypatch.setattr(cli_main, "load_scope_config", lambda p: None)
    monkeypatch.setattr(cli_main.code_engine, "is_available", lambda: True)
    monkeypatch.setattr(cli_main.code_engine, "degraded_coverage_note", lambda: None)
    monkeypatch.setattr(cli_main, "_logged_in", lambda: False)
    monkeypatch.setattr(cli_main, "_on_free_tier", lambda: False)
    monkeypatch.setattr(cli_main.app_inventory, "one_app_plan", lambda *a, **k: {})
    monkeypatch.setattr(cli_main.baas_security, "scan", lambda *a, **k: [])
    monkeypatch.setattr(cli_main.web_source_analyzer, "detect_premium_frameworks", lambda *a, **k: {})
    target = tmp_path / "shop"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.js").write_text(SRC_V1)
    state = {"findings": [], "meta": {}, "target": target, "out": buf, "tmp": tmp_path}
    monkeypatch.setattr(cli_main, "_run_web_source_scan",
                        lambda *a, **k: (copy.deepcopy(state["findings"]), [], copy.deepcopy(state["meta"])))

    def run(**kw):
        opts = dict(apk_path=str(target), max_mem="4g", force=False, upload=False,
                    upload_binary=False, app=None, output="console", file=None,
                    fail_on=None, baseline=None, ignore_file=None)
        opts.update(kw)
        buf.seek(0)
        buf.truncate()
        try:
            cli_main.cmd_scan(argparse.Namespace(**opts))
            return 0
        except SystemExit as e:
            return e.code
    state["run"] = run
    state["text"] = lambda: " ".join(buf.getvalue().split())
    return state


def _write_report(env, name="base.json"):
    out = env["tmp"] / name
    assert env["run"](output="json", file=str(out)) == 0
    return out


# ------------------------------------------------------------------ baseline

def test_unchanged_findings_do_not_fail_only_new_ones_do(env):
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    base = _write_report(env)
    assert env["run"](baseline=str(base), fail_on="high") == 0
    assert "Baseline: 0 new, 2 already in baseline." in env["text"]()

    src = env["target"] / "src" / "app.js"
    src.write_text(SRC_V1 + "function z(q) { eval(q); }\n")
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4), _f("eval-non-literal", 5)]
    assert env["run"](baseline=str(base), fail_on="high") == cli_main.EXIT_FAIL_ON
    text = env["text"]()
    assert "Baseline: 1 new, 2 already in baseline." in text
    assert "2 already in the baseline not counted; 1 new finding(s) checked" in text


def test_line_shift_does_not_make_a_finding_new(env):
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    base = _write_report(env)
    src = env["target"] / "src" / "app.js"
    src.write_text("// header\n// more header\n\n" + SRC_V1)
    env["findings"] = [_f("eval-non-literal", 6), _f("weak-hash", 7)]
    assert env["run"](baseline=str(base), fail_on="high") == 0
    assert "Baseline: 0 new, 2 already in baseline." in env["text"]()


def test_editing_the_flagged_line_makes_it_new(env):
    env["findings"] = [_f("eval-non-literal", 3)]
    base = _write_report(env)
    src = env["target"] / "src" / "app.js"
    src.write_text(SRC_V1.replace("eval(req.query.code)", "eval(req.query.other)"))
    assert env["run"](baseline=str(base), fail_on="high") == cli_main.EXIT_FAIL_ON
    assert "Baseline: 1 new, 0 already in baseline, 1 in the baseline no longer found." in env["text"]()


def test_removed_finding_is_counted_as_no_longer_found(env):
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    base = _write_report(env)
    env["findings"] = [_f("weak-hash", 4)]
    assert env["run"](baseline=str(base), fail_on="any") == 0
    assert "Baseline: 0 new, 1 already in baseline, 1 in the baseline no longer found." in env["text"]()
    out = env["tmp"] / "after.json"
    env["run"](baseline=str(base), output="json", file=str(out))
    summary = json.loads(out.read_text())["summary"]["baseline"]
    assert summary == {"file": "base.json", "new": 0, "unchanged": 1, "absent": 1}


def test_identical_hits_in_one_file_count_one_by_one(env):
    (env["target"] / "src" / "app.js").write_text("eval(a);\neval(a);\n")
    env["findings"] = [_f("eval-non-literal", 1)]
    base = _write_report(env)
    env["findings"] = [_f("eval-non-literal", 1), _f("eval-non-literal", 2)]
    assert env["run"](baseline=str(base), fail_on="high") == cli_main.EXIT_FAIL_ON
    assert "Baseline: 1 new, 1 already in baseline." in env["text"]()


def test_report_without_fingerprints_still_works_as_baseline(env, tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({"tool": "Narvy CLI", "version": "1.3.20", "findings": [
        {"rule_id": "eval-non-literal", "name": "eval-non-literal", "severity": "HIGH",
         "file_path": "src/app.js", "line": 99, "location_symbol": None}]}))
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    assert env["run"](baseline=str(legacy), fail_on="high") == cli_main.EXIT_FAIL_ON
    assert "Baseline: 1 new, 1 already in baseline." in env["text"]()
    env["findings"] = [_f("eval-non-literal", 3)]
    assert env["run"](baseline=str(legacy), fail_on="high") == 0


def test_secret_is_matched_on_its_masked_value_not_its_line(env):
    env["findings"] = [_f("aws-key", 2, secret_masked="AKIA****MPLQ", secret_kind="aws")]
    base = _write_report(env)
    env["findings"] = [_f("aws-key", 9, secret_masked="AKIA****MPLQ", secret_kind="aws")]
    assert env["run"](baseline=str(base), fail_on="high") == 0


@pytest.mark.parametrize("content,needle", [
    (None, "baseline file not found"),
    ("{not json", "is not valid JSON"),
    (json.dumps({"runs": []}), "is a SARIF report"),
    (json.dumps({"hello": 1}), "is not a Narvy JSON report"),
    (json.dumps([1, 2]), "is not a Narvy JSON report"),
])
def test_missing_or_invalid_baseline_is_exit_3_with_a_clear_error(env, tmp_path, content, needle):
    path = tmp_path / "b.json"
    if content is not None:
        path.write_text(content)
    env["findings"] = [_f("eval-non-literal", 3)]
    assert env["run"](baseline=str(path), fail_on="high") == cli_main.EXIT_BAD_TARGET == 3
    assert needle in env["text"]()
    assert "Local Analysis Complete" not in env["text"]()  # refused before the scan


def test_json_and_sarif_mark_the_baseline_state(env):
    env["findings"] = [_f("eval-non-literal", 3)]
    base = _write_report(env)
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    out = env["tmp"] / "r.json"
    env["run"](baseline=str(base), output="json", file=str(out))
    states = {f["rule_id"]: f["baseline_state"] for f in json.loads(out.read_text())["findings"]}
    assert states == {"eval-non-literal": "unchanged", "weak-hash": "new"}

    sarif_path = env["tmp"] / "r.sarif"
    env["run"](baseline=str(base), output="sarif", file=str(sarif_path))
    results = json.loads(sarif_path.read_text())["runs"][0]["results"]
    by_rule = {r["ruleId"]: r for r in results}
    assert by_rule["eval-non-literal"]["baselineState"] == "unchanged"
    assert by_rule["weak-hash"]["baselineState"] == "new"
    assert all(bl.FINGERPRINT_KEY in r["partialFingerprints"] for r in results)


def test_no_baseline_state_without_baseline(env):
    env["findings"] = [_f("eval-non-literal", 3)]
    sarif_path = env["tmp"] / "r.sarif"
    env["run"](output="sarif", file=str(sarif_path))
    result = json.loads(sarif_path.read_text())["runs"][0]["results"][0]
    assert "baselineState" not in result
    assert result["partialFingerprints"][bl.FINGERPRINT_KEY]


def test_sarif_baseline_state_validates_against_the_schema(env):
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = os.path.join(os.path.dirname(__file__), "fixtures", "sarif-schema-2.1.0.json")
    schema = json.load(open(schema_path, encoding="utf-8"))
    env["findings"] = [_f("eval-non-literal", 3)]
    base = _write_report(env)
    (env["target"] / ".narvyignore").write_text("weak-hash src/** legacy checksum\n")
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    sarif_path = env["tmp"] / "r.sarif"
    env["run"](baseline=str(base), output="sarif", file=str(sarif_path))
    jsonschema.validate(json.loads(sarif_path.read_text()), schema)


def test_baseline_create_writes_a_usable_baseline(env, tmp_path):
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4)]
    report = _write_report(env)
    dest = tmp_path / ".narvy-baseline.json"
    cli_main.cmd_baseline_create(argparse.Namespace(report=str(report), file=str(dest)))
    data = json.loads(dest.read_text())
    assert data["tool"] == "Narvy CLI" and len(data["findings"]) == 2
    assert all(e["fingerprint"] for e in data["findings"])
    assert "description" not in data["findings"][0]
    assert env["run"](baseline=str(dest), fail_on="high") == 0


def test_baseline_create_rejects_a_bad_report(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text("[]")
    with pytest.raises(SystemExit) as e:
        cli_main.cmd_baseline_create(argparse.Namespace(report=str(bad), file=str(tmp_path / "o.json")))
    assert e.value.code == 3


def test_cli_parser_accepts_the_new_flags():
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-m", "narvy", "scan", "--help"],
                         capture_output=True, text=True, timeout=120).stdout
    flat = " ".join(out.split())
    assert "--baseline FILE" in flat and "--ignore-file FILE" in flat and "html" in flat
    out = subprocess.run([sys.executable, "-m", "narvy", "baseline", "create", "--help"],
                         capture_output=True, text=True, timeout=120).stdout
    assert ".narvy-baseline.json" in out


# --------------------------------------------------------------- ignore file

def test_ignore_file_entry_needs_a_reason(env):
    (env["target"] / ".narvyignore").write_text("# comment\n\nweak-hash src/app.js\n")
    env["findings"] = [_f("weak-hash", 4)]
    assert env["run"](fail_on="high") == 3
    text = env["text"]()
    assert ".narvyignore:3: an entry needs a rule id, a path glob and a reason" in text
    assert "the reason is missing" in text


def test_ignored_finding_is_listed_with_its_reason_and_not_gated(env):
    (env["target"] / ".narvyignore").write_text(
        "weak-hash src/** legacy checksum, not used for security\n")
    env["findings"] = [_f("weak-hash", 4), _f("eval-non-literal", 3, sev="LOW")]
    assert env["run"](fail_on="high") == 0
    text = env["text"]()
    assert "Ignored by" in text and "(1), not counted by --fail-on" in text
    assert "ignored (legacy checksum, not used for security)" in text
    assert "1 ignored not counted" in text

    out = env["tmp"] / "r.json"
    env["run"](output="json", file=str(out))
    data = json.loads(out.read_text())
    ignored = [f for f in data["findings"] if f.get("ignored")]
    assert len(data["findings"]) == 2  # never dropped
    assert ignored[0]["ignore_reason"] == "legacy checksum, not used for security"
    assert data["summary"]["ignored"] == 1

    sarif_path = env["tmp"] / "r.sarif"
    env["run"](output="sarif", file=str(sarif_path))
    res = {r["ruleId"]: r for r in json.loads(sarif_path.read_text())["runs"][0]["results"]}
    assert res["weak-hash"]["suppressions"][0]["justification"] == "legacy checksum, not used for security"
    assert "suppressions" not in res["eval-non-literal"]


def test_ignore_glob_and_rule_must_both_match(env):
    (env["target"] / ".narvyignore").write_text("weak-hash test/** fixture\n* src/*.py any rule\n")
    env["findings"] = [_f("weak-hash", 4)]
    assert env["run"](fail_on="high") == cli_main.EXIT_FAIL_ON


def test_explicit_ignore_file_missing_is_exit_3(env, tmp_path):
    env["findings"] = [_f("weak-hash", 4)]
    assert env["run"](ignore_file=str(tmp_path / "nope")) == 3
    assert "--ignore-file: file not found" in env["text"]()


def test_explicit_ignore_file_is_used(env, tmp_path):
    ign = tmp_path / "accepted.txt"
    ign.write_text("* src/app.js accepted by the security team\n")
    env["findings"] = [_f("weak-hash", 4), _f("eval-non-literal", 3)]
    assert env["run"](ignore_file=str(ign), fail_on="any") == 0


def test_glob_semantics():
    e = bl.IgnoreEntry("*", "src/**/gen/*.js", "r", 1)
    assert e.matches("x", "src/gen/a.js")
    assert e.matches("x", "src/a/b/gen/a.js")
    assert not e.matches("x", "src/gen/sub/a.js")
    assert not e.matches("x", "lib/gen/a.js")
    assert bl.IgnoreEntry("r1", "**", "r", 1).matches("r1", "any/where.txt")
    assert not bl.IgnoreEntry("r1", "**", "r", 1).matches("r2", "any/where.txt")


# ------------------------------------------------------------------- paths

def test_json_never_carries_an_absolute_local_path(env):
    target = env["target"]
    env["findings"] = [_f("eval-non-literal", 3, path=str(target / "src" / "app.js")),
                       _f("weak-hash", 1, path="/opt/elsewhere/lib/x.js")]
    env["meta"] = {"sca_coverage": {"status": "degraded", "dependencies_unresolved": 1,
                                    "vulnerability_db": {"source": "local",
                                                         "endpoint_host": os.path.expanduser("~/.cache/narvy/vulndb")}}}
    out = env["tmp"] / "r.json"
    env["run"](output="json", file=str(out))
    raw = out.read_text()
    data = json.loads(raw)
    assert [f["file_path"] for f in data["findings"]] == ["src/app.js", "x.js"]
    assert data["scan_root_name"] == "shop" and data["target"] == "shop"
    assert str(target) not in raw
    assert os.path.expanduser("~") not in raw


def test_report_path_rules(tmp_path):
    root = tmp_path / "proj"
    (root / "a").mkdir(parents=True)
    assert bl.report_path(str(root / "a" / "b.js"), str(root)) == "a/b.js"
    assert bl.report_path("./a/b.js", str(root)) == "a/b.js"
    assert bl.report_path("a\\b.js", str(root)) == "a/b.js"
    assert bl.report_path("/elsewhere/c.js", str(root)) == "c.js"
    assert bl.report_path(None, str(root)) == ""


# -------------------------------------------------------------------- html

def _html(env, **kw):
    out = env["tmp"] / "report.html"
    code = env["run"](output="html", file=str(out), **kw)
    return code, out.read_text(encoding="utf-8")


def test_html_escapes_attacker_controlled_text(env):
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    env["findings"] = [_f("xss", 3, name=evil, path='src/"><script>x</script>.js',
                          details={"description": evil, "recommendation": "<b>bold</b>"})]
    code, page = _html(env)
    assert code == 0
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;b&gt;bold&lt;/b&gt;" in page


def test_html_is_self_contained(env):
    env["findings"] = [_f("eval-non-literal", 3)]
    _, page = _html(env)
    low = page.lower()
    assert low.startswith("<!doctype html>")
    for needle in ("<script", "<link", "src=", "@import", "url(", "http://", "https://"):
        assert needle not in low, needle
    assert "<style>" in low


def test_html_has_title_target_date_version_and_counts(env):
    env["findings"] = [_f("a", 3, sev="CRITICAL"), _f("b", 4, sev="LOW"), _f("c", 2, sev="HIGH")]
    _, page = _html(env)
    assert "Security report: shop" in page
    assert cli_main.__version__ in page
    assert "Date: 20" in page
    # findings sorted by severity
    assert page.index("a description") < page.index("c description") < page.index("b description")
    assert "fix it" in page


def test_html_uses_relative_paths_only(env):
    target = env["target"]
    env["findings"] = [_f("eval-non-literal", 3, path=str(target / "src" / "app.js"))]
    _, page = _html(env)
    assert "src/app.js:3" in page
    assert str(target) not in page
    assert str(env["tmp"]) not in page


def test_html_keeps_secret_masking(env):
    (env["target"] / ".env").write_text("DB_PASSWORD=Sup3rS3cr3tPassw0rd!\n")
    env["findings"] = [{"rule_id": "dotenv-credential", "name": "Hardcoded secret", "severity": "HIGH",
                        "file_path": ".env", "line": 1, "engine": "narvy-code", "confidence": "MEDIUM",
                        "details": {"description": "Hardcoded secret: DB_PASSWORD=Sup3rS3cr3tPassw0rd!",
                                    "recommendation": "rotate", "cwe": "CWE-798"}}]
    out_json = env["tmp"] / "r.json"
    env["run"](output="json", file=str(out_json))
    _, page = _html(env)
    assert "Sup3rS3cr3tPassw0rd!" not in page
    assert "Sup3rS3cr3tPassw0rd!" not in out_json.read_text()
    masked = json.loads(out_json.read_text())["findings"][0].get("secret_masked")
    assert masked and masked in page


def test_html_states_what_was_not_covered(env):
    env["findings"] = []
    env["meta"] = {"code_coverage": {"note": "the decompiler timed out"}}
    _, page = _html(env)
    assert "Code analysis is INCOMPLETE: it did not run (the decompiler timed out)" in page
    assert "Coverage" in page
    assert "No issues found based on the current rule set" not in page


def test_html_lists_baseline_and_ignored(env):
    env["findings"] = [_f("eval-non-literal", 3)]
    base = _write_report(env)
    (env["target"] / ".narvyignore").write_text("weak-hash src/** legacy checksum\n")
    env["findings"] = [_f("eval-non-literal", 3), _f("weak-hash", 4), _f("other", 2)]
    code, page = _html(env, baseline=str(base), fail_on="high")
    assert code == cli_main.EXIT_FAIL_ON  # html is written before the gate
    assert "Baseline: 1 new, 1 already in baseline" in page
    assert "<h2>Ignored</h2>" in page and "ignored (legacy checksum)" in page


def test_html_report_is_not_scanned_on_the_next_run(tmp_path):
    from narvy import own_reports
    page = html_report.render({"tool": "Narvy CLI", "version": "x", "findings": []})
    p = tmp_path / "narvy-report.html"
    p.write_text(page, encoding="utf-8")
    other = tmp_path / "index.html"
    other.write_text("<!DOCTYPE html><html><head></head></html>")
    assert own_reports.is_own_report(str(p))
    assert not own_reports.is_own_report(str(other))


def test_html_to_stdout(env, capsys):
    env["findings"] = [_f("eval-non-literal", 3)]
    assert env["run"](output="html", file="-") == 0
    assert capsys.readouterr().out.lstrip().lower().startswith("<!doctype html>")


# --------------------------------------------------------------- ci templates

@pytest.mark.parametrize("name", ["github.yml", "gitlab.yml"])
def test_ci_templates_show_baseline_usage_commented(name):
    text = open(os.path.join(os.path.dirname(cli_main.__file__), "ci_templates", name),
                encoding="utf-8").read()
    lines = [l for l in text.splitlines() if "--baseline" in l]
    assert lines and all(l.lstrip().startswith("#") for l in lines)
    assert "narvy baseline create" in text
