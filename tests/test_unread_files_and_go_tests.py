"""Files without rules are named, and the modules that only hold Go tests are not the app."""
import json
import os
import subprocess
import sys

import pytest

from narvy import main, unread_files
from narvy.reporter import generate_sarif_report
from narvy.sca import web_deps

CRYPTO = "golang.org/x/crypto"


class _DB:
    """Two advisories: one names a package, on the copy that is not kept; the other names none."""

    def has_any_vuln_batch(self, pairs, ecosystem=None):
        return {p: True for p in pairs}

    def query_dict(self, name, version, ecosystem=None, platform_grouping=False):
        return [{"cve": "CVE-2099-1", "severity": "CRITICAL", "affected_imports": [], "summary": "x"},
                {"cve": "CVE-2099-2", "severity": "HIGH", "affected_imports": [], "summary": "x"}]


def _go(folder, files):
    for name, body in {"go.mod": f"module example.com/m\n\nrequire {CRYPTO} v0.1.0 // indirect\n", **files}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(body)


def _severities(root):
    return {f["rule_id"][4:]: f["severity"] for f in web_deps.scan(str(root), vulndb_client=_DB())[0]}


@pytest.mark.parametrize("imported,named", [("bcrypt", "CRITICAL"), ("ssh", "CRITICAL")])
def test_a_package_the_project_does_not_import_may_be_reached_by_the_one_it_imports(tmp_path, imported, named):
    _go(tmp_path, {"main.go": f'package main\n\nimport "{CRYPTO}/{imported}"\n'})
    assert _severities(tmp_path) == {"CVE-2099-1": named, "CVE-2099-2": "HIGH"}


TEST_FILE = {"a_test.go": f'package t\n\nimport "{CRYPTO}/ssh"\n'}


@pytest.mark.parametrize("more,lowered", [
    ({}, True), ({"vendor/x/x.go": "package x\n"}, True),
    ({"tools/go.mod": "module example.com/tools\n", "tools/main.go": "package main\n"}, True),
    ({"helper.go": "package t\n"}, False), ({"pkg/deep/x.go": "package x\n"}, False)])
def test_a_module_that_only_holds_tests(tmp_path, more, lowered):
    _go(tmp_path / "test" / "src", {**TEST_FILE, **more})
    findings = web_deps.scan(str(tmp_path), vulndb_client=_DB())[0]
    assert len(findings) == 2
    assert {f["severity"] for f in findings} == ({"LOW"} if lowered else {"CRITICAL", "HIGH"})
    assert all(("only required by a Go module that only holds tests" in f["details"]["description"]) is lowered
               for f in findings)
    results = generate_sarif_report(findings, [])["runs"][0]["results"]
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {"test/src/go.mod"}


def test_a_module_with_no_go_file_keeps_its_severity(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.go").write_text(f'package main\n\nimport "{CRYPTO}/ssh"\n')
    _go(tmp_path / "test", {})
    assert _severities(tmp_path) == {"CVE-2099-1": "CRITICAL", "CVE-2099-2": "HIGH"}


def test_the_same_library_in_the_app_is_not_a_test_library(tmp_path):
    _go(tmp_path, {"main.go": f'package main\n\nimport "{CRYPTO}/ssh"\n'})
    _go(tmp_path / "test", TEST_FILE)
    assert _severities(tmp_path) == {"CVE-2099-1": "CRITICAL", "CVE-2099-2": "HIGH"}


def _gap(tmp_path, names):
    for name in names:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    found = unread_files.gap(str(tmp_path), lambda name: main._prune_dir(name, "web-source"))
    return found and found[0]


@pytest.mark.parametrize("names,label", [
    ([f"m{i}.tf" for i in range(4)] + ["a.py"], "4 Terraform files"),
    (["main.tf", "a.py"], "1 Terraform file"),
    (["Dockerfile", "a.js", "b.js", "c.js"], None),
    (["Dockerfile", "build.sh"] + [f"s{i}.py" for i in range(20)], None),
    ([f"test/m{i}.tf" for i in range(9)] + ["a.py"], None),
    ([f"{i}.md" for i in range(9)] + ["a.py"], None)])
def test_only_a_real_share_is_named(tmp_path, names, label):
    assert _gap(tmp_path, names) == label


@pytest.mark.parametrize("name,said", [("main.tf", "1 Terraform file,"), ("Dockerfile", "1 Dockerfile,"),
                                       ("notes.txt", None)])
def test_the_refusal_says_what_can_be_read(tmp_path, name, said):
    (tmp_path / name).write_text("x")
    with pytest.raises(main.UnsupportedScanTarget) as refused:
        main._detect_scan_mode(str(tmp_path))
    text = str(refused.value)
    assert "package.json" in text and "no rules for: Terraform" in text
    assert (f"This folder holds {said}" in text) if said else "This folder holds" not in text


def test_the_scan_is_then_incomplete_with_the_same_exit_code(tmp_path):
    src = tmp_path / "p"
    _go(src, {"go.mod": "module example.com/m\n", "main.go": "package main\n", "a.tf": "x", "b.tf": "x", "c.tf": "x"})
    out = tmp_path / "r.json"
    run = subprocess.run([sys.executable, "-m", "narvy", "scan", str(src), "--offline", "-o", "json", "-f", str(out)],
                         capture_output=True, text=True, env={**os.environ, "DO_NOT_TRACK": "1"})
    report = json.loads(out.read_text())
    assert run.returncode == 0 and report["summary"]["scan_status"] == "incomplete"
    assert "3 Terraform files" in report["summary"]["not_covered"]
    assert any("3 Terraform files not analysed" in note for note in report["summary"].get("coverage_notes", []))
