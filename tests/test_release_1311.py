"""1.3.11: no "No issues found" over a part that did not run, Pub (pubspec.lock)
in the dependency check, manifest placeholders out of the package roots,
Obj-C reader note per platform, unreadable File column on narrow terminals."""

import io
import json
import os
import sys
import zipfile

import pytest
from rich.console import Console

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import main as narvy_main  # noqa: E402
from narvy.sca import vulndb_client, vulndb_local, web_deps  # noqa: E402
from narvy.sca.vulndb_client import LocalVulnDBClient, VulnDBClient  # noqa: E402

from tests.test_vulndb_local_db import (  # noqa: E402
    MAVEN_RECORDS, _NoSockets, _build, _no_tools, _rec, _run_cli, _synthetic_apk, dbdir,  # noqa: F401
)


def _capture(monkeypatch, width=240):
    buf = io.StringIO()
    con = Console(file=buf, width=width, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(narvy_main, "console", con)
    monkeypatch.setattr(narvy_main, "out_console", con, raising=False)
    return buf


# --- 1. --offline without Java: never "No issues found" -------------------------

def _offline_no_java(tmp_path, dbdir, monkeypatch, argv_extra):
    _build(dbdir, "Maven", MAVEN_RECORDS)
    apk = _synthetic_apk(tmp_path, with_dep=False)
    _no_tools(monkeypatch, tmp_path, "java")
    _NoSockets(monkeypatch)
    buf = _capture(monkeypatch)
    code = _run_cli(monkeypatch, ["scan", str(apk), "--offline"] + argv_extra)
    return code, " ".join(buf.getvalue().split())


def test_offline_without_java_never_says_no_issues_found(tmp_path, dbdir, monkeypatch):
    code, out = _offline_no_java(tmp_path, dbdir, monkeypatch, [])
    assert "No issues found based on the current rule set" not in out
    assert "No issues found" not in out
    assert "No issue found" not in out
    assert "Partial scan, not covered: code analysis (the app was not decompiled)" in out
    assert "Nothing found in what ran." in out
    assert "code analysis (the app was not decompiled)" in out
    assert "UNKNOWN, not clean" in out
    # The scope sentence no longer claims a decompiled app.
    assert "Scanned the decompiled app" not in out
    assert "the APK without decompiling it" in out
    # Without --fail-on the exit code stays 0 (documented: --fail-on is the gate).
    assert code == narvy_main.EXIT_OK


def test_offline_without_java_fail_on_exits_2(tmp_path, dbdir, monkeypatch):
    code, out = _offline_no_java(tmp_path, dbdir, monkeypatch, ["--fail-on", "high"])
    assert code == narvy_main.EXIT_COVERAGE
    assert "Cannot pass this build" in out
    assert "No issues found based on the current rule set" not in out


def test_offline_without_java_fail_on_with_a_finding_exits_1(tmp_path, dbdir, monkeypatch):
    _build(dbdir, "Maven", MAVEN_RECORDS)
    apk = _synthetic_apk(tmp_path, with_dep=True)
    _no_tools(monkeypatch, tmp_path, "java")
    _NoSockets(monkeypatch)
    _capture(monkeypatch)
    code = _run_cli(monkeypatch, ["scan", str(apk), "--offline", "--fail-on", "high"])
    assert code == narvy_main.EXIT_FAIL_ON


def test_offline_without_java_json_lists_what_was_not_covered(tmp_path, dbdir, monkeypatch):
    out = tmp_path / "r.json"
    _offline_no_java(tmp_path, dbdir, monkeypatch, ["-o", "json", "-f", str(out)])
    summ = json.loads(out.read_text())["summary"]
    assert summ["total_findings"] == 0
    assert "code analysis (the app was not decompiled)" in summ["not_covered"]


def test_parts_not_covered():
    f = narvy_main._parts_not_covered
    assert f({}) == []
    assert f({"structural_coverage": {"status": "complete"},
              "sca_coverage": {"status": "complete"}}) == []
    assert f({"sca_coverage": {"status": "none"}}) == []
    assert f({"code_coverage": {"status": "not_run", "note": "n"},
              "structural_coverage": {"status": "not_run"}}) == ["code analysis (the app was not decompiled)"]
    assert f({"structural_coverage": {"status": "not_run"}}) == ["the deep structural pass"]
    assert f({"structural_coverage": {"status": "incomplete"}}) == ["part of the deep structural pass"]
    assert f({"sca_coverage": {"status": "degraded", "dependencies_unresolved": 3}}) == [
        "the dependency check for 3 dependency(ies)"]
    assert f({"sca_coverage": {"status": "partial"}}) == ["part of the dependency check"]
    assert f({"uncovered_surfaces": ["Dart code"]}) == ["the parts listed in the coverage notice"]
    assert f({"unreadable_paths": ["a", "b"]}) == ["2 file(s) or folder(s) that could not be read"]


def _stub_scan(monkeypatch, tmp_path, result, width=240):
    import argparse
    target = tmp_path / "app.apk"
    with zipfile.ZipFile(target, "w") as z:
        z.writestr("stub", "stub")
    buf = _capture(monkeypatch, width)
    monkeypatch.setattr(narvy_main, "_detect_scan_mode", lambda p: "android")
    monkeypatch.setattr(narvy_main, "load_scope_config", lambda p: None)
    monkeypatch.setattr(narvy_main, "_structural_coverage", lambda m: {"status": "complete"})
    monkeypatch.setattr(narvy_main, "_run_local_scan", lambda *a, **k: result)
    args = argparse.Namespace(apk_path=str(target), max_mem="4g", force=False, upload=False,
                              output="console", file=None)
    narvy_main.cmd_scan(args)
    return buf.getvalue()


def test_complete_scan_keeps_the_plain_no_issues_line(monkeypatch, tmp_path):
    out = _stub_scan(monkeypatch, tmp_path, ([], [], {"sca_coverage": {"status": "complete"}}))
    assert "No issues found based on the current rule set." in out


def test_degraded_sca_is_not_no_issues_found(monkeypatch, tmp_path):
    out = _stub_scan(monkeypatch, tmp_path, ([], [], {"sca_coverage": {
        "status": "degraded", "dependencies_unresolved": 2, "dependencies_detected": 2}}))
    flat = " ".join(out.split())
    assert "No issues found" not in flat
    assert "Partial scan, not covered: the dependency check for 2 dependency(ies)" in flat
    assert "the dependency check for 2 dependency(ies)" in flat


def test_narrow_terminal_file_column_is_folded_not_cut(monkeypatch, tmp_path):
    path = "sources/com/android/insecurebankv2/CryptoClass.java"
    finding = {"rule_id": "R1", "name": "Hardcoded encryption key", "file_path": path, "line": 22,
               "severity": "HIGH", "confidence": "MEDIUM",
               "details": {"description": "d", "recommendation": "r", "cwe": "CWE-321"}}
    out = _stub_scan(monkeypatch, tmp_path, ([finding], [], {}), width=80)
    table = out.split("Finding Detail")[0]
    assert "sources/com/…" not in table and "…" not in table.split("Vulnerability Summary")[1]
    # Every character of the path is in the table, folded over several lines.
    cells = "".join(line.split("│")[3].strip() for line in table.splitlines()
                    if line.count("│") >= 6)
    assert path in cells


# --- 2. Package roots: no build placeholder -------------------------------------

def test_manifest_placeholder_is_not_a_package_root():
    from narvy.third_party_filter import extract_component_package_roots
    manifest = """
    <manifest xmlns:android="http://schemas.android.com/apk/res/android">
      <application android:name="${applicationName}" android:label="x">
        <activity android:name=".MainActivity"/>
        <service android:name="com.pravera.flutter_foreground_task.service.ForegroundService"/>
        <receiver android:name="@string/receiver"/>
      </application>
    </manifest>"""
    roots = extract_component_package_roots(manifest, "org.localsend.localsend_app")
    assert "${applicationName}" not in roots
    assert not any("$" in r or "@" in r for r in roots)
    assert "org.localsend" in roots and "com.pravera" in roots


# --- 2. Obj-C reader note -------------------------------------------------------------

def test_objc_reader_note_does_not_send_linux_users_to_linux():
    from narvy.ios.binary_analyzer import _objc_reader_missing_note
    for plat in ("linux", "darwin"):
        note = _objc_reader_missing_note(plat)
        assert "WSL" not in note and "needs Linux" not in note
        assert 'pip install "narvy-cli[ios-full]"' in note
    win = _objc_reader_missing_note("win32")
    assert "WSL" in win and "Windows" in win


# --- 3. Pub (pubspec.lock) ------------------------------------------------------

PUBSPEC_LOCK = '''# Generated by pub
# See https://dart.dev/tools/pub/glossary#lockfile
packages:
  dio:
    dependency: "direct main"
    description:
      name: dio
      sha256: "7d328c4d898a61efc3cd93655a0955858e29a0aa647f0f9e02d59b3bb275e2e8"
      url: "https://pub.dev"
    source: hosted
    version: "4.0.6"
  archive:
    dependency: transitive
    description:
      name: archive
      url: "https://pub.dartlang.org"
    source: hosted
    version: "3.3.7"
  mocktail:
    dependency: "direct dev"
    description:
      name: mocktail
      sha256: "abc"
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  my_git_pkg:
    dependency: "direct main"
    description:
      path: "."
      ref: main
      resolved-ref: "abcdef"
      url: "https://github.com/example/my_git_pkg.git"
    source: git
    version: "1.2.3"
  local_pkg:
    dependency: "direct main"
    description:
      path: "../local_pkg"
      relative: true
    source: path
    version: "0.1.0"
  private_pkg:
    dependency: "direct main"
    description:
      name: private_pkg
      sha256: "def"
      url: "https://pub.example.internal"
    source: hosted
    version: "2.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
  flutter: ">=3.10.0"
'''

PUB_RECORDS = [
    _rec("GHSA-9324-jv53-9cc8", "Pub", "dio", [{"introduced": "0"}, {"fixed": "5.0.0"}],
         aliases=["CVE-2021-31402"]),
    _rec("GHSA-9v85-q87q-g4vg", "Pub", "archive", [{"introduced": "0"}, {"fixed": "3.3.8"}]),
    _rec("GHSA-pub-0003", "Pub", "mocktail", [{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]),
]


def _flutter_project(tmp_path, lock=PUBSPEC_LOCK):
    d = tmp_path / "flutter_app"
    d.mkdir()
    (d / "pubspec.yaml").write_text("name: flutter_app\ndependencies:\n  dio: ^4.0.0\n")
    if lock is not None:
        (d / "pubspec.lock").write_text(lock)
    return d


def test_pubspec_lock_keeps_only_public_hosted_packages(tmp_path):
    d = _flutter_project(tmp_path)
    deps = web_deps._parse_pubspec_lock(str(d / "pubspec.lock"))
    got = {(x.name, x.version, x.ecosystem, x.scope) for x in deps}
    assert got == {("dio", "4.0.6", "Pub", "runtime"), ("archive", "3.3.7", "Pub", "unknown"),
                   ("mocktail", "1.0.0", "Pub", "dev")}
    assert all(x.source == "pubspec.lock" for x in deps)
    assert web_deps.version_source_for("pubspec.lock") == web_deps.VERSION_SOURCE_LOCKFILE


def test_pubspec_lock_is_found_in_a_subfolder(tmp_path):
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "pubspec.lock").write_text(PUBSPEC_LOCK)
    deps = web_deps.collect_dependencies(str(root))
    assert {d.source for d in deps if d.ecosystem == "Pub"} == {"app/pubspec.lock"}


def test_pubspec_yaml_without_lock_is_a_coverage_gap(tmp_path):
    d = _flutter_project(tmp_path, lock=None)
    deps = web_deps._dedupe(web_deps.collect_dependencies(str(d)))
    assert "Pub" in web_deps._coverage_gaps(str(d), deps)
    (tmp_path / "x").mkdir()
    d2 = _flutter_project(tmp_path / "x")
    deps2 = web_deps._dedupe(web_deps.collect_dependencies(str(d2)))
    assert "Pub" not in web_deps._coverage_gaps(str(d2), deps2)


def test_pub_is_matched_against_the_local_vulndb_database(tmp_path, dbdir):
    _build(dbdir, "Pub", PUB_RECORDS)
    d = _flutter_project(tmp_path)
    client = LocalVulnDBClient(offline=True)
    findings, _rules, stats = web_deps.scan(str(d), vulndb_client=client)
    ids = {f["rule_id"] for f in findings}
    assert "SCA-CVE-2021-31402" in ids or "SCA-GHSA-9324-jv53-9cc8" in ids
    assert any("archive" in f["name"] for f in findings)
    assert not any("mocktail" in f["name"] for f in findings)   # 1.0.0 is outside 2.0.0..2.1.0
    assert stats["unique_dependencies_detected"] == 3
    assert not stats.get("vulndb_unreachable")
    assert all(f["sca"]["ecosystem"] == "Pub" for f in findings)


def test_pub_offline_without_database_is_unknown_not_clean(tmp_path, dbdir):
    d = _flutter_project(tmp_path)
    client = LocalVulnDBClient(offline=True)
    findings, _rules, stats = web_deps.scan(str(d), vulndb_client=client)
    assert findings == []
    assert stats.get("vulndb_unreachable")


def test_pub_is_a_downloadable_ecosystem():
    assert "Pub" in vulndb_local.ECOSYSTEMS
    assert narvy_main._parse_ecosystems(["pub"]) == ["Pub"]


def test_pub_is_never_sent_to_an_vulndb_api():
    mirror = VulnDBClient(api_url=vulndb_client.DEFAULT_VULNDB_BASE_URL + "/v1/query")
    assert not mirror.supports_ecosystem("Pub")
    assert mirror.supports_ecosystem("npm")
    # A custom NARVY_VULNDB_API_URL may be a copy of the mirror: Pub is not sent either.
    assert not VulnDBClient(api_url="https://vulndb.example.test/v1/query").supports_ecosystem("Pub")
    assert LocalVulnDBClient(offline=True).supports_ecosystem("Pub")
    # Not sent: deferred to query(), which counts it unverified.
    assert mirror.has_any_vuln_batch([("dio", "4.0.6")], ecosystem="Pub") == {("dio", "4.0.6"): True}
    assert mirror.query("dio", "4.0.6", ecosystem="Pub") == []
    assert mirror.unsupported_ecosystem_skips == 1


def test_sbom_has_a_pub_purl(tmp_path):
    from narvy import sbom
    d = _flutter_project(tmp_path)
    comps, _scope = sbom.collect_components(str(d))
    purls = {c.get("purl") for c in comps}
    assert "pkg:pub/dio@4.0.6" in purls


# --- 2. `narvy db update` advice is a command that works ------------------------

def test_db_update_without_cache_and_without_ecosystem_fails_clearly(tmp_path, dbdir, monkeypatch):
    buf = _capture(monkeypatch)
    guard = _NoSockets(monkeypatch)
    code = _run_cli(monkeypatch, ["db", "update"])
    out = " ".join(buf.getvalue().split())
    assert code == narvy_main.EXIT_ERROR
    assert guard.attempts == []
    assert "Nothing updated" in out
    assert "narvy db update --ecosystem" in out and "--all" in out


def test_db_update_without_ecosystem_refreshes_what_is_cached(tmp_path, dbdir, monkeypatch):
    _build(dbdir, "Maven", MAVEN_RECORDS)
    seen = []
    monkeypatch.setattr(vulndb_local, "download", lambda eco, **k: seen.append(eco))
    _capture(monkeypatch)
    code = _run_cli(monkeypatch, ["db", "update"])
    assert code == narvy_main.EXIT_OK
    assert seen == ["Maven"]


def test_offline_scan_advises_the_exact_db_update_command(tmp_path, dbdir, monkeypatch):
    apk = _synthetic_apk(tmp_path, with_dep=True)  # Maven dependency, empty cache
    _no_tools(monkeypatch, tmp_path, "java")
    _NoSockets(monkeypatch)
    buf = _capture(monkeypatch)
    _run_cli(monkeypatch, ["scan", str(apk), "--offline"])
    out = " ".join(buf.getvalue().split())
    assert "SCA is INCOMPLETE" in out
    # Every advice names the ecosystem; a bare `narvy db update` does nothing on an empty cache.
    assert "run `narvy db update --ecosystem Maven` while online" in out
    assert "`narvy db update`" not in out


def test_db_update_command_helper():
    f = narvy_main._db_update_command
    assert f(["Maven"]) == "narvy db update --ecosystem Maven"
    assert f(["Maven", "npm"]) == "narvy db update --ecosystem Maven,npm"
    assert f({"Pub": {}}) == "narvy db update --ecosystem Pub"
    assert f([]) == "narvy db update --all"
    assert f(None) == "narvy db update --all"
    assert f(["not-an-ecosystem"]) == "narvy db update --all"


def test_sca_problem_names_the_failed_ecosystem():
    cov = {"vulnerability_db": {"endpoint_host": "/c", "last_error": "no_local_db_offline",
                                "failed_ecosystems": ["Maven"]}}
    _, why = narvy_main._sca_db_problem(cov)
    assert "`narvy db update --ecosystem Maven`" in why
