"""summary.coverage_notes: what the terminal says about what was not read."""
import argparse
import json
import os
import zipfile

import pytest

from narvy import main as cli_main
from narvy.web import source_analyzer


def _notes(**meta):
    return cli_main._coverage_notes(meta, meta.get("uncovered_surfaces") or [], meta.get("unreadable_paths") or [],
                                    meta.get("encrypted", False), "/home/x/app")


def test_nothing_missing_says_nothing():
    assert _notes(sca_coverage={"status": "complete"}) == []
    report = cli_main._scan_to_json([], [], "web-source", "/home/x/app", False, coverage_notes=[])
    assert "coverage_notes" not in report["summary"]


def test_every_kind_of_gap_once():
    notes = _notes(encrypted=True, uncovered_surfaces=["Dart code in /home/x/app/lib was not analysed."],
                   unreadable_paths=["a", "b"], structural_pass_note="The deep structural pass failed.",
                   pass_gaps=[("methods", "Decompiler could not fully decompile 3 method(s).")],
                   sca_coverage={"status": "degraded", "dependencies_unresolved": 4})
    assert len(notes) == len(set(notes)) == 6
    for part in ("FairPlay-encrypted", "Dart code", "2 file(s) or folder(s)", "structural pass failed",
                 "decompile 3 method(s)", "SCA is INCOMPLETE"):
        assert sum(part in n for n in notes) == 1, part
    assert "/home/x" not in json.dumps(notes)


def test_no_path_of_this_machine_is_left():
    home = os.path.expanduser("~")
    notes = _notes(uncovered_surfaces=["Scan android/app/ with `narvy scan /home/x/app/web`. See https://narvy.io/a/b."],
                   pass_gaps=[("a", "Native hardening check failed: [Errno 2] /tmp/narvy-1/lib/libx.so: gone"),
                              ("b", r"Error in C:\Users\me\AppData\x.txt")],
                   sca_coverage={"status": "degraded", "dependencies_unresolved": 1, "vulnerability_db": {
                       "endpoint_host": f"{home}/.cache/narvy/vulndb"}},
                   code_coverage={"note": "it downloads it to /srv/ci/cache/tools"})
    assert notes[0] == "Scan android/app/ with `narvy scan app/web`. See https://narvy.io/a/b."
    text = " ".join(notes)
    assert text.count("(local path)") == 3 and "~/.cache/narvy/vulndb" in text
    assert not any(p in text for p in ("/tmp", "/srv", "Users", home)), text
    summary = cli_main._scan_to_json([], [], "web-source", "/home/x/app", False, scan_meta={
        "sca_coverage": {"vulnerability_db": {"endpoint_host": "/srv/ci/vulndb"}}})["summary"]
    assert summary["sca_coverage"]["vulnerability_db"]["endpoint_host"] == "(local path)"


@pytest.mark.parametrize("text", [
    "Scan android/ and ios/ or a/b/c.dart.", "JS (.js/.ts files), NX/PIE/RPATH", "https://narvy.io/a/b",
    "`narvy scan <dir>/src/app`", "@scope/name/x", "~/.cache/narvy/x"])
def test_what_is_not_an_absolute_path_stays(text):
    assert cli_main.baseline_mod.scrub_paths(text, "/home/x/app") == text


def test_a_gitlab_report_names_the_file_not_its_folder(tmp_path, monkeypatch):
    app = tmp_path / "out" / "app.apk"
    app.parent.mkdir()
    app.write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    assert cli_main._artifact_name("out/app.apk") == "out/app.apk"
    assert cli_main._artifact_name(str(app)) == "out/app.apk"
    monkeypatch.chdir("/")
    monkeypatch.setattr(cli_main.os, "getcwd", lambda: str(tmp_path / "elsewhere"))
    assert cli_main._artifact_name(str(app)) == "app.apk"


def test_a_failed_code_pass_is_said_once():
    notes = _notes(code_coverage={"note": "no Java"}, structural_pass_note="engine is not installed")
    assert notes == ["Code analysis is INCOMPLETE: it did not run (no Java). 0 code findings is UNKNOWN, not clean."]


def test_a_note_and_complete_never_stand_together():
    meta = {"pass_gaps": [("the native library check", "It failed.")]}
    summary = cli_main._scan_to_json([], [], "android", "/x/a.apk", False, scan_meta=meta,
                                     coverage_notes=_notes(**meta))["summary"]
    assert (summary["scan_status"], summary["not_covered"], summary["coverage_notes"]) == (
        "incomplete", ["the native library check"], ["It failed."])


@pytest.mark.parametrize("output", ["json", "sarif", "gitlab", "html", "table"])
@pytest.mark.parametrize("gap", ["reader", "methods"])
def test_an_app_read_in_part_is_incomplete_and_the_exit_code_stays(monkeypatch, tmp_path, capsys, gap, output):
    if gap == "reader":
        app = tmp_path / "a.ipa"
        note = cli_main.ios_binary_analyzer._objc_reader_missing_note("linux")
        monkeypatch.setattr(cli_main, "_run_ios_binary_scan", lambda *a, **k: ([], [], {
            "pass_gaps": [(cli_main.ios_binary_analyzer._OBJC_GAP, note)]}))
    else:
        app = tmp_path / "a.apk"
        note = "Decompiler could not fully decompile 3 method(s)"

        def decompile(apk, out, *a, **k):
            cli_main._decompiler.LAST_PARTIAL_NOTE = note + "."
            return True, ""
        monkeypatch.setattr(cli_main, "decompile_apk", decompile)
        monkeypatch.setattr(cli_main._decompiler, "LAST_PARTIAL_NOTE", None)
        monkeypatch.setattr(cli_main._decompiler, "LAST_HEAP_NOTE", None)
        monkeypatch.setattr(cli_main.code_engine, "is_available", lambda: True)
        monkeypatch.setattr(cli_main.code_engine, "run_engine", lambda *a, **k: [])
        monkeypatch.setattr(cli_main.code_engine, "LAST_RUN", {"status": "ok"})
    with zipfile.ZipFile(app, "w") as z:
        z.writestr("x", "x")
    out = tmp_path / "report"
    args = argparse.Namespace(apk_path=str(app), max_mem="auto", force=False, upload=False, output=output,
                              file=str(out), fail_on="any")
    try:
        cli_main.cmd_scan(args)
        code = 0
    except SystemExit as e:
        code = e.code
    assert code == 0
    text = out.read_text() if out.exists() else ""
    if output == "json":
        summary = json.loads(text)["summary"]
        assert summary["scan_status"] == "incomplete" and any(note in n for n in summary["coverage_notes"])
    elif output == "sarif":
        props = json.loads(text)["runs"][0]["properties"]
        assert props["scanStatus"] == "incomplete" and any(note in n for n in props["coverageNotes"])
    elif output == "gitlab":
        assert any("Incomplete scan" in m["value"] for m in json.loads(text)["scan"]["messages"])
    elif output == "html":
        assert "Incomplete scan: this is not a clean result." in text
    else:
        shown = capsys.readouterr()
        assert "Local Analysis Incomplete" in shown.out + shown.err
    assert str(tmp_path) not in text


def test_web_files_over_the_time_limit(monkeypatch, tmp_path):
    (tmp_path / "a.js").write_text("eval(x)\n")
    (tmp_path / "package.json").write_text('{"name":"a"}')

    def engine(source_dir, configs):
        source_analyzer.LAST_RUN_TIMEOUT_SKIPPED = 2
        return []
    monkeypatch.setattr(source_analyzer.code_engine, "is_available", lambda: True)
    monkeypatch.setattr(source_analyzer, "_run_web_engine", engine)
    monkeypatch.setattr(source_analyzer, "LAST_RUN_TIMEOUT_SKIPPED", 0)
    out = source_analyzer.analyze_source(str(tmp_path))
    assert [label for label, _n in out["coverage_gaps"]] == ["part of 2 file(s) over the time limit"]
    assert "2 file(s) were not fully analysed" in out["coverage_gaps"][0][1]
