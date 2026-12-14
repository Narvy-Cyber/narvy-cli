"""1.3.15: code a source scan leaves unanalysed is named, whatever its depth,
and the structural coverage says partial; init-ci and the pre-commit hook
follow the CLI version; the README sends Windows users to WSL.

A Flutter monorepo scanned from its root (the app in app/, as in most
monorepos) printed no line about its Dart code and reported
`structural_coverage: complete`, while no Dart line was read. Scanned from
app/, the notice named the Dart code, but the JSON still said complete.
"""
from __future__ import annotations

import argparse
import copy
import io
import json
import os
import re

import pytest
from rich.console import Console

from narvy import __version__, app_inventory
from narvy import main as cli_main
from narvy.gitlab_report import gitlab_sast_from_cli_sarif

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _write(root, rel, content=""):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)


def _flutter_app(root, rel):
    """A Flutter app at root/rel: pubspec, Dart code in lib/, native shells."""
    j = lambda p: os.path.join(rel, p) if rel else p  # noqa: E731
    _write(root, j("pubspec.yaml"), "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n")
    _write(root, j("lib/main.dart"), "void main() {}\n")
    _write(root, j("lib/src/api.dart"), "String api() => 'x';\n")
    _write(root, j("test/widget_test.dart"), "void main() {}\n")
    _write(root, j("android/settings.gradle"), "include ':app'\n")
    _write(root, j("android/app/build.gradle"),
           "apply plugin: 'com.android.application'\nandroid { defaultConfig { applicationId 'org.example.app' } }\n")
    _write(root, j("android/app/src/main/AndroidManifest.xml"), '<manifest package="org.example.app"/>')
    _write(root, j("android/app/src/main/kotlin/org/example/app/MainActivity.kt"), "class MainActivity\n")
    _write(root, j("ios/Runner.xcodeproj/project.pbxproj"), "// pbx\n")
    _write(root, j("ios/Runner/AppDelegate.swift"), "import UIKit\n")


def _monorepo(root):
    """LocalSend's shape: a workspace pubspec at the root (no lib/), the app in
    app/, a Rust crate in packages/core, a Dart-only package in packages/util."""
    _write(root, "pubspec.yaml", "name: _workspace\nworkspace:\n  - app\n")
    _flutter_app(root, "app")
    _write(root, "Cargo.toml", "[workspace]\nmembers = [\"packages/core\"]\n")
    _write(root, "packages/core/Cargo.toml", "[package]\nname = \"core\"\n")
    _write(root, "packages/core/src/lib.rs", "pub fn f() {}\n")
    _write(root, "packages/util/pubspec.yaml", "name: util\n")
    _write(root, "packages/util/lib/util.dart", "int one() => 1;\n")


def _notes(root):
    mode = cli_main._detect_scan_mode(root)
    plan = app_inventory.one_app_plan(root, mode)
    return mode, cli_main._uncovered_surface_notes(root, mode, app_plan=plan)


# ---------------------------------------------------------------- notice

def test_flutter_app_in_a_subfolder_names_its_dart_code(tmp_path):
    root = str(tmp_path)
    _monorepo(root)
    mode, notes = _notes(root)
    assert mode == "android-source"
    dart = [n for n in notes if "Dart" in n]
    assert any("app/" in n and "NOT scanned" in n for n in dart), notes


def test_every_dart_package_root_is_named_at_any_depth(tmp_path):
    root = str(tmp_path)
    _monorepo(root)
    _write(root, "a/b/c/d/e/pkg/pubspec.yaml", "name: deep\n")
    _write(root, "a/b/c/d/e/pkg/lib/deep.dart", "int two() => 2;\n")
    _, notes = _notes(root)
    joined = " ".join(notes)
    assert "packages/util/" in joined
    assert "a/b/c/d/e/pkg/" in joined


def test_a_dart_workspace_root_without_code_is_not_named(tmp_path):
    root = str(tmp_path)
    _monorepo(root)
    _, notes = _notes(root)
    # The workspace pubspec at the root holds no lib/: not a Dart package of its own.
    assert not any("Dart" in n and "repository root" in n for n in notes), notes


def test_dart_in_tests_only_is_not_a_package(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':app'\n")
    _write(root, "app/build.gradle", "apply plugin: 'com.android.application'\n")
    _write(root, "app/src/main/AndroidManifest.xml", "<manifest/>")
    _write(root, "app/src/main/java/com/app/Main.java", "class Main {}\n")
    _write(root, "tool/pubspec.yaml", "name: tool\n")
    _write(root, "tool/test/x_test.dart", "void main() {}\n")
    _, notes = _notes(root)
    assert not any("Dart" in n for n in notes), notes


def test_rust_crate_next_to_a_mobile_app_is_named(tmp_path):
    root = str(tmp_path)
    _monorepo(root)
    _, notes = _notes(root)
    rust = [n for n in notes if n.startswith("Rust")]
    assert rust and "packages/core/" in rust[0], notes
    assert "narvy scan" in rust[0]


def test_rust_crate_is_not_named_by_a_web_scan(tmp_path):
    root = str(tmp_path)
    _write(root, "Cargo.toml", "[package]\nname = \"svc\"\n[dependencies]\naxum = \"0.7\"\n")
    _write(root, "src/main.rs", "fn main() {}\n")
    mode, notes = _notes(root)
    assert mode == "web-source"
    assert not any(n.startswith("Rust") for n in notes), notes


def test_flutter_app_scanned_from_its_own_folder_keeps_the_note(tmp_path):
    root = str(tmp_path)
    _flutter_app(root, "")
    _, notes = _notes(root)
    assert any(n.startswith("Dart/Flutter code (pubspec.yaml and lib/*.dart)") for n in notes), notes


def test_dart_of_another_app_is_left_to_that_apps_note(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':app'\n")
    _write(root, "app/build.gradle",
           "apply plugin: 'com.android.application'\nandroid { defaultConfig { applicationId 'org.native' } }\n")
    _write(root, "app/src/main/AndroidManifest.xml", '<manifest package="org.native"/>')
    _write(root, "app/src/main/java/org/native/Main.java", "class Main {}\n")
    _flutter_app(root, "flutter_app")
    mode, notes = _notes(root)
    assert mode == "android-source"
    plan = app_inventory.one_app_plan(root, mode)
    other = cli_main._other_app_notes(root, plan["others"])
    assert any("flutter_app/" in n for n in other)
    assert not any("Dart" in n for n in notes), notes


# ---------------------------------------------------------------- JSON / SARIF / GitLab

def _console(monkeypatch):
    buf = io.StringIO()
    cap = Console(file=buf, width=400, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", cap)
    monkeypatch.setattr(cli_main, "out_console", cap, raising=False)
    return buf


def _args(target, output="console", file=None, fail_on=None):
    return argparse.Namespace(apk_path=target, max_mem="4g", force=False, output=output, verbose=False,
                              file=file, upload=False, upload_binary=False, confirm_upload=False,
                              fail_on=fail_on)


@pytest.fixture
def stub_engines(monkeypatch):
    """Engines stubbed: the scan's own findings are given, the structural
    pass is complete, so only the coverage logic decides the status."""
    found = {"findings": []}
    monkeypatch.setattr(cli_main, "_structural_coverage", lambda mode: {"status": "complete"})
    monkeypatch.setattr(cli_main, "_configure_vulndb", lambda args: None)
    monkeypatch.setattr(cli_main.web_source_analyzer, "run_config_secret_rules", lambda p: ([], []))
    monkeypatch.setattr(cli_main.baas_security, "scan", lambda p: [])
    monkeypatch.setattr(cli_main, "_run_android_source_scan",
                        lambda p, override_config=None: (copy.deepcopy(found["findings"]), [],
                                                         {"sca_coverage": None}))
    monkeypatch.setattr(cli_main, "_run_ios_source_scan", lambda p: ([], [], {"sca_coverage": None}))
    return found


@pytest.mark.parametrize("sub", ["", "app"])
def test_json_says_partial_when_dart_is_not_analysed(monkeypatch, tmp_path, stub_engines, sub):
    root = str(tmp_path / "repo")
    _monorepo(root)
    _console(monkeypatch)
    out = tmp_path / "r.json"
    cli_main.cmd_scan(_args(os.path.join(root, sub) if sub else root, "json", str(out)))
    summary = json.loads(out.read_text())["summary"]
    st = summary["structural_coverage"]
    assert st["status"] == "partial", st
    assert any("Dart" in n for n in st["unanalysed_code"])
    assert any("Dart" in n for n in summary["uncovered_surfaces"])


def test_sarif_says_partial_and_carries_the_lines(monkeypatch, tmp_path, stub_engines):
    root = str(tmp_path / "repo")
    _monorepo(root)
    _console(monkeypatch)
    out = tmp_path / "r.sarif"
    cli_main.cmd_scan(_args(root, "sarif", str(out)))
    run = json.loads(out.read_text())["runs"][0]
    assert run["properties"]["structuralCoverage"]["status"] == "partial"
    texts = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert any("Dart" in t for t in texts)
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(HERE, "fixtures", "sarif-schema-2.1.0.json")))
    jsonschema.validate(instance=json.loads(out.read_text()), schema=schema)


def test_gitlab_report_says_partial(monkeypatch, tmp_path, stub_engines):
    root = str(tmp_path / "repo")
    _monorepo(root)
    _console(monkeypatch)
    out = tmp_path / "gl.json"
    cli_main.cmd_scan(_args(root, "gitlab", str(out)))
    report = json.loads(out.read_text())
    msgs = [m["value"] for m in report["scan"].get("messages", []) if m["level"] == "warn"]
    assert any(m.startswith("Structural coverage: partial") for m in msgs), msgs
    assert any("Dart" in m for m in msgs), msgs
    jsonschema = pytest.importorskip("jsonschema")
    sdir = os.path.join(HERE, "fixtures", "gitlab_security_report_schemas")
    for n in sorted(os.listdir(sdir)):
        jsonschema.Draft7Validator(json.load(open(os.path.join(sdir, n)))).validate(report)


def test_gitlab_report_of_a_complete_scan_has_no_coverage_message():
    sarif = cli_main.generate_sarif_report([], [])
    sarif["runs"][0]["properties"] = {"structuralCoverage": {"status": "complete"}}
    report = gitlab_sast_from_cli_sarif(sarif, version="x", started=1.0, ended=2.0)
    assert "messages" not in report["scan"]


def test_a_fully_analysed_source_scan_stays_complete(monkeypatch, tmp_path, stub_engines):
    root = str(tmp_path / "repo")
    _write(root, "settings.gradle", "include ':app'\n")
    _write(root, "app/build.gradle", "apply plugin: 'com.android.application'\n")
    _write(root, "app/src/main/AndroidManifest.xml", "<manifest/>")
    _write(root, "app/src/main/java/com/app/Main.java", "class Main {}\n")
    _console(monkeypatch)
    out = tmp_path / "r.json"
    cli_main.cmd_scan(_args(root, "json", str(out)))
    summary = json.loads(out.read_text())["summary"]
    assert summary["structural_coverage"] == {"status": "complete"}


# --fail-on: the same rule as a Flutter APK, whose Dart code is not analysed
# either: the gate is decided by the findings (exit 0 without a breaching
# finding, 1 with one); the partial coverage is reported, it does not turn
# the gate into exit 2.

def _apk_rc(monkeypatch, tmp_path, findings):
    import zipfile
    from narvy import compiled_bundle as cb
    target = tmp_path / "app.apk"
    with zipfile.ZipFile(target, "w") as z:
        z.writestr("stub", "stub")
    monkeypatch.setattr(cli_main, "_detect_scan_mode", lambda p: "android")
    monkeypatch.setattr(cli_main, "load_scope_config", lambda p: None)
    meta = {"compiled_bundles": [cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)]}
    monkeypatch.setattr(cli_main, "_run_local_scan", lambda *a, **k: (copy.deepcopy(findings), [], dict(meta)))
    try:
        cli_main.cmd_scan(_args(str(target), fail_on="high"))
    except SystemExit as e:
        return e.code
    return 0


def _src_rc(monkeypatch, tmp_path, stub_engines, findings):
    root = str(tmp_path / "repo")
    _monorepo(root)
    stub_engines["findings"] = findings
    try:
        cli_main.cmd_scan(_args(root, fail_on="high"))
    except SystemExit as e:
        return e.code
    return 0


@pytest.mark.parametrize("findings", [
    [],
    [{"rule_id": "R", "name": "n", "severity": "HIGH", "file_path": "app/src/main/x.kt", "line": 1}],
])
def test_fail_on_matches_the_flutter_apk(monkeypatch, tmp_path, stub_engines, findings):
    _console(monkeypatch)
    src = _src_rc(monkeypatch, tmp_path, stub_engines, findings)
    apk = _apk_rc(monkeypatch, tmp_path, findings)
    assert src == apk == (1 if findings else 0)


# ---------------------------------------------------------------- init-ci, pre-commit, README

@pytest.mark.parametrize("platform,rel", [("github", ".github/workflows/narvy.yml"),
                                          ("gitlab", ".gitlab-ci.yml"),
                                          ("bitbucket", "bitbucket-pipelines.yml")])
def test_init_ci_pins_the_exact_cli_version(monkeypatch, tmp_path, platform, rel):
    buf = _console(monkeypatch)
    rel_dest = cli_main._CI_TEMPLATES[platform][1]
    args = argparse.Namespace(platform=platform, output_dir=str(tmp_path), force=True)
    cli_main.cmd_init_ci(args)
    text = (tmp_path / rel_dest).read_text()
    pins = re.findall(r"narvy-cli[<>=!~]=?[0-9A-Za-z.@_]*", text)
    assert pins == [f"narvy-cli=={__version__}"], pins
    printed = " ".join(buf.getvalue().split())
    assert f"narvy-cli=={__version__}" in printed
    assert ">=" not in printed


def test_pre_commit_comment_follows_the_cli_version():
    text = open(os.path.join(REPO, ".pre-commit-hooks.yaml"), encoding="utf-8").read()
    revs = re.findall(r"rev:\s*(\S+)", text)
    assert revs == [f"v{__version__}"], revs


def test_readme_sends_windows_users_to_wsl_only():
    text = open(os.path.join(REPO, "README.md"), encoding="utf-8").read()
    install = text.split("## Install", 1)[1].split("\n## ", 1)[0]
    assert "Windows: run Narvy in WSL." in install
    assert text.count("Windows") == 1
    for doc in ("README.md", "SETUP.md", "CONTRIBUTING.md"):
        body = open(os.path.join(REPO, doc), encoding="utf-8").read()
        assert "py -m" not in body, doc
        assert "powershell" not in body.lower(), doc
        assert "Scripts\\" not in body, doc
