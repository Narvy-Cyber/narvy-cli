"""A repository with several apps: one is analysed, the others are named."""
import argparse
import io
import json

import pytest
from rich.console import Console

from narvy import main as cli_main

WEB = {"package.json": '{"name":"%s","dependencies":{"express":"4.18.0"}}', "index.js": "require('express')();\n"}


@pytest.fixture
def scan(monkeypatch, tmp_path):
    def run(apps, findings=(), output="table", meta=None, **extra):
        root = tmp_path / "repo"
        for app in apps:
            for name, text in WEB.items():
                path = root / app / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text % app if "%" in text else text)
        buf = io.StringIO()
        con = Console(file=buf, width=300, no_color=True)
        monkeypatch.setattr(cli_main, "console", con)
        monkeypatch.setattr(cli_main, "out_console", con)
        monkeypatch.setattr(cli_main.code_engine, "is_available", lambda: True)
        monkeypatch.setattr(cli_main.code_engine, "LAST_RUN", {"status": "ok"})
        monkeypatch.setattr(cli_main, "_run_web_source_scan", lambda p: (
            [{"rule_id": "r", "name": "Rule", "severity": sev, "file_path": path, "line": 1, "details": {}}
             for path, sev in findings], [], dict(meta or {})))
        out = tmp_path / "out"
        code = 0
        try:
            cli_main.cmd_scan(argparse.Namespace(apk_path=str(root), max_mem="auto", force=False, upload=False,
                                                 output=output, file=str(out), **extra))
        except SystemExit as e:
            code = e.code
        return code, " ".join(buf.getvalue().split()), out.read_text() if out.exists() else ""
    return run


APPS = ["shop", "admin", "mailer", "worker"]


def test_console(scan):
    code, text, _ = scan(APPS)
    assert code == 0  # no gate asked
    assert "Local Analysis Incomplete" in text and "Local Analysis Complete" not in text
    assert "not covered: 3 other apps of this repository (" in text
    assert text.count("is in this repository and was not analysed") == 3


def test_every_report(scan):
    summary = json.loads(scan(APPS, output="json")[2])["summary"]
    assert summary["scan_status"] == "incomplete"
    assert summary["not_covered"][0].startswith("3 other apps of this repository (")
    assert summary["structural_coverage"]["status"] == "partial"
    assert len(summary["structural_coverage"]["unanalysed_code"]) == 3
    assert sum("was not analysed" in n for n in summary["coverage_notes"]) == 3
    run = json.loads(scan(APPS, output="sarif")[2])["runs"][0]
    assert run["properties"]["scanStatus"] == "incomplete"
    assert run["properties"]["structuralCoverage"]["status"] == "partial"
    assert len(run["properties"]["coverageNotes"]) == 3
    messages = json.loads(scan(APPS, output="gitlab")[2])["scan"]["messages"]
    assert sum("was not analysed" in m["value"] for m in messages) == 3
    page = scan(APPS, output="html")[2]
    assert page.count("was not analysed") >= 3 and "Incomplete scan: this is not a clean result." in page


def test_the_exit_code_does_not_change(scan):
    code, text, _ = scan(APPS, fail_on="any")
    assert code == 0 and "Local Analysis Incomplete" in text
    chosen = "shop" if "shop/" not in text.split("other apps of this repository (")[1].split(")")[0] else "admin"
    assert scan(APPS, [(f"{chosen}/index.js", "LOW")], fail_on="high")[0] == 0
    assert scan(APPS, [(f"{chosen}/index.js", "HIGH")], fail_on="high")[0] == cli_main.EXIT_FAIL_ON


@pytest.mark.parametrize("output", ["table", "json", "sarif", "gitlab", "html"])
def test_no_absolute_path(scan, tmp_path, output):
    (tmp_path / "repo" / "core").mkdir(parents=True)
    (tmp_path / "repo" / "core" / "Cargo.toml").write_text('[package]\nname = "core"\n')
    (tmp_path / "repo" / "core" / "main.rs").write_text("fn main() {}\n")
    _code, text, report = scan(APPS, output=output)
    notes = text.split("COVERAGE NOTICE")[1].split("Local scan only")[0]
    assert "was not analysed" in notes and str(tmp_path) not in notes + report


def test_one_app_passes(scan):
    code, text, _ = scan(["shop"], fail_on="high")
    assert code == 0 and "Local Analysis Complete" in text
    assert "coverage_notes" not in json.loads(scan(["shop"], output="json")[2])["summary"]


def test_code_without_an_analyzer_still_passes(scan):
    """The coverage notice alone keeps exit code 0, as documented."""
    code, text, out = scan(["shop"], output="json", fail_on="high",
                           meta={"uncovered_extra": ["Dart code was not analysed."]})
    summary = json.loads(out)["summary"]
    assert code == 0 and summary["not_covered"] == ["the parts listed in the coverage notice"]
    assert summary["coverage_notes"] == ["Dart code was not analysed."]


def _plan(tmp_path, folders):
    for rel, text in folders.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    mode = cli_main._detect_scan_mode(str(tmp_path))
    plan = cli_main.app_inventory.one_app_plan(str(tmp_path), mode)
    notes, apps = cli_main._other_app_notes(str(tmp_path), plan)
    for note in notes + cli_main._uncovered_surface_notes(str(tmp_path), mode, app_plan=plan):
        assert str(tmp_path) not in note
    return apps, notes


FLUTTER = "name: %s\ndependencies:\n  flutter:\n    sdk: flutter\n"
MANIFEST = '<manifest package="org.example.%s"><application/></manifest>'
RUN = " Run `narvy scan` on that folder to analyse it."


def _android(folder, app_id):
    return {f"{folder}build.gradle": f'plugins {{ id "com.android.application" }}\nandroid {{ defaultConfig {{ applicationId "{app_id}" }} }}\n',
            f"{folder}src/main/AndroidManifest.xml": MANIFEST % "app", f"{folder}src/main/java/A.java": "class A {}\n"}


def _xcode(folder, name, app_id):
    return {f"{folder}{name}.xcodeproj/project.pbxproj": f'''
\t\tAAAAAAAA0001 /* {name} */ = {{
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = AAAAAAAA0002 /* c */;
\t\t\tname = {name};
\t\t\tproductType = "com.apple.product-type.application";
\t\t}};
\t\tAAAAAAAA0003 /* Release */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {{ PRODUCT_BUNDLE_IDENTIFIER = {app_id}; }};
\t\t}};
\t\tAAAAAAAA0002 /* c */ = {{
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = ( AAAAAAAA0003 /* Release */, );
\t\t}};
''', f"{folder}{name}/A.swift": "import UIKit\n", f"{folder}{name}/B.swift": "import UIKit\n"}


APP = {"pubspec.yaml": FLUTTER % "app", "lib/main.dart": "void main() {}\n", "android/build.gradle": "",
       **_android("android/app/", "org.example.app")}


def test_flutter_packages_and_the_desktop_folder(tmp_path):
    apps, notes = _plan(tmp_path, {
        **APP, **_xcode("macos/", "Runner", "org.example.app"),
        "packages/core/pubspec.yaml": FLUTTER % "core", "packages/core/lib/core.dart": "class A {}\n",
        "device/pubspec.yaml": FLUTTER % "device" + "\nflutter:\n  # a plugin\n\n  plugin:\n    platforms:\n",
        "device/lib/main.dart": "class A {}\n", "device/android/build.gradle": 'apply plugin: "com.android.library"\n',
        "device/android/src/main/AndroidManifest.xml": MANIFEST % "device",
        "device/android/src/main/kotlin/D.kt": "class D\n"})
    assert apps == []
    assert sorted(notes) == [
        "The Flutter code in device/ was not analysed: this scan covered the repository root. Run `narvy scan` on "
        "that folder to analyse its native code. Narvy has no Dart source analyzer.",
        "The Flutter code in packages/core/ was not analysed: this scan covered the repository root. "
        "Narvy has no Dart source analyzer.",
        "The desktop folder macos/ was not analysed." + RUN]


def test_a_second_flutter_app_is_an_app(tmp_path):
    apps, notes = _plan(tmp_path, {**APP, "admin/pubspec.yaml": FLUTTER % "admin",
                                   "admin/lib/main.dart": "void main() {}\n"})
    assert apps == ["admin/"]
    assert notes == ["Another app (Flutter, admin/) is in this repository and was not analysed: one scan covers "
                     "one app. Narvy has no Dart source analyzer."]


@pytest.mark.parametrize("manifest", [
    '{"name":"@acme/p","dependencies":{"react-native":"0.7"},"codegenConfig":{}}',
    '{"name":"p","devDependencies":{"@capacitor/core":"6"},"capacitor":{"ios":{"src":"ios"}}}',
    '{"name":"p","dependencies":{"react-native":"0.7"}}'])
@pytest.mark.parametrize("folder", ["plugins/p", "modules/p", "native"])
def test_a_plugin_package_is_not_an_app(tmp_path, manifest, folder):
    apps, notes = _plan(tmp_path, {
        "package.json": '{"name":"app","dependencies":{"react-native":"0.7"}}', "index.js": "x()\n",
        f"{folder}/package.json": manifest, f"{folder}/index.js": "x()\n"})
    assert apps == [] and not any("app" in n.split(" was not analysed")[0].lower() for n in notes)


def test_a_multiplatform_module_is_not_an_app(tmp_path):
    apps, notes = _plan(tmp_path, {
        "settings.gradle.kts": 'include(":app", ":engine")\n', **_android("app/", "org.example.app"),
        "engine/build.gradle.kts": 'plugins { kotlin("multiplatform") }\n',
        "engine/src/commonMain/kotlin/A.kt": "class A\n"})
    assert apps == [] and len(notes) == 1 and notes[0].startswith("The Kotlin Multiplatform code in engine/ was not")


def test_the_repository_root_is_not_another_app(tmp_path):
    """The root holds a web app, the scan reads the iOS one: no command reads the root's code."""
    folders = {"package.json": '{"name":"site","dependencies":{"express":"4"}}', "index.js": "x()\n",
               **_xcode("mobile/", "Shop", "org.example.shop")}
    for rel, text in folders.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    plan = cli_main.app_inventory.one_app_plan(str(tmp_path), "ios-source")
    assert cli_main._other_app_notes(str(tmp_path), plan) == (
        ["The web code at the root of this repository was not analysed: this scan covered mobile/."], [])


def test_a_mac_app_next_to_an_ios_app_counts(tmp_path):
    apps, notes = _plan(tmp_path, {**_xcode("ios/", "A", "org.example.a"), **_xcode("macos/", "M", "org.example.m"),
                                   "ios/A/C.swift": ""})
    assert apps == ["macos/"] and notes[0].endswith(RUN)


def test_a_command_that_would_be_refused_is_not_proposed(tmp_path):
    (tmp_path / "x").mkdir()
    assert cli_main._how_to_scan(str(tmp_path / "x"), cli_main.app_inventory.KIND_OK, "web") == ""
    assert cli_main._how_to_scan(str(tmp_path / "missing"), cli_main.app_inventory.KIND_OK, "web") == ""


def test_only_folders_that_exist_are_proposed(tmp_path):
    """A Flutter app with no ios/ folder: nothing is proposed for it."""
    for rel, text in APP.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    mode = cli_main._detect_scan_mode(str(tmp_path))
    plan = cli_main.app_inventory.one_app_plan(str(tmp_path), mode)
    notes = " ".join(cli_main._uncovered_surface_notes(str(tmp_path), mode, app_plan=plan))
    assert "Dart/Flutter code" in notes and "narvy scan" not in notes and "ios/" not in notes


def test_code_of_another_language_is_named_by_its_folder(tmp_path):
    folders = {"settings.gradle": 'include ":app"\n', **_android("app/", "org.example.app"),
               "core/Cargo.toml": '[package]\nname = "core"\n', "core/src/lib.rs": "pub fn a() {}\n"}
    for rel, text in folders.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    notes = cli_main._uncovered_surface_notes(str(tmp_path), "android-source", app_plan=cli_main.app_inventory.one_app_plan(
        str(tmp_path), "android-source"))
    assert notes == ["Rust code in core/ is present but was NOT scanned - this Android scan does not analyse Rust." + RUN]
