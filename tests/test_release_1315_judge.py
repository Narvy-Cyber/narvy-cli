"""1.3.15, review follow-ups: build and CI tooling is not unanalysed product
code. A CocoaPods / fastlane Gemfile with Ruby scripts in ci_scripts/, a
tooling pyproject.toml, a root package.json holding only config files, a C
stub or a C test fixture made a fully analysed scan report "partial"."""
from __future__ import annotations

import os

import pytest

from narvy import app_inventory
from narvy import main as cli_main


def _write(root, rel, content=""):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)


_C_BODY = "/* real native code */\n" + "int f(int a, int b) { return a * b + 1; }\n" * 4


def _android(root):
    _write(root, "settings.gradle", "include ':app'\n")
    _write(root, "app/build.gradle",
           "apply plugin: 'com.android.application'\nandroid { defaultConfig { applicationId 'com.acme.app' } }\n")
    _write(root, "app/src/main/AndroidManifest.xml", '<manifest package="com.acme.app"/>')
    _write(root, "app/src/main/java/com/acme/app/Main.kt", "class Main\n")


def _ios(root):
    _write(root, "App.xcodeproj/project.pbxproj", "// pbx\n")
    _write(root, "App/AppDelegate.swift", "import UIKit\n")
    _write(root, "App/Info.plist", "<plist><dict/></plist>")


def _notes(root):
    mode = cli_main._detect_scan_mode(root)
    plan = app_inventory.one_app_plan(root, mode)
    return cli_main._uncovered_surface_notes(root, mode, app_plan=plan)


# 1. Ruby / Python tooling ---------------------------------------------------

def test_cocoapods_fastlane_gemfile_with_ci_scripts_is_not_product(tmp_path):
    root = str(tmp_path)
    _ios(root)
    _write(root, "Gemfile", "source 'https://rubygems.org'\ngem 'cocoapods'\ngem 'fastlane'\n")
    _write(root, "ci_scripts/release.rb", "puts 1\n")
    _write(root, "scripts/check.rb", "puts 1\n")
    assert _notes(root) == []


def test_tooling_gemfile_alone_does_not_make_ruby_a_package(tmp_path):
    root = str(tmp_path)
    _ios(root)
    _write(root, "Gemfile", "gem \"danger\"\ngem 'xcpretty'\ngem 'cocoapods-keys'\n")
    _write(root, "Rakefile.rb", "task :x\n")
    assert _notes(root) == []


def test_ruby_in_dependencies_is_not_product(tmp_path):
    root = str(tmp_path)
    _ios(root)
    _write(root, "Dependencies/Swift Gen/Gemfile", "gem 'graphql'\n")
    _write(root, "Dependencies/Swift Gen/codegen/lib/gen.rb", "puts 1\n")
    assert _notes(root) == []


def test_product_ruby_is_still_named(tmp_path):
    root = str(tmp_path)
    _ios(root)
    _write(root, "engine/Gemfile", "gem 'sequel'\n")
    _write(root, "engine/lib/engine.rb", "puts 1\n")
    notes = _notes(root)
    assert any(n.startswith("Ruby code in engine/") for n in notes), notes


@pytest.mark.parametrize("files", [
    {"pyproject.toml": "[tool.ruff]\nline-length = 100\n", "gen.py": "print(1)\n"},
    {"requirements.txt": "requests==2.31.0\n", "scripts/release.py": "print(1)\n"},
    {"scripts/requirements.txt": "requests\n", "scripts/release.py": "print(1)\n"},
    {"tools/requirements.txt": "requests\n", "tools/gen.py": "print(1)\n"},
    {"taskcluster/requirements.txt": "taskcluster\n", "taskcluster/ci/x.py": "print(1)\n"},
    {"requirements.txt": "pre-commit\nruff\nblack\n", "lint.py": "print(1)\n"},
])
def test_python_tooling_is_not_product(tmp_path, files):
    root = str(tmp_path)
    _android(root)
    for rel, body in files.items():
        _write(root, rel, body)
    assert _notes(root) == []


def test_product_python_is_still_named(tmp_path):
    root = str(tmp_path)
    _android(root)
    _write(root, "sdk/pyproject.toml", "[project]\nname = 'sdk'\n[tool.ruff]\n")
    _write(root, "sdk/sdk/core.py", "print(1)\n")
    assert any(n.startswith("Python code in sdk/") for n in _notes(root))


# 2. the folder named is the folder holding the code ------------------------

def test_label_names_the_code_folder_not_the_root(tmp_path):
    root = str(tmp_path)
    _android(root)
    _write(root, "Cargo.toml", "[package]\nname = 'core'\n")
    _write(root, "core/src/lib.rs", "pub fn f() {}\n")
    notes = [n for n in _notes(root) if n.startswith("Rust")]
    assert notes and notes[0].startswith("Rust code in core/ "), notes
    assert "repository root" not in notes[0]


# 3. C/C++ -------------------------------------------------------------------

@pytest.mark.parametrize("rel,body", [
    ("app/src/test/resources/sample.c", _C_BODY),
    ("test-fixtures/native/x.c", _C_BODY),
    ("fixtures/x.cpp", _C_BODY),
    ("Sources/system-zlib/anchor.c", "// intentionally empty\n"),
])
def test_c_test_fixtures_and_stubs_are_not_code(tmp_path, rel, body):
    root = str(tmp_path)
    _android(root)
    _write(root, rel, body)
    assert _notes(root) == []


def test_real_jni_code_is_named_at_any_depth(tmp_path):
    root = str(tmp_path)
    _android(root)
    _write(root, "a/b/c/d/e/f/app/src/main/jni/native.c", _C_BODY)
    assert any(n.startswith("C/C++") for n in _notes(root))


def test_c_walk_is_bounded(tmp_path, monkeypatch):
    root = str(tmp_path)
    _android(root)
    for i in range(6):
        os.makedirs(os.path.join(root, f"z{i}"))
    _write(root, "zz/native.c", _C_BODY)
    assert any(n.startswith("C/C++") for n in _notes(root))
    monkeypatch.setattr(cli_main, "_PACKAGE_WALK_MAX_DIRS", 3)
    assert not any(n.startswith("C/C++") for n in _notes(root))


# 4. root package.json with config files only / a docs site -------------------

def test_root_package_json_with_config_files_only_is_not_js_code(tmp_path):
    root = str(tmp_path)
    _android(root)
    _write(root, "package.json", '{"name":"tooling","devDependencies":{"@commitlint/cli":"19"}}')
    _write(root, "commitlint.config.js", "module.exports = {};\n")
    _write(root, ".eslintrc.js", "module.exports = {};\n")
    _write(root, "prettier.config.cjs", "module.exports = {};\n")
    _write(root, "website/package.json", '{"name":"site","dependencies":{"@docusaurus/core":"3"}}')
    _write(root, "website/docusaurus.config.js", "module.exports = {};\n")
    _write(root, "website/src/pages/index.js", "export default 1;\n")
    assert _notes(root) == []


def test_root_package_json_with_real_js_keeps_its_note(tmp_path):
    root = str(tmp_path)
    _ios(root)
    _write(root, "package.json", '{"name":"user-scripts","devDependencies":{"webpack":"5"}}')
    _write(root, "Client/UserScripts/main.js", "window.x = 1;\n")
    notes = _notes(root)
    assert any(n.startswith("JavaScript/TypeScript code (a root package.json") for n in notes), notes


# 5. non-product folders -----------------------------------------------------

def test_test_fixtures_is_not_product():
    assert app_inventory.NON_PRODUCT_DIR_RE.match("test-fixtures")
    assert app_inventory.NON_PRODUCT_DIR_RE.match("test_fixtures")


def test_desktop_and_windows_code_is_not_part_of_a_mobile_scan(tmp_path):
    root = str(tmp_path)
    _android(root)
    _write(root, "desktop/packages/x/Cargo.toml", "[package]\nname='x'\n")
    _write(root, "desktop/packages/x/src/lib.rs", "pub fn f() {}\n")
    _write(root, "windows-utils/Cargo.toml", "[package]\nname='w'\n")
    _write(root, "windows-utils/src/lib.rs", "pub fn f() {}\n")
    _write(root, "windows/runner/main.cpp", _C_BODY)
    assert _notes(root) == []


# 6. Dart under plugins/ or platforms/ ----------------------------------------

def _flutter(root, rel):
    j = lambda p: os.path.join(rel, p)  # noqa: E731
    _write(root, j("pubspec.yaml"), "name: fl\ndependencies:\n  flutter:\n    sdk: flutter\n")
    _write(root, j("lib/main.dart"), "void main() {}\n")
    _write(root, j("android/settings.gradle"), "include ':app'\n")
    _write(root, j("android/app/build.gradle"),
           "apply plugin: 'com.android.application'\nandroid { defaultConfig { applicationId 'com.acme.fl' } }\n")
    _write(root, j("android/app/src/main/AndroidManifest.xml"), '<manifest package="com.acme.fl"/>')
    _write(root, j("android/app/src/main/kotlin/com/acme/fl/MainActivity.kt"), "class MainActivity\n")


@pytest.mark.parametrize("where", ["plugins/acme_app", "platforms/mobile"])
def test_dart_under_plugins_or_platforms_is_named(tmp_path, where):
    root = str(tmp_path)
    _flutter(root, where)
    notes = _notes(root)
    assert any("Dart" in n and where + "/" in n for n in notes), notes
