"""1.3.7: app inventory edge cases.

1. an Xcode project whose targets cannot be read, or an XcodeGen project.yml
   with no .xcodeproj, is an app counted by its folder (with a note);
2. auxiliary names are words, not substrings, and a distinct identity with no
   auxiliary word keeps an app whatever its target is called;
3. a build-output-named folder (www/, build/, dist/...) holding an app
   identity is read;
both ways for each: what must count, and what must not.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import app_inventory as ai  # noqa: E402
from narvy import main as cli_main  # noqa: E402


def _write(root, rel, text="x\n"):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def _pbx(targets):
    """A minimal pbxproj: [(name, productType suffix, bundle id)]."""
    objs, n = [], 0
    for name, ptype, bid in targets:
        n += 1
        t, lst, cfg = f"T{n:023d}", f"L{n:023d}", f"C{n:023d}"
        objs.append(f"\t\t{t} /* {name} */ = {{\n\t\t\tisa = PBXNativeTarget;\n"
                    f"\t\t\tbuildConfigurationList = {lst} /* Build configuration list for PBXNativeTarget \"{name}\" */;\n"
                    f"\t\t\tname = \"{name}\";\n\t\t\tproductType = \"com.apple.product-type.{ptype}\";\n\t\t}};")
        objs.append(f"\t\t{lst} /* list */ = {{\n\t\t\tisa = XCConfigurationList;\n"
                    f"\t\t\tbuildConfigurations = (\n\t\t\t\t{cfg} /* Debug */,\n\t\t\t);\n\t\t}};")
        objs.append(f"\t\t{cfg} /* Debug */ = {{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {{\n"
                    f"\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = {bid};\n\t\t\t}};\n\t\t\tname = Debug;\n\t\t}};")
    return "// !$*UTF8*$!\n{\n\tobjects = {\n" + "\n".join(objs) + "\n\t};\n}\n"


def _xc(root, rel, targets):
    _write(root, os.path.join(rel, "project.pbxproj"), _pbx(targets))


def _gradle_app(root, rel, app_id):
    _write(root, f"{rel}/build.gradle", "plugins { id 'com.android.application' }\n"
           f"android {{ defaultConfig {{ applicationId '{app_id}' }} }}\n")
    _write(root, f"{rel}/src/main/AndroidManifest.xml", "<manifest/>")


def _plan(root):
    return ai.one_app_plan(root, cli_main._detect_scan_mode(root))


def _rel(root, apps):
    return sorted(os.path.relpath(d, root) for d, _k, _l in apps)


# --- 1. unreadable iOS identity --------------------------------------------

def test_unreadable_xcode_project_is_an_app_by_folder_with_a_note(tmp_path):
    root = str(tmp_path)
    _xc(root, "Rider/Rider.xcodeproj", [("Rider", "application", "com.acme.rider")])
    _write(root, "Rider/A.swift", "import UIKit\n")
    _write(root, "Driver/Driver.xcodeproj/project.pbxproj", "garbage that is not a project file\n")
    _write(root, "Driver/B.swift", "import UIKit\n")
    plan = _plan(root)
    assert _rel(root, plan["chosen"] + plan["others"]) == ["Driver", "Rider"]
    assert len(plan["chosen"]) == 1
    labels = {os.path.relpath(d, root): lbl for d, _k, lbl in plan["chosen"] + plan["others"]}
    assert labels["Driver"] == "iOS app, identity not readable"
    notes = cli_main._other_app_notes(root, plan["others"])
    assert len(notes) == 1 and "narvy scan" in notes[0]


def test_xcodegen_spec_without_xcodeproj_is_an_app(tmp_path):
    root = str(tmp_path)
    _xc(root, "Main/Main.xcodeproj", [("Main", "application", "com.acme.main")])
    _write(root, "Kiosk/project.yml", "name: Kiosk\ntargets:\n  Kiosk:\n    type: application\n"
           "    platform: iOS\n    settings:\n      PRODUCT_BUNDLE_IDENTIFIER: com.acme.kiosk\n")
    _write(root, "Kiosk/Sources/K.swift", "import UIKit\n")
    plan = _plan(root)
    assert _rel(root, plan["chosen"] + plan["others"]) == ["Kiosk", "Main"] and len(plan["others"]) == 1


def test_framework_projects_and_xcodegen_frameworks_are_not_apps(tmp_path):
    root = str(tmp_path)
    _xc(root, "App/App.xcodeproj", [("App", "application", "com.acme.app")])
    _xc(root, "Core/Core.xcodeproj", [("Core", "framework", "com.acme.core")])
    _write(root, "Net/project.yml", "name: Net\ntargets:\n  Net:\n    type: framework\n    platform: iOS\n")
    plan = _plan(root)
    assert _rel(root, plan["chosen"]) == ["App"] and plan["others"] == []


# --- 2. auxiliary names ----------------------------------------------------

@pytest.mark.parametrize("name", ["Contest", "Latest", "Attestation", "TestFlight", "Hostel", "Samplerate"])
def test_names_containing_aux_substrings_are_apps(name):
    assert not ai.is_aux_app(name, "")
    assert not ai.is_aux_app(name, "com.acme." + name.lower())


@pytest.mark.parametrize("name,ident", [("StripeTestHostApp", "com.stripe.StripeTestHostApp"),
                                        ("CheckoutDemo", ""), ("IntegrationTester", "com.acme.IntegrationTester"),
                                        ("AppUITests", ""), ("Demo-iOS", "com.acme.SKDemo")])
def test_real_aux_apps_are_excluded(name, ident):
    assert ai.is_aux_app(name, ident)


def test_a_demo_named_target_with_a_clean_distinct_id_is_an_app(tmp_path):
    root = str(tmp_path)
    _xc(root, "Rider/Rider.xcodeproj", [("Rider", "application", "com.acme.rider")])
    _xc(root, "DriverDemo/DriverDemo.xcodeproj", [("DriverDemo", "application", "com.acme.driver")])
    plan = _plan(root)
    assert _rel(root, plan["chosen"] + plan["others"]) == ["DriverDemo", "Rider"]
    # and an Android module named like a demo with a clean id is an app too
    root2 = str(tmp_path / "and")
    _write(root2, "settings.gradle", "include ':app', ':driverdemo'\n")
    _gradle_app(root2, "app", "com.acme.rider")
    _gradle_app(root2, "driverdemo", "com.acme.driver")
    plan2 = ai.one_app_plan(root2, "android-source")
    assert _rel(root2, plan2["chosen"] + plan2["others"]) == ["app", "driverdemo"]


def test_contest_app_is_not_hidden(tmp_path):
    root = str(tmp_path)
    _xc(root, "Shop/Shop.xcodeproj", [("Shop", "application", "com.acme.shop")])
    _xc(root, "Contest/Contest.xcodeproj", [("Contest", "application", "com.acme.contest")])
    plan = _plan(root)
    assert len(plan["chosen"]) == 1 and len(plan["others"]) == 1


def test_a_sample_app_with_a_sample_id_stays_out(tmp_path):
    root = str(tmp_path)
    _xc(root, "Shop/Shop.xcodeproj", [("Shop", "application", "com.acme.shop")])
    _xc(root, "ShopSample/ShopSample.xcodeproj", [("ShopSample", "application", "com.acme.shop.sample")])
    plan = _plan(root)
    assert _rel(root, plan["chosen"]) == ["Shop"] and plan["others"] == []


# --- 3. build-output-named folders ------------------------------------------

@pytest.mark.parametrize("folder", ["www", "build", "dist", "target"])
def test_an_app_kept_in_a_build_output_named_folder_is_another_app(tmp_path, folder):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':app'\n")
    _gradle_app(root, "app", "com.acme.main")
    _write(root, f"{folder}/package.json", '{"name":"portal","dependencies":{"express":"4.18.0"}}')
    _write(root, f"{folder}/index.js", "require('express')();\n")
    plan = ai.one_app_plan(root, "android-source")
    assert _rel(root, plan["others"]) == [folder]


@pytest.mark.parametrize("folder", ["www", "build", "dist", "target"])
def test_plain_build_output_is_still_skipped(tmp_path, folder):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':app'\n")
    _gradle_app(root, "app", "com.acme.main")
    _write(root, f"{folder}/bundle.js", "var a=1;\n")
    _write(root, f"{folder}/intermediates/R.txt", "x\n")
    plan = ai.one_app_plan(root, "android-source")
    assert plan["others"] == []


# --- 4. the config-secret pass reads config files only ----------------------

def test_config_pass_targets_only_config_files(tmp_path):
    from narvy.web import source_analyzer as sa
    root = str(tmp_path)
    for rel in (".env", "conf/.env.production", "app/src/main/resources/application.properties",
                "config/settings.yml", "deploy/compose.yaml", "etc/app.ini", "etc/nginx.conf", "setup.cfg"):
        _write(root, rel, "k=v\n")
    for rel in ("src/Main.java", "src/App.kt", "web/index.js", "README.md", "node_modules/x/.env",
                "vendor/y/config.yml", "build.gradle"):
        _write(root, rel, "x\n")
    got = sorted(os.path.relpath(p, root) for p in sa.config_file_targets(root))
    assert got == sorted([".env", "conf/.env.production", "app/src/main/resources/application.properties",
                          "config/settings.yml", "deploy/compose.yaml", "etc/app.ini", "etc/nginx.conf",
                          "setup.cfg"])


def test_config_pass_without_config_files_runs_nothing(tmp_path, monkeypatch):
    from narvy.web import source_analyzer as sa
    _write(str(tmp_path), "src/Main.java", "class Main {}\n")
    monkeypatch.setattr(sa, "_run_semgrep_groups", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    assert sa.run_config_secret_rules(str(tmp_path)) == ([], [])
