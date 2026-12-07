"""1.3.7: app inventory and configuration-file secret edge cases.

Values are built at run time; no secret literal in this file.
"""
from __future__ import annotations

import json
import os
import random
import string
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import app_inventory as ai  # noqa: E402
from narvy import code_engine, externals  # noqa: E402
from narvy.web import source_analyzer as sa  # noqa: E402

APP = "com.apple.product-type.application"
FW = "com.apple.product-type.framework"
_R = random.Random()


def _pw():
    while True:
        v = "".join(_R.choice(string.ascii_letters + string.digits) for _ in range(16))
        if any(c.isdigit() for c in v) and any(c.isupper() for c in v) and any(c.islower() for c in v):
            return v


def w(root, rel, text="x\n"):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def pbx(targets):
    objs = []
    for i, (name, ptype, bid) in enumerate(targets):
        t, l, c1 = (f"AA{i:06d}0000000000000{k}" for k in (1, 2, 3))
        objs.append(f"""\t\t{t} /* {name} */ = {{
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = {l} /* Build configuration list for PBXNativeTarget "{name}" */;
\t\t\tname = {name};
\t\t\tproductType = "{ptype}";
\t\t}};
\t\t{l} /* list */ = {{
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\t{c1} /* Debug */,
\t\t\t);
\t\t}};
\t\t{c1} /* Debug */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {{
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = {bid};
\t\t\t}};
\t\t\tname = Debug;
\t\t}};""")
    return "// !$*UTF8*$!\n{\n\tobjects = {\n" + "\n".join(objs) + "\n\t};\n}\n"


def ios_app(root, rel, targets):
    w(root, os.path.join(rel, os.path.basename(rel) + ".xcodeproj", "project.pbxproj"), pbx(targets))
    w(root, os.path.join(rel, "Sources", "Main.swift"), "import Foundation\n")


def android_app(root, rel, app_id):
    w(root, f"{rel}/build.gradle", 'plugins { id "com.android.application" }\n'
      f'android {{ namespace "{app_id}"\n defaultConfig {{ applicationId "{app_id}" }} }}\n')
    w(root, f"{rel}/src/main/AndroidManifest.xml", "<manifest/>")


def inv(root):
    return [(os.path.relpath(d, root), k) for d, k, _l, _i in ai.app_inventory_ex(root)[0]]


# --- Cordova owns platforms/ ---------------------------------------------------

def test_cordova_app_with_generated_platforms_is_one_app(tmp_path):
    root = str(tmp_path)
    w(root, "package.json", json.dumps({"name": "hello", "dependencies": {"cordova-android": "^12", "cordova-ios": "^7"}}))
    w(root, "www/js/index.js", "var a = 1;\n")
    ios_app(root, "platforms/ios", [("HelloCordova", APP, "com.acme.hello")])
    w(root, "platforms/android/settings.gradle", 'include ":app"\n')
    w(root, "platforms/android/app/build.gradle", 'apply plugin: "com.android.application"\n'
      "android { defaultConfig { applicationId cordovaConfig.PACKAGE_NAMESPACE } }\n")
    w(root, "platforms/android/app/src/main/AndroidManifest.xml", '<manifest package="com.acme.hello"/>')
    assert inv(root) == [(".", "hybrid")]
    plan = ai.one_app_plan(root, "web-source")
    assert plan["others"] == []


def test_capacitor_www_copy_and_flutter_build_copy_are_the_app_own(tmp_path):
    cap = str(tmp_path / "cap")
    w(cap, "package.json", json.dumps({"name": "cap", "dependencies": {"@capacitor/core": "^5", "react-dom": "^18"}}))
    w(cap, "www/package.json", json.dumps({"name": "cap", "dependencies": {"react-dom": "^18"}}))
    android_app(cap, "android/app", "com.acme.cap")
    assert inv(cap) == [(".", "hybrid")]
    fl = str(tmp_path / "fl")
    w(fl, "pubspec.yaml", "name: fl\ndependencies:\n  flutter:\n    sdk: flutter\n")
    android_app(fl, "android/app", "com.acme.fl")
    ios_app(fl, "ios", [("Runner", APP, "com.acme.fl")])
    ios_app(fl, "build/ios/Runner", [("Runner", APP, "$(PRODUCT_BUNDLE_IDENTIFIER)")])
    assert inv(fl) == [(".", "hybrid")]


# --- ids classified on their last word ------------------------------------------

def test_template_prefix_ids_are_two_apps(tmp_path):
    root = str(tmp_path)
    w(root, "settings.gradle", 'include ":app", ":other"\n')
    android_app(root, "app", "com.example.shop")
    android_app(root, "other", "com.example.driver")
    assert sorted(inv(root)) == [("app", "android"), ("other", "android")]
    plan = ai.one_app_plan(root, "android-source")
    assert len(plan["chosen"]) == 1 and len(plan["others"]) == 1


@pytest.mark.parametrize("ident,aux", [
    ("com.withsecure.example.sieve", False), ("com.example.shop", False), ("com.acme.TestFlight", False),
    ("com.acme.contest", False), ("com.acme.rider.demo", True), ("com.stripe.StripeiOSTestHostApp", True), ("com.stripe.IntegrationTester", True),
    ("com.acme.shop.tests", True), ("com.acme.sample", True), ("com.acme.app.demo.debug", True),
])
def test_identity_judged_on_its_last_word(ident, aux):
    assert ai._aux_identity(ident) is aux


def test_test_host_app_named_so_is_still_aux():
    # the name decides when the id's last word is not auxiliary but the name is
    assert ai.is_aux_app("StripeiOSTestHostApp", "") is True


# --- legacy targets / build output depth / placement ------------------------------

def test_a_project_yml_that_is_not_xcodegen_is_no_app(tmp_path):
    root = str(tmp_path)
    w(root, "package.json", json.dumps({"name": "shop", "dependencies": {"express": "^4"}}))
    w(root, "nlp/project.yml", "title: NER pipeline\nvars:\n  lang: en\ncommands:\n  - name: train\n")
    w(root, "tools/project.yml", "name: release tooling\nsteps:\n  - build\n")
    assert inv(root) == [(".", "web")]
    w(root, "kiosk/project.yml", "name: Kiosk\ntargets:\n  Kiosk:\n    platform: iOS\n")
    assert sorted(inv(root)) == [(".", "web"), ("kiosk", "ios")]


def test_a_legacy_target_only_project_is_no_app(tmp_path):
    root = str(tmp_path)
    w(root, "Tools/crypto/crypto.xcodeproj/project.pbxproj",
      "// !$*UTF8*$!\n{\n\tobjects = {\n\t\tBB0000000000000000000001 /* crypto */ = {\n"
      "\t\t\tisa = PBXLegacyTarget;\n\t\t\tname = crypto;\n\t\t};\n\t};\n}\n")
    assert inv(root) == []


def test_an_app_two_levels_inside_build_output_is_found(tmp_path):
    root = str(tmp_path)
    w(root, "settings.gradle", 'include ":app"\n')
    android_app(root, "app", "com.acme.main")
    android_app(root, "build/stage/second", "com.other.second")
    assert ("build/stage/second", "android") in inv(root)


def test_an_app_in_a_build_output_folder_never_takes_the_scanned_place(tmp_path):
    root = str(tmp_path)
    w(root, "plugins/package.json", json.dumps({"name": "plug", "dependencies": {"vite": "^5"}}))
    w(root, "frontend/package.json", json.dumps({"name": "front", "dependencies": {"react-dom": "^18"}}))
    plan = ai.one_app_plan(root, "web-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["frontend"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["plugins"]


# --- configuration files ------------------------------------------------------------

needs_engine = pytest.mark.skipif(not code_engine.is_available(), reason="engine not installed")


def _cfg_case(root):
    v = {k: _pw() for k in ("env", "prod", "local", "test", "build", "ign")}
    w(root, ".env", f"DB_PASSWORD={v['env']}\n")
    w(root, "config/prod.env", f"DB_PASSWORD={v['prod']}\n")
    os.symlink("config/prod.env", os.path.join(root, "linked.env"))
    os.symlink("/nonexistent/x.env", os.path.join(root, "dangling.env"))
    w(root, "sub/.env/local", f"DB_PASSWORD={v['local']}\n")
    w(root, "tests/.env", f"DB_PASSWORD={v['test']}\n")
    w(root, "build/.env", f"DB_PASSWORD={v['build']}\n")
    w(root, "private/.env", f"DB_PASSWORD={v['ign']}\n")
    w(root, externals.ENGINE_IGNORE_FILE, "private/\n")
    return v


@needs_engine
def test_symlinked_config_files_do_not_drop_the_batch(tmp_path):
    root = str(tmp_path)
    _cfg_case(root)
    targets = [os.path.relpath(t, root) for t in sa.config_file_targets(root)]
    assert "linked.env" not in targets and "dangling.env" not in targets
    f, _d = sa.run_config_secret_rules(root)
    got = sorted({x["file_path"] for x in f})
    assert got == [".env", "config/prod.env", "sub/.env/local"]
    assert sa.LAST_CONFIG_PASS.get("status") == "ok"


@needs_engine
def test_a_engine_error_in_the_config_pass_is_a_degraded_scan(tmp_path, monkeypatch):
    root = str(tmp_path)
    w(root, ".env", f"DB_PASSWORD={_pw()}\n")
    code_engine._record_run("ok", timeout_s=60, file_count=1)
    monkeypatch.setattr(sa, "_run_engine_groups", lambda *a, **k: (
        "ok", {"results": [], "errors": [{"level": "error", "type": "Invalid scanning root",
                                          "message": "Invalid scanning root: x"}]}, None))
    f, _d = sa.run_config_secret_rules(root)
    assert f == []
    assert code_engine.LAST_RUN.get("degraded") is True
    assert "configuration-file secret pass" in (code_engine.degraded_coverage_note() or "")
    code_engine._record_run("ok", timeout_s=60, file_count=1)


# --- auxiliary only when the name AND the id say so ------------------------------

def test_a_demo_suffixed_id_in_a_plainly_named_module_is_another_app(tmp_path):
    root = str(tmp_path)
    w(root, "settings.gradle", 'include ":app", ":rider"\n')
    android_app(root, "app", "com.acme.shop")
    android_app(root, "rider", "com.acme.rider.demo")
    plan = ai.one_app_plan(root, "android-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["app"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["rider"]


def test_a_demo_module_with_a_demo_id_stays_out(tmp_path):
    root = str(tmp_path)
    w(root, "settings.gradle", 'include ":app", ":riderdemo"\n')
    android_app(root, "app", "com.acme.shop")
    android_app(root, "rider-demo", "com.acme.rider.demo")
    plan = ai.one_app_plan(root, "android-source")
    # one product app in the build: the build root is the app
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["."]
    assert plan["others"] == []


@pytest.mark.parametrize("name,ident,aux", [
    ("rider", "com.acme.rider.demo", False), ("RiderDemo", "com.acme.rider.demo", True),
    ("DriverDemo", "com.acme.driver", False), ("StripeiOSTestHostApp", "com.stripe.StripeiOSTestHostApp", True),
    ("CheckoutDemo", "", True), ("Checkout", "", False),
])
def test_aux_needs_name_and_id(name, ident, aux):
    assert ai.is_aux_app(name, ident) is aux


# --- web-scan bodies: at-rest masking + the CLI's forms -----------------------------

@pytest.mark.parametrize("tmpl,cut", [
    ("password={v}", "password="),
    ("var u='https://api.example.org/v1/items?api_key={v}';", "?api_key="),
    ("DB_PASSWORD={v}; ls", "; ls"),
])
def test_web_scan_body_values_are_masked_and_the_line_stays_readable(tmpl, cut):
    from narvy import secret_output as so
    from narvy import secret_presentation as sp
    v = {"password={v}": "Summer.Sale(" + str(_R.randint(1000, 9999)) + ")"}.get(tmpl, _pw())
    line = tmpl.format(v=v)
    assert not any(v[i:i + 6] in sp.mask_http_text(line) for i in range(len(v) - 5))
    fs = [{"source": "web engine", "template_id": "debug-page", "title": "Debug page", "severity": "medium",
           "tags": ["exposure"], "url": "https://t.test/x", "response_raw": "HTTP/1.1 200 OK\r\n\r\n" + line + "\n",
           "evidence": [line], "description": line}]
    so.present_web_findings(fs)
    blob = json.dumps(fs, ensure_ascii=False)
    assert not any(v[i:i + 6] in blob for i in range(len(v) - 5))
    assert cut in fs[0]["response_raw"]


# --- prefixed sample apps; the main app is the largest -------------------------------

@pytest.mark.parametrize("name,aux", [
    ("SampleBrowser", True), ("DemoShop", True), ("ExampleApp", True), ("TestHost", True),
    ("Samplerate", False), ("Contest", False), ("Latest", False), ("TestFlight", False), ("Sample", True),
])
def test_a_name_starting_with_an_auxiliary_word_is_auxiliary(name, aux):
    assert ai._aux_name(name) is aux


def test_c22_a_sample_app_with_a_sample_id_never_replaces_the_main_app(tmp_path):
    root = str(tmp_path)
    ios_app(root, "SampleBrowser", [("SampleBrowser", APP, "com.acme.SampleBrowser")])
    ios_app(root, "Shop", [("Shop", APP, "com.acme.shop")])
    for i in range(5):
        w(root, f"Shop/Sources/F{i}.swift", "import Foundation\n")
    plan = ai.one_app_plan(root, "ios-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["Shop"]
    assert plan["others"] == []  # the sample is no app at all (name AND id)


def test_a_sample_named_app_with_a_product_id_is_another_app_never_the_main_one(tmp_path):
    root = str(tmp_path)
    ios_app(root, "SampleBrowser", [("SampleBrowser", APP, "com.acme.browser")])
    ios_app(root, "Shop", [("Shop", APP, "com.acme.shop")])
    plan = ai.one_app_plan(root, "ios-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["Shop"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["SampleBrowser"]


def test_c04_the_identified_app_wins_a_tie_over_one_known_by_its_folder(tmp_path):
    root = str(tmp_path)
    ios_app(root, "Main", [("Main", APP, "com.acme.main")])
    ios_app(root, "Contest", [("Contest", APP, "$(BUNDLE)")])
    ios_app(root, "TestFlight", [("TestFlight", APP, "$(BUNDLE)")])
    ios_app(root, "MainTests", [("MainUITests", APP, "$(BUNDLE)")])
    plan = ai.one_app_plan(root, "ios-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["Main"]
    assert sorted(os.path.relpath(d, root) for d, _k, _l in plan["others"]) == ["Contest", "TestFlight"]


def test_the_app_with_the_most_source_files_is_the_main_one(tmp_path):
    root = str(tmp_path)
    ios_app(root, "Alpha", [("Alpha", APP, "com.acme.alpha")])
    ios_app(root, "Zulu", [("Zulu", APP, "com.acme.zulu")])
    for i in range(8):
        w(root, f"Zulu/Sources/Z{i}.swift", "import Foundation\n")
    plan = ai.one_app_plan(root, "ios-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["Zulu"]
