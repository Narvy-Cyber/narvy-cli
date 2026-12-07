"""1.3.6: config-line secret masking (hosted-engine parity), masked web-scan
bodies, iOS repos with a tooling Gemfile, one app per scan.

Every secret value is generated at run time (no literal in this file); no
assertion message carries a value.
"""
from __future__ import annotations

import argparse
import base64
import copy
import io
import json
import os
import random
import re
import string
import sys

import pytest
from rich.console import Console

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import app_inventory  # noqa: E402
from narvy import main as cli_main  # noqa: E402
from narvy import secret_output  # noqa: E402
from narvy import secret_presentation as sp  # noqa: E402
from narvy.web import source_analyzer as web_sa  # noqa: E402

_R = random.Random()
_ALNUM = string.ascii_letters + string.digits


def _mixed(n):
    while True:
        v = "".join(_R.choice(_ALNUM) for _ in range(n))
        if any(c.isdigit() for c in v) and any(c.isupper() for c in v) and any(c.islower() for c in v):
            return v


def _b64_slash():
    while True:
        v = base64.b64encode(os.urandom(30)).decode()
        if any(c.isdigit() for c in v) and "/" in v[1:]:
            return "/" + v[1:]


def _values():
    return {
        "lead": "#" + _mixed(20),            # API_SECRET=#...
        "dlead": "##" + _mixed(18),          # JWT_SECRET=##...
        "mid": _mixed(9) + "#" + _mixed(9),  # DB_PASSWORD=a#b
        "slash": _b64_slash(),               # SESSION_KEY=/... (base64)
        "stars": "S&uN***U" + _mixed(8),     # *** inside a value
        "dots": "#5...*)|Qe" + _mixed(8),    # ... inside a value
        "props": "##" + _mixed(16),          # spring.datasource.password=##...
    }


def _pieces(text, values, n=6):
    return sorted(k for k, v in values.items() if any(v[i:i + n] in text for i in range(len(v) - n + 1)))


def _env_text(v):
    return (f"API_SECRET={v['lead']}\nJWT_SECRET={v['dlead']}\nDB_PASSWORD={v['mid']}\n"
            f"SESSION_KEY={v['slash']}\nADMIN_PASSWORD={v['stars']}\nTOKEN_SECRET={v['dots']}\n")


def _write(root, rel, text="x\n"):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


# ---------------------------------------------------------------------------
# 1. Config-line values: the whole value, in every output
# ---------------------------------------------------------------------------

def _config_findings(root, v):
    _write(root, ".env", _env_text(v))
    _write(root, "res/application.properties", f"spring.datasource.password={v['props']}\n")
    fs = [{"rule_id": "generic-high-entropy-assignment", "name": "Hardcoded secret", "file_path": ".env",
           "line": i, "severity": "HIGH", "details": {"description": "Secret in config", "cwe": "CWE-798"}}
          for i in range(1, 7)]
    fs.append({"rule_id": "hardcoded-credential-assignment", "name": "Hardcoded secret",
               "file_path": "res/application.properties", "line": 1, "severity": "HIGH",
               "details": {"description": "Secret in config", "cwe": "CWE-798"}})
    return fs


def test_config_line_values_are_described_whole(tmp_path):
    v = _values()
    fs = _config_findings(str(tmp_path), v)
    secret_output.present_cli_findings(fs, str(tmp_path), "web-source")
    assert _pieces(json.dumps(fs, ensure_ascii=False), v) == []
    descs = [f["details"]["description"] for f in fs]
    # every value is named (masked), with its real first characters
    assert all("Value (masked):" in d for d in descs)
    for d, key in zip(descs, ("lead", "dlead", "mid", "slash", "stars", "dots")):
        assert v[key][:2] + sp.MASK_FILL[:1] in d or v[key][:4] + sp.MASK_FILL[:1] in d
    # A#B is one value (its length is the whole value's), never the part before '#'
    assert f"{len(v['mid'])} characters long" in descs[2]


def test_secret_kind_wins_over_storage_wording():
    f = {"rule_id": "sharedprefs-plaintext-secret", "title": "Sharedprefs Plaintext Secret",
         "evidence": {"kind": "secret"}, "severity": "HIGH"}
    assert sp.is_secret_finding(f)


def test_a_value_containing_stars_is_not_a_mask():
    assert not sp._is_masked("S&uN***U" + _mixed(8))
    assert sp._is_masked("ab***yz")


@pytest.fixture
def fake_config_scan(tmp_path, monkeypatch):
    v = _values()
    root = str(tmp_path / "proj")
    os.makedirs(root)
    fs = _config_findings(root, v)
    _write(root, "package.json", '{"name":"svc","version":"1.0.0"}')
    monkeypatch.setattr(cli_main, "_detect_scan_mode", lambda p: "web-source")
    monkeypatch.setattr(cli_main, "_run_web_source_scan", lambda p: (copy.deepcopy(fs), [], {}))
    monkeypatch.setattr(cli_main.web_source_analyzer, "detect_premium_frameworks", lambda p: {})
    return root, v


def _console(monkeypatch):
    buf = io.StringIO()
    cap = Console(file=buf, width=400, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", cap)
    monkeypatch.setattr(cli_main, "out_console", cap, raising=False)
    return buf


def _args(target, output="console", file=None, upload=False):
    return argparse.Namespace(apk_path=target, max_mem="4g", force=False, output=output, verbose=False,
                              file=file, upload=upload, upload_binary=False, confirm_upload=False,
                              fail_on=None)


@pytest.mark.parametrize("output", ["console", "json", "sarif", "gitlab"])
def test_no_piece_of_a_config_value_in_any_local_output(fake_config_scan, monkeypatch, tmp_path, output):
    root, v = fake_config_scan
    buf = _console(monkeypatch)
    out = tmp_path / f"r.{output}"
    cli_main.cmd_scan(_args(root, output, None if output == "console" else str(out)))
    text = buf.getvalue() + (out.read_text() if out.exists() else "")
    assert _pieces(text, v) == []
    if output == "json":
        assert "Value (masked)" in text


def test_no_piece_of_a_config_value_in_the_upload(fake_config_scan, monkeypatch):
    root, v = fake_config_scan
    buf = _console(monkeypatch)
    sent = {}

    def fake_ingest(token, app_name, platform, scan_mode, findings, version=None, **_kw):
        sent["body"] = json.dumps({"findings": findings}, ensure_ascii=False)
        return 201, {"scan_id": "s1"}

    monkeypatch.setattr(cli_main.auth, "load_credentials", lambda: {"token": "t"})
    monkeypatch.setattr(cli_main, "_require_valid_token", lambda *a, **k: None)
    monkeypatch.setattr(cli_main.uploader, "ingest_results", fake_ingest)
    cli_main.cmd_scan(_args(root, upload=True))
    assert sent.get("body")
    assert _pieces(sent["body"] + buf.getvalue(), v) == []


def test_web_scan_exposed_env_body_is_masked():
    v = _values()
    env = _env_text(v) + f"spring.datasource.password={v['props']}\n"
    fs = [{"source": "web engine", "template_id": "exposed-env-file", "title": "Exposed .env file",
           "description": "", "severity": "high", "url": "https://target.test/.env",
           "request_raw": "GET /.env HTTP/1.1\r\nHost: target.test\r\n\r\n",
           "response_raw": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + env,
           "evidence": env.splitlines(), "matcher_name": "", "tags": ["exposure", "config"]}]
    secret_output.present_web_findings(fs)
    assert _pieces(json.dumps(fs, ensure_ascii=False), v) == []
    # the rest of the line stays readable
    assert "API_SECRET=" + v["lead"][:4] in fs[0]["response_raw"]
    assert "HTTP/1.1 200 OK" in fs[0]["response_raw"]


def test_web_scan_body_without_credentials_is_unchanged():
    body = "HTTP/1.1 200 OK\r\n\r\n<html><body>hello</body></html>"
    fs = [{"source": "web engine", "template_id": "tech-detect", "title": "Tech", "severity": "info",
           "url": "https://target.test/", "response_raw": body, "evidence": ["nginx"]}]
    secret_output.present_web_findings(fs)
    assert fs[0]["response_raw"] == body and fs[0]["evidence"] == ["nginx"]


# ---------------------------------------------------------------------------
# 3. iOS repo with a tooling Gemfile at the root
# ---------------------------------------------------------------------------

def _pbx(bundle_id="com.acme.app"):
    return ("// !$*UTF8*$!\n{ objects = {\n"
            "  A1 = { isa = PBXNativeTarget; name = App; productType = \"com.apple.product-type.application\"; };\n"
            "  A2 = { isa = PBXNativeTarget; name = AppTestHost; productType = \"com.apple.product-type.application\"; };\n"
            f"  B1 = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_BUNDLE_IDENTIFIER = {bundle_id}; }}; }};\n"
            f"  B2 = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_BUNDLE_IDENTIFIER = {bundle_id}Tests; }}; }};\n"
            "}; }\n")


def _xcodeproj(root, rel, bundle_id=None):
    bid = bundle_id or "com.acme." + re.sub(r"[^A-Za-z0-9]", "", rel.split(".xcodeproj")[0])
    _write(root, os.path.join(rel, "project.pbxproj"), _pbx(bid))


def _ios_multi_sample(root, n=6):
    _write(root, "Gemfile", "source 'https://rubygems.org'\ngem 'fastlane'\ngem 'cocoapods'\n")
    _write(root, "Gemfile.lock", "GEM\n  specs:\n")
    _write(root, "scripts/ci.rb", "puts 1\n")
    names = ["analytics", "auth", "storage", "database", "messaging", "firestore", "crashlytics"][:n]
    for s in names:
        _xcodeproj(root, f"{s}/{s.capitalize()}Example.xcodeproj")
        _write(root, f"{s}/Sources/V.swift", "import UIKit\nclass V: UIViewController {}\n")
    _xcodeproj(root, "functions/FunctionsExample/FunctionsExample.xcodeproj")
    _write(root, "functions/FunctionsExample/App.swift", "import SwiftUI\n")
    return names + ["functions/FunctionsExample"]


def test_ios_repo_with_tooling_gemfile_is_ios_source(tmp_path):
    root = str(tmp_path)
    samples = _ios_multi_sample(root)
    assert cli_main._detect_scan_mode(root) == "ios-source"
    plan = app_inventory.one_app_plan(root, "ios-source")
    # one scan = one app: the samples have their own bundle ids, so one is
    # analysed and every other one gets a note
    chosen = [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]]
    others = sorted(os.path.relpath(d, root) for d, _k, _l in plan["others"])
    assert len(chosen) == 1 and sorted(chosen + others) == sorted(samples)


def test_one_ios_app_with_its_extension_projects_is_one_app(tmp_path):
    root = str(tmp_path)
    _write(root, "Gemfile", "gem 'fastlane'\n")
    _xcodeproj(root, "App/App.xcodeproj", "com.acme.wallet")
    _xcodeproj(root, "App/Widget/Widget.xcodeproj", "com.acme.wallet.widget")
    _write(root, "App/Sources/A.swift", "import UIKit\n")
    _write(root, "Kit/KitCore.xcodeproj/project.pbxproj",
           "{\n  K1 = { isa = PBXNativeTarget; name = KitCore; productType = \"com.apple.product-type.framework\"; };\n}\n")
    plan = app_inventory.one_app_plan(root, cli_main._detect_scan_mode(root))
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["App"]
    assert plan["others"] == []


def test_ios_project_four_levels_down_counts_five_does_not(tmp_path):
    root = str(tmp_path / "a")
    _write(root, "Gemfile", "gem 'fastlane'\n")
    _xcodeproj(root, "l1/l2/l3/l4/App.xcodeproj")
    assert cli_main._detect_scan_mode(root) == "ios-source"
    deep = str(tmp_path / "b")
    _write(deep, "Gemfile", "gem 'fastlane'\n")
    _write(deep, "tool.rb", "puts 1\n")
    _xcodeproj(deep, "l1/l2/l3/l4/l5/App.xcodeproj")
    assert cli_main._detect_scan_mode(deep) == "web-source"


def test_real_rails_app_with_ios_wrapper_stays_web_and_names_the_ios_app(tmp_path):
    root = str(tmp_path)
    _write(root, "Gemfile", "source 'https://rubygems.org'\ngem 'rails'\n")
    _write(root, "config/routes.rb", "Rails.application.routes.draw do\nend\n")
    _write(root, "app/controllers/home_controller.rb", "class HomeController < ApplicationController\nend\n")
    _xcodeproj(root, "ios/Wrapper.xcodeproj")
    _write(root, "ios/App.swift", "import UIKit\n")
    assert cli_main._detect_scan_mode(root) == "web-source"
    plan = app_inventory.one_app_plan(root, "web-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["."]
    assert [(os.path.relpath(d, root), k) for d, k, _l in plan["others"]] == [("ios", "ios")]


def test_sdk_with_an_example_ios_app_is_not_ios(tmp_path):
    root = str(tmp_path)
    _write(root, "package.json", '{"name":"sdk","version":"1.0.0"}')
    _write(root, "src/index.js", "module.exports = 1;\n")
    _xcodeproj(root, "example/ios/Demo.xcodeproj")
    assert cli_main._detect_scan_mode(root) == "web-source"


# ---------------------------------------------------------------------------
# 4. One app per scan; a cross-platform app is one app (JS + native shells)
# ---------------------------------------------------------------------------

def _rn_app(root, rel=""):
    j = lambda p: os.path.join(rel, p) if rel else p  # noqa: E731
    _write(root, j("package.json"), '{"name":"m","dependencies":{"react-native":"0.74.0"}}')
    _write(root, j("App.js"), "export default function App(){ return null; }\n")
    _write(root, j("android/settings.gradle"), "include ':app'\n")
    _write(root, j("android/app/build.gradle"), "apply plugin: 'com.android.application'\n")
    _write(root, j("android/app/src/main/AndroidManifest.xml"), "<manifest/>")
    _write(root, j("android/app/src/main/java/com/m/M.java"), "class M {}\n")
    _xcodeproj(root, j("ios/m.xcodeproj"))
    _write(root, j("ios/m/A.swift"), "import UIKit\n")


def test_react_native_app_scans_both_native_shells(tmp_path):
    root = str(tmp_path)
    _rn_app(root)
    mode = cli_main._detect_scan_mode(root)
    assert mode == "web-source"
    plan = app_inventory.one_app_plan(root, mode)
    assert plan["framework"] == "React Native" and plan["others"] == []
    assert [(m, os.path.relpath(d, root)) for m, d in plan["parts"]] == [
        ("android-source", "android"), ("ios-source", "ios")]
    notes = cli_main._uncovered_surface_notes(root, mode, app_plan=plan)
    assert not any("android/" in n or "ios/" in n for n in notes), notes


def test_capacitor_app_with_only_an_ios_shell_stays_js(tmp_path):
    root = str(tmp_path)
    _write(root, "package.json", '{"name":"c","dependencies":{"vue":"3.4.0","@capacitor/core":"6.0.0"}}')
    _write(root, "src/main.js", "import { createApp } from 'vue';\n")
    _xcodeproj(root, "ios/App/App.xcodeproj")
    _write(root, "ios/App/App/AppDelegate.swift", "import UIKit\n")
    mode = cli_main._detect_scan_mode(root)
    assert mode == "web-source"
    plan = app_inventory.one_app_plan(root, mode)
    assert plan["framework"] == "Capacitor"
    assert [(m, os.path.relpath(d, root)) for m, d in plan["parts"]] == [("ios-source", "ios")]


def test_flutter_app_scans_the_ios_shell_with_the_android_one(tmp_path):
    root = str(tmp_path)
    _write(root, "pubspec.yaml", "name: f\ndependencies:\n  flutter:\n    sdk: flutter\n")
    _write(root, "lib/main.dart", "void main(){}\n")
    _write(root, "android/settings.gradle", "include ':app'\n")
    _write(root, "android/app/build.gradle", "apply plugin: 'com.android.application'\n")
    _write(root, "android/app/src/main/AndroidManifest.xml", "<manifest/>")
    _xcodeproj(root, "ios/Runner.xcodeproj")
    _write(root, "ios/Runner/AppDelegate.swift", "import UIKit\n")
    mode = cli_main._detect_scan_mode(root)
    assert mode == "android-source"
    plan = app_inventory.one_app_plan(root, mode)
    assert [(m, os.path.relpath(d, root)) for m, d in plan["parts"]] == [("ios-source", "ios")]
    joined = " ".join(cli_main._uncovered_surface_notes(root, mode, app_plan=plan))
    assert "Dart/Flutter" in joined and "shells of the app were scanned" in joined


@pytest.mark.parametrize("layout", ["android_root_rn_sub", "next_root_rn_sub", "rn_root_express_sub"])
def test_two_apps_one_analysed_one_note(tmp_path, layout):
    root = str(tmp_path)
    if layout == "android_root_rn_sub":
        _write(root, "settings.gradle", "include ':app'\n")
        _write(root, "app/build.gradle", "apply plugin: 'com.android.application'\n")
        _write(root, "app/src/main/AndroidManifest.xml", "<manifest/>")
        _rn_app(root, "mobile")
        want_mode, chosen, other = "android-source", ".", ("mobile", "React Native")
    elif layout == "next_root_rn_sub":
        _write(root, "package.json", '{"name":"w","dependencies":{"next":"14.0.0"}}')
        _write(root, "pages/index.js", "export default function P(){ return null; }\n")
        _rn_app(root, "mobile")
        want_mode, chosen, other = "web-source", ".", ("mobile", "React Native")
    else:
        _rn_app(root)
        _write(root, "server/package.json", '{"name":"s","dependencies":{"express":"4.18.0"}}')
        _write(root, "server/index.js", "require('express')();\n")
        want_mode, chosen, other = "web-source", ".", ("server", "web")
    mode = cli_main._detect_scan_mode(root)
    assert mode == want_mode
    plan = app_inventory.one_app_plan(root, mode)
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == [chosen]
    assert [(os.path.relpath(d, root), lbl) for d, _k, lbl in plan["others"]] == [other]
    # a finding in the other app is not this scan's; one at the chosen app's place is
    assert app_inventory.in_other_app(os.path.join(other[0], "x.js"), root, plan)
    assert not app_inventory.in_other_app("app/src/main/AndroidManifest.xml", root, plan) \
        or layout != "android_root_rn_sub"
    notes = cli_main._other_app_notes(root, plan["others"])
    assert len(notes) == 1 and f"({other[1]}, {other[0]}/)" in notes[0]
    # the other app's own shells get no second, generic note
    generic = cli_main._uncovered_surface_notes(root, mode, app_plan=plan)
    assert not any(other[0] in n for n in generic), generic


def test_cmd_scan_merges_the_shells_and_drops_other_apps(monkeypatch, tmp_path):
    root = str(tmp_path)
    _rn_app(root)
    _write(root, "server/package.json", '{"name":"s","dependencies":{"express":"4.18.0"}}')
    _write(root, "server/index.js", "require('express')();\n")
    _console(monkeypatch)
    monkeypatch.setattr(cli_main.web_source_analyzer, "detect_premium_frameworks", lambda p: {})
    web = [{"rule_id": "eval", "name": "e", "severity": "HIGH", "file_path": "App.js", "line": 1},
           {"rule_id": "eval", "name": "e", "severity": "HIGH", "file_path": "server/index.js", "line": 1},
           # the same place as an Android-engine finding: kept once
           {"rule_id": "generic-secret", "name": "s", "severity": "HIGH",
            "file_path": "android/app/src/main/java/com/m/M.java", "line": 1}]
    monkeypatch.setattr(cli_main, "_run_web_source_scan", lambda p: (copy.deepcopy(web), [], {}))
    seen = []

    def fake_android(p, override_config=None):
        seen.append(("android", os.path.relpath(p, root)))
        return ([{"rule_id": "AND-1", "name": "a", "severity": "MEDIUM",
                  "file_path": "app/src/main/java/com/m/M.java", "line": 1}], [], {"sca_coverage": None})

    def fake_ios(p):
        seen.append(("ios", os.path.relpath(p, root)))
        return ([{"rule_id": "IOS-1", "name": "i", "severity": "LOW", "file_path": "m/A.swift", "line": 1}],
                [], {"sca_coverage": None})

    monkeypatch.setattr(cli_main, "_run_android_source_scan", fake_android)
    monkeypatch.setattr(cli_main, "_run_ios_source_scan", fake_ios)
    out = tmp_path / "r.json"
    cli_main.cmd_scan(_args(root, "json", str(out)))
    assert seen == [("android", "android"), ("ios", "ios")]
    rep = json.loads(out.read_text())
    got = sorted((f["rule_id"], f["file_path"]) for f in rep["findings"])
    assert got == sorted([("eval", "App.js"),
                          ("AND-1", os.path.join("android", "app/src/main/java/com/m/M.java")),
                          ("IOS-1", os.path.join("ios", "m/A.swift"))])
    assert any("Another app (web, server/)" in n for n in rep["summary"]["uncovered_surfaces"])
    assert all(s.get("part_of_app") for s in rep["summary"]["surfaces"][1:])


def test_upload_of_a_cross_platform_app_is_one_app(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(cli_main, "_submit_results_ingest",
                        lambda f, mode, path, app=None, package_id=None, sca_coverage=None:
                        calls.append((mode, [x["file_path"] for x in f])))
    findings = [{"file_path": "App.js"}, {"file_path": os.path.join("ios", "m", "A.swift")}]
    meta = {"surfaces": [{"mode": "web-source", "path": "."},
                         {"mode": "ios-source", "path": "ios", "part_of_app": True}]}
    cli_main._submit_results_by_surface(findings, "web-source", str(tmp_path), meta)
    assert calls == [("web-source", ["App.js", os.path.join("ios", "m", "A.swift")])]


# ---------------------------------------------------------------------------
# Generated bundles and nested node_modules
# ---------------------------------------------------------------------------

def test_minified_js_is_detected_and_hand_written_js_with_one_long_line_is_not(tmp_path):
    mini = tmp_path / "vendor.js"
    mini.write_text(("var a=function(b){return b};" * 200 + "\n") * 3)
    hand = tmp_path / "logo.js"
    hand.write_text("const logo = '" + "A" * 5000 + "';\n" + "function f(x){\n  return eval(x);\n}\n" * 5)
    assert web_sa._is_minified_js(str(mini))
    assert not web_sa._is_minified_js(str(hand))
    assert not web_sa._is_minified_js(str(tmp_path / "data.json"))


def test_react_native_bundles_are_excluded_by_glob():
    import fnmatch
    for name in ("index.android.bundle", "main.jsbundle", "index.ios.bundle", "app.hbc"):
        assert any(fnmatch.fnmatch(name, g) for g in web_sa._BUILD_ARTIFACT_FILE_GLOBS), name
    assert "node_modules" in web_sa._VENDOR_DIR_NAMES  # engine --exclude applies at any depth


def test_a_rust_or_go_build_tool_of_a_mobile_app_is_not_another_app(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle.kts", "include(\":app\")\n")
    _write(root, "build.gradle.kts", "plugins { id(\"com.android.application\") }\n")
    _write(root, "src/main/AndroidManifest.xml", "<manifest/>")
    _write(root, "tools/core-build/Cargo.toml", "[package]\nname = \"core\"\n[dependencies]\nserde = \"1\"\n")
    _write(root, "tools/gen/go.mod", "module x\n\nrequire github.com/spf13/cobra v1.8.0\n")
    plan = app_inventory.one_app_plan(root, cli_main._detect_scan_mode(root))
    assert plan["others"] == []
    _write(root, "server/Cargo.toml", "[package]\nname = \"api\"\n[dependencies]\naxum = \"0.7\"\n")
    plan = app_inventory.one_app_plan(root, "android-source")
    assert [(os.path.relpath(d, root), k) for d, k, _l in plan["others"]] == [("server", "web")]


def _gradle_app(root, rel, app_id):
    _write(root, f"{rel}/build.gradle", "plugins { id 'com.android.application' }\n"
           f"android {{ defaultConfig {{ applicationId '{app_id}' }} }}\n")
    _write(root, f"{rel}/src/main/AndroidManifest.xml", "<manifest/>")
    _write(root, f"{rel}/src/main/java/a/A.java", "class A {}\n")


def test_two_android_apps_with_different_application_ids_are_two_apps(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':customer', ':driver', ':core'\n")
    _gradle_app(root, "customer", "com.acme.customer")
    _gradle_app(root, "driver", "com.acme.driver")
    _write(root, "core/build.gradle", "plugins { id 'com.android.library' }\n")
    mode = cli_main._detect_scan_mode(root)
    assert mode == "android-source"
    plan = app_inventory.one_app_plan(root, mode)
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["customer"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["driver"]
    assert app_inventory.in_other_app("driver/src/main/java/a/A.java", root, plan)
    assert not app_inventory.in_other_app("core/src/main/java/C.java", root, plan)


def test_phone_and_wear_modules_with_one_application_id_are_one_app(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':mobile', ':wear'\n")
    _gradle_app(root, "mobile", "com.acme.fit")
    _gradle_app(root, "wear", "com.acme.fit")
    plan = app_inventory.one_app_plan(root, cli_main._detect_scan_mode(root))
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["."]
    assert plan["others"] == []


def test_two_ios_apps_with_different_bundle_ids_are_two_apps(tmp_path):
    root = str(tmp_path)
    _xcodeproj(root, "Rider/Rider.xcodeproj", "com.acme.rider")
    _xcodeproj(root, "Driver/Driver.xcodeproj", "com.acme.driver")
    _write(root, "Rider/A.swift", "import UIKit\n")
    _write(root, "Driver/B.swift", "import UIKit\n")
    mode = cli_main._detect_scan_mode(root)
    assert mode == "ios-source"
    plan = app_inventory.one_app_plan(root, mode)
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["Driver"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["Rider"]


def test_two_web_apps_are_two_apps_and_shared_packages_are_not_apps(tmp_path):
    root = str(tmp_path)
    _write(root, "package.json", '{"name":"mono","private":true,"workspaces":["apps/*","packages/*"]}')
    _write(root, "shop/package.json", '{"name":"shop","dependencies":{"next":"14.0.0"}}')
    _write(root, "shop/index.js", "module.exports = 1;\n")
    _write(root, "admin/package.json", '{"name":"admin","dependencies":{"express":"4.18.0"}}')
    _write(root, "admin/index.js", "module.exports = 2;\n")
    _write(root, "packages/ui/package.json", '{"name":"ui","dependencies":{"react-dom":"18.0.0"}}')
    plan = app_inventory.one_app_plan(root, cli_main._detect_scan_mode(root))
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["admin"]
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["shop"]
    notes = cli_main._other_app_notes(root, plan["others"])
    assert len(notes) == 1 and "narvy scan" in notes[0] and "shop" in notes[0]


def test_a_second_app_deeper_than_four_levels_is_found(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle", "include ':app'\n")
    _gradle_app(root, "app", "com.acme.main")
    _gradle_app(root, "a/b/c/d/e/f/kiosk", "com.acme.kiosk")
    _write(root, "a/b/c/d/e/f/kiosk/settings.gradle", "include ':'\n")
    plan = app_inventory.one_app_plan(root, cli_main._detect_scan_mode(root))
    assert [os.path.relpath(d, root) for d, _k, _l in plan["others"]] == ["a/b/c/d/e/f/kiosk"]
    assert plan["truncated"] is False


def test_inventory_bound_is_reported(tmp_path, monkeypatch):
    root = str(tmp_path)
    _rn_app(root)
    for i in range(30):
        os.makedirs(os.path.join(root, "src", f"d{i}"))
    monkeypatch.setattr(app_inventory, "INVENTORY_MAX_DIRS", 10)
    plan = app_inventory.one_app_plan(root, "web-source")
    assert plan["truncated"] is True
    assert any("not all" in n.lower() or "stopped" in n.lower()
               for n in cli_main._inventory_bound_notes(plan))


def test_framework_repo_with_test_host_apps_has_no_app(tmp_path):
    root = str(tmp_path)
    _write(root, "Package.swift", "// swift-tools-version:5.9\n")
    for fw in ("PayCore", "PayUI"):
        _write(root, f"{fw}/{fw}.xcodeproj/project.pbxproj",
               "{ T1 = { isa = PBXNativeTarget; name = %sTestHostApp; "
               "productType = \"com.apple.product-type.application\"; };\n"
               "  T2 = { isa = PBXNativeTarget; name = %s; productType = \"com.apple.product-type.framework\"; }; }\n"
               % (fw, fw))
    assert app_inventory.app_inventory(root) == []


def test_root_gradle_plugins_apply_false_is_not_an_app(tmp_path):
    root = str(tmp_path)
    _write(root, "settings.gradle.kts", "include(\":app\")\n")
    _write(root, "build.gradle.kts", "plugins {\n  id(\"com.android.application\") version \"8.5.0\" apply false\n}\n")
    _gradle_app(root, "app", "com.acme.one")
    plan = app_inventory.one_app_plan(root, "android-source")
    assert [os.path.relpath(d, root) for d, _k, _l in plan["chosen"]] == ["."] and plan["others"] == []


def test_sdk_examples_and_samples_stay_ignored(tmp_path):
    root = str(tmp_path)
    _write(root, "package.json", '{"name":"sdk","version":"1.0.0"}')
    _write(root, "src/index.js", "module.exports = 1;\n")
    _rn_app(root, "examples/demo")
    _xcodeproj(root, "samples/Demo/Demo.xcodeproj", "com.sdk.demo")
    assert app_inventory.app_inventory(root) == []


# ---------------------------------------------------------------------------
# Secrets in a short hand-written file; every web-scan exposure
# ---------------------------------------------------------------------------

def test_one_long_line_config_file_keeps_its_secrets(tmp_path):
    p = tmp_path / "config.js"
    p.write_text('module.exports={stripeKey:"' + _mixed(30) + '",region:"eu-west-3",mode:"production",'
                 'team:"payments-core",' + ",".join(f'k{i}:"{_mixed(8)}"' for i in range(8)) + "};\n")
    assert len(p.read_text().splitlines()[0]) > 200
    assert not web_sa._is_minified_js(str(p))
    secret = {"check_id": "narvy.secrets.stripe-secret-key", "extra": {"metadata": {}}}
    code = {"check_id": "narvy.js.eval-non-literal", "extra": {"metadata": {"technology": ["javascript"]}}}
    assert web_sa._is_secret_rule(secret) and not web_sa._is_secret_rule(code)


def _lab_findings():
    akid = "AKIA" + "".join(_R.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    awssk, gpw, npm = _mixed(30) + "+/" + _mixed(8), _mixed(16), "npm_" + _mixed(36)
    wpdb, wpkey, wpsalt, inipw = _mixed(14), _mixed(40) + "!@#$%^&*()", _mixed(48), _mixed(20)
    raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
    fs = [
        {"template_id": "aws-credentials", "title": "AWS Credentials - Detect", "severity": "high",
         "tags": ["config", "exposure", "aws", "credential"], "url": "http://lab.test/.aws/credentials",
         "response_raw": raw + f"[default]\naws_access_key_id = {akid}\naws_secret_access_key = {awssk}\n",
         "evidence": [akid, awssk]},
        {"template_id": "git-config", "title": "Git Configuration - Detect", "severity": "medium",
         "tags": ["config", "git", "exposure"], "url": "http://lab.test/.git/config",
         "response_raw": raw + f"[remote \"origin\"]\n\turl = https://deploybot:{gpw}@git.example.org/a.git\n",
         "evidence": [f"deploybot:{gpw}"]},
        {"template_id": "npmrc-authtoken", "title": "npmrc Authentication Token", "severity": "low",
         "tags": ["npm", "exposure"], "url": "http://lab.test/.npmrc",
         "response_raw": raw + f"//registry.npmjs.org/:_authToken={npm}\n", "evidence": []},
        {"template_id": "wordpress-accessible-wpconfig", "title": "WordPress wp-config.php", "severity": "high",
         "tags": ["wordpress", "backup"], "url": "http://lab.test/wp-config.php",
         "response_raw": raw + f"<?php\ndefine('DB_PASSWORD', '{wpdb}');\ndefine('AUTH_KEY',         '{wpkey}');\n"
                               f"define('SECURE_AUTH_SALT', '{wpsalt}');\n", "evidence": []},
        {"template_id": "config-ini", "title": "Config file", "severity": "medium", "tags": ["config"],
         "url": "http://lab.test/config.ini", "response_raw": raw + f"[database]\nhost = db\npassword = {inipw}\n",
         "evidence": []},
    ]
    return fs, [akid, awssk, gpw, npm, wpdb, wpkey, wpsalt, inipw]


def test_web_scan_lab_no_piece_in_json_text_or_sarif():
    fs, secrets = _lab_findings()
    secret_output.present_web_findings(fs)
    as_json = json.dumps({"findings": fs}, ensure_ascii=False)
    as_sarif = json.dumps(cli_main._web_to_sarif(fs), ensure_ascii=False)
    as_text = "\n".join(f"[{f['severity'].upper()}] {f['title']} - {f['url']}" for f in fs)
    for text in (as_json, as_sarif, as_text):
        assert _pieces(text, {str(i): s for i, s in enumerate(secrets)}) == []
    # the rest of the body stays readable
    assert "host = db" in fs[4]["response_raw"] and "define('DB_PASSWORD', '" in fs[3]["response_raw"]
    assert "@git.example.org" in fs[1]["response_raw"]
