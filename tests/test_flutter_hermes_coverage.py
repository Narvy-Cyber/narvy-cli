"""Flutter Dart AOT / React Native bundles: libapp.so is the app's code, coverage is partial, strings-only findings lowered.

A Flutter APK scan used to say `structural_coverage: complete` and list
libapp.so (the app's own Dart code) as a third-party library, while no Dart
was read.
"""
import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile

import pytest
from rich.console import Console

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import compiled_bundle as cb  # noqa: E402
from narvy import main as cli_main  # noqa: E402
from narvy import native_hardening as nh  # noqa: E402
from narvy.reporter import generate_sarif_report  # noqa: E402

HERMES = b"\xc6\x1f\xbc\x03" + b"\x00" * 60
DART_SYMS = ["_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
             "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions",
             "_kDartSnapshotBuildId"]


def _zip(path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return str(path)


# ---------------------------------------------------------------- native hardening
def test_libapp_is_not_on_the_vendor_list():
    assert nh._is_vendor_lib("libapp.so") is False
    assert nh._is_vendor_lib("libflutter.so") is True  # the engine stays third-party


def test_dart_snapshot_detected_by_its_exports_not_its_name():
    assert nh._is_dart_aot_snapshot(DART_SYMS)
    assert not nh._is_dart_aot_snapshot(["JNI_OnLoad", "Java_org_x_Foo_bar"])
    assert not nh._is_dart_aot_snapshot(["_kDartVmSnapshotData"])  # one symbol is not enough


def _facts(**kw):
    base = dict(basename="libapp.so", zip_member="lib/arm64-v8a/libapp.so", is_vendor=False,
                has_nx=True, is_dyn=True, relro="none", has_canary=False,
                rpath=None, runpath=None, instrumentable=None, dart_aot=True)
    base.update(kw)
    return nh._SoFacts(**base)


def test_dart_snapshot_gets_no_nx_relro_or_canary_finding():
    """Written by the Dart compiler: no GOT (0 imports, 0 relocations), no C
    code, stack flag set by that compiler. NX, RELRO and canary do not apply."""
    assert nh._facts_to_findings(_facts(has_nx=False)) == []


def test_nx_still_checked_on_every_other_library():
    for vendor in (False, True):
        out = nh._facts_to_findings(_facts(basename="libfoo.so", dart_aot=False, is_vendor=vendor,
                                           has_nx=False, relro="full", has_canary=True))
        assert [f["rule_id"] for f in out] == ["AND-BIN-001"]


def test_dart_snapshot_still_checked_for_pie_and_rpath_and_called_app_code():
    out = nh._facts_to_findings(_facts(has_nx=False, is_dyn=False, rpath="lib"))
    ids = sorted(f["rule_id"] for f in out)
    assert ids == ["AND-BIN-002", "AND-BIN-005"]
    for f in out:
        assert "[Third-party" not in f["name"]
        assert f["native_lib"]["own_code"] is True and f["native_lib"]["dart_aot"] is True
        assert "app's own Dart code" in f["details"]["description"]
        assert "third-party" not in f["details"]["description"].lower()


def test_ordinary_own_library_unchanged():
    out = nh._facts_to_findings(_facts(basename="libfoo.so", dart_aot=False, instrumentable=True))
    assert sorted(f["rule_id"] for f in out) == ["AND-BIN-003", "AND-BIN-004"]
    assert all("one of the app's own native libraries" in f["details"]["description"] for f in out)


def _cc():
    return shutil.which("gcc") or shutil.which("clang")


@pytest.mark.skipif(not _cc() or not nh.BINPARSE_AVAILABLE, reason="needs a C compiler and binparse")
def test_scan_real_elf_dart_snapshot(tmp_path):
    """A real ELF exporting the Dart snapshot symbols, built without RELRO and
    canary: app-owned, listed as Dart AOT, no RELRO/canary finding. The same
    file without the symbols keeps both findings (control)."""
    cc = _cc()

    def build(name, src):
        c = tmp_path / (name + ".c")
        c.write_text(src)
        so = tmp_path / name
        subprocess.run([cc, "-shared", "-fPIC", "-fno-stack-protector", "-Wl,-z,norelro",
                        "-o", str(so), str(c)], check=True)
        return so.read_bytes()

    dart = build("dart.so", "".join(f"const char {s}[16] = {{1}};\n" for s in DART_SYMS))
    plain = build("plain.so", "#include <string.h>\nvoid f(char *s){char b[64];strcpy(b,s);}\n")
    arch = "x86_64"
    apk = _zip(tmp_path / "a.apk", {f"lib/{arch}/libapp.so": dart,
                                    f"lib/{arch}/libplain.so": plain})
    findings, _, stats = nh.scan(apk)
    assert stats["dart_aot_libs"] == [f"lib/{arch}/libapp.so"]
    assert stats["own_libs_analyzed"] == 2 and stats["vendor_libs_analyzed"] == 0
    assert not [f for f in findings if f["file_path"].endswith("libapp.so")]
    assert {f["rule_id"] for f in findings if f["file_path"].endswith("libplain.so")} >= {"AND-BIN-003"}


# ---------------------------------------------------------------- detection
def test_detect_flutter_apk(tmp_path):
    apk = _zip(tmp_path / "f.apk", {
        "lib/armeabi-v7a/libapp.so": b"x", "lib/arm64-v8a/libapp.so": b"x",
        "lib/arm64-v8a/libflutter.so": b"x", "classes.dex": b"dex"})
    parts = cb.detect_android([apk])
    assert [(p["part"], p["file"], p["read"]) for p in parts] == [
        ("dart_aot", "lib/arm64-v8a/libapp.so", "not_read")]
    assert parts[0]["note"].startswith("Dart code (lib/arm64-v8a/libapp.so) was NOT analysed")


def test_libapp_without_flutter_engine_is_not_flutter(tmp_path):
    apk = _zip(tmp_path / "n.apk", {"lib/arm64-v8a/libapp.so": b"x"})
    assert cb.detect_android([apk]) == []


def test_detect_split_bundle_native_split(tmp_path):
    base = _zip(tmp_path / "base.apk", {"classes.dex": b"d", "assets/flutter_assets/AssetManifest.json": b"{}"})
    native = _zip(tmp_path / "split.apk", {"lib/arm64-v8a/libapp.so": b"x"})
    assert [p["part"] for p in cb.detect_android([base, native])] == ["dart_aot"]


def test_detect_hermes_and_plain_js_bundles(tmp_path):
    h = _zip(tmp_path / "h.apk", {"assets/index.android.bundle": HERMES})
    assert [(p["part"], p["file"]) for p in cb.detect_android([h])] == [
        ("hermes_bytecode", "assets/index.android.bundle")]
    j = _zip(tmp_path / "j.apk", {"assets/index.android.bundle": b"var __BUNDLE_START_TIME__=1;"})
    assert [p["part"] for p in cb.detect_android([j])] == ["js_bundle"]
    assert cb.detect_android([_zip(tmp_path / "x.apk", {"classes.dex": b"d"})]) == []


def test_detect_flutter_and_hermes_ipa(tmp_path):
    ipa = _zip(tmp_path / "f.ipa", {
        "Payload/Runner.app/Info.plist": b"p",
        "Payload/Runner.app/Frameworks/App.framework/App": b"x",
        "Payload/Runner.app/Frameworks/Flutter.framework/Flutter": b"x"})
    assert [(p["part"], p["read"]) for p in cb.detect_ios(ipa)] == [("dart_aot", "strings")]
    assert "read for strings only, not decompiled" in cb.detect_ios(ipa)[0]["note"]
    rn = _zip(tmp_path / "r.ipa", {"Payload/R.app/Info.plist": b"p", "Payload/R.app/main.jsbundle": HERMES})
    assert [(p["part"], p["file"]) for p in cb.detect_ios(rn)] == [("hermes_bytecode", "main.jsbundle")]


def test_unreadable_package_claims_nothing(tmp_path):
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip")
    assert cb.detect_android([str(bad), None]) == [] and cb.detect_ios(str(bad)) == []


# ---------------------------------------------------------------- strings only (2b)
DART_IOS = [cb._part(cb.PART_DART_AOT, "Frameworks/App.framework/App", cb.READ_STRINGS)]


def _f(rule_id, sev, cwe, name=None, file_path="Frameworks/App.framework", engine="binary"):
    return {"rule_id": rule_id, "name": name or rule_id, "severity": sev, "file_path": file_path,
            "engine": engine, "line": 1,
            "details": {"description": "d.", "cwe": cwe, "recommendation": "r"}}


def test_strings_only_finding_lowered_for_review():
    f = _f("IOS-BIN-CRYPTO-001", "HIGH", "CWE-327", name="Weak Cryptographic Algorithm")
    assert cb.apply_strings_only([f], DART_IOS) == 1
    assert f["severity"] == "LOW" and f["original_severity"] == "HIGH" and f["review"] is True
    assert f["severity_reason"] == "bundle_strings_only"
    assert f["name"] == "[Strings only] Weak Cryptographic Algorithm"
    assert "lowered from HIGH to LOW" in f["details"]["description"]
    cb.apply_strings_only([f], DART_IOS)  # idempotent
    assert f["name"].count("[Strings only]") == 1


@pytest.mark.parametrize("finding", [
    _f("IOS-BIN-SENSITIVE-001", "HIGH", "CWE-798", name="Hardcoded Credential in Binary"),
    _f("X-EXEC", "HIGH", "CWE-78", name="OS command"),
    _f("X-EVAL", "HIGH", "CWE-95", name="eval"),
    _f("X-TLS", "HIGH", "CWE-295", name="Certificate validation disabled"),
    _f("X-PIN", "MEDIUM", "CWE-693", name="TLS bypass hook"),
])
def test_execution_secret_and_tls_never_lowered(finding):
    sev = finding["severity"]
    assert cb.apply_strings_only([finding], DART_IOS) == 0
    assert finding["severity"] == sev and "review" not in finding


def test_other_files_low_info_and_native_flags_untouched():
    other = _f("IOS-BIN-CRYPTO-001", "HIGH", "CWE-327", file_path="Runner")
    info = _f("IOS-BIN-SEC-002", "INFO", "CWE-693")
    native = _f("AND-BIN-001", "MEDIUM", "CWE-119", file_path="lib/arm64-v8a/libapp.so",
                engine="native-hardening")
    android = [cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)]
    assert cb.apply_strings_only([other, info], DART_IOS) == 0
    assert cb.apply_strings_only([native], android) == 0
    assert other["severity"] == "HIGH" and info["severity"] == "INFO" and native["severity"] == "MEDIUM"


@pytest.mark.parametrize("rule_id,sev,name", [
    ("IOS-BIN-SEC-004", "HIGH", "Binary Missing Code Signature"),
    ("IOS-BIN-SEC-003", "MEDIUM", "Missing ARC (Automatic Reference Counting)"),
    ("IOS-BIN-SEC-001", "HIGH", "Missing PIE (Position Independent Executable)"),
    ("IOS-BIN-SEC-002", "HIGH", "Missing Stack Canary"),
])
def test_macho_header_checks_on_dart_framework_not_lowered(rule_id, sev, name):
    """Header / load-command facts, not strings: no [Strings only] label."""
    f = _f(rule_id, sev, "CWE-345", name=name)
    assert cb.apply_strings_only([f], DART_IOS) == 0
    assert f["severity"] == sev and f["name"] == name and "review" not in f


def test_elf_header_checks_not_lowered_whatever_the_engine_tag():
    f = _f("AND-BIN-002", "MEDIUM", "CWE-693", file_path="lib/arm64-v8a/libapp.so", engine="other")
    android = [cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)]
    assert cb.apply_strings_only([f], android) == 0 and f["severity"] == "MEDIUM"


def test_hermes_bundle_finding_lowered():
    parts = [cb._part(cb.PART_HERMES, "assets/index.android.bundle", cb.READ_NOT_READ)]
    f = _f("RN-WEAK", "MEDIUM", "CWE-327", file_path="resources/assets/index.android.bundle")
    assert cb.apply_strings_only([f], parts) == 1 and f["severity"] == "LOW"


# ---------------------------------------------------------------- coverage
def test_structural_coverage_partial():
    p = [cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)]
    out = cb.structural_coverage({"status": "complete"}, p)
    assert out["status"] == "partial"
    assert "libapp.so" in out["note"]
    assert out["compiled_bundles"] == [{"part": "dart_aot", "file": "lib/arm64-v8a/libapp.so", "read": "not_read"}]
    assert cb.structural_coverage({"status": "not_run", "note": "x"}, p)["status"] == "not_run"
    assert cb.structural_coverage(None, p)["status"] == "partial"
    assert cb.structural_coverage({"status": "complete"}, []) == {"status": "complete"}


def test_sarif_carries_the_coverage_lines_and_validates():
    notes = cb.coverage_notes([cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)])
    f = _f("IOS-BIN-CRYPTO-001", "HIGH", "CWE-327")
    cb.apply_strings_only([f], DART_IOS)
    rule = {"id": "IOS-BIN-CRYPTO-001", "name": "n", "severity": "HIGH", "masvs": "M",
            "details": {"description": "d", "recommendation": "r", "cwe": "CWE-327", "masvs": "M"}}
    report = generate_sarif_report([f], [rule], coverage_notes=notes)
    run = report["runs"][0]
    texts = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert texts == ["Partial coverage: " + notes[0]]
    assert run["properties"]["coverageNotes"] == notes
    props = run["results"][0]["properties"]
    assert props["originalSeverity"] == "HIGH" and props["review"] is True
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "fixtures", "sarif-schema-2.1.0.json")))
    jsonschema.validate(instance=report, schema=schema)


def _run_cmd_scan(monkeypatch, tmp_path, scan_mode, scan_result, output):
    target = tmp_path / ("app.apk" if scan_mode == "android" else "App.ipa")
    _zip(target, {"stub": b"stub"})
    buf = io.StringIO()
    con = Console(file=buf, width=240, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", con)
    monkeypatch.setattr(cli_main, "out_console", con, raising=False)
    monkeypatch.setattr(cli_main, "_detect_scan_mode", lambda p: scan_mode)
    monkeypatch.setattr(cli_main, "load_scope_config", lambda p: None)
    for fn in ("_run_local_scan", "_run_ios_binary_scan"):
        monkeypatch.setattr(cli_main, fn, lambda *a, **k: scan_result)
    out = tmp_path / ("out." + ("json" if output == "json" else "sarif"))
    args = argparse.Namespace(apk_path=str(target), max_mem="4g", force=False, upload=False,
                              output=output, file=str(out))
    cli_main.cmd_scan(args)
    return buf.getvalue(), out


def _android_meta():
    return {"compiled_bundles": [cb._part(cb.PART_DART_AOT, "lib/arm64-v8a/libapp.so", cb.READ_NOT_READ)]}


def test_cmd_scan_json_says_partial(monkeypatch, tmp_path):
    text, out = _run_cmd_scan(monkeypatch, tmp_path, "android", ([], [], _android_meta()), "json")
    summary = json.load(open(out))["summary"]
    assert summary["structural_coverage"]["status"] == "partial"
    assert summary["structural_coverage"]["compiled_bundles"][0]["file"] == "lib/arm64-v8a/libapp.so"
    assert any("Dart code (lib/arm64-v8a/libapp.so) was NOT analysed" in n
               for n in summary["uncovered_surfaces"])


def test_cmd_scan_terminal_prints_the_line(monkeypatch, tmp_path):
    text, _ = _run_cmd_scan(monkeypatch, tmp_path, "android", ([], [], _android_meta()), "console")
    assert "COVERAGE NOTICE" in text
    assert "Dart code (lib/arm64-v8a/libapp.so) was NOT analysed" in text
    assert "No issues found" not in text  # a part was not covered: never that verdict
    assert "Partial scan, not covered: the parts listed in the coverage notice" in " ".join(text.split())


def test_cmd_scan_sarif_ios_partial(monkeypatch, tmp_path):
    meta = {"compiled_bundles": DART_IOS}
    _, out = _run_cmd_scan(monkeypatch, tmp_path, "ios-binary", ([], [], meta), "sarif")
    run = json.load(open(out))["runs"][0]
    assert run["properties"]["structuralCoverage"]["status"] == "partial"
    assert "read for strings only" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


# ---------------------------------------------------------------- iOS framework tier
@pytest.mark.skipif(not __import__("narvy.ios.binary_analyzer", fromlist=["x"]).BINPARSE_AVAILABLE,
                    reason="binparse needed by analyze_ipa")
def test_ios_app_framework_is_app_code_not_unconfirmed(tmp_path):
    from narvy.ios import binary_analyzer as ba
    import plistlib
    plist = plistlib.dumps({"CFBundleIdentifier": "org.example.app", "CFBundleExecutable": "Runner"})
    fw_plist = plistlib.dumps({"CFBundleIdentifier": "io.flutter.flutter.app"})
    ipa = _zip(tmp_path / "f.ipa", {
        "Payload/Runner.app/Info.plist": plist,
        "Payload/Runner.app/Runner": b"\x00" * 64,
        "Payload/Runner.app/Frameworks/App.framework/App": b"\x00kCCAlgorithmDES\x00" * 4,
        "Payload/Runner.app/Frameworks/App.framework/Info.plist": fw_plist,
        "Payload/Runner.app/Frameworks/Flutter.framework/Flutter": b"\x00" * 64,
        "Payload/Runner.app/Frameworks/Flutter.framework/Info.plist":
            plistlib.dumps({"CFBundleIdentifier": "io.flutter.flutter"}),
    })
    res = ba.analyze_ipa(ipa)
    assert res["ok"], res["error"]
    app = [f for f in res["findings"] if f["file_path"].startswith("Frameworks/App.framework")]
    assert app, "the app's Dart framework was not analysed"
    assert not any("Unconfirmed Origin" in f["name"] for f in app)
    assert cb.apply_strings_only(app, cb.detect_ios(ipa)) >= 1
    assert all(f["severity"] in ("LOW", "INFO") for f in app)
