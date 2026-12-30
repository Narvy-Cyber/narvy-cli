"""What does not ship is said, and never hidden or lowered."""
import pytest

from narvy import code_engine
from narvy import main as cli_main
from narvy.android.source_analyzer import analyze_source
from narvy.sca import web_deps

NOTE = "Development-only dependency: Gemfile.lock only asks for build and release tools"


class _Client:
    def has_any_vuln_batch(self, pairs, ecosystem=None):
        return {p: p[0] == "addressable" for p in pairs}

    def query_dict(self, name, version, ecosystem=None, platform_grouping=False):
        return [{"cve": "CVE-2026-0001", "advisory_id": "GHSA-1", "severity": "HIGH", "fixed_version": "9.9",
                 "summary": "Slow pattern", "references": []}] if name == "addressable" else []


def _lock(direct, head="", version="2.9.0"):
    return (f"{head}GEM\n  remote: https://rubygems.org/\n  specs:\n    addressable ({version})\n"
            "    cocoapods (1.16.2)\n      addressable (~> 2.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"
            + "".join(f"  {d}\n" for d in direct) + "\nBUNDLED WITH\n   2.5.0\n")


def _gem(tmp_path):
    findings, _r, _s = web_deps.scan(str(tmp_path), vulndb_client=_Client())
    return [(f["severity"], NOTE in f["details"]["description"]) for f in findings]


def _write_lock(tmp_path, folder, text):
    (tmp_path / folder).mkdir(parents=True, exist_ok=True)
    (tmp_path / folder / "Gemfile.lock").write_text(text)


@pytest.mark.parametrize("direct", [
    ["fastlane"], ["cocoapods", "xcodeproj!"], ["cocoapods (~> 1.12)", "fastlane-plugin-sentry", "rake"]])
def test_gems_of_build_tools_are_named_and_keep_their_severity(tmp_path, direct):
    _write_lock(tmp_path, "ios", _lock(direct))
    assert _gem(tmp_path) == [("HIGH", True)]


@pytest.mark.parametrize("text", [
    _lock(["cocoapods", "rails (~> 7.1)"]),
    _lock(["cocoapods", "addressable"]),
    _lock(["fastlaner"]),
    _lock([]),
    _lock(["fastlane-plugin-own!"], head="PATH\n  remote: .\n  specs:\n    fastlane-plugin-own (0.1.0)\n      addressable\n\n"),
])
def test_a_lockfile_with_anything_else_says_nothing(tmp_path, text):
    _write_lock(tmp_path, "ios", text)
    assert _gem(tmp_path) == [("HIGH", False)]


@pytest.mark.parametrize("folders", [("ios", "server"), ("server", "ios"), ("a_server", "ios")])
def test_a_gem_the_server_also_uses_is_not_called_a_build_tool(tmp_path, folders):
    for folder in folders:
        _write_lock(tmp_path, folder, _lock(["rails"] if "server" in folder else ["fastlane"]))
    assert _gem(tmp_path) == [("HIGH", False)]


@pytest.fixture
def pattern_rules_only(monkeypatch):
    monkeypatch.setattr(code_engine, "is_available", lambda: False)


MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>\n'
            '<activity android:name=".Probe" android:exported="true"/>\n</application></manifest>')
BUILD = ('plugins { id("com.android.application") }\nandroid {\n  namespace = "org.example.app"\n  productFlavors {\n'
         '    create("wear") { dimension = "form" }\n%s  }\n  buildTypes { debug { } }\n}\n')


def _exported(tmp_path, source_set, build=BUILD % ""):
    folder = tmp_path / "app" / "src" / source_set
    folder.mkdir(parents=True)
    (folder / "AndroidManifest.xml").write_text(MANIFEST)
    if build:
        (tmp_path / "app" / "build.gradle.kts").write_text(build)
    return [(f["severity"], f"declared in src/{source_set}, which Gradle only merges into debug builds"
             in f["details"]["description"])
            for f in analyze_source(str(tmp_path))["findings"] if f["rule_id"] == "AND-CONF-004"]


@pytest.mark.parametrize("name", ["debug", "wearDebug"])
def test_component_of_a_debug_source_set_says_so_and_keeps_its_severity(tmp_path, name, pattern_rules_only):
    assert _exported(tmp_path, name) == [("MEDIUM", True)]


@pytest.mark.parametrize("name,build", [
    ("main", BUILD % ""), ("wear", BUILD % ""), ("release", BUILD % ""),
    ("phoneDebug", BUILD % ""),                                 # no such flavor
    ("debug", BUILD % '    create("debug") { }\n'),             # a flavor: in every build
    ("wearDebug", BUILD % '    create("wearDebug") { }\n'),
    ("debug", ""),                                              # no build file
])
def test_any_other_source_set_says_nothing(tmp_path, name, build, pattern_rules_only):
    assert _exported(tmp_path, name, build) == [("MEDIUM", False)]


def test_the_build_file_of_a_module_is_read_once_per_scan(tmp_path, monkeypatch, pattern_rules_only):
    from narvy import production_source as ps
    calls = []
    real = ps._variant_names
    monkeypatch.setattr(ps, "_variant_names", lambda text, blocks="": calls.append(blocks) or real(text, blocks))
    folder = tmp_path / "app" / "src" / "wearDebug"
    folder.mkdir(parents=True)
    one = '<activity android:name=".P%d" android:exported="true"/>\n'
    (folder / "AndroidManifest.xml").write_text(MANIFEST.replace(
        '<activity android:name=".Probe" android:exported="true"/>\n', "".join(one % i for i in range(30))))
    build = tmp_path / "app" / "build.gradle.kts"
    build.write_text(BUILD % "")

    def noted():
        return [("wearDebug" in f["details"]["description"]) for f in analyze_source(str(tmp_path))["findings"]
                if f["rule_id"] == "AND-CONF-004"]
    calls.clear()
    assert noted() == [True] * 30
    assert calls.count("productFlavors") == 1
    build.write_text(BUILD.replace("wear", "phone") % "")  # another scan reads the file again
    assert noted() == [False] * 30


def test_nested_blocks_cost_what_the_file_costs():
    import time
    from narvy import production_source as ps
    started = time.monotonic()
    assert ps._variant_names("productFlavors{" * 26000 + ' create("late") { } ', "productFlavors") == {
        "productFlavors", "late"}
    assert time.monotonic() - started < 20  # it was minutes: one walk of the rest of the file per block


@pytest.mark.parametrize("text,names", [
    ("productFlavors { free { x { inner { } } } paid(a) { } } other { no { } }", {"free", "paid"}),
    ("productFlavors { free { buildTypes { nested { } } } }", {"free"}),
    ("android { productFlavors { a { } } } } } productFlavors { b { } }", {"a", "b"}),
    ('productFlavors { all { } } create("outside")', set()),
    ('productFlavors { create("a") { } ', {"a"}),
])
def test_names_come_from_the_wanted_blocks_only(text, names):
    from narvy import production_source as ps
    assert ps._variant_names(text, "productFlavors") == names


def test_scan_help_says_that_dart_is_not_analysed(capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["narvy", "scan", "--help"])
    with pytest.raises(SystemExit):
        cli_main.cli()
    text = " ".join(capsys.readouterr().out.split())
    assert "Dart is not analysed" in text
