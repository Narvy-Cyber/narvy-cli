"""Gradle: libraries that are not shipped are rated Low, those with no version are named."""
import os
import subprocess
import sys
import zipfile

import pytest

from narvy import main, native_hardening as nh
from narvy.sca import android_deps, web_deps

LIB = "org.json:json"


def _project(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    unchecked = set()
    deps = web_deps._dedupe(web_deps.collect_dependencies(str(tmp_path), unchecked))
    return {d.name: d for d in deps}, unchecked


def _scope(tmp_path, files):
    return _project(tmp_path, files)[0][LIB].scope


@pytest.mark.parametrize("configuration", [
    "testImplementation", "androidTestImplementation", "testRuntimeOnly", "testDebugImplementation", "testCompile",
    "kapt", "kaptTest", "ksp", "annotationProcessor", "detektPlugins", "lintChecks", "classpath"])
def test_not_shipped(tmp_path, configuration):
    assert _scope(tmp_path, {"build.gradle": f"dependencies {{\n  {configuration} '{LIB}:20180130'\n}}"}) == "dev"


@pytest.mark.parametrize("configuration", [
    "implementation", "api", "runtimeOnly", "compileOnly", "debugImplementation", "releaseImplementation",
    "integrationTestImplementation", "testFixturesImplementation", "testerImplementation", "customApi"])
def test_shipped_or_unknown_keeps_its_severity(tmp_path, configuration):
    assert _scope(tmp_path, {"build.gradle": f"dependencies {{\n  {configuration} '{LIB}:20180130'\n}}"}) == "unknown"


TEST = f'dependencies {{ testImplementation("{LIB}:20180130") }}\n'


@pytest.mark.parametrize("other", [
    {"core/build.gradle": f"dependencies {{ api '{LIB}:20180130' }}"},
    {"core/build.gradle": f"dependencies {{ api '{LIB}:20231013' }}"},
    {"core/build.gradle": f"dependencies {{ api '{LIB}' }}"},
    {"core/build.gradle": "dependencies { api group: 'org.json', name: 'json', version: '20180130' }"},
    {"core/build.gradle.kts": f'dependencies {{ implementation(\n  "{LIB}:20180130"\n) }}'},
    {"core/build.gradle.kts": f'dependencies {{ add("implementation", "{LIB}:20180130") }}'},
    {"libs.gradle": f"ext.json = '{LIB}:20180130'"},
    {"buildSrc/build.gradle.kts": "", "buildSrc/src/Deps.kt": f'const val JSON = "{LIB}:20180130"'},
    {"core/build.gradle": "configurations { implementation.extendsFrom(testImplementation) }"},
    {"gradle.lockfile": f"{LIB}:20180130=releaseRuntimeClasspath,testRuntimeClasspath"},
    {"core/pom.xml": "<project><dependencies><dependency><groupId>org.json</groupId><artifactId>json</artifactId>"
                     "<version>20180130</version></dependency></dependencies></project>"},
    {"gradle/libs.versions.toml": f'[libraries]\njson = "{LIB}:20180130"\n',
     "core/build.gradle.kts": "dependencies { implementation(libs.json) }"},
])
def test_also_shipped_from_elsewhere(tmp_path, other):
    assert _scope(tmp_path, {"build.gradle.kts": TEST, **other}) == "unknown"


def test_a_lock_file_that_agrees_and_a_comment_change_nothing(tmp_path):
    assert _scope(tmp_path, {
        "build.gradle.kts": TEST + f'// implementation("{LIB}:20180130")\n/* api("{LIB}:1") */ val u = "https://x"',
        "gradle.lockfile": f"{LIB}:20180130=testCompileClasspath,debugUnitTestRuntimeClasspath"}) == "dev"


@pytest.mark.parametrize("uses,scope", [
    ("testImplementation(libs.org.json)", "dev"), ("testImplementation(libs.org.json.get())", "dev"),
    ("testImplementation(libs.bundles.checks)", "dev"), ("", "unknown"), ("implementation(libs.org.json)", "unknown"),
    ("testImplementation(libs.org.json)\n api(libs.bundles.checks)", "unknown"),
    ("testImplementation(libs.org.json)\n add(\"api\", libs.findLibrary(\"org-json\").get())", "unknown"),
    ("testImplementation(libs.org.json)\n api(libs.org.json.extra)", "dev")])
def test_version_catalog(tmp_path, uses, scope):
    catalog = (f'[versions]\nj = "20180130"\n[libraries]\norg-json = {{ module = "{LIB}", version.ref = "j" }}\n'
               'org-json-extra = "org.other:extra:1.0"\n[bundles]\nchecks = [\n  "org-json",\n]\n')
    assert _scope(tmp_path, {"gradle/libs.versions.toml": catalog,
                             "app/build.gradle.kts": f"dependencies {{\n {uses}\n}}"}) == scope


def test_the_finding_says_why(tmp_path):
    deps, _ = _project(tmp_path, {"build.gradle.kts": TEST})
    found = web_deps._finding_from_vulndb(deps[LIB], {"cve": "CVE-2022-45688", "severity": "HIGH", "summary": "Crash"})
    assert found["details"]["description"].endswith(
        "Not part of the app: the build files only use it in testImplementation.")


def test_libraries_with_no_version_are_named(tmp_path):
    deps, unchecked = _project(tmp_path, {"app/build.gradle.kts": """
dependencies {
    implementation(platform("com.google.firebase:firebase-bom:32.0.0"))
    implementation("com.google.firebase:firebase-auth")
    implementation("com.squareup.okio:okio:$okio")
    implementation("com.acme:range:1.+")
    implementation(Deps.gson)
    implementation(project(":core"))
    implementation(projects.core)
    implementation(files("libs/a.jar"))
    implementation("com.squareup.okhttp3:okhttp:4.9.0")
    testImplementation("com.squareup.okhttp3:okhttp")
}"""})
    assert set(deps) == {"com.squareup.okhttp3:okhttp"}
    assert unchecked == {"com.google.firebase:firebase-bom", "com.google.firebase:firebase-auth",
                         "com.squareup.okio:okio", "com.acme:range", "Deps.gson"}


def _coverage(checked, names=(), **more):
    return main._sca_coverage({"unique_dependencies_detected": checked, "unique_dependencies_checked": checked,
                               "dependencies_without_version": list(names), **more})


def test_the_check_is_then_partial_but_the_scan_is_not_incomplete():
    cov = _coverage(9, ["a:bom", "a:b"])
    assert (cov["status"], cov["dependencies_detected"], cov["dependencies_checked"]) == ("partial", 11, 9)
    assert cov["dependencies_not_checked"] == ["a:bom", "a:b"]
    assert main._parts_not_covered({"sca_coverage": cov}) == []
    (_style, line), = main._incomplete_lines({"sca_coverage": cov})
    assert "databases: 9 of 11." in line and line.endswith("Not checked (2): no version in the files read: a:bom, a:b.")


@pytest.mark.parametrize("checked,left,incomplete", [(0, 3, True), (17, 49, True), (79, 21, True), (80, 20, False), (9, 2, False)])
def test_the_scan_is_incomplete_when_too_few_libraries_were_checked(checked, left, incomplete):
    parts = main._parts_not_covered({"sca_coverage": _coverage(checked, [f"a:{i}" for i in range(left)])})
    assert parts == ([f"the dependency check for {left} of {checked + left} dependency(ies), with no version to look up"]
                     if incomplete else [])


@pytest.mark.parametrize("checked,advised,word", [(9, [], "complete"), (9, ["a:b"], "partial"), (9, None, "partial"), (0, [], "partial")])
def test_complete_is_not_sent_when_a_library_may_have_lost_its_version(checked, advised, word):
    """The site closes the alerts of a library that a complete check no longer reports."""
    more = {} if advised is None else {"not_checked_with_advisories": advised}
    assert main._sca_coverage_word({"sca_coverage": _coverage(checked, ["a:b", "a:bom"], **more)}) == word


def test_which_libraries_without_a_version_have_an_advisory(tmp_path):
    class DB:
        def may_have_advisories(self, name, ecosystem):
            return (name, ecosystem) in {("com.squareup.okio:okio", "Maven"), ("golang.org/x/crypto", "Go")}
    named = {"com.squareup.okio:okio", "com.acme:own", "Deps.gson", "golang.org/x/crypto (replaced by github.com/me/crypto)"}
    assert set(web_deps._with_advisories(DB(), named)) == named - {"com.acme:own"}
    assert set(web_deps._with_advisories(object(), named)) == named


def test_libraries_named_by_a_list_in_a_convention_plugin(tmp_path):
    catalog = '[libraries]\norg-json = "org.json:json:20180130"\nokio = { module = "com.squareup.okio:okio" }\n'
    build = 'listOf("org-json", "okio").forEach { add("implementation", libs.findLibrary(it).get()) }'
    deps, unchecked = _project(tmp_path, {"gradle/libs.versions.toml": catalog, "build.gradle.kts": build})
    assert LIB in deps and "com.squareup.okio:okio" in unchecked


def test_everything_checked_says_nothing():
    cov = _coverage(9)
    assert cov["status"] == "complete" and "dependencies_not_checked" not in cov
    assert main._incomplete_lines({"sca_coverage": cov}) == []


def test_an_unread_manifest_is_still_an_incomplete_scan():
    cov = _coverage(9, ["a:b"], unparsed_manifests=["npm"])
    assert main._parts_not_covered({"sca_coverage": cov}) == ["part of the dependency check"]
    assert main._sca_coverage_word({"sca_coverage": cov}) == "partial"


@pytest.mark.parametrize("files,gaps", [
    ({"build.gradle": "dependencies { implementation 'a:b' }"}, []),
    ({"build.gradle": "dependencies { }"}, ["Maven"]),
    ({"build.gradle": "dependencies { implementation 'a:b' }", "package-lock.json": "{ broken"}, ["npm"]),
    ({"go.mod": "module x\nrequire a.b/c v1.0.0\nreplace a.b/c => ../c\n"}, [])])
def test_a_file_read_without_any_version_is_not_an_unread_file(tmp_path, files, gaps):
    _project(tmp_path, files)
    assert web_deps.scan(str(tmp_path), vulndb_client=object())[2]["unparsed_manifests"] == gaps


@pytest.mark.parametrize("output", ["console", "json", "sarif", "gitlab", "html"])
def test_every_report_names_them(tmp_path, output):
    src = tmp_path / "p"
    src.mkdir()
    (src / "build.gradle").write_text("dependencies { implementation 'com.acme:unversioned' }")
    (src / "A.java").write_text("class A {}")
    out = tmp_path / "report"
    run = subprocess.run([sys.executable, "-m", "narvy", "scan", str(src), "--offline", "-o", output,
                          *([] if output == "console" else ["-f", str(out)])], capture_output=True, text=True,
                         env={**os.environ, "COLUMNS": "400", "NARVY_VULNDB_DIR": str(tmp_path / "db"),
                              "DO_NOT_TRACK": "1"})
    text = run.stdout + run.stderr if output == "console" else out.read_text()
    assert "com.acme:unversioned" in text, run.stderr[-500:]
    assert "Incomplete scan" in text or '"incomplete"' in text


def test_version_files_of_an_apk(tmp_path):
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("META-INF/androidx.versionedparcelable_versionedparcelable.version", "1.1.1\n")
        z.writestr("META-INF/androidx.arch.core_core-runtime.version", "task ':arch:core:writeVersionFile' property")
    unchecked = set()
    deps = android_deps.extract_dependencies(str(apk), unchecked)
    assert [(d.maven_name, d.version) for d in deps] == [("androidx.versionedparcelable:versionedparcelable", "1.1.1")]
    assert unchecked == {"androidx.arch.core:core-runtime"}


RUSTC = b"/rustc/" + b"a" * 40 + b"/library/core/src/fmt/mod.rs"


@pytest.mark.parametrize("data,symbols,needed,rust", [
    (RUSTC, ["Java_com_acme_Foo_bar", "_ZN4core3fmt5write17h0123456789abcdefE"], ["libc.so"], True),
    (b"\0rustc version 1.75.0 (82e1608df 2023-12-21)\0", [], ["libc.so"], True),
    (b"rust rustc /rust/ RUST_BACKTRACE", [], ["libc.so"], False),
    (RUSTC, ["_ZN3foo3barEv"], ["libc.so"], False),
    (RUSTC, [], ["libc++_shared.so"], False),
])
def test_rust_needs_the_mark_of_its_compiler(data, symbols, needed, rust):
    assert nh._is_rust_library(data, symbols, needed) is rust


@pytest.mark.parametrize("rust,severity", [(True, "LOW"), (False, "MEDIUM")])
def test_missing_canary(rust, severity):
    facts = nh._SoFacts("libx.so", "lib/arm64-v8a/libx.so", False, True, True, "full", False, None, None,
                        instrumentable=True, rust=rust)
    found, = nh._facts_to_findings(facts)
    assert (found["rule_id"], found["severity"], found["native_lib"]["own_code"]) == ("AND-BIN-004", severity, None)
    assert found["details"]["recommendation"].startswith("Nothing to change" if rust else "Rebuild with")
    assert "one of the app's own" not in found["details"]["description"]
