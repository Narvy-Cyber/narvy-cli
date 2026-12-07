"""A package named test/ or vendor/ under src/main/java is the app's own code.

narvy-cli 1.3.7 on an Android project: the command injection in
``app/src/main/java/com/adv/app/test/P1InTestPkg.java`` and
``.../vendor/P5InVendorPkg.java`` produced no finding (the engine's built-in
ignore list drops test/ and vendor/ at any depth), and the one in
``.../fixtures/P9FixturesPkg.java`` came out LOW (test-path downrank).

Every "visible" test fails on 1.3.7; every "stays excluded" test is a
non-regression guard.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from narvy import cbom, externals, production_source as ps, code_engine
from narvy.android import source_analyzer as android_sa
from narvy.web import source_analyzer as web_sa

RCE = ('package com.adv.app.{p};\nimport android.app.Activity;\n'
       'public class {c} extends Activity {{ public void go() throws Exception {{\n'
       '  String c = getIntent().getStringExtra("c");\n'
       '  Runtime.getRuntime().exec(new String[]{{"sh", "-c", c}}); }} }}\n')

SPRING = ('package {p};\nimport org.springframework.web.bind.annotation.*;\n'
          '@RestController\npublic class {c} {{\n  @GetMapping("/x")\n'
          '  public String x(@RequestParam String c) throws Exception {{\n'
          '    Runtime.getRuntime().exec("ls " + c);\n    return c;\n  }}\n}}\n')
GO = ('package {p}\nimport ("net/http";"os/exec")\n'
      'func H(w http.ResponseWriter, r *http.Request) {{\n'
      '  c := r.URL.Query().Get("c")\n  exec.Command("sh", "-c", c).Run()\n}}\n')
PHP = '<?php\n$c = $_GET["c"];\neval($_POST["code"]);\n'


def _w(root, rel, txt="x"):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(txt)
    return p


# ---------------------------------------------------------------- helper
@pytest.mark.parametrize("path,view", [
    ("app/src/main/java/com/adv/app/test/P1.java", "app/src/main/java/P1.java"),
    ("app/src/main/java/com/adv/app/vendor/P5.java:6", "app/src/main/java/P5.java:6"),
    ("/tmp/x/app/src/main/kotlin/com/a/tests/K.kt", "/tmp/x/app/src/main/kotlin/K.kt"),
    # a production flavor / build type reads as src/main
    ("app/src/release/java/com/a/test/R.java", "app/src/main/java/R.java"),
    ("app/src/dev/java/R.java", "app/src/main/java/R.java"),
    ("app/src/qa/kotlin/com/x/K.kt", "app/src/main/kotlin/K.kt"),
    ("src/main/java/com/acme/web/test/Ctrl.java", "src/main/java/Ctrl.java"),
    ("app/src/latest/java/com/adv/app/test/L.java", "app/src/main/java/L.java"),
    ("Sources/App/Test/InTest.swift", "Sources/App/InTest.swift"),
    # unchanged: real test sets, non-JVM, modules above the root, resources
    ("app/src/test/java/com/adv/app/T.java", "app/src/test/java/com/adv/app/T.java"),
    ("app/src/androidTest/java/com/a/test/T.java", "app/src/androidTest/java/com/a/test/T.java"),
    ("app/src/testDebug/java/com/a/test/T.java", "app/src/testDebug/java/com/a/test/T.java"),
    ("app/src/commonTest/kotlin/com/a/K.kt", "app/src/commonTest/kotlin/com/a/K.kt"),
    ("vendor/github.com/evil/lib/lib.go", "vendor/github.com/evil/lib/lib.go"),
    ("vendor/acme/lib/src/Run.php", "vendor/acme/lib/src/Run.php"),
    ("internal/test/helper.go", "internal/test/helper.go"),
    ("Sources/CFoo/vendor/sqlite3.c", "Sources/CFoo/vendor/sqlite3.c"),
    ("Tests/AppTests/RealTests.swift", "Tests/AppTests/RealTests.swift"),
    ("app/src/main/res/test/a.xml", "app/src/main/res/test/a.xml"),
])
def test_scope_view(path, view):
    assert ps.scope_view(path) == view


@pytest.mark.parametrize("path,in_test", [
    ("app/src/test/java/com/a/T.java", True),
    ("app/src/androidTest/java/com/a/I.java", True),
    ("app/src/testDebug/java/com/a/test/D.java", True),
    ("app/src/commonTest/kotlin/com/a/K.kt", True),
    ("app/src/main/java/com/a/test/P.java", False),
    ("app/src/latest/java/com/a/L.java", False),
])
def test_in_test_source_set(path, in_test):
    assert ps.in_test_source_set(path) is in_test


def test_dir_package_kind():
    assert ps.dir_package_kind("app/src/main/java/com/adv/app/test") == "jvm"
    assert ps.dir_package_kind("app/src/main/java") is None
    assert ps.dir_package_kind("app/src/test/java/com/x/test") is None
    assert ps.dir_package_kind("Sources/App/Test") == "swiftpm"
    assert ps.dir_package_kind("vendor/github.com/x") is None
    assert ps.dir_package_kind("test") is None


def test_keep_package_dir_needs_jvm_source(tmp_path):
    """A checkout that sits in ~/src/java/ keeps its PHP vendor/ excluded."""
    root = tmp_path / "src" / "java" / "proj"
    _w(root, "vendor/acme/lib.php", PHP)
    _w(root, "app/src/main/java/com/a/vendor/V.java", "class V {}")
    assert not ps.keep_package_dir(str(root / "vendor"))
    assert ps.keep_package_dir(str(root / "app/src/main/java/com/a/vendor"))


def test_keep_package_dir_swiftpm_vendored_c_stays_out(tmp_path):
    _w(tmp_path, "Sources/CFoo/vendor/sqlite3.c", "int x;")
    _w(tmp_path, "Sources/App/vendor/Helper.swift", "let x = 1")
    assert not ps.keep_package_dir(str(tmp_path / "Sources/CFoo/vendor"))
    assert ps.keep_package_dir(str(tmp_path / "Sources/App/vendor"))


# --------------------------------------------------------- path filters
@pytest.mark.parametrize("rel,is_test", [
    ("app/src/main/java/com/adv/app/fixtures/P9FixturesPkg.java", False),
    ("app/src/main/java/com/adv/app/test/P1InTestPkg.java", False),
    ("app/src/main/kotlin/com/adv/app/mocks/M.kt", False),
    ("app/src/test/java/com/adv/app/T.java", True),
    ("app/src/androidTest/java/com/adv/app/I.java", True),
    ("app/src/main/java/com/adv/app/foo_test.java", True),   # file name still counts
    ("fixtures/x.json", True),
])
def test_android_test_path(rel, is_test):
    assert android_sa._is_test_path(rel) is is_test


@pytest.mark.parametrize("rel,is_test", [
    ("src/main/java/com/acme/test/T.java", False),
    ("src/main/java/com/acme/fixtures/F.java", False),
    ("src/test/java/com/acme/RealTest.java", True),
    ("test/app.js", True),
    ("src/__tests__/a.js", True),
])
def test_web_test_path(rel, is_test):
    assert web_sa._is_test_path(rel) is is_test


def test_cbom_walk_keeps_package_dirs(tmp_path):
    keep = ["app/src/main/java/com/a/test/P1.java", "app/src/main/java/com/a/vendor/P5.java",
            "app/src/main/java/com/a/build/B.java"]
    drop = ["app/src/test/java/com/a/T.java", "app/src/androidTest/java/com/a/I.java",
            "vendor/acme/lib.php", "build/gen/G.java"]
    for r in keep + drop:
        _w(tmp_path, r, "class X {}")
    got = {os.path.relpath(p, str(tmp_path)).replace(os.sep, "/")
           for p in cbom._iter_source_files(str(tmp_path))}
    assert got == set(keep)


# ----------------------------------------------------- engine targeting
def _tree(root):
    _w(root, "app/src/main/java/com/adv/app/test/P1.java", RCE.format(p="test", c="P1"))
    _w(root, "app/src/main/java/com/adv/app/vendor/P5.java", RCE.format(p="vendor", c="P5"))
    _w(root, "app/src/main/java/com/adv/app/P10.java", RCE.format(p="x", c="P10"))
    _w(root, "app/src/test/java/com/adv/app/T.java", RCE.format(p="x", c="T"))
    _w(root, "vendor/acme/lib/V.java", RCE.format(p="x", c="V"))
    _w(root, "tests/U.java", RCE.format(p="x", c="U"))


@pytest.fixture
def verified(monkeypatch):
    ps._PLAN_MEMO.clear()
    monkeypatch.setattr(ps, "_engine_version", lambda _b: ps._VERIFIED_ENGINE)


def test_default_ignore_args_plan(tmp_path, verified):
    _tree(tmp_path)
    args = ps.default_ignore_args("engine", str(tmp_path))
    assert args[0] == ps.IGNORE_FLAG
    excl = [args[i + 1] for i, a in enumerate(args) if a == "--exclude"]
    # the package folders are not excluded, the real ones are, anchored
    assert "/app/src/test/" in excl and "/vendor/" in excl and "/tests/" in excl
    assert not any("com/adv/app" in e for e in excl)
    # the rest of the engine's default list is kept
    for pat in ("node_modules/", "*.min.js", "*_test.go", ".git"):
        assert pat in excl
    for word in ("test/", "tests/", "vendor/", "build/", "dist/", "testsuite/"):
        assert word not in excl


def test_default_ignore_args_anchor_at_git_root(tmp_path, verified):
    (tmp_path / ".git").mkdir()
    target = tmp_path / "mono" / "proj"
    _tree(target)
    excl = ps.default_ignore_args("engine", str(target))
    assert "/mono/proj/app/src/test/" in excl and "/mono/proj/vendor/" in excl


def test_default_ignore_args_left_alone(tmp_path, verified, monkeypatch):
    # no package folder: unchanged command
    _w(tmp_path, "a/src/main/java/com/x/A.java", "class A {}")
    _w(tmp_path, "a/src/test/java/com/x/T.java", "class T {}")
    assert ps.default_ignore_args("engine", str(tmp_path)) == []
    # an engine ignore file governs the project
    other = tmp_path / "other"
    _tree(other)
    _w(other, externals.ENGINE_IGNORE_FILE, "build/\n")
    assert ps.default_ignore_args("engine", str(other)) == []
    # engine is not the verified release
    ps._PLAN_MEMO.clear()
    third = tmp_path / "third"
    _tree(third)
    monkeypatch.setattr(ps, "_engine_version", lambda _b: (1, 99))
    assert ps.default_ignore_args("engine", str(third)) == []


def test_decomp_tree_every_folder_under_sources_is_a_package(tmp_path, verified):
    """An APK has no test source set: everything in the dex ships."""
    out = tmp_path / "decompiler"
    for p in ("test", "vendor", "tests", "build"):
        _w(out, f"sources/com/acme/app/{p}/P.java", RCE.format(p=p, c="P"))
    _w(out, "resources/res/test/x.xml", "<a/>")
    assert ps.default_ignore_args("engine", str(out)) == []      # source mode: unchanged
    excl = ps.default_ignore_args("engine", str(out), decomp_root=str(out))
    assert not any(e.startswith("/sources/") for e in excl)
    assert "/resources/res/test/" in excl                         # outside sources/: default


def test_split_name_excludes(tmp_path):
    _w(tmp_path, "src/main/java/com/a/vendor/V.java", "class V {}")
    _w(tmp_path, "gosvc/vendor/github.com/x/y.go", "package y")
    _w(tmp_path, "build/out.js", "x")
    bare, anchored = ps.split_name_excludes(str(tmp_path), ["vendor", "build", "dist"])
    assert bare == ["build", "dist"]
    assert anchored == ["/gosvc/vendor/"]


# ------------------------------------------------------------ end to end
needs_engine = pytest.mark.skipif(
    not code_engine.is_available()
    or ps._engine_version(code_engine.engine_bin() or "") != ps._VERIFIED_ENGINE,
    reason="needs engine 1.152")


def _pkgdirs(root):
    _w(root, "settings.gradle", "include ':app', ':sample', ':sdk'\n")
    _w(root, "app/build.gradle", "plugins { id 'com.android.application' }\n"
       "android { namespace 'com.adv.app' }\n")
    _w(root, "app/src/main/AndroidManifest.xml",
       '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
       'package="com.adv.app"><application/></manifest>\n')
    for p, c in (("test", "P1InTestPkg"), ("vendor", "P5InVendorPkg"),
                 ("fixtures", "P9FixturesPkg"), ("ci", "P3InCiPkg")):
        _w(root, f"app/src/main/java/com/adv/app/{p}/{c}.java", RCE.format(p=p, c=c))
    _w(root, "app/src/main/java/com/adv/app/P10Control.java", RCE.format(p="x", c="P10Control"))
    _w(root, "app/src/test/java/com/adv/app/RealUnit.java", RCE.format(p="x", c="RealUnit"))


def _by_file(findings):
    return {f["file_path"].replace(os.sep, "/"): f["severity"] for f in findings
            if "command-injection" in f["rule_id"]}


@needs_engine
@pytest.mark.parametrize("in_git", [False, True])
def test_android_source_pkgdirs(tmp_path, in_git):
    ps._PLAN_MEMO.clear()
    if in_git:
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        target = tmp_path / "mono" / "pkgdirs"
    else:
        target = tmp_path / "pkgdirs"
    _pkgdirs(target)
    res = android_sa.analyze_source(str(target))
    got = _by_file(res["findings"])
    base = "app/src/main/java/com/adv/app/"
    for rel in ("test/P1InTestPkg.java", "vendor/P5InVendorPkg.java",
                "fixtures/P9FixturesPkg.java", "ci/P3InCiPkg.java", "P10Control.java"):
        assert got.get(base + rel) == "HIGH", (rel, got)
    assert "app/src/test/java/com/adv/app/RealUnit.java" not in got


@needs_engine
def test_apk_decomp_tree_reports_test_and_vendor_packages(tmp_path):
    ps._PLAN_MEMO.clear()
    out = tmp_path / "decompiler"
    for p, c in (("test", "P1"), ("vendor", "P5"), ("x", "Main")):
        rel = f"sources/com/adv/app/{p}/{c}.java" if p != "x" else "sources/com/adv/app/Main.java"
        _w(out, rel, RCE.format(p=p, c=c))
    got = _by_file(code_engine.run_engine(str(out), own_roots={"com.adv.app"}, decomp_tree=True))
    for rel in ("test/P1.java", "vendor/P5.java", "Main.java"):
        assert got.get("sources/com/adv/app/" + rel) == "HIGH", got


@needs_engine
def test_web_source_spring_package_vs_go_php_vendor(tmp_path):
    ps._PLAN_MEMO.clear()
    root = tmp_path / "svc"
    _w(root, "pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId>"
       "<artifactId>w</artifactId><version>1</version></project>\n")
    for p in ("test", "vendor", "build", "web"):
        _w(root, f"src/main/java/com/acme/{p}/C.java", SPRING.format(p=f"com.acme.{p}", c="C"))
    _w(root, "src/test/java/com/acme/RealTest.java", SPRING.format(p="com.acme", c="RealTest"))
    _w(root, "build/classes/Gen.java", SPRING.format(p="gen", c="Gen"))
    _w(root, "vendor/lib/L.java", SPRING.format(p="lib", c="L"))
    _w(root, "gosvc/go.mod", "module example.com/svc\ngo 1.21\n")
    _w(root, "gosvc/main.go", GO.format(p="main"))
    _w(root, "gosvc/vendor/github.com/x/y/y.go", GO.format(p="y"))
    _w(root, "phpapp/composer.json", '{"require":{"acme/lib":"1.0"}}')
    _w(root, "phpapp/index.php", PHP)
    _w(root, "phpapp/vendor/acme/lib/lib.php", PHP)
    res = web_sa.analyze_source(str(root))
    files = {f["file_path"].replace(os.sep, "/") for f in res["findings"]}
    for p in ("test", "vendor", "build", "web"):
        assert f"src/main/java/com/acme/{p}/C.java" in files, files
    assert "gosvc/main.go" in files and "phpapp/index.php" in files
    for gone in ("src/test/java/com/acme/RealTest.java", "build/classes/Gen.java",
                 "vendor/lib/L.java", "gosvc/vendor/github.com/x/y/y.go",
                 "phpapp/vendor/acme/lib/lib.php"):
        assert gone not in files


# ------------------------------------------- flavors named <x>Test (R1)
GROOVY = """android {
  buildTypes { release { minifyEnabled true } minifiedTest { } }
  productFlavors { abTest { dimension "x" } prod { } }
}"""
KTS = """android {
  buildTypes { getByName("release") { } ; create("betaTest") { } }
  productFlavors { register("loadTestFree") { } }
}"""


def test_variant_names():
    assert {"release", "minifiedTest", "abTest", "prod"} <= ps._variant_names(GROOVY)
    assert {"release", "betaTest", "loadTestFree"} <= ps._variant_names(KTS)


@pytest.fixture
def variants(tmp_path):
    _w(tmp_path, "app/build.gradle", GROOVY)
    ps.register_gradle_variants(str(tmp_path))
    yield
    ps.register_gradle_variants(str(tmp_path / "none"))


@pytest.mark.parametrize("name,kind", [
    ("test", "test"), ("androidTest", "test"), ("testDebug", "test"),
    ("commonTest", "test"), ("integrationTest", "test"),
    ("minifiedTest", "test"),          # a known test set wins over a build type
    ("abTest", "prod"),                # declared flavor
    ("loadTest", "hidden"),            # undeclared <x>Test: lowered, never removed
    ("main", "prod"), ("release", "prod"), ("latest", "prod"), ("demo", "prod"),
])
def test_source_set_kind(variants, name, kind):
    assert ps.source_set_kind(name) == kind


def test_declared_test_flavor_is_a_production_root(variants):
    assert ps.scope_view("app/src/abTest/java/com/a/test/P.java") == "app/src/main/java/P.java"
    assert ps.dir_package_kind("app/src/abTest/java/com/a/vendor") == "jvm"
    assert ps.dir_package_kind("app/src/loadTest/java/com/a/vendor") is None
    assert not android_sa._is_test_path("app/src/abTest/java/com/a/test/P.java")
    assert android_sa._is_test_path("app/src/loadTest/java/com/a/P.java")
    assert android_sa._is_test_path("app/src/testDebug/java/com/a/P.java")
    assert web_sa._is_test_path("src/integrationTest/java/com/a/P.java")


@needs_engine
def test_android_source_flavors(tmp_path):
    ps._PLAN_MEMO.clear()
    root = tmp_path / "proj"
    _pkgdirs(root)
    _w(root, "app/build.gradle", "plugins { id 'com.android.application' }\n"
       "android { namespace 'com.adv.app'\n productFlavors { abTest { } } }\n")
    _w(root, "app/src/abTest/java/com/adv/app/test/Ab.java", RCE.format(p="test", c="Ab"))
    _w(root, "app/src/loadTest/java/com/adv/app/Ld.java", RCE.format(p="x", c="Ld"))
    _w(root, "app/src/testDebug/java/com/adv/app/Td.java", RCE.format(p="x", c="Td"))
    got = _by_file(android_sa.analyze_source(str(root))["findings"])
    assert got.get("app/src/abTest/java/com/adv/app/test/Ab.java") == "HIGH", got
    assert got.get("app/src/loadTest/java/com/adv/app/Ld.java") == "LOW", got
    assert got.get("app/src/testDebug/java/com/adv/app/Td.java") == "LOW", got
    assert got.get("app/src/main/java/com/adv/app/test/P1InTestPkg.java") == "HIGH", got
