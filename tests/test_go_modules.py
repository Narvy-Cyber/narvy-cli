"""go.mod: the version really built is the one checked, and a fix stays on the same module path."""
import pytest

from narvy import main
from narvy.sca import web_deps
from narvy.sca.fix_version import advice, closes_all, other_go_module


def _read(tmp_path, body):
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.21\n\n" + body)
    unchecked = set()
    return {(d.name, d.version) for d in web_deps._collect_go_deps(str(tmp_path), unchecked)}, unchecked


REQUIRE = "require (\n\tgithub.com/a/b v1.0.0 // indirect\n\tgithub.com/c/d v1.2.0\n)\n"


@pytest.mark.parametrize("replace,expected", [
    ("", ("github.com/a/b", "v1.0.0")),
    ("replace github.com/a/b => github.com/a/b v1.5.0\n", ("github.com/a/b", "v1.5.0")),
    ("replace (\n\tgithub.com/a/b v1.0.0 => github.com/fork/b v1.6.0 // fork\n)\n", ("github.com/fork/b", "v1.6.0")),
    ("replace github.com/a/b v0.9.0 => github.com/a/b v1.5.0\n", ("github.com/a/b", "v1.0.0")),
    ("// replace github.com/a/b => github.com/a/b v1.5.0\n", ("github.com/a/b", "v1.0.0")),
    ("exclude (\n\tgithub.com/a/b v1.9.0\n)\n", ("github.com/a/b", "v1.0.0"))])
def test_replace_is_applied(tmp_path, replace, expected):
    fork = {"github.com/a/b (replaced by github.com/fork/b)"} if "fork" in expected[0] else set()
    assert _read(tmp_path, REQUIRE + replace) == ({expected, ("github.com/c/d", "v1.2.0")}, fork)


def test_a_module_replaced_by_a_folder_is_named(tmp_path):
    deps, unchecked = _read(tmp_path, REQUIRE + "require example.com/app/api v0.0.0\n"
                            "replace github.com/a/b => ../b\nreplace example.com/app/api => ./api\n")
    assert deps == {("github.com/c/d", "v1.2.0")}
    assert unchecked == {"github.com/a/b (replaced by ../b)"}


@pytest.mark.parametrize("version,target,more,checked,named", [
    ("v1.4.0", "./b", "", 0, ["github.com/a/b (replaced by ./b)"]), ("v0.0.0", "./b", "", 0, ["github.com/a/b (replaced by ./b)"]),
    ("v1.4.0", "github.com/me/b v0.1.0", "", 0, ["github.com/a/b (replaced by github.com/me/b)"]),
    ("v1.4.0", "github.com/me/b v0.1.0", "require github.com/c/d v1.0.0\n", 1, ["github.com/a/b (replaced by github.com/me/b)"]),
    ("v0.0.0", "./b", "require github.com/c/d v1.0.0\n", 1, [])])
def test_a_replaced_library_is_named_and_counted_once(tmp_path, version, target, more, checked, named):
    (tmp_path / "go.mod").write_text(f"module example.com/app\n\nrequire github.com/a/b {version}\n{more}replace github.com/a/b => {target}\n")

    class Nothing:
        def has_any_vuln_batch(self, pairs, ecosystem=None):
            return {}
    cov = main._sca_coverage(web_deps.scan(str(tmp_path), vulndb_client=Nothing())[2])
    assert (cov["dependencies_checked"], cov["dependencies_detected"]) == (checked, checked + len(named))
    assert cov.get("dependencies_not_checked", []) == named and "unparsed_manifests" not in cov


@pytest.mark.parametrize("version,named", [("v0.0.0-20200622213623-75b288015ac9", True), ("v0.0.0", False),
                                           ("v0.0.0-00010101000000-000000000000", False)])
def test_a_library_without_a_tag_is_no_module_of_the_repository(tmp_path, version, named):
    (tmp_path / "go.mod").write_text("module example.com/app\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n"
                                     f"\tgolang.org/x/crypto {version}\n)\nreplace golang.org/x/crypto => ./crypto\n")

    class Known:
        def has_any_vuln_batch(self, pairs, ecosystem=None):
            return {}

        def may_have_advisories(self, name, ecosystem):
            return name == "golang.org/x/crypto"
    cov = main._sca_coverage(web_deps.scan(str(tmp_path), vulndb_client=Known())[2])
    assert cov.get("dependencies_not_checked", []) == (["golang.org/x/crypto (replaced by ./crypto)"] if named else [])
    assert (cov["dependencies_checked"], cov["dependencies_detected"]) == (1, 2 if named else 1)
    assert main._sca_coverage_word({"sca_coverage": cov}) == ("partial" if named else "complete")


@pytest.mark.parametrize("name,installed,version,other", [
    ("example.com/m/v2", "v2.1.0", "3.0.1", "example.com/m/v3"), ("example.com/m/v2", "v2.1.0", "2.4.0", None),
    ("example.com/m", "v1.1.0", "2.0.1", "example.com/m/v2"), ("example.com/m", "v0.1.0", "1.4.0", None),
    ("github.com/docker/docker", "v20.10.0+incompatible", "24.0.1", None),
    ("gopkg.in/yaml.v2", "v2.2.0", "3.0.1", "gopkg.in/yaml.v3"), ("gopkg.in/yaml.v2", "v2.2.0", "2.2.8", None)])
def test_another_major_version_is_another_module(name, installed, version, other):
    assert other_go_module(name, installed, version) == other


def _record(name, *fixed):
    return {"id": "GO-1", "affected": [{"package": {"ecosystem": "Go", "name": name}, "ranges": [
        {"type": "SEMVER", "events": [e for v in fixed for e in ({"introduced": v[0]}, {"fixed": v[1]})]}]}]}


def test_the_fix_of_the_same_path_is_preferred():
    name = "example.com/m/v2"
    assert closes_all("Go", name, "v2.1.0", [_record(name, ("0", "2.4.0"), ("3.0.0", "3.0.1"))]) == "2.4.0"
    assert closes_all("Go", name, "v2.1.0", [_record(name, ("0", "3.0.1"))]) is None
    said = advice(name, "v2.1.0", {"fixed_version": "3.0.1", "advisory_count": 1}, "Go")
    assert "another module, example.com/m/v3" in said and not said.startswith("Update")
