"""A dependency only development needs says so, in the finding and in the count; its severity is Low."""
import json

import pytest

from narvy import main as cli_main
from narvy.sca import web_deps

NOTE = "Development-only dependency: {} lists it for development only"


class _Client:
    def has_any_vuln_batch(self, pairs, ecosystem=None):
        return {p: True for p in pairs}

    def query_dict(self, name, version, ecosystem=None, **_):
        return [{"cve": f"CVE-2099-{name}", "severity": "HIGH", "summary": "Bad", "fixed_version": "9.9.9"}]

    def coverage_stats(self, before=None):
        return {}


def _scan(tmp_path, files):
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text if isinstance(text, str) else json.dumps(text))
    findings, _rules, stats = web_deps.scan(str(tmp_path), vulndb_client=_Client())
    said = {f["sca"]["package"] for f in findings if "Development-only dependency" in f["details"]["description"]}
    return {f["sca"]["package"]: f for f in findings}, said, stats


PNPM9 = """lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      browser:
        specifier: ^1.0.0
        version: 1.0.0(peer@3.0.0)
      member:
        specifier: workspace:*
        version: link:packages/member
  packages/member:
    dependencies:
      web:
        specifier: ^2.0.0
        version: 2.0.0
      nick:
        specifier: npm:real@4.0.0
        version: real@4.0.0
packages:
  browser@1.0.0: {}
  socket@8.0.0: {}
  shared@5.0.0: {}
  peer@3.0.0: {}
  web@2.0.0: {}
  real@4.0.0: {}
  extra@6.0.0: {}
snapshots:
  browser@1.0.0(peer@3.0.0):
    dependencies:
      socket: 8.0.0
      shared: 5.0.0
      peer: 3.0.0
  socket@8.0.0: {}
  shared@5.0.0: {}
  peer@3.0.0: {}
  web@2.0.0:
    dependencies:
      shared: 5.0.0
    optionalDependencies:
      extra: 6.0.0
  real@4.0.0: {}
  extra@6.0.0: {}
"""


def test_pnpm_follows_what_the_apps_need(tmp_path):
    found, said, stats = _scan(tmp_path, {"pnpm-lock.yaml": PNPM9})
    assert len(found) == 7 and said == {"browser", "socket", "peer"}
    assert NOTE.format("pnpm-lock.yaml") in found["socket"]["details"]["description"]
    assert {k for k, f in found.items() if f["severity"] == "LOW"} == said
    assert {f["severity"] for k, f in found.items() if k not in said} == {"HIGH"}
    line = cli_main._sca_result_line(stats)
    assert "across 7 dependency(ies), 3 of them needed for development or build only." in line


@pytest.mark.parametrize("old,new", [
    ("      shared: 5.0.0\n    optional", "      shared: 5.0.1\n    optional"),  # a name the file does not hold
    ("importers:", "importerz:"), ("version: 2.0.0", "version: file:../web")])
def test_pnpm_says_nothing_when_a_path_is_lost(tmp_path, old, new):
    assert _scan(tmp_path, {"pnpm-lock.yaml": PNPM9.replace(old, new)})[1] == set()


def test_pnpm_6_flags(tmp_path):
    text = ("lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    dev: true\n  /b@1.0.0(a@1.0.0):\n    dev: true\n"
            "  /b@1.0.0(a@2.0.0):\n    dev: false\n")
    assert _scan(tmp_path, {"pnpm-lock.yaml": text})[1] == {"a"}
    assert _scan(tmp_path, {"pnpm-lock.yaml": text + "  /c@1.0.0:\n    resolution: {}\n"})[1] == set()


def _poetry(name, line):
    return f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n{line}\n\n'


def test_poetry_groups(tmp_path):
    text = (_poetry("env", 'groups = ["dev"]') + _poetry("both", 'groups = ["dev", "main"]')
            + _poetry("deploy", 'groups = ["deploy"]') + _poetry("old", 'category = "dev"')
            + _poetry("oldmain", 'category = "main"') + _poetry("none", "") + _poetry("empty", "groups = []"))
    found, said, _ = _scan(tmp_path, {"poetry.lock": text})
    assert len(found) == 7 and said == {"env", "old"}
    assert {k for k, f in found.items() if f["severity"] == "LOW"} == said


def test_npm_lockfile(tmp_path):
    lock = {"packages": {"": {}, "node_modules/a": {"version": "1.0.0", "dev": True},
                         "node_modules/b": {"version": "1.0.0", "devOptional": True},
                         "node_modules/c": {"version": "1.0.0"}}}
    found, said, stats = _scan(tmp_path, {"package-lock.json": lock})
    assert said == {"a"} and stats["vulnerable_dev_only"] == 1
    assert [found[k]["severity"] for k in "abc"] == ["LOW", "LOW", "HIGH"]
    assert "Listed as a development dependency in package-lock.json. Severity: lowered as" in \
        found["b"]["details"]["description"]


def test_a_copy_an_app_needs_wins(tmp_path):
    dev = {"packages": {"node_modules/a": {"version": "1.0.0", "dev": True}}}
    run = {"packages": {"node_modules/a": {"version": "1.0.0"}}}
    _found, said, stats = _scan(tmp_path, {"one/package-lock.json": dev, "two/package-lock.json": run})
    assert said == set() and stats["vulnerable_dev_only"] == 0
    assert "needed for development" not in cli_main._sca_result_line(stats)


def test_a_manifest_alone_is_no_proof(tmp_path):
    """A package listed under devDependencies can also come with a shipped one."""
    found, said, _ = _scan(tmp_path, {"package.json": {"devDependencies": {"a": "1.0.0"}}})
    assert said == set()
    assert "Listed as a development dependency in package.json." in found["a"]["details"]["description"]


def test_composer(tmp_path):
    lock = {"packages": [{"name": "v/a", "version": "1.0.0"}], "packages-dev": [{"name": "v/b", "version": "1.0.0"}]}
    assert _scan(tmp_path, {"composer.lock": lock})[1] == {"v/b"}


def test_an_alias_of_a_package_lock_is_its_real_package(tmp_path):
    for i, lock in enumerate(({"lockfileVersion": 3, "packages": {"": {}, "node_modules/nick": {"name": "real", "version": "4.0.0"}}},
                              {"lockfileVersion": 1, "dependencies": {"nick": {"version": "npm:real@4.0.0"}}})):
        found, _said, _stats = _scan(tmp_path / str(i), {"package-lock.json": lock})
        assert {(n, f["sca"]["version"]) for n, f in found.items()} == {("real", "4.0.0")}


def test_workspaces_written_with_braces(tmp_path):
    found, _said, _stats = _scan(tmp_path, {
        "package.json": {"workspaces": ["{apps,libs}/*"]}, "apps/vendor/package.json": {"dependencies": {"a": "1.0.0"}},
        "libs/vendor/package.json": {"dependencies": {"b": "1.0.0"}}})
    assert set(found) == {"a", "b"}
