"""Every dependency finding says where its version came from: a lockfile, an exact pin or a range."""

import json

import pytest

from narvy.sca import web_deps
from narvy.sca.web_deps import _WebDep, _finding_from_vulndb, version_source_for

_VulnDB = {"cve": "CVE-2099-0001", "severity": "LOW", "fixed_version": "9.9.9", "summary": "x"}


@pytest.mark.parametrize("spec,expected", [
    ("1.2.3", ("1.2.3", "declared_exact")),
    ("1.2.3-beta.1", ("1.2.3-beta.1", "declared_exact")),
    ("^0.4.0", ("0.4.0", "declared_range")),
    ("~1.2.3", ("1.2.3", "declared_range")),
    (">=1.2.3", ("1.2.3", "declared_range")),
    ("=1.2.3", ("1.2.3", "declared_range")),
    ("1.2", ("1.2", "declared_range")),
    ("1.x", ("1.x", "declared_range")),
    ("*", None),
    ("latest", None),
    (">=1 <2", None),
    ("git+https://x/y.git", None),
])
def test_npm_spec_classes(spec, expected):
    assert web_deps._npm_declared(spec) == expected
    assert web_deps._strip_npm_range(spec) == (expected[0] if expected else None)


@pytest.mark.parametrize("spec,expected", [
    ("1.2.3", ("1.2.3", "declared_exact")),
    ("^7.4", ("7.4", "declared_range")),
    ("~2.0.1", ("2.0.1", "declared_range")),
    ("2.1", ("2.1", "declared_range")),
    ("dev-main", None),
])
def test_composer_spec_classes(spec, expected):
    assert web_deps._php_declared(spec) == expected


@pytest.mark.parametrize("spec,expected", [
    ("1.2.3", ("1.2.3", "declared_range")),   # Cargo: a bare version is ^1.2.3
    ("^1.2.3", ("1.2.3", "declared_range")),
    ("=1.2.3", ("1.2.3", "declared_exact")),
    ("= 1.2.3", ("1.2.3", "declared_exact")),
    (">=1.2.3", ("1.2.3", "declared_range")),
    ("=1.2", ("1.2", "declared_range")),
])
def test_cargo_spec_classes(spec, expected):
    assert web_deps._cargo_declared(spec) == expected


@pytest.mark.parametrize("source,expected", [
    ("package-lock.json", "lockfile"), ("sub/yarn.lock", "lockfile"),
    ("pnpm-lock.yaml", "lockfile"), ("poetry.lock", "lockfile"), ("composer.lock", "lockfile"),
    ("Gemfile.lock", "lockfile"), ("Cargo.lock", "lockfile"), ("packages.lock.json", "lockfile"),
    ("requirements.txt", "declared_exact"), ("Gemfile", "declared_exact"),
    ("go.mod", "declared_exact"), ("app/pom.xml", "declared_exact"),
    ("build.gradle.kts", "declared_exact"), ("gradle/libs.versions.toml", "declared_exact"),
    ("src/App.csproj", "declared_exact"), ("packages.config", "declared_exact"),
    ("package.json", "declared_range"), ("composer.json", "declared_range"),
    ("Cargo.toml", "declared_range"),
    ("something.else", None),
])
def test_source_file_classes(source, expected):
    assert version_source_for(source) == expected


def test_finding_carries_version_source_top_level_and_in_sca():
    f = _finding_from_vulndb(_WebDep("qs", "0.4.0", "npm", "package.json", "declared_range"), _VulnDB)
    assert f["version_source"] == "declared_range"
    assert f["sca"]["version_source"] == "declared_range"
    assert "lower bound of the range declared in package.json" in f["details"]["description"]
    f = _finding_from_vulndb(_WebDep("qs", "6.0.0", "npm", "package-lock.json"), _VulnDB)
    assert f["version_source"] == f["sca"]["version_source"] == "lockfile"
    assert "lower bound" not in f["details"]["description"]


def test_manifest_scan_tags_each_dependency(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"ranged": "^0.4.0", "pinned": "1.2.3"}}))
    deps = {d.name: d for d in web_deps._parse_package_json(str(tmp_path / "package.json"))}
    assert deps["ranged"].version == "0.4.0"
    assert version_source_for(deps["ranged"].source, deps["ranged"].version_source) == "declared_range"
    assert version_source_for(deps["pinned"].source, deps["pinned"].version_source) == "declared_exact"


def test_dedupe_keeps_the_exact_pin_over_a_range_floor():
    a = _WebDep("x", "1.2.3", "npm", "a/package.json", "declared_range")
    b = _WebDep("x", "1.2.3", "npm", "b/package.json", "declared_exact")
    (kept,) = web_deps._dedupe([a, b])
    assert kept.version_source == "declared_exact"


@pytest.mark.parametrize("summary", ["Prototype Pollution in minimist", "Prototype Pollution in minimist.",
                                     "Prototype Pollution in minimist  "])
def test_range_sentence_starts_a_new_sentence(summary):
    vulndb = dict(_VulnDB, summary=summary)
    f = _finding_from_vulndb(_WebDep("minimist", "0.0.8", "npm", "package.json", "declared_range"), vulndb)
    d = f["details"]["description"]
    assert "Prototype Pollution in minimist. 0.0.8 is the lower bound" in d
    assert ".." not in d
