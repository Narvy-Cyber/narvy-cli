"""1.3.18: version, changelog and default web-scan rate."""
import os
import re

from narvy import __version__

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as fh:
        return fh.read()


def test_version_is_1_3_18_everywhere():
    assert __version__ == "1.3.18"
    assert "rev: v1.3.18" in _read(".pre-commit-hooks.yaml")
    changelog = _read("CHANGELOG.md")
    assert re.search(r"^## \[1\.3\.18\] - 2026-12-18$", changelog, re.M)
    assert "## [Unreleased]" not in changelog
    assert changelog.index("## [1.3.18]") < changelog.index("## [1.3.17]")


def test_the_new_default_rate_is_documented():
    section = _read("CHANGELOG.md").split("## [1.3.18]", 1)[1].split("\n## [", 1)[0]
    assert "20 requests per second by default" in section
    assert "20 requests per second" in _read("README.md")


def test_no_third_party_engine_name_in_the_release_notes():
    section = _read("CHANGELOG.md").split("## [1.3.18]", 1)[1].split("\n## [", 1)[0].lower()
    for name in ("nuclei", "projectdiscovery", "semgrep"):
        assert name not in section
