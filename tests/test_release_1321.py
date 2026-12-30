"""Changelog, README sections."""
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as fh:
        return fh.read()


def _section():
    return _read("CHANGELOG.md").split("## [1.3.21]", 1)[1].split("\n## [", 1)[0]


def test_1_3_21_is_in_the_changelog():
    changelog = _read("CHANGELOG.md")
    assert re.search(r"^## \[1\.3\.21\] - 2026-12-19$", changelog, re.M)
    assert changelog.index("## [1.3.21]") < changelog.index("## [1.3.20]")


def test_changelog_names_the_new_options():
    section = _section()
    for needle in ("--baseline", "baselineState", ".narvyignore", "--ignore-file",
                   "narvy baseline create", "-o html", "scan_root_name", "exit code 3"):
        assert needle in section, needle


def test_readme_documents_baseline_and_html():
    readme = _read("README.md")
    assert "## Baseline and ignore file" in readme
    assert "## HTML report" in readme
    assert "--baseline .narvy-baseline.json" in readme
    assert "-o html" in readme
