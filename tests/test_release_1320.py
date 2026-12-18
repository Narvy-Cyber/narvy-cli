from pathlib import Path

import narvy

ROOT = Path(__file__).resolve().parent.parent


def test_version_is_1_3_20():
    assert narvy.__version__ == "1.3.20"


def test_1_3_20_is_in_the_changelog():
    text = (ROOT / "CHANGELOG.md").read_text()
    assert "## [1.3.20]" in text


def test_pre_commit_hook_pins_1_3_20():
    assert "rev: v1.3.20" in (ROOT / ".pre-commit-hooks.yaml").read_text()
