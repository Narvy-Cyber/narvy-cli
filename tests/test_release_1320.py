from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_1_3_20_is_in_the_changelog():
    text = (ROOT / "CHANGELOG.md").read_text()
    assert "## [1.3.20]" in text
    assert text.index("## [1.3.20]") < text.index("## [1.3.19]")
