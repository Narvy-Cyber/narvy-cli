"""1.3.19: version, changelog, C/C++ note and secret masking parity with the platform."""
import os
import re

from narvy import __version__
from narvy import secret_presentation as sp

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as fh:
        return fh.read()


def _section():
    return _read("CHANGELOG.md").split("## [1.3.19]", 1)[1].split("\n## [", 1)[0]


def test_version_is_1_3_19_everywhere():
    assert __version__ == "1.3.19"
    assert "rev: v1.3.19" in _read(".pre-commit-hooks.yaml")
    changelog = _read("CHANGELOG.md")
    assert re.search(r"^## \[1\.3\.19\] - 2026-12-18$", changelog, re.M)
    assert changelog.index("## [1.3.19]") < changelog.index("## [1.3.18]")


def test_c_cpp_note_points_to_the_platform():
    src = _read(os.path.join("narvy", "main.py"))
    assert "Narvy has no C/C++ rules" not in src
    assert "dedicated C/C++ analyzer" not in src
    assert "the CLI has no C/C++ rules" in src


def test_no_third_party_engine_name_in_the_release_notes():
    section = _section().lower()
    from narvy import externals as ext
    names = (ext.WEB_ENGINE_EXE, ext.ENGINE_EXE, ext.web_engine_url("x").split("/")[3])
    for name in (n.lower() for n in names):
        assert name not in section


def test_spaced_connection_string_password_is_masked():
    pw = "Xk9$pL2#qR7!mN4z"
    text = f"Server=db.local; User Id=app; Password={pw}; Database=main"
    out = sp.mask_text(text, [text])
    assert pw not in out


def test_weak_connection_string_credential_does_not_mask_prose():
    raw = "Server=db;Database=x;User Id=sa;Password=admin;"
    text = "Set admin password before deploying."
    assert sp.mask_secrets_tree({"a": text}, [raw]) == {"a": text}
