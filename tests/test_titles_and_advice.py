"""Finding titles end on a whole word; a recommendation never repeats the description."""
import glob
import os

import yaml

from narvy import titles

RULES = os.path.join(os.path.dirname(titles.__file__), "rules")


def _rules():
    for path in sorted(glob.glob(os.path.join(RULES, "**", "*.yml"), recursive=True)):
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if isinstance(data, dict):
            for rule in data.get("rules") or []:
                if rule.get("message"):
                    yield path, rule


def test_metadata_title_wins():
    assert titles.rule_title("x " * 200, "id", {"title": "Short title"}) == "Short title"


def test_short_message_kept_whole():
    assert titles.rule_title("Weak hash.", "id") == "Weak hash"
    assert titles.rule_title("Weak hash (MD5)", "id") == "Weak hash (MD5)"


def test_advice_sentence_is_not_in_the_title():
    assert titles.rule_title("DES/RC4 are broken ciphers. Use AES-256-GCM instead.", "id") == \
        "DES/RC4 are broken ciphers"


def test_first_sentence_when_it_fits():
    msg = "SQL built by concatenation. " + "More explanation follows here. " * 10
    assert titles.rule_title(msg, "id") == "SQL built by concatenation"


def test_long_sentence_cut_on_a_word():
    msg = "word " * 60
    t = titles.rule_title(msg, "id")
    assert len(t) <= titles.TITLE_MAX and t.endswith("...")
    assert t[:-3].split()[-1] == "word"


def test_sentences_never_split_inside_code():
    desc, rec = titles.split_message(
        "Dynamic SQL is built here. Prefer placeholders: `db.Query(\"SELECT ... WHERE id = ?\", id)`.")
    assert desc == "Dynamic SQL is built here."
    assert rec == "Prefer placeholders: `db.Query(\"SELECT ... WHERE id = ?\", id)`."


def test_every_rule_title_is_short_and_clean():
    for path, rule in _rules():
        t = titles.rule_title(rule["message"], rule["id"], rule.get("metadata"))
        assert 0 < len(t) <= titles.TITLE_MAX, (path, rule["id"])
        assert not t.endswith("..."), f"{rule['id']} needs a metadata.title ({t})"


def test_recommendation_never_equals_description():
    for path, rule in _rules():
        desc, rec = titles.split_message(rule["message"])
        assert desc, rule["id"]
        assert rec is None or (rec != desc and rec not in desc), rule["id"]


def test_no_dashboard_wording_in_rule_packs():
    for path in glob.glob(os.path.join(RULES, "**", "*.yml"), recursive=True):
        with open(path, encoding="utf-8") as fh:
            text = " ".join(fh.read().lower().split())
        assert "show all" not in text, path
