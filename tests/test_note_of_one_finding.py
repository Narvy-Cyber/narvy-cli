"""A note written on a finding in test code stays off the app's own findings."""
from narvy.android import source_analyzer
from narvy.rule_engine import run_rules_on_file

_RULE = {"id": "X-1", "name": "n", "severity": "HIGH", "pattern": "bad",
         "details": {"description": "Bad.", "recommendation": "Fix."}}


def test_the_test_code_note_is_on_the_test_finding_only(tmp_path):
    found = []
    for rel in ("src/main/java/a/A.java", "src/test/java/a/ATest.java"):
        path = tmp_path / rel
        path.parent.mkdir(parents=True)
        path.write_text("bad\n", encoding="utf-8")
        found += [dict(f, file_path=rel) for f in run_rules_on_file(str(path), [_RULE])]
    app, test = source_analyzer._downrank_test_findings(found)
    assert (app["severity"], app["details"]["description"]) == ("HIGH", "Bad.")
    assert test["severity"] == "LOW" and "test/fixture path" in test["details"]["description"]
    assert _RULE["details"]["description"] == "Bad."
