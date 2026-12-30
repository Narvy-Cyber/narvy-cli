"""RSA/ECB/...: ECB is only a name."""
import pytest

from narvy import baseline, code_engine
from narvy import main as cli_main

pytestmark = pytest.mark.skipif(not code_engine.is_available(), reason="engine not installed")

ECB = ("HIGH", "ECB mode is used for encryption")
PKCS1 = ("MEDIUM", "RSA encryption with PKCS#1 v1.5 padding")
RAW = ("HIGH", "RSA encryption without padding")

CALLS = [
    ('Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', None),
    ('Cipher.getInstance("RSA/ECB/OAEPPadding")', None),
    ('Cipher.getInstance("rsa/ecb/OAEPwithSHA-1andMGF1Padding".trim())', None), 
    ('Cipher.getInstance("RSA/ECB/PKCS1Padding")', PKCS1),
    ('Cipher.getInstance("RSA/ECB/NoPadding")', RAW),
    ('Cipher.getInstance("AES/ECB/PKCS5Padding")', ECB),
    ('Cipher.getInstance("AES/ECB/OAEPPadding")', ECB),
    ('Cipher.getInstance("RSA/ECB/ISO9796Padding")', ECB),
    ('Cipher.getInstance("RSA/ECB/" + p)', ECB),
    ('Cipher.getInstance(b ? "RSA/ECB/OAEPPadding" : "AES/ECB/PKCS5Padding")', ECB),
    ('Cipher.getInstance(AES_ECB_OAEP)', ECB),
    ('Cipher.getInstance(/* "RSA/ECB/OAEPPadding" */ "AES/ECB/PKCS5Padding")', ECB),
]


def _run(tmp_path, name, code):
    (tmp_path / name).write_text(code, encoding="utf-8")
    code_engine.LAST_RUN.clear()
    found = code_engine.run_engine(str(tmp_path), include_path_prefixes=[""])
    assert code_engine.LAST_RUN["status"] == "ok"
    return [f for f in found if f["rule_id"] == "android-ecb-mode"]


def test_java_calls(tmp_path):
    body = "".join(f"    {call};\n" for call, _want in CALLS)
    found = _run(tmp_path, "A.java", "package a;\nclass A {\n  void f(String p, boolean b) throws Exception {\n"
                 + body + "  }\n}\n")
    assert {f["line"] - 4: (f["severity"], f["name"]) for f in found} == {
        i: want for i, (_call, want) in enumerate(CALLS) if want}


def test_two_calls_on_one_line_and_a_call_on_two_lines(tmp_path):
    found = _run(tmp_path, "A.java", 'package a;\nclass A {\n  void f() throws Exception {\n'
                 '    String é = "é"; Cipher.getInstance("RSA/ECB/OAEPPadding"); Cipher.getInstance("AES/ECB/NoPadding");\n'
                 '    Cipher.getInstance(\n        "RSA/ECB/OAEPPadding");\n'
                 '    Cipher.getInstance(\n        "AES/ECB/NoPadding");\n  }\n}\n')
    assert [(f["line"], f["severity"], f["name"]) for f in found] == [(4, *ECB), (7, *ECB)]


def test_kotlin_template_is_not_a_constant(tmp_path):
    found = _run(tmp_path, "A.kt", 'package a\nfun f(p: String) {\n  Cipher.getInstance("RSA/ECB/$p")\n'
                 '  Cipher.getInstance("RSA/ECB/OAEPPadding")\n  Cipher.getInstance("RSA/ECB/PKCS1Padding").init(1, k)\n}\n')
    assert [(f["line"], f["severity"], f["name"]) for f in found] == [(3, *ECB), (5, *PKCS1)]


def test_a_baseline_of_the_earlier_version_still_holds(tmp_path):
    """In an app file the title is part of the fingerprint: rewording it must not make the finding new."""
    app = tmp_path / "app.apk"
    app.write_bytes(b"")
    now = {"rule_id": "android-ecb-mode", "file_path": "sources/A.java", "line": 3, "name": PKCS1[1],
           "_identity_title": ECB[1], "severity": "MEDIUM", "details": {}}
    then = dict(now, name=ECB[1], severity="HIGH")
    then.pop("_identity_title")
    old = baseline.fingerprints([then], str(app))[id(then)]
    assert baseline.fingerprints([now], str(app))[id(now)] == old
    for entry in ({"fingerprint": old}, {"rule_id": "android-ecb-mode", "file_path": "sources/A.java", "name": ECB[1]}):
        triage = baseline.Triage([now], str(app), baseline.Baseline("b.json", [entry]))
        assert triage.gated([now]) == []


def test_the_earlier_title_is_not_uploaded(monkeypatch):
    sent = []
    monkeypatch.setattr(cli_main, "_submit_results_ingest",
                        lambda findings, *a, **k: sent.append(findings) or {"dismissed": []})
    cli_main._submit_results_by_surface([{"rule_id": "r", "name": "new", "_identity_title": "old"}], "android", "x.apk")
    assert sent == [[{"rule_id": "r", "name": "new"}]]


AES = 'Cipher.getInstance("AES/ECB/PKCS5Padding");'
PADDED = 'Cipher.getInstance("RSA/ECB/PKCS1Padding");'
OAEP = 'Cipher.getInstance("RSA/ECB/OAEPPadding");'


@pytest.mark.parametrize("line,want", [
    (PADDED + AES, [ECB, PKCS1]),
    (AES + PADDED, [ECB, PKCS1]),
    (PADDED + 'Cipher.getInstance("RSA/ECB/NoPadding");' + AES, [ECB, PKCS1, RAW]),
    (PADDED + 'Cipher.getInstance("RSA/ECB/" + p);', [ECB, PKCS1]),
    (OAEP + PADDED + PADDED, [PKCS1]),
    (OAEP + AES + AES, [ECB]),
    (OAEP + OAEP, []),
])
def test_every_problem_of_a_line_stays(tmp_path, line, want):
    found = _run(tmp_path, "A.java", "package a;\nclass A { void f(String p) throws Exception {\n" + line + "\n} }\n")
    assert sorted((f["severity"], f["name"]) for f in found) == sorted(want)


def test_of_two_identical_findings_the_most_severe_stays():
    one = {"rule_id": "r", "file_path": "a", "line": 1, "name": "n"}
    from narvy.weak_prng_context import dedupe_by_location
    assert [f["severity"] for f in dedupe_by_location([dict(one, severity="LOW"), dict(one, severity="HIGH"),
                                                       dict(one, severity="MEDIUM")])] == ["HIGH"]


def _hits(*lines):
    """One finding for each (line, what)."""
    return [{"rule_id": "android-ecb-mode", "file_path": "sources/A.java", "line": n, "name": what[1],
             "severity": what[0], "details": {}, **({} if what == ECB else {"_identity_title": ECB[1]})}
            for n, what in lines]


def _new(tmp_path, before, now, earlier=False):
    app = tmp_path / "app.apk"
    app.write_bytes(b"")
    if earlier:
        before = _hits(*((n, ECB) for n in sorted({f["line"] for f in before})))
    prints = baseline.fingerprints(before, str(app))
    entries = [dict({k: f[k] for k in ("rule_id", "file_path", "line", "name", "severity")},
                    fingerprint=prints[id(f)]) for f in before]
    gated = baseline.Triage(now, str(app), baseline.Baseline("b.json", entries)).gated(now)
    return sorted((f["line"], f["severity"]) for f in gated)


@pytest.mark.parametrize("earlier", [False, True])
def test_a_baseline_and_the_two_problems_of_a_line(tmp_path, earlier):
    both = _hits((3, PKCS1), (3, ECB), (9, PKCS1))
    assert _new(tmp_path, both, both, earlier) == ([(3, "MEDIUM")] if earlier else [])
    for line in (1, 3, 9):
        assert (line, "HIGH") in _new(tmp_path, _hits((3, PKCS1)), _hits((3, PKCS1), (line, ECB)), earlier) \
            or (earlier and line == 3)
    if not earlier:
        assert _new(tmp_path, _hits((3, PKCS1)), _hits((3, ECB))) == [(3, "HIGH")]


def test_a_baseline_without_fingerprints_and_a_new_aes_call(tmp_path):
    app = tmp_path / "app.apk"
    app.write_bytes(b"")

    def new(accepted, now):
        entry = {"rule_id": "android-ecb-mode", "file_path": "sources/A.java", "name": ECB[1], "severity": "HIGH"}
        old = baseline.Baseline("b.json", [dict(entry) for _ in range(accepted)])
        return sorted((f["line"], f["severity"]) for f in baseline.Triage(now, str(app), old).gated(now))

    assert new(1, _hits((2, ECB), (3, PKCS1))) == [(2, "HIGH")]
    assert new(1, _hits((3, PKCS1), (9, ECB))) == [(9, "HIGH")]
    assert new(2, _hits((3, ECB), (3, PKCS1), (9, PKCS1))) == [(3, "MEDIUM")]
    assert new(2, _hits((3, ECB), (9, PKCS1))) == []
    other = [dict(f, file_path="sources/B.java") for f in _hits((1, ECB))]
    assert new(1, other + _hits((3, PKCS1))) == [(1, "HIGH")]


def test_a_more_severe_finding_of_the_other_pass_stays(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_main, "_run_android_source_scan", lambda *a, **k: (
        _hits((3, PKCS1), (5, ECB), (7, PKCS1)), [], {}))
    for f in (main := [{"rule_id": "k", "name": "k", "severity": sev, "file_path": "android/sources/A.java", "line": n,
                        "details": {}} for n, sev in ((3, "HIGH"), (5, "HIGH"), (7, "MEDIUM"))]):
        f["file_path"] = f["file_path"].replace("/", cli_main.os.sep)
    found, _rules, _meta = cli_main._scan_app_parts(str(tmp_path), [("android-source", str(tmp_path / "android"))],
                                                    "web-source", main, [], {})
    assert sorted((f["line"], f["rule_id"]) for f in found) == [
        (3, "android-ecb-mode"), (3, "k"), (5, "android-ecb-mode"), (7, "android-ecb-mode")]
