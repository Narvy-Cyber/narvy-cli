"""What a project ships keeps its severity; what only development needs is Low."""
import json
import re
from types import SimpleNamespace

import pytest

from narvy import baseline, main as cli_main, uploader
from narvy.ios import binary_analyzer
from narvy.rule_engine import load_rules_from_dir
from narvy.sca import fix_version, vulndb_client, web_deps, yarn_scope


class _Client:
    def has_any_vuln_batch(self, pairs, ecosystem=None):
        return {p: True for p in pairs}

    def query_dict(self, name, version, ecosystem=None, **_):
        return [{"cve": f"CVE-2099-{name}", "severity": "CRITICAL", "summary": "Bad", "fixed_version": "9.9.9"}]

    def coverage_stats(self, before=None):
        return {}


def _low(tmp_path, files):
    """(packages rated Low, all packages); every Low one says why."""
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text if isinstance(text, str) else json.dumps(text))
    findings, _rules, _stats = web_deps.scan(str(tmp_path), vulndb_client=_Client())
    low = [f for f in findings if f["severity"] == "LOW"]
    assert all("Development-only dependency" in f["details"]["description"]
               and f["severity_advisory"] == "CRITICAL" for f in low)
    assert {f["severity"] for f in findings} <= {"LOW", "CRITICAL"}
    return {f["sca"]["package"] for f in low}, {f["sca"]["package"] for f in findings}


PKG = {"name": "app", "dependencies": {"web": "^1.0.0", "both": "^1.0.0"},
       "devDependencies": {"lint": "^1.0.0", "both": "^1.0.0", "@s/tool": "^1.0.0"}}

YARN1 = '''# yarn lockfile v1


"@s/tool@^1.0.0":
  version "1.0.0"
  dependencies:
    tar "^4.0.0"

both@^1.0.0:
  version "1.0.0"

deep@^1.0.0:
  version "1.0.0"

lint@^1.0.0:
  version "1.0.0"
  dependencies:
    shared "^1.0.0"
  optionalDependencies:
    tar "^4.0.0"

shared@^1.0.0, shared@^1.1.0:
  version "1.1.0"
  dependencies:
    deep "^1.0.0"

tar@^4.0.0:
  version "4.4.1"

web@^1.0.0:
  version "1.0.0"
  dependencies:
    shared "^1.1.0"
'''

BERRY = '''__metadata:
  version: 8

"@s/tool@npm:^1.0.0":
  version: 1.0.0
  resolution: "@s/tool@npm:1.0.0"
  dependencies:
    tar: "npm:^4.0.0"
  languageName: node

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    "@s/tool": "npm:^1.0.0"
    both: "npm:^1.0.0"
    lint: "npm:^1.0.0"
    web: "npm:^1.0.0"
  languageName: unknown

"both@npm:^1.0.0":
  version: 1.0.0
  resolution: "both@npm:1.0.0"

"lint@npm:^1.0.0":
  version: 1.0.0
  resolution: "lint@npm:1.0.0"

"tar@npm:^4.0.0":
  version: 4.4.1
  resolution: "tar@npm:4.4.1"

"web@npm:^1.0.0":
  version: 1.0.0
  resolution: "web@npm:1.0.0"
  peerDependencies:
    lint: "*"
'''


def test_yarn_1(tmp_path):
    low, every = _low(tmp_path, {"package.json": PKG, "yarn.lock": YARN1})
    assert low == {"@s/tool", "lint", "tar"}
    assert every == {"@s/tool", "lint", "tar", "web", "both", "shared", "deep"}


def test_yarn_berry_follows_peers(tmp_path):
    low, every = _low(tmp_path, {"package.json": PKG, "yarn.lock": BERRY})
    assert low == {"@s/tool", "tar"} and len(every) == 5  # lint: a peer of web


@pytest.mark.parametrize("files", [
    {"yarn.lock": YARN1},                                                            # no package.json
    {"yarn.lock": BERRY},
    {"yarn.lock": YARN1, "package.json": "{ not json"},
    {"yarn.lock": YARN1, "package.json": dict(PKG, dependencies={"lost": "^1.0.0"})},  # not in the lock file
    {"yarn.lock": YARN1 + '\nother@^1.0.0:\n  version "1.0.0"\n', "package.json": PKG},  # asked by an unseen project
    {"yarn.lock": YARN1, "package.json": dict(PKG, dependencies=["web"])},
    {"yarn.lock": BERRY + '\n"m@workspace:packages/m":\n  version: 0\n  resolution: "m@workspace:packages/m"\n',
     "package.json": PKG},                                                           # its package.json is missing
])
def test_yarn_in_doubt_lowers_nothing(tmp_path, files):
    low, every = _low(tmp_path, files)
    assert low == set() and "tar" in every


def test_yarn_workspace_member_that_ships_it(tmp_path):
    root = dict(PKG, workspaces=["packages/*"])
    member = {"name": "m", "dependencies": {"tar": "^4.0.0", "app": "1.0.0"}}
    low, _ = _low(tmp_path, {"package.json": root, "yarn.lock": YARN1, "packages/m/package.json": member,
                             "packages/notes/readme.txt": "no project here"})
    assert low == {"@s/tool", "lint"}


@pytest.mark.parametrize("lock,text", [("yarn.lock", YARN1), ("pnpm-lock.yaml", None)])
def test_a_folder_outside_the_workspace_that_ships_it(tmp_path, lock, text):
    text = text or PNPM
    low, _ = _low(tmp_path, {"package.json": PKG, lock: text,
                             "server/package.json": {"dependencies": {"tar": "^4.0.0"}}})
    assert "tar" not in low and "lint" in low


def test_yarn_1_forced_version_and_two_versions(tmp_path):
    pkg = {"dependencies": {"web": "^1.0.0"}, "devDependencies": {"lint": "^1.0.0"},
           "resolutions": {"**/@s/x": "2.0.0"}}
    lock = ('web@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    "@s/x" "^1.0.0"\n    old "^1.0.0"\n\n'
            '"@s/x@2.0.0":\n  version "2.0.0"\n\nold@^1.0.0:\n  version "1.0.0"\n\nold@^2.0.0:\n  version "2.0.0"\n\n'
            'lint@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    old "^2.0.0"\n')
    (tmp_path / "package.json").write_text(json.dumps(pkg))
    (tmp_path / "yarn.lock").write_text(lock)
    dev = {(d.name, d.version) for d in web_deps.collect_dependencies(str(tmp_path)) if d.dev_only}
    assert dev == {("lint", "1.0.0"), ("old", "2.0.0")}


def test_yarn_alias_reads_the_real_name():
    lock = 'nick@npm:real@^4.0.0:\n  version "4.0.0"\n'
    assert yarn_scope.first_pattern('"@a/b@^1", "@a/b@^2"') == "@a/b@^1"
    assert [e.patterns for e in yarn_scope._entries(lock.splitlines())] == [[("nick", "npm:real@^4.0.0")]]


PNPM = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      web: {specifier: ^1.0.0, version: 1.0.0}
      both: {specifier: ^1.0.0, version: 1.0.0}
    devDependencies:
      lint: {specifier: ^1.0.0, version: 1.0.0}
packages:
  web@1.0.0: {}
  both@1.0.0: {}
  lint@1.0.0: {}
  tar@4.4.1: {}
  orphan@1.0.0: {}
snapshots:
  web@1.0.0: {}
  both@1.0.0: {}
  lint@1.0.0:
    dependencies: {tar: 4.4.1, both: 1.0.0}
  tar@4.4.1: {}
  orphan@1.0.0: {}
"""


@pytest.mark.parametrize("extra", [{}, {"package.json": PKG}])
def test_pnpm(tmp_path, extra):
    low, every = _low(tmp_path, {"pnpm-lock.yaml": PNPM, **extra})
    assert low == {"lint", "tar"} and len(every) == 5


def test_npm(tmp_path):
    lock = {"packages": {"": {}, "node_modules/lint": {"version": "1.0.0", "dev": True},
                         "node_modules/web": {"version": "1.0.0"}, "node_modules/both": {"version": "1.0.0"}}}
    low, every = _low(tmp_path, {"package-lock.json": lock, "package.json": PKG})
    assert low == {"lint"} and len(every) == 3


def test_an_older_baseline_still_matches(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(PKG))
    (tmp_path / "yarn.lock").write_text(YARN1)
    now = web_deps.scan(str(tmp_path), vulndb_client=_Client())[0]
    before = [dict(f, severity="CRITICAL") for f in now]
    old = baseline.Baseline("b", [
        {"fingerprint": fp, "rule_id": f["rule_id"], "severity": "CRITICAL"}
        for f, fp in zip(before, baseline.fingerprints(before, str(tmp_path)).values())])
    counts = baseline.Triage(now, str(tmp_path), old).counts(now)
    assert counts["new"] == 0 and counts["absent"] == 0 and counts["unchanged"] == len(now)


def _adv(i, fixes, introduced="0"):
    ranges = [{"type": "SEMVER", "events": [{"introduced": a}, {"fixed": b}] if b else [{"introduced": a}]}
              for a, b in ([(introduced, fixes)] if not isinstance(fixes, list) else fixes)]
    return {"id": f"GHSA-{i}", "aliases": [f"CVE-2099-{i}"], "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "tar"}, "ranges": ranges}]}


@pytest.mark.parametrize("records,expected", [
    ([_adv(1, "4.4.2"), _adv(2, "6.2.1")], "6.2.1"),
    ([_adv(1, [("0", "4.4.2"), ("5.0.0", "5.0.6")]), _adv(2, "4.4.18")], "4.4.18"),
    ([_adv(1, "4.4.2"), _adv(2, "4.5.0"), _adv(3, "5.1.0", "4.5.0")], "5.1.0"),  # 4.5.0 opens another one
    ([_adv(1, "4.4.2"), _adv(2, None)], None),
    ([_adv(1, "5.0.0-beta.1"), _adv(2, "5.0.0")], "5.0.0"),
])
def test_version_that_closes_every_advisory(records, expected):
    assert fix_version.closes_all("npm", "tar", "4.4.1", records) == expected


def test_advice_of_a_dependency_with_several_advisories(tmp_path):
    client = vulndb_client.VulnDBClient(cache=vulndb_client._NullCache())
    client.query = lambda name, version, eco: client._parse_all(
        [_adv(1, "4.4.2"), _adv(2, "6.2.1")], name, version, eco)
    got = client.query_dict("tar", "4.4.1", ecosystem="npm", platform_grouping=True)
    assert [d["fixed_version"] for d in got] == ["4.4.2", "6.2.1"]  # each advisory keeps its own
    assert {fix_version.advice("tar", "4.4.1", d) for d in got} == {
        "Update tar to version 6.2.1 or later: it closes the 2 known advisories of tar 4.4.1."}
    assert "stay open" in fix_version.advice("tar", "4.4.1", {"fixed_version": "4.4.2", "advisory_count": 2})
    assert fix_version.advice("tar", "4.4.1", {"fixed_version": "4.4.2"}) == "Update tar to version 4.4.2 or later."
    assert fix_version.advice("tar", "4.4.1", {}) is None


def test_unsigned_binary_is_medium():
    assert {r["id"]: r["severity"] for r in binary_analyzer.all_rule_defs()}["IOS-BIN-SEC-004"] == "MEDIUM"


def _http_rules():
    import yaml
    from narvy.ios import source_analyzer as ios
    objc = next(r["pattern"] for r in load_rules_from_dir(ios.OBJC_RULES_DIR) if r["id"] == "IOS-OBJC-NET-006")
    with open(ios.SWIFT_ENGINE_RULES_PATH, encoding="utf-8") as fh:
        swift = next(r["pattern-regex"] for r in yaml.safe_load(fh)["rules"] if r["id"] == "ios-swift-cleartext-http-url")
    return objc, swift


@pytest.mark.parametrize("url,reported", [
    ("http://schemas.openxmlformats.org/spreadsheetml/2006/main", False),
    ("http://www.w3.org/2001/XMLSchema-instance", False),
    ("http://schemas.microsoft.com/office/2006/relationships", False),
    ("http://purl.org/dc/elements/1.1/", False),
    ("http://schemas.mycompany.com/v1/login", True),
    ("http://schemas.openxmlformats.org.evil.io/x", True),
    ("http://www.w3.org/login", True),
    ("http://api.shop.io/?ns=http://www.w3.org/2005/Atom", True),
])
def test_xml_names_are_not_urls(url, reported):
    objc, swift = _http_rules()
    assert bool(re.search(objc, f'x = @"{url}";')) is reported
    assert bool(re.search(swift, f'let x = "{url}"')) is reported


MISMATCH = {"error": "app_type_mismatch", "app_id": 7, "app_name": "Shop", "app_type": "web", "upload_type": "ios",
            "message": "Send again with on_type_mismatch=new", "choices": ["new", "replace"]}


def test_another_type_of_project_is_explained(monkeypatch, capsys):
    monkeypatch.setattr(cli_main.auth, "load_credentials", lambda: {"token": "t", "plan": "pro"})
    monkeypatch.setattr(uploader, "ingest_results", lambda token, **kw: (409, MISMATCH))
    with pytest.raises(SystemExit) as stop:
        cli_main._submit_results_ingest([], "ios-source", "/x/shop", app="7")
    said = " ".join("".join(capsys.readouterr()).split())
    assert stop.value.code == cli_main.EXIT_BAD_TARGET
    assert "Nothing uploaded" in said and "type web" in said and "type iOS" in said
    assert "--on-type-mismatch new" in said and "on_type_mismatch=" not in said


@pytest.mark.parametrize("choice", [None, "new", "replace"])
def test_the_choice_is_sent_only_when_made(monkeypatch, choice):
    sent = {}
    monkeypatch.setattr(uploader.requests, "post", lambda url, **kw: (
        sent.update(kw["json"]), SimpleNamespace(status_code=201, json=lambda: {}))[1])
    uploader.ingest_results("t", "a", "web", "web-source", [], on_type_mismatch=choice)
    assert sent.get("on_type_mismatch") == choice and ("on_type_mismatch" in sent) is bool(choice)


def test_an_ignore_entry_without_effect_is_named(tmp_path):
    (tmp_path / ".narvyignore").write_text(
        "weak-hsh  **  typo\nweak-hash  lib/**  other folder\nclean-rule  **  nothing left\nweak-hash  src/**  fine\n")
    entries = baseline.load_ignore_file(str(tmp_path / ".narvyignore"))
    found = [{"rule_id": "weak-hash", "file_path": "src/a.js", "line": 1, "severity": "HIGH"}]
    triage = baseline.Triage(found, str(tmp_path), None, entries)
    lines = triage.unused_lines(found, ["weak-hash", "clean-rule"])
    assert triage.is_ignored(found[0]) and len(lines) == 3
    assert lines[0].startswith("line 1 ") and "Did you mean `weak-hash`?" in lines[0]
    assert "no `weak-hash` finding is under this path" in lines[1]
    assert "it matches no finding of this scan" in lines[2]
