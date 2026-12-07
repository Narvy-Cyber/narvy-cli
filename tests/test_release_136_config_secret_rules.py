"""1.3.6: repository config-secret rules (.env, YAML, .properties) ported from
narvy.io, on web, Android and iOS source scans, with no piece of a value in any
output. Values are generated at run time; no assertion message carries one.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import os
import random
import string
import sys

import pytest
from rich.console import Console

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from narvy import main as cli_main  # noqa: E402
from narvy import secret_output  # noqa: E402
from narvy import code_engine  # noqa: E402

pytestmark = pytest.mark.skipif(not code_engine.is_available(), reason="engine not installed")

_R = random.Random()
_A = string.ascii_letters + string.digits


def _mixed(n):
    while True:
        v = "".join(_R.choice(_A) for _ in range(n))
        if any(c.isdigit() for c in v) and any(c.isupper() for c in v) and any(c.islower() for c in v):
            return v


def _b64_slash():
    while True:
        v = base64.b64encode(os.urandom(30)).decode()
        if any(c.isdigit() for c in v):
            return "/" + v[1:]


def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def _fixture(root, platform):
    v = {k: _mixed(n) for k, n in (("pw1", 10), ("pw2", 9), ("lead", 20), ("tok", 14), ("q1", 10), ("q2", 10),
                                    ("ea", 11), ("eb", 11), ("dlead", 18), ("yp1", 11), ("yp2", 11),
                                    ("ylead", 16), ("ydq", 14), ("p1", 12), ("p2", 12), ("plead", 17))}
    v["b64"], v["pb64"] = _b64_slash(), _b64_slash()
    env = "\n".join([
        "# service configuration",                          # 1
        "DB_HOST=db.internal.example.org",                  # 2
        f"DB_PASSWORD={v['pw1']}#{v['pw2']}",               # 3 '#' inside the value
        f"API_SECRET=#{v['lead']}",                         # 4 leading '#'
        f"export AUTH_TOKEN={v['tok']} # rotated",          # 5 comment after the value
        f"SESSION_KEY={v['b64']}",                          # 6 base64 starting with '/'
        f'SMTP_PASSWORD="{v["q1"]}#{v["q2"]}"',             # 7 quoted
        f"JWT_SECRET=##{v['dlead']}",                       # 8 leading '##'
        f"export ADMIN_PASSWORD={v['ea']}#{v['eb']} # c",   # 9 export X=a#b # c
        "API_KEY=#",                                        # 10 empty: silent
        "ACCESS_TOKEN= #set-in-ci",                         # 11 a comment: silent
        "CALLBACK_SECRET_URL=https://example.org/cb#frag",  # 12 URL with a fragment: silent
        "API_KEY=#changeme",                                # 13 placeholder: silent
    ]) + "\n"
    yml = "\n".join([
        "database:", "  host: db.internal.example.org", "  user: appuser",
        f"  password: {v['yp1']}#{v['yp2']}",               # 4
        "mail:", f"  smtp_password: '#{v['ylead']}'",        # 6
        f"  relay_secret: \"#{v['ydq']}\"",                  # 7
        "  imap_password: #not-a-value",                    # 8 silent
        "  pop_password: '#changeme'",                      # 9 silent
        "  webhook_token: https://hooks.example.org/x#frag",  # 10 URL: silent
    ]) + "\n"
    props = "\n".join([
        "spring.datasource.url=jdbc:postgresql://db.internal.example.org/app",
        "spring.datasource.username=appuser",
        f"spring.datasource.password={v['p1']}#{v['p2']}",   # 3
        f"jwt.secret={v['pb64']}",                           # 4
        f"app.api.key=#{v['plead']}",                        # 5
        "spring.mail.password=${MAIL_PASSWORD}",             # 6 silent
        "security.password.min-length=12",                   # 7 silent
    ]) + "\n"
    _write(root, ".env", env)
    _write(root, "config.yml", yml)
    _write(root, "application.properties", props)
    if platform == "web":
        _write(root, "package.json", '{"name":"svc","version":"1.0.0"}')
        _write(root, "index.js", "module.exports = {};\n")
    elif platform == "android":
        _write(root, "settings.gradle", "include ':app'\n")
        _write(root, "app/build.gradle", "apply plugin: 'com.android.application'\n")
        _write(root, "app/src/main/AndroidManifest.xml",
               '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.c"><application/></manifest>\n')
        _write(root, "app/src/main/java/com/c/M.java", "package com.c;\nclass M {}\n")
    else:
        _write(root, "Vault.xcodeproj/project.pbxproj", "// !$*UTF8*$!\n")
        _write(root, "Vault/App.swift", "import Foundation\n")
    secrets = [f"{v['pw1']}#{v['pw2']}", "#" + v["lead"], v["tok"], v["b64"], f"{v['q1']}#{v['q2']}",
               "##" + v["dlead"], f"{v['ea']}#{v['eb']}", f"{v['yp1']}#{v['yp2']}", "#" + v["ylead"],
               "#" + v["ydq"], f"{v['p1']}#{v['p2']}", v["pb64"], "#" + v["plead"]]
    return secrets


_EXPECTED = {(".env", n) for n in (3, 4, 5, 6, 7, 8, 9)} | {("config.yml", n) for n in (4, 6, 7)} \
    | {("application.properties", n) for n in (3, 4, 5)}
_MODES = {"web": "web-source", "android": "android-source", "ios": "ios-source"}


def _pieces(text, secrets, n=6):
    return sum(1 for s in secrets if any(s[i:i + n] in text for i in range(len(s) - n + 1)))


def _console(monkeypatch):
    buf = io.StringIO()
    cap = Console(file=buf, width=400, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(cli_main, "console", cap)
    monkeypatch.setattr(cli_main, "out_console", cap, raising=False)
    return buf


def _args(target, output="console", file=None, upload=False):
    return argparse.Namespace(apk_path=target, max_mem="4g", force=False, output=output, verbose=False,
                              file=file, upload=upload, upload_binary=False, confirm_upload=False,
                              fail_on=None, offline=True)


@pytest.fixture(scope="module", params=["web", "android", "ios"])
def project(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("cfg136") / "proj")
    os.makedirs(root)
    return root, _fixture(root, request.param), request.param


def test_config_secrets_reported_on_every_platform(project, monkeypatch, tmp_path):
    root, _secrets, platform = project
    _console(monkeypatch)
    out = tmp_path / "r.json"
    cli_main.cmd_scan(_args(root, "json", str(out)))
    rep = json.loads(out.read_text())
    assert rep["scan_mode"] == _MODES[platform]
    hits = {(f["file_path"], f["line"]) for f in rep["findings"]
            if f["rule_id"] in ("dotenv-credential", "yaml-config-credential", "properties-credential")}
    assert sorted(_EXPECTED - hits) == [], "missed (file, line)"
    assert sorted(hits - _EXPECTED) == [], "unexpected (file, line): placeholder, URL or comment reported"
    for f in rep["findings"]:
        if (f["file_path"], f["line"]) in _EXPECTED:
            assert f["severity"] in ("HIGH", "CRITICAL")
            assert "Value (masked)" in (f.get("details") or {}).get("description", f.get("description", ""))


@pytest.mark.parametrize("output", ["console", "json", "sarif", "gitlab"])
def test_no_piece_of_a_value_in_any_local_output(project, monkeypatch, tmp_path, output):
    root, secrets, _platform = project
    buf = _console(monkeypatch)
    out = tmp_path / f"r.{output}"
    cli_main.cmd_scan(_args(root, output, None if output == "console" else str(out)))
    text = buf.getvalue() + (out.read_text() if out.exists() else "")
    assert _pieces(text, secrets) == 0


def test_no_piece_of_a_value_in_the_upload(project, monkeypatch):
    root, secrets, _platform = project
    buf = _console(monkeypatch)
    sent = []

    def fake_ingest(token, app_name, platform, scan_mode, findings, version=None, **_kw):
        sent.append(json.dumps({"findings": findings}, ensure_ascii=False))
        return 201, {"scan_id": "s1"}

    monkeypatch.setattr(cli_main.auth, "load_credentials", lambda: {"token": "t"})
    monkeypatch.setattr(cli_main, "_require_valid_token", lambda *a, **k: None)
    monkeypatch.setattr(cli_main.uploader, "ingest_results", fake_ingest)
    args = _args(root, upload=True)
    args.offline = False
    monkeypatch.setattr(cli_main, "_configure_vulndb", lambda a: None)
    cli_main.cmd_scan(args)
    assert sent and sum(1 for b in sent if "credential" in b) >= 1
    assert _pieces("".join(sent) + buf.getvalue(), secrets) == 0


def test_web_scan_body_assignments_are_masked():
    """A served body could keep `DB_PASSWORD=...` in clear because
    mask_text only knows provider formats."""
    pw, tok, key = _mixed(14), _mixed(22), _mixed(18)
    body = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            + json.dumps({"env": f"DB_PASSWORD={pw} NODE_ENV=production", "auth_token": tok})
            + f"\n<p>debug: api_key: {key}</p>\n")
    fs = [{"source": "web engine", "template_id": "debug-page", "title": "Debug page", "severity": "medium",
           "url": "https://target.test/debug", "response_raw": body,
           "evidence": [f"DB_PASSWORD={pw}"]}]
    secret_output.present_web_findings(fs)
    assert _pieces(json.dumps(fs, ensure_ascii=False), [pw, tok, key]) == 0
    assert "NODE_ENV=production" in fs[0]["response_raw"]
