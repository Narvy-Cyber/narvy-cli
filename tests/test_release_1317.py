"""1.3.17: web-scan stays on the scheme, host and port it was given; the templates come from
GitHub only; the loopback refusal says how to allow a target you own; the text report names
the missing header.

1.3.16 ran templates whose paths read "{{BaseURL}}:4040/jobs/" or "{{BaseURL}}:80/...": the
engine sent those to other ports of the scanned host. Its template install also asked the
engine vendor's version server for the latest release.
"""
from __future__ import annotations

import argparse
import io
import os
import re
import subprocess
import sys
import tarfile
from urllib.parse import urlsplit

import pytest

from narvy import __version__, externals
from narvy import main as cli_main
from narvy.web import scanner as web_scanner
from narvy.web.scanner import WebEngineScanner

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _template(tmp_path, body, name="t.yaml"):
    f = tmp_path / name
    f.write_text("id: t\ninfo:\n  name: t\n  severity: info\n" + body)
    return str(f)


def _http(path, method="GET", extra=""):
    return f"http:\n  - method: {method}\n    path:\n      - \"{path}\"\n{extra}"


# --- 1. scope: scheme, host and port of the target ---------------------------

@pytest.mark.parametrize("path,kept", [
    ("{{BaseURL}}", True),
    ("{{BaseURL}}/jobs/", True),
    ("{{BaseURL}}?a=1", True),
    ("{{RootURL}}/x", True),
    ("{{Scheme}}://{{Hostname}}/x", True),
    ("{{Scheme}}://{{Host}}:{{Port}}/x", True),
    # The four templates that left the target in 1.3.16 (ports 4040, 80, 9091, 9182).
    ("{{BaseURL}}:4040/jobs/", False),
    ("{{BaseURL}}:80/SMS_DP_SMSPKG$/Datalib", False),
    ("{{BaseURL}}:9091/healthz", False),
    ("{{BaseURL}}:9182", False),
    # Host without its port is port 80 or 443; a fixed scheme leaves https for http.
    ("http://{{Host}}/", False),
    ("{{Scheme}}://{{Host}}/x", False),
    ("https://{{Hostname}}/x", False),
    ("{{BaseURL}}@evil.example/", False),
    ("{{BaseURL}}.evil.example/", False),
    ("{{RootURL}}:8443/", False),
])
def test_passive_keeps_a_template_only_when_every_path_stays_on_target(tmp_path, path, kept):
    f = _template(tmp_path, _http(path))
    assert WebEngineScanner._template_is_get_only_uncached(f) is kept
    assert WebEngineScanner._template_on_target_uncached(f, https_target=True) is kept


def test_a_payload_path_is_checked_value_by_value(tmp_path):
    good = _template(tmp_path, _http("{{BaseURL}}{{paths}}", extra=(
        "    payloads:\n      paths:\n        - \"/a.sql\"\n        - \"/{{Hostname}}.sql\"\n")), "good.yaml")
    port = _template(tmp_path, _http("{{BaseURL}}{{paths}}", extra=(
        "    payloads:\n      paths:\n        - \"/a.sql\"\n        - \":8080/a.sql\"\n")), "port.yaml")
    wordlist = _template(tmp_path, _http("{{BaseURL}}{{paths}}", extra=(
        "    payloads:\n      paths: helpers/wordlists/x.txt\n")), "wordlist.yaml")
    extracted = _template(tmp_path, _http("{{BaseURL}}{{js}}", extra=(
        "    extractors:\n      - type: regex\n        name: js\n        internal: true\n"
        "        regex: ['src=\"([^\"]+)\"']\n")), "extracted.yaml")
    assert WebEngineScanner._template_is_get_only_uncached(good) is True
    assert WebEngineScanner._template_is_get_only_uncached(port) is False
    assert WebEngineScanner._template_is_get_only_uncached(wordlist) is False
    assert WebEngineScanner._template_is_get_only_uncached(extracted) is False


def test_active_allows_any_method_but_only_on_target(tmp_path):
    post = _template(tmp_path, _http("{{BaseURL}}/login", method="POST", extra="    body: 'a=1'\n"), "post.yaml")
    raw_ok = _template(tmp_path, "http:\n  - raw:\n      - |\n        POST /api HTTP/1.1\n"
                                 "        Host: {{Hostname}}\n\n        a=1\n", "raw_ok.yaml")
    raw_host = _template(tmp_path, "http:\n  - raw:\n      - |\n        @Host: https://{{Host}}:8443\n"
                                   "        GET / HTTP/1.1\n        Host: {{Hostname}}\n", "raw_host.yaml")
    raw_abs = _template(tmp_path, "http:\n  - raw:\n      - |\n        GET http://169.254.169.254/ HTTP/1.1\n"
                                  "        Host: {{Hostname}}\n", "raw_abs.yaml")
    raw_port = _template(tmp_path, "http:\n  - raw:\n      - |\n        GET {{BaseURL}}:8080/ HTTP/1.1\n"
                                   "        Host: {{Hostname}}\n", "raw_port.yaml")
    assert WebEngineScanner._template_on_target_uncached(post) is True
    assert WebEngineScanner._template_on_target_uncached(raw_ok) is True
    assert WebEngineScanner._template_on_target_uncached(raw_host) is False
    assert WebEngineScanner._template_on_target_uncached(raw_abs) is False
    assert WebEngineScanner._template_on_target_uncached(raw_port) is False
    # Passive still refuses all of them: not GET, or raw.
    for f in (post, raw_ok):
        assert WebEngineScanner._template_is_get_only_uncached(f) is False


@pytest.mark.parametrize("body", [
    "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    port: 22\n    inputs:\n      - data: \"x\"\n",
    "network:\n  - host:\n      - \"{{Hostname}}\"\n    port: 6379\n    inputs:\n      - data: \"x\"\n",
    "javascript:\n  - code: \"1\"\n    args:\n      Host: \"{{Host}}\"\n      Port: \"445\"\n",
    "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n",
    "ssl:\n  - address: \"{{Host}}:8443\"\n",
    "self-contained: true\n" + _http("https://api.example.net/x"),
])
def test_active_drops_other_protocols_and_ports(tmp_path, body):
    f = _template(tmp_path, body)
    assert WebEngineScanner._template_on_target_uncached(f, https_target=True) is False


@pytest.mark.parametrize("value,kept", [
    ("{{Hostname}}", True), ("{{Host}}", True), ("{{Host}}:{{Port}}", True), ("{{Host}}:8081", True),
    ("{{Hostname}}' *; sleep 7; '", True), ("{{FQDN}}", True), ("{{Host}}:443", True), ("localhost", True),
    ("127.0.0.1:9666", True), ("192.168.0.1", True), ("{{randstr}}.tld", True),
    ("{{randstr}}.invalid", True), ("", True), ("AAAA", True),
    # Out-of-band domains and other named domains are looked up: refused.
    ("{{interactsh-url}}", False), ("' *; host {{interactsh-url}}; '", False), ("oast.me", False),
    ("oast.pro", False), ("interact.sh", False), ("interact.sh#{{randstr}}.{{Hostname}}", False),
    ("example.com", False), ("{{randstr}}.attacker.example", False), ("{{unknown_var}}", False),
    # The target's name glued to more name characters is looked up under another domain.
    ("{{Hostname}}.evil.com", False), ("{{FQDN}}.attacker.net", False),
    ("{{Hostname}}.{{randstr}}.com", False), ("{{Hostname}}_evil.com", False),
    ("evil-{{Hostname}}", False), ("x{{randstr}}.tld", False), ("{{Host}}.{{Port}}.evil.com", False),
    # A URL as Host makes the engine look up "http://<target>".
    ("{{BaseURL}}", False), ("{{RootURL}}", False),
])
def test_a_host_header_naming_an_outside_domain_is_dropped(tmp_path, value, kept):
    """The engine looks the Host header up in DNS before sending (the request still goes to
    the target): a Host naming an outside or out-of-band domain is refused, the rest runs."""
    f = _template(tmp_path, _http("{{BaseURL}}", extra=f"    headers:\n      Host: \"{value}\"\n"))
    assert WebEngineScanner._template_is_get_only_uncached(f) is kept
    raw = _template(tmp_path, "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n"
                              f"        Host: {value}\n\n", "raw.yaml")
    assert WebEngineScanner._template_on_target_uncached(raw) is kept


def test_a_payload_host_is_checked_value_by_value(tmp_path):
    ok = _template(tmp_path, _http("{{BaseURL}}", extra=(
        "    headers:\n      Host: \"{{payload}}\"\n    payloads:\n      payload:\n        - AAAA\n")), "ok.yaml")
    bad = _template(tmp_path, _http("{{BaseURL}}", extra=(
        "    headers:\n      Host: \"{{payload}}\"\n    payloads:\n      payload:\n        - AAAA\n"
        "        - oast.me\n")), "bad.yaml")
    assert WebEngineScanner._template_on_target_uncached(ok) is True
    assert WebEngineScanner._template_on_target_uncached(bad) is False


def test_http_and_requests_blocks_are_both_checked(tmp_path):
    f = _template(tmp_path, _http("{{BaseURL}}/a") + "requests:\n  - method: GET\n    path:\n"
                  "      - \"{{BaseURL}}:4040/x\"\n")
    assert WebEngineScanner._template_is_get_only_uncached(f) is False
    assert WebEngineScanner._template_on_target_uncached(f) is False


def test_the_engine_uses_this_machines_resolvers(tmp_path, monkeypatch):
    """Its defaults are public resolvers: the target's name went to them."""
    conf = tmp_path / "resolv.conf"
    conf.write_text("# x\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\nnameserver fe80::2\n"
                    "nameserver 2001:db8::53\nnameserver bad\noptions edns0\n")
    # A link-local resolver keeps its interface; without one it is skipped.
    assert web_scanner.system_resolvers(str(conf)) == ["127.0.0.53:53", "[fe80::1%eth0]:53", "[2001:db8::53]:53"]
    assert web_scanner.system_resolvers(str(tmp_path / "none")) == []
    monkeypatch.setattr(web_scanner, "system_resolvers", lambda: ["127.0.0.53:53"])
    root = _tree(str(tmp_path / "tpl"))
    seen = {}

    def capture(cmd, **kw):
        with open(cmd[cmd.index("-r") + 1], encoding="utf-8") as fh:
            seen["resolvers"] = fh.read().split()
        seen["files"] = [cmd[cmd.index("-r") + 1], cmd[cmd.index("-t") + 1]]
        open(cmd[cmd.index("-jle") + 1], "w").close()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    _scan(monkeypatch, root, "http://127.0.0.1:18101/", active=False)
    monkeypatch.setattr(web_scanner.subprocess, "run", capture)
    WebEngineScanner(web_engine_bin="/bin/false").scan("http://127.0.0.1:18101/")
    assert seen["resolvers"] == ["127.0.0.53:53"]
    assert not any(os.path.exists(p) for p in seen["files"]), "temporary files left behind"


def test_tls_checks_run_only_on_an_https_target(tmp_path):
    f = _template(tmp_path, "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n")
    assert WebEngineScanner._template_on_target_uncached(f, https_target=True) is True
    assert WebEngineScanner._template_on_target_uncached(f, https_target=False) is False


def _tree(root):
    """Templates on and off target under http/, plus other protocols."""
    files = {
        "http/technologies/on.yaml": _http("{{BaseURL}}/on"),
        "http/technologies/off.yaml": _http("{{BaseURL}}:9091/healthz"),
        "http/misconfiguration/post.yaml": _http("{{BaseURL}}/p", method="POST"),
        "http/exposures/eighty.yaml": _http("{{BaseURL}}:80/x"),
        "network/redis.yaml": "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    port: 6379\n",
        "ssl/tls.yaml": "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n",
    }
    for rel, body in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write("id: t\ninfo:\n  name: t\n  severity: info\n" + body)
    return root


def _scan(monkeypatch, root, target, active):
    seen = {}
    monkeypatch.setattr(web_scanner, "_ssrf_validate", lambda t: None)
    monkeypatch.setattr(WebEngineScanner, "_resolve_redirect_target",
                        lambda self, t: {"url": t, "note": None, "coverage_incomplete": False})
    monkeypatch.setattr(WebEngineScanner, "_prepare_templates", lambda self: (root, None))
    monkeypatch.setattr(WebEngineScanner, "_probe_rate_limited",
                        lambda self, t: {"limited": False, "unreachable": False, "statuses": [], "blocked": []})

    def run(cmd, **kw):
        seen["cmd"] = cmd
        with open(cmd[cmd.index("-t") + 1], encoding="utf-8") as fh:
            seen["templates"] = [os.path.relpath(p, root) for p in fh.read().splitlines()]
        open(cmd[cmd.index("-jle") + 1], "w").close()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(web_scanner.subprocess, "run", run)
    out = WebEngineScanner(web_engine_bin="/bin/false").scan(target, active=active)
    return seen, out


def test_passive_scan_runs_only_on_target_templates(tmp_path, monkeypatch):
    root = _tree(str(tmp_path / "tpl"))
    seen, out = _scan(monkeypatch, root, "http://127.0.0.1:18101/", active=False)
    assert out["success"], out
    assert seen["templates"] == ["http/technologies/on.yaml"]
    assert "-disable-redirects" in seen["cmd"] and "-no-interactsh" in seen["cmd"]


@pytest.mark.parametrize("target,expected", [
    ("http://127.0.0.1:18101/", ["http/misconfiguration/post.yaml", "http/technologies/on.yaml"]),
    ("https://example.com/", ["http/misconfiguration/post.yaml", "http/technologies/on.yaml", "ssl/tls.yaml"]),
])
def test_active_scan_never_runs_the_whole_set(tmp_path, monkeypatch, target, expected):
    """1.3.16 passed no -t in active mode: the engine ran every template, other ports and
    protocols included."""
    root = _tree(str(tmp_path / "tpl"))
    seen, out = _scan(monkeypatch, root, target, active=True)
    assert out["success"], out
    assert sorted(seen["templates"]) == expected
    assert seen["cmd"].count("-t") == 1
    assert "-disable-redirects" in seen["cmd"]


def test_real_templates_that_left_the_target_are_dropped():
    """On the templates installed on this machine, when there are any."""
    root = WebEngineScanner._resolve_templates_root()
    names = ("http/misconfiguration/apachespark-ui-exposed.yaml",
             "http/misconfiguration/microsoft/anonymous-distribution-point-sccm.yaml",
             "http/technologies/milvus-detect.yaml",
             "http/technologies/versa/versa-director-api.yaml")
    present = [os.path.join(root, n) for n in names if root and os.path.isfile(os.path.join(root, n))]
    if not present:
        pytest.skip("no installed templates with these files")
    for p in present:
        assert WebEngineScanner._template_is_get_only_uncached(p) is False, p
        assert WebEngineScanner._template_on_target_uncached(p, https_target=True) is False, p


# --- 2. templates from GitHub only -----------------------------------------------

def _release_tarball(top="org-repo-abc123", n=web_scanner.MIN_INSTALLED_TEMPLATES, extra=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        def add(name, data=b""):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        for i in range(n):
            add(f"{top}/http/x/t{i}.yaml", b"id: t\n")
        add(f"{top}/{externals.WEB_ENGINE_IGNORE_FILE}", b"tags:\n  - dos\n")
        for name in extra:
            add(name, b"x")
    return buf.getvalue()


class _Resp:
    def __init__(self, status, payload=None, body=b""):
        self.status_code, self._payload, self._body = status, payload, body

    def json(self):
        return self._payload

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def github(monkeypatch, tmp_path):
    """requests.get answered locally; records every URL; the engine is never run."""
    import requests
    state = {"urls": [], "tag": "v10.9.9", "tarball": _release_tarball()}

    def get(url, **kw):
        state["urls"].append(url)
        if url == externals.WEB_TEMPLATES_LATEST_URL:
            return _Resp(200, {"tag_name": state["tag"]})
        if url == externals.web_templates_tarball_url(state["tag"]):
            return _Resp(200, body=state["tarball"])
        return _Resp(404)

    def no_engine(cmd, **kw):
        raise AssertionError(f"the engine was run during the templates install: {cmd}")

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(web_scanner.subprocess, "run", no_engine)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return state


def test_templates_install_talks_to_github_only(github):
    s = WebEngineScanner(web_engine_bin="/bin/false")
    assert s._install_templates() is True
    dest = web_scanner.templates_dir()
    assert WebEngineScanner._templates_usable(dest)
    assert WebEngineScanner._installed_templates_tag(dest) == "v10.9.9"
    hosts = {urlsplit(u).hostname for u in github["urls"]}
    assert hosts == {"api.github.com", "codeload.github.com"}, hosts
    ignore = os.path.join(os.path.dirname(web_scanner.templates_config_path()), externals.WEB_ENGINE_IGNORE_FILE)
    assert os.path.isfile(ignore)

    # The same release again: the lookup only, nothing downloaded.
    github["urls"].clear()
    assert s._install_templates() is True
    assert github["urls"] == [externals.WEB_TEMPLATES_LATEST_URL]


def test_a_new_release_replaces_the_folder(github):
    s = WebEngineScanner(web_engine_bin="/bin/false")
    assert s._install_templates()
    github["tag"] = "v10.9.10"
    assert s._install_templates()
    assert WebEngineScanner._installed_templates_tag(web_scanner.templates_dir()) == "v10.9.10"


@pytest.mark.parametrize("extra", [("../evil.yaml",), ("org-repo-abc123/../../evil.yaml",)])
def test_an_archive_leaving_the_folder_is_refused_and_the_old_copy_kept(github, extra):
    s = WebEngineScanner(web_engine_bin="/bin/false")
    assert s._install_templates()
    github["tag"] = "v10.9.10"
    github["tarball"] = _release_tarball(extra=extra)
    assert s._install_templates() is False
    dest = web_scanner.templates_dir()
    assert WebEngineScanner._installed_templates_tag(dest) == "v10.9.9"
    assert not os.path.exists(os.path.join(os.path.dirname(dest), "evil.yaml"))


@pytest.mark.parametrize("tag", ["../../x", "v1 2", "", "v1/../x"])
def test_an_odd_release_name_is_refused(github, tag):
    github["tag"] = tag
    assert WebEngineScanner(web_engine_bin="/bin/false")._install_templates() is False
    assert github["urls"] == [externals.WEB_TEMPLATES_LATEST_URL]


def test_a_network_error_names_no_third_party_tool(github, monkeypatch, caplog):
    import requests

    def down(url, **kw):
        raise requests.ConnectionError(f"Max retries exceeded with url: {url}")

    monkeypatch.setattr(requests, "get", down)
    with caplog.at_level("WARNING"):
        assert WebEngineScanner(web_engine_bin="/bin/false")._install_templates() is False
    text = caplog.text.lower()
    assert "connectionerror" in text
    assert not [n for n in _third_party_names() if n in text], text


def test_the_template_source_is_github():
    assert urlsplit(externals.WEB_TEMPLATES_LATEST_URL).hostname == "api.github.com"
    assert urlsplit(externals.web_templates_tarball_url("v1")).hostname == "codeload.github.com"
    src = open(os.path.join(REPO, "narvy", "web", "scanner.py"), encoding="utf-8").read()
    assert "-update-templates" not in src and "UPDATE_TEMPLATES" not in src


def test_every_scan_disables_the_engine_update_check(tmp_path, monkeypatch):
    root = _tree(str(tmp_path / "tpl"))
    seen, _ = _scan(monkeypatch, root, "http://127.0.0.1:18101/", active=False)
    assert externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG in seen["cmd"]


# --- 3. the loopback refusal says how to allow a target you own ---------------------

def _run_cli(*argv, env_extra=None):
    env = dict(os.environ, NARVY_TELEMETRY="0", COLUMNS="60", **(env_extra or {}))
    env.pop("SSRF_GUARD_ALLOW_HOSTS", None)
    return subprocess.run([sys.executable, "-c", "from narvy.main import cli; cli()", *argv],
                          capture_output=True, text=True, env=env, timeout=600)


def _plain(r):
    return re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)


@pytest.mark.parametrize("url,entry", [
    ("http://127.0.0.1:18101/", "127.0.0.1:18101"),
    ("http://localhost:8080", "localhost:8080"),
    ("https://10.0.0.5/app", "10.0.0.5:443"),
    ("http://[::1]:9000/", "[::1]:9000"),
])
def test_refusal_shows_the_allow_variable_on_one_line(url, entry):
    r = _run_cli("web-scan", url)
    assert r.returncode == cli_main.EXIT_BAD_TARGET == 3
    line = next((ln for ln in _plain(r).splitlines() if "SSRF_GUARD_ALLOW_HOSTS" in ln), "")
    assert f"SSRF_GUARD_ALLOW_HOSTS={entry} narvy web-scan {url}" in line, _plain(r)


def test_no_system_resolver_refuses_the_scan(monkeypatch):
    """Never fall back to the engine's public resolvers with the target's name."""
    monkeypatch.setattr(web_scanner, "system_resolvers", lambda: [])

    def never(cmd, **kw):
        raise AssertionError("the engine ran without the machine's resolvers")

    monkeypatch.setattr(web_scanner.subprocess, "run", never)
    monkeypatch.setattr(WebEngineScanner, "_resolve_redirect_target",
                        lambda self, t: pytest.fail("network used before the resolver check"))
    out = WebEngineScanner(web_engine_bin="/bin/false").scan("https://example.com/")
    assert out["success"] is False
    assert "resolv.conf" in out["error"] and "WSL" in out["error"]


def test_the_ipv6_allow_entry_carries_the_port(monkeypatch):
    from narvy.web import ssrf_guard
    entry = cli_main._allow_hosts_entry("http://[::1]:9000/")
    assert entry == "[::1]:9000"
    monkeypatch.setenv("SSRF_GUARD_ALLOW_HOSTS", entry)
    ssrf_guard.validate_url("http://[::1]:9000/")


def test_active_summary_fits_72_columns(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_main, "web_validate_url", lambda u: None)
    monkeypatch.setattr(cli_main, "check_blocklist", lambda u: None)
    monkeypatch.setattr(WebEngineScanner, "__init__", lambda self, notify=None: None)
    monkeypatch.setattr(WebEngineScanner, "scan", lambda self, **kw: {"success": True, "findings": []})
    for active in (True, False):
        out = tmp_path / f"r{active}.txt"
        cli_main.cmd_web_scan(argparse.Namespace(url="https://example.com/", rate_limit=50, active=active,
                                                 format="text", output_file=str(out), fail_on=None,
                                                 verbose=False))
        tail = out.read_text().split("No issues found")[-1]
        assert all(len(ln) <= 72 for ln in tail.splitlines()), tail


def test_metadata_addresses_get_no_allow_hint():
    for url in ("http://169.254.169.254/", "http://metadata.google.internal/"):
        r = _run_cli("web-scan", url)
        assert r.returncode == 3
        assert "SSRF_GUARD_ALLOW_HOSTS" not in _plain(r)


def test_the_hinted_variable_lets_the_target_through(monkeypatch):
    from narvy.web import ssrf_guard
    monkeypatch.setenv("SSRF_GUARD_ALLOW_HOSTS", cli_main._allow_hosts_entry("http://127.0.0.1:18101/"))
    ssrf_guard.validate_url("http://127.0.0.1:18101/")


def _third_party_names():
    names = {externals.ENGINE_EXE, externals.DECOMPILER_EXE, externals.WEB_ENGINE_EXE,
             externals.AUDITOR_EXE, externals.OBJC_READER}
    for url in (externals.DECOMPILER_URL, externals.web_engine_url("x")):
        names.update(p for p in url.split("/")[3:5])
    names.update(externals.WEB_TEMPLATES_REPO.split("/"))
    return {n.lower() for n in names if n}


def test_readme_documents_the_variable_in_one_line():
    lines = [ln for ln in open(os.path.join(REPO, "README.md"), encoding="utf-8").read().splitlines()
             if "SSRF_GUARD_ALLOW_HOSTS" in ln]
    assert len(lines) == 1 and "host:port" in lines[0]


def test_readme_help_and_messages_name_no_third_party_tool():
    names = _third_party_names()
    texts = [open(os.path.join(REPO, "README.md"), encoding="utf-8").read(),
             _plain(_run_cli("web-scan", "--help")),
             _plain(_run_cli("web-scan", "http://127.0.0.1:18101/")),
             _changelog_section("1.3.17")]
    for text in texts:
        found = sorted(n for n in names if n in text.lower())
        assert not found, (found, text[:300])


# --- 4. the text report names the missing header ------------------------------------

def _finding(matcher, severity="low", url="https://example.com/"):
    return {"template_id": "http-missing-security-headers", "title": "HTTP Missing Security Headers",
            "matcher_name": matcher, "severity": severity, "url": url}


def test_text_report_names_each_missing_header(monkeypatch, tmp_path):
    findings = [_finding("strict-transport-security", "medium"), _finding("content-security-policy"),
                _finding("x-frame-options"), _finding("x-xss-protection"),
                {"template_id": "tech-detect", "title": "Technology Detection", "matcher_name": "nginx",
                 "severity": "info", "url": "https://example.com/"},
                {"template_id": "tech-detect", "title": "Technology Detection", "matcher_name": "php",
                 "severity": "info", "url": "https://example.com/"},
                {"template_id": "robots", "title": "Robots.txt", "matcher_name": "", "severity": "info",
                 "url": "https://example.com/robots.txt"}]
    monkeypatch.setattr(cli_main, "web_validate_url", lambda u: None)
    monkeypatch.setattr(cli_main, "check_blocklist", lambda u: None)
    monkeypatch.setattr(WebEngineScanner, "__init__", lambda self, notify=None: None)
    monkeypatch.setattr(WebEngineScanner, "scan", lambda self, **kw: {
        "success": True, "findings": [dict(f) for f in findings], "target": kw["target"]})
    out = tmp_path / "report.txt"
    args = argparse.Namespace(url="https://example.com/", rate_limit=50, active=False, format="text",
                              output_file=str(out), fail_on=None, verbose=False)
    cli_main.cmd_web_scan(args)
    text = out.read_text()
    for header in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-XSS-Protection"):
        assert f"HTTP Missing Security Headers: {header} - https://example.com/" in text, text
    assert "Technology Detection: nginx" in text and "Technology Detection: php" in text
    assert "] Robots.txt - https://example.com/robots.txt" in text
    header_lines = [ln for ln in text.splitlines() if "Missing Security Headers" in ln]
    assert len(set(header_lines)) == len(header_lines) == 4


def test_header_name_comes_from_the_matcher():
    assert WebEngineScanner.missing_header_name(_finding("permissions-policy")) == "Permissions-Policy"
    assert WebEngineScanner.missing_header_name(_finding("")) is None
    assert WebEngineScanner.missing_header_name({"template_id": "x", "matcher_name": "csp"}) is None


# --- version ---------------------------------------------------------------------

def _changelog_section(version):
    text = open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8").read()
    m = re.search(r"^## \[" + re.escape(version) + r"\]\n(.*?)(?=^## \[|\Z)", text, re.S | re.M)
    assert m, f"no CHANGELOG section for {version}"
    return m.group(1)


def test_version_is_1_3_17_everywhere():
    assert __version__ == "1.3.17"
    hooks = open(os.path.join(REPO, ".pre-commit-hooks.yaml"), encoding="utf-8").read()
    assert "rev: v1.3.17" in hooks
    assert _changelog_section("1.3.16"), "the previous release keeps its heading"
