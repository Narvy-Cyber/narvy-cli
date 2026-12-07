"""1.3.8: the CLI names itself on every request it makes on its own behalf.

The server (/api/v1/ingest) stores "cli-<version>" as the scan's engine
version, read from the payload's ``cli_version`` or from a
``narvy-cli/<version>`` User-Agent. 1.3.7 sent neither (python-requests UA,
nothing in the body), so its uploads stated no engine version.
"""
import ast
import http.server
import json
import pathlib
import threading

import pytest

import narvy
from narvy import uploader
from narvy.useragent import USER_AGENT, with_ua

NARVY_DIR = pathlib.Path(narvy.__file__).parent
_REAL_WHOAMI = uploader.whoami  # captured at collection, before conftest's stub


def test_user_agent_is_the_package_version():
    assert USER_AGENT == f"narvy-cli/{narvy.__version__}"
    assert with_ua({"X-API-Token": "t"}) == {"User-Agent": USER_AGENT, "X-API-Token": "t"}
    # a caller's own User-Agent wins
    assert with_ua({"User-Agent": "x"})["User-Agent"] == "x"


class _Capture(http.server.BaseHTTPRequestHandler):
    seen = []

    def _answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        _Capture.seen.append({"path": self.path, "ua": self.headers.get("User-Agent"),
                              "body": raw})
        out = json.dumps({"ok": True, "scan_id": "s"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


@pytest.fixture
def server(monkeypatch):
    _Capture.seen = []
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Capture)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    monkeypatch.setattr(uploader, "API_BASE", f"http://127.0.0.1:{httpd.server_port}")
    yield _Capture.seen
    httpd.shutdown()


def test_every_api_call_goes_out_with_the_cli_user_agent(server, tmp_path, monkeypatch):
    # conftest stubs whoami for every test; this one sends the real request
    monkeypatch.setattr(uploader, "whoami", _REAL_WHOAMI)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x03\x04")
    uploader.whoami("tok")
    uploader.upload_scan(str(apk), "tok")
    uploader.ingest_results("tok", "app", "android", "source", [])
    uploader.ingest_body("tok", {"app_name": "AWS 1", "findings": []})
    uploader.list_scans("tok")
    assert [r["path"].split("?")[0] for r in server] == [
        "/api/v1/whoami", "/api/v1/analyze", "/api/v1/ingest", "/api/v1/ingest", "/api/v1/scans"]
    assert {r["ua"] for r in server} == {USER_AGENT}


def test_ingest_payload_carries_cli_version(server):
    uploader.ingest_results("tok", "app", "android", "source", [{"rule_id": "r"}])
    body = json.loads(server[-1]["body"])
    assert body["cli_version"] == narvy.__version__
    # the server's parser: plain dotted version, no "cli-" prefix
    assert not body["cli_version"].startswith("cli-")


def test_ingest_body_adds_cli_version_without_touching_the_callers_dict(server):
    prepared = {"app_name": "AWS 1", "platform": "cloud", "findings": []}
    uploader.ingest_body("tok", prepared)
    assert "cli_version" not in prepared
    assert json.loads(server[-1]["body"])["cli_version"] == narvy.__version__
    uploader.ingest_body("tok", dict(prepared, cli_version="9.9.9"))
    assert json.loads(server[-1]["body"])["cli_version"] == "9.9.9"


def test_telemetry_event_goes_out_with_the_cli_user_agent(monkeypatch):
    import requests
    from narvy import telemetry
    seen = {}

    def fake_post(url, **kw):
        seen.update(kw)
    monkeypatch.setattr(requests, "post", fake_post)
    telemetry._post({"schema": 1})
    assert seen["headers"]["User-Agent"] == USER_AGENT


def test_aws_clients_carry_the_cli_user_agent(monkeypatch):
    pytest.importorskip("boto3")
    from narvy.cloud import aws_scan
    seen = {}
    monkeypatch.setattr(aws_scan.boto3, "client", lambda svc, **kw: seen.update(kw))
    aws_scan._boto3_client("s3")
    assert seen["config"].user_agent_extra == USER_AGENT


_VERBS = {"get", "post", "put", "patch", "delete", "head", "request"}
# requests to the web target being scanned: the scanner's browser User-Agent
_TARGET_TRAFFIC = {"narvy/web/scanner.py", "narvy/web/ssrf_guard.py"}


def _py_files():
    for p in sorted(NARVY_DIR.rglob("*.py")):
        rel = "narvy/" + p.relative_to(NARVY_DIR).as_posix()
        if rel not in _TARGET_TRAFFIC:
            yield rel, p


def test_no_bare_requests_call_without_headers():
    """Guard: a new ``requests.<verb>(...)`` call must name its headers
    (with_ua), else it goes out as python-requests/x.y.z."""
    missing = []
    for rel, p in _py_files():
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "requests" and node.func.attr in _VERBS):
                if not any(k.arg == "headers" for k in node.keywords):
                    missing.append(f"{rel}:{node.lineno}")
    assert not missing, missing


def test_no_urlopen_on_a_bare_url():
    bad = []
    for rel, p in _py_files():
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "urlopen" and node.args
                    and not (isinstance(node.args[0], ast.Name) and node.args[0].id.startswith("_req"))):
                bad.append(f"{rel}:{node.lineno}")
    assert not bad, bad


def test_sessions_set_the_cli_user_agent():
    """The two vulnerability database sessions set narvy-cli/<version> themselves."""
    for rel in ("narvy/sca/vulndb_client.py", "narvy/sca/vulndb_local.py"):
        src = (NARVY_DIR.parent / rel).read_text(encoding="utf-8")
        assert "narvy-cli/" in src and "__version__" in src, rel
