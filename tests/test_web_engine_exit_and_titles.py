"""A failed web engine run is an error, not a clean result; titles credit no outside product."""
import json
import subprocess

from narvy.web import scanner as web_scanner
from narvy.web.scanner import WebEngineScanner


def _scanner(monkeypatch, returncode, lines=()):
    monkeypatch.setattr(web_scanner, "_ssrf_validate", lambda t: None)
    monkeypatch.setattr(WebEngineScanner, "_resolve_redirect_target",
                        lambda self, t: {"url": t, "note": None, "coverage_incomplete": False})
    monkeypatch.setattr(WebEngineScanner, "_prepare_templates", lambda self: ("/templates", None))
    monkeypatch.setattr(WebEngineScanner, "_filter_get_only_templates", classmethod(lambda cls, t, root=None: t))
    monkeypatch.setattr(WebEngineScanner, "_validate_missing_header_findings", lambda self, t, f: f)

    def run(cmd, **kw):
        with open(cmd[cmd.index("-jle") + 1], "w") as fh:
            fh.write("".join(json.dumps(x) + "\n" for x in lines))
        return subprocess.CompletedProcess(cmd, returncode, "", "engine crashed")

    monkeypatch.setattr(web_scanner.subprocess, "run", run)
    return WebEngineScanner(web_engine_bin="/bin/false")


def test_nonzero_exit_without_output_is_a_failure(monkeypatch):
    out = _scanner(monkeypatch, 2).scan("https://example.com")
    assert out["success"] is False
    assert "exit code 2" in out["error"]
    assert out["stderr"] == "engine crashed"


def test_tech_detect_title_is_neutral(monkeypatch):
    line = {"template-id": "tech-detect", "matcher-name": "nginx", "matched-at": "https://example.com",
            "info": {"name": "Wappalyzer Technology Detection", "severity": "info", "tags": ["tech"]}}
    out = _scanner(monkeypatch, 0, [line]).scan("https://example.com")
    assert out["success"] is True
    assert [f["title"] for f in out["findings"]] == ["Technology Detection"]
