"""A Swift engine run that crashes is recorded as an error, not as a clean pass."""
import subprocess

import pytest

from narvy import code_engine
from narvy.ios import source_analyzer


@pytest.mark.parametrize("stdout", ["", '{"results": [], "errors": []}'])
def test_engine_crash_is_an_error(tmp_path, monkeypatch, stdout):
    (tmp_path / "App.swift").write_text("let x = 1\n")
    monkeypatch.setattr(code_engine, "is_available", lambda: True)
    monkeypatch.setattr(code_engine.tool_log, "log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(source_analyzer, "run_tree",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, stdout, "crash"))
    monkeypatch.setattr(code_engine, "LAST_RUN", dict(code_engine.LAST_RUN))

    assert source_analyzer._run_swift_engine(str(tmp_path), timeout=5) == []
    assert code_engine.LAST_RUN["status"] == "error"
    assert "exit code 2" in code_engine.LAST_RUN["message"]


def test_clean_exit_without_output_stays_ok(tmp_path, monkeypatch):
    (tmp_path / "App.swift").write_text("let x = 1\n")
    monkeypatch.setattr(code_engine, "is_available", lambda: True)
    monkeypatch.setattr(source_analyzer, "run_tree",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    monkeypatch.setattr(code_engine, "LAST_RUN", dict(code_engine.LAST_RUN))

    source_analyzer._run_swift_engine(str(tmp_path), timeout=5)
    assert code_engine.LAST_RUN["status"] == "ok"
