import os
import tempfile

import pytest


def pytest_configure(config):
    """Collection runs the code engine (skipif conditions): keep its state out of the real home."""
    os.environ["XDG_CACHE_HOME"] = tempfile.mkdtemp(prefix="narvy-tests-xdg-")


@pytest.fixture(autouse=True)
def _no_telemetry(monkeypatch):
    """No test may send a usage event; telemetry tests opt back in explicitly."""
    monkeypatch.setenv("NARVY_TELEMETRY", "0")


@pytest.fixture(autouse=True)
def _no_vulndb_download(monkeypatch, tmp_path_factory):
    """No test downloads the real database export or writes to ~/.cache/narvy/vulndb:
    the local database lives in a per-test empty dir and the export URL points
    at a closed port. Tests that need a database build or serve one."""
    monkeypatch.setenv("NARVY_VULNDB_DIR", str(tmp_path_factory.mktemp("vulndb")))
    monkeypatch.setenv("NARVY_VULNDB_EXPORT_URL", "http://127.0.0.1:9")
    from narvy import decompiler
    from narvy.sca import vulndb_client
    vulndb_client.configure()
    decompiler.OFFLINE = False
    yield
    vulndb_client.configure()
    decompiler.OFFLINE = False


@pytest.fixture(autouse=True)
def _isolated_tool_state(monkeypatch, tmp_path_factory):
    """No test writes the bundled tools' state into the real ~/.cache/narvy."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("xdg_cache")))


@pytest.fixture(autouse=True)
def _isolated_get_only_cache(monkeypatch, tmp_path):
    """No test may write the template verdict cache into the real home dir."""
    from narvy.web.scanner import WebEngineScanner
    monkeypatch.setenv("NARVY_GET_ONLY_CACHE", str(tmp_path / "get_only_cache.json"))
    monkeypatch.setattr(WebEngineScanner, "_GET_ONLY_CACHE", {})
    monkeypatch.setattr(WebEngineScanner, "_GET_ONLY_DISK_LOADED", False)
    monkeypatch.setattr(WebEngineScanner, "_GET_ONLY_DIRTY", False)


@pytest.fixture(autouse=True)
def _no_token_check(monkeypatch):
    """No test calls the real /api/v1/whoami (the pre-scan --upload token check);
    tests of that check patch uploader.whoami themselves. The runner's own
    NARVY_TOKEN / NARVY_API_TOKEN never leak into a test."""
    from narvy import uploader
    monkeypatch.delenv("NARVY_TOKEN", raising=False)
    monkeypatch.delenv("NARVY_API_TOKEN", raising=False)
    monkeypatch.setattr(uploader, "whoami", lambda token: (200, {"email": "t@example.org", "plan": "starter"}))


@pytest.fixture(autouse=True)
def _isolated_tool_logs(monkeypatch, tmp_path):
    """Tool logs go to a per-test dir, never ~/.narvy/logs."""
    from narvy import tool_log
    monkeypatch.setattr(tool_log, "log_dir", lambda: tmp_path / "logs")
