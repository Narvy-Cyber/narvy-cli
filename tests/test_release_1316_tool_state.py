"""1.3.16: the bundled analysis tools keep their state under Narvy's own folders.

1.3.15 let each tool write in the user's home, in folders named after the tool:
a scan of an APK left a settings file (with a random user id) and a debug log
quoting the scanned code, plus decompiler config and cache folders; `doctor`
left the web engine's config and cache folders. Every web scan also asked the
web engine's vendor for its latest versions.

Each tool now gets, for its own subprocess only, settings, config and cache
paths under $XDG_CACHE_HOME/narvy/tool-state/<tool>. Narvy's HOME is unchanged.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time

import pytest

from narvy import code_engine, decompiler, externals, tool_state
from narvy.web import scanner as web_scanner
from narvy.web import web_engine_binary
from narvy.web.scanner import WebEngineScanner

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A fresh, empty HOME and no XDG override, as on a new machine."""
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return h


def _tree(root):
    out = []
    for dirpath, dirs, files in os.walk(root):
        for n in dirs + files:
            out.append(os.path.relpath(os.path.join(dirpath, n), root))
    return sorted(out)


def _only_narvy_left(h):
    """Top of HOME holds .cache/narvy and nothing else."""
    top = sorted(os.listdir(h))
    assert top in ([], [".cache"]), f"HOME holds {top}: {_tree(h)}"
    if top:
        assert os.listdir(h / ".cache") == ["narvy"], _tree(h)


def _state(h, tool):
    return str(h / ".cache" / "narvy" / "tool-state" / tool)


# --- where the state goes ---------------------------------------------------

def test_state_root_follows_xdg_cache_home(home, tmp_path, monkeypatch):
    assert tool_state.root() == str(home / ".cache" / "narvy" / "tool-state")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert tool_state.root() == str(tmp_path / "xdg" / "narvy" / "tool-state")


def test_code_engine_settings_go_under_narvy_and_its_log_is_discarded(home):
    env = code_engine.engine_env()
    state = _state(home, tool_state.CODE_ENGINE)
    paths = externals.engine_state_env(state)
    assert paths, "the code engine needs explicit settings paths"
    for key, value in paths.items():
        assert env[key] == value
        assert value == os.devnull or value.startswith(state + os.sep), (key, value)
    # The debug log quotes the scanned code: it is never written.
    assert os.devnull in paths.values()
    # Still no version check and no metrics.
    assert all(env[k] == v for k, v in externals.ENGINE_ENV.items())
    assert os.environ["HOME"] == str(home)
    assert "HOME" not in env or env["HOME"] == str(home)


def test_decompiler_config_and_cache_go_under_narvy(home):
    env = decompiler._decomp_env(512, None)
    state = _state(home, tool_state.DECOMPILER)
    assert env["XDG_CONFIG_HOME"] == os.path.join(state, "config")
    assert env["XDG_CACHE_HOME"] == os.path.join(state, "cache")
    assert env["HOME"] == str(home)
    assert os.environ.get("XDG_CONFIG_HOME") is None


def test_decompiler_user_home_on_macos_is_narvys_and_quoted(home, monkeypatch):
    monkeypatch.setattr(decompiler.platform, "system", lambda: "Darwin")
    opts = decompiler._decomp_env(512, None)[externals.DECOMPILER_OPTS_ENV]
    assert "-Duser.home=" + _state(home, tool_state.DECOMPILER) in opts
    assert "-Xmx512m" in opts
    spaced = home / "John Smith"
    spaced.mkdir()
    monkeypatch.setenv("HOME", str(spaced))
    opts = decompiler._decomp_env(512, None)[externals.DECOMPILER_OPTS_ENV]
    assert "-Duser.home='" + _state(spaced, tool_state.DECOMPILER) + "'" in opts


def test_decompiler_on_linux_does_not_touch_user_home(home, monkeypatch):
    monkeypatch.setattr(decompiler.platform, "system", lambda: "Linux")
    assert "user.home" not in decompiler._decomp_env(512, None)[externals.DECOMPILER_OPTS_ENV]


def test_web_engine_version_check_runs_with_narvys_config(home, monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw.get("env") or {})
        return subprocess.CompletedProcess(cmd, 0, "", "v3")

    monkeypatch.setattr(web_engine_binary.subprocess, "run", run)
    web_engine_binary.verify_web_engine("/bin/true")
    state = _state(home, tool_state.WEB_ENGINE)
    assert seen.get("XDG_CONFIG_HOME") == os.path.join(state, "config")
    assert seen.get("XDG_CACHE_HOME") == os.path.join(state, "cache")
    assert seen.get(externals.WEB_ENGINE_CONFIG_ENV, "").startswith(state + os.sep)
    assert seen.get("HOME") == str(home)


TARGET = "https://example.com"
GET_TEMPLATE = ("id: t\ninfo:\n  name: t\n  severity: info\nhttp:\n  - method: GET\n"
                "    path:\n      - \"{path}\"\n")


def _passive_entry():
    return next(t for t in web_scanner.PASSIVE_TEMPLATES if not WebEngineScanner._is_active_template(t))


def _fake_templates(root, with_passive=True, filler=web_scanner.MIN_INSTALLED_TEMPLATES):
    """An installed templates folder: filler GET templates, plus one of the passive set."""
    os.makedirs(os.path.join(root, "http", "filler"), exist_ok=True)
    for i in range(filler):
        with open(os.path.join(root, "http", "filler", f"f{i}.yaml"), "w") as fh:
            fh.write(GET_TEMPLATE.format(path="{{BaseURL}}/f"))
    if with_passive:
        entry = _passive_entry()
        target = os.path.join(root, entry)
        if entry.endswith("/"):
            os.makedirs(target, exist_ok=True)
            target = os.path.join(target, "p.yaml")
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as fh:
            fh.write(GET_TEMPLATE.format(path="{{BaseURL}}/p"))
    return root


def _age(root, days):
    stamp = os.path.join(root, web_scanner.TEMPLATES_STAMP)
    open(stamp, "a").close()
    t = time.time() - days * 86400
    os.utime(stamp, (t, t))


INSTALL = "<templates install from GitHub>"
LATEST_TAG = "v10.0.0"


def _web_scan(monkeypatch, legacy=(), install_works=True, seen_at_install=None, latest=LATEST_TAG):
    """One passive web scan; every engine call and template install: [(cmd, env), ...], and
    the result. 1.3.17: the templates come from GitHub, not from the engine's own installer."""
    calls = []
    monkeypatch.setattr(web_scanner, "_ssrf_validate", lambda t: None)
    monkeypatch.setattr(WebEngineScanner, "_resolve_redirect_target",
                        lambda self, t: {"url": t, "note": None, "coverage_incomplete": False})
    monkeypatch.setattr(WebEngineScanner, "_validate_missing_header_findings", lambda self, t, f: f)
    monkeypatch.setattr(WebEngineScanner, "_probe_rate_limited",
                        lambda self, t: {"limited": False, "unreachable": False, "statuses": [], "blocked": []})
    monkeypatch.setattr(WebEngineScanner, "_WEB_ENGINE_TEMPLATES_ROOT_CANDIDATES", tuple(legacy))

    def latest_tag(cls):
        return latest

    def download(cls, tag, dest):
        calls.append(([INSTALL, externals.WEB_ENGINE_TEMPLATES_DIR_FLAG, dest, tag], {}))
        if seen_at_install is not None:
            seen_at_install.update(dest_exists=os.path.exists(dest))
        if not install_works:
            raise RuntimeError("network down")
        staged = dest + ".staged"
        _fake_templates(staged)
        WebEngineScanner._write_templates_stamp(staged, tag)
        shutil.rmtree(dest, ignore_errors=True)
        os.replace(staged, dest)

    monkeypatch.setattr(WebEngineScanner, "_latest_templates_tag", classmethod(latest_tag))
    monkeypatch.setattr(WebEngineScanner, "_download_templates", classmethod(download))

    def run(cmd, **kw):
        picked = []
        if "-t" in cmd:
            with open(cmd[cmd.index("-t") + 1], encoding="utf-8") as fh:
                picked = ["<picked>"] + fh.read().splitlines()
        calls.append((cmd + picked, kw.get("env") or {}))
        open(cmd[cmd.index("-jle") + 1], "w").close()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(web_scanner.subprocess, "run", run)
    out = WebEngineScanner(web_engine_bin="/bin/false").scan(TARGET)
    return calls, out


def _installs(calls):
    return [c for c, _ in calls if c and c[0] == INSTALL]


def _picked(scan):
    """The templates of a scan, read from its -t list file."""
    return scan[scan.index("<picked>") + 1:]


def _scans(calls):
    return [c[:c.index("<picked>")] if "<picked>" in c else c for c, _ in calls if "-jle" in c]


def _scans_with_picked(calls):
    return [c for c, _ in calls if "-jle" in c]


def _templates_dir_of(cmd):
    return cmd[cmd.index(externals.WEB_ENGINE_TEMPLATES_DIR_FLAG) + 1]


def _narvy_templates(h):
    return os.path.join(_state(h, tool_state.WEB_ENGINE), "templates")


def test_fresh_templates_scan_asks_the_vendor_nothing(home, tmp_path, monkeypatch):
    legacy = _fake_templates(str(tmp_path / "tpl"))
    _age(legacy, 1)
    calls, out = _web_scan(monkeypatch, [legacy])
    assert out["success"] and not _installs(calls)
    [scan] = _scans(calls)
    assert externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG in scan
    # The engine's config is Narvy's, so the templates dir is named on every run.
    assert _templates_dir_of(scan) == legacy
    assert "-t" in scan
    assert calls[0][1].get("XDG_CONFIG_HOME") == os.path.join(_state(home, tool_state.WEB_ENGINE), "config")


def test_first_web_scan_installs_templates_without_the_target_then_filters_them(home, monkeypatch):
    """1.3.15 let the scan install the templates itself: the passive set of that first
    run was never filtered to GET-only templates."""
    calls, out = _web_scan(monkeypatch)
    assert out["success"]
    [install] = _installs(calls)
    assert _templates_dir_of(install) == _narvy_templates(home)
    assert not any("example.com" in a for a in install), install
    [scan] = _scans(calls)
    assert externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG in scan
    assert _templates_dir_of(scan) == _narvy_templates(home)
    picked = _picked(_scans_with_picked(calls)[0])
    assert picked and all(p.startswith(_narvy_templates(home)) for p in picked)


def test_failed_first_install_refuses_the_passive_scan(home, monkeypatch):
    """No filtered set, no scan: an unfiltered passive run sent non-GET templates and
    target data to outside hosts."""
    calls, out = _web_scan(monkeypatch, install_works=False)
    assert out["success"] is False
    assert "templates could not be installed" in out["error"]
    assert len(_installs(calls)) == 1 and not _scans(calls)


def test_templates_older_than_a_week_are_updated_before_the_scan(home, monkeypatch):
    _fake_templates(_narvy_templates(home))
    _age(_narvy_templates(home), web_scanner.TEMPLATES_MAX_AGE_DAYS + 1)
    calls, out = _web_scan(monkeypatch)
    assert out["success"] and out["templates_note"] is None
    [install] = _installs(calls)
    assert _templates_dir_of(install) == _narvy_templates(home)
    assert not any("example.com" in a for a in install)
    [scan] = _scans(calls)
    assert externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG in scan
    assert web_scanner.WebEngineScanner._templates_age_days(_narvy_templates(home)) < 1


def test_stale_legacy_templates_are_replaced_by_narvys_copy(home, tmp_path, monkeypatch):
    legacy = _fake_templates(str(tmp_path / "tpl"))
    _age(legacy, 30)
    calls, out = _web_scan(monkeypatch, [legacy])
    assert out["success"]
    assert _templates_dir_of(_installs(calls)[0]) == _narvy_templates(home)
    assert _templates_dir_of(_scans(calls)[0]) == _narvy_templates(home)


def test_failed_update_scans_with_the_installed_templates_and_warns(home, monkeypatch):
    _fake_templates(_narvy_templates(home))
    _age(_narvy_templates(home), 20)
    calls, out = _web_scan(monkeypatch, install_works=False)
    assert out["success"]
    assert len(_installs(calls)) == 1
    [scan] = _scans(calls)
    assert externals.WEB_ENGINE_NO_UPDATE_CHECK_FLAG in scan
    assert _templates_dir_of(scan) == _narvy_templates(home)
    assert "could not be updated" in out["templates_note"] and "20 days" in out["templates_note"]


def test_a_refresh_downloads_nothing_when_the_latest_release_is_installed(home, monkeypatch):
    _fake_templates(_narvy_templates(home))
    WebEngineScanner._write_templates_stamp(_narvy_templates(home), LATEST_TAG)
    _age(_narvy_templates(home), 20)
    calls, out = _web_scan(monkeypatch)
    assert out["success"] and out["templates_note"] is None
    assert not _installs(calls)
    assert web_scanner.WebEngineScanner._templates_age_days(_narvy_templates(home)) < 1


def test_an_empty_narvy_folder_gets_a_fresh_install(home, monkeypatch):
    """An empty folder, even one stamped with the latest release, is installed again."""
    os.makedirs(os.path.join(_narvy_templates(home), "http"))
    WebEngineScanner._write_templates_stamp(_narvy_templates(home), LATEST_TAG)
    seen = {}
    calls, out = _web_scan(monkeypatch, seen_at_install=seen)
    assert out["success"]
    assert len(_installs(calls)) == 1
    assert WebEngineScanner._templates_usable(_narvy_templates(home))


def test_a_templates_folder_set_by_the_user_is_used_as_is(home, tmp_path, monkeypatch):
    mine = _fake_templates(str(tmp_path / "mine"))
    _age(mine, 90)
    monkeypatch.setenv(externals.WEB_TEMPLATES_ENV, mine)
    calls, out = _web_scan(monkeypatch)
    assert out["success"] and not _installs(calls)
    assert _templates_dir_of(_scans(calls)[0]) == mine


def test_an_empty_templates_folder_counts_as_absent(home, tmp_path, monkeypatch):
    skeleton = tmp_path / "skel"
    for d in ("http/exposures", "http/misconfiguration", "dns"):
        (skeleton / d).mkdir(parents=True)
    assert WebEngineScanner._templates_usable(str(skeleton)) is False
    calls, out = _web_scan(monkeypatch, [str(skeleton)])
    assert out["success"], out.get("error")
    assert len(_installs(calls)) == 1
    assert _templates_dir_of(_scans(calls)[0]) == _narvy_templates(home)


def test_no_passive_template_left_refuses_instead_of_running_everything(home, tmp_path, monkeypatch):
    legacy = _fake_templates(str(tmp_path / "tpl"), with_passive=False)
    _age(legacy, 1)
    calls, out = _web_scan(monkeypatch, [legacy])
    assert out["success"] is False and "no passive template" in out["error"]
    assert not _scans(calls)


def test_filter_without_a_templates_folder_keeps_nothing(home, monkeypatch):
    monkeypatch.setattr(WebEngineScanner, "_WEB_ENGINE_TEMPLATES_ROOT_CANDIDATES", ())
    assert WebEngineScanner._filter_get_only_templates([_passive_entry()]) == []


@pytest.mark.parametrize("path,kept", [
    ("{{BaseURL}}/.env", True),
    ("{{RootURL}}/robots.txt", True),
    (" {{BaseURL}}///bin///querybuilder.feed.servlet", True),
    # 1.3.17: a fixed scheme leaves an https target for http on the same port.
    ("http://{{Hostname}}/v1.24/version", False),
    ("{{Scheme}}://{{Hostname}}/v1.24/version", True),
    ("{{Scheme}}://{{Host}}:{{Port}}/x", True),
    ("https://generativelanguage.googleapis.com/v1beta/files?key={{google_api_key}}", False),
    ("https://login.microsoftonline.com/{{Host}}/v2.0/.well-known/openid-configuration", False),
    ("{{extracted_url}}", False),
    ("http://{{Hostname}}.attacker.example/x", False),
])
def test_passive_set_keeps_only_requests_to_the_target(tmp_path, path, kept):
    f = tmp_path / "t.yaml"
    f.write_text(GET_TEMPLATE.format(path=path))
    assert WebEngineScanner._template_is_get_only_uncached(str(f)) is kept


def test_extracted_value_sent_to_another_host_is_excluded(tmp_path):
    """The shape of the template that sends a key read from the target to the key's API."""
    f = tmp_path / "t.yaml"
    f.write_text("id: t\ninfo:\n  name: t\n  severity: info\nhttp:\n"
                 "  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
                 "    extractors:\n      - type: regex\n        name: k\n        internal: true\n"
                 "        regex: ['AIza[0-9A-Za-z_-]{35}']\n"
                 "  - method: GET\n    path:\n      - \"https://api.example.net/check?key={{k}}\"\n")
    assert WebEngineScanner._template_is_get_only_uncached(str(f)) is False


# --- the real tools, when this machine has them -----------------------------

def test_real_code_engine_leaves_only_narvy_in_home(home, tmp_path):
    if not code_engine.is_available():
        pytest.skip("code engine not installed")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("password = 'hunter2hunter2'\n")
    rule = tmp_path / "r.yml"
    rule.write_text("rules:\n- id: t\n  pattern: password = '...'\n  message: m\n"
                    "  languages: [python]\n  severity: WARNING\n")
    cmd = [code_engine.engine_bin(), "--config", str(rule), "--json", "--quiet", str(src)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300,
                          env=code_engine.engine_env(), cwd=str(tmp_path))
    assert proc.returncode in (0, 1), proc.stderr[-2000:]
    assert len(json.loads(proc.stdout)["results"]) == 1
    _only_narvy_left(home)
    # No settings with a random id in HOME; the debug log is nowhere.
    state = _state(home, tool_state.CODE_ENGINE)
    assert not any(f.endswith(".log") for f in _tree(state)), _tree(state)


def _decompiler_bin():
    if os.path.exists(decompiler.DECOMP_BIN):
        return decompiler.DECOMP_BIN
    return shutil.which(externals.DECOMPILER_EXE)


def test_real_decompiler_leaves_only_narvy_in_home(home, tmp_path, monkeypatch):
    binary = _decompiler_bin()
    if not binary or not shutil.which("java"):
        pytest.skip("decompiler or Java not installed")
    # Java takes its home from the account, not $HOME: pin it to the test HOME,
    # as on a machine where the two agree.
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", f"-Duser.home={home}")
    smali = tmp_path / "A.smali"
    smali.write_text(".class public LA;\n.super Ljava/lang/Object;\n")
    rec = decompiler._run_decomp_once(binary, None, str(smali), str(tmp_path / "out"), [], 256, 1)
    assert rec["returncode"] == 0, rec["output"][-2000:]
    _only_narvy_left(home)
    assert _tree(_state(home, tool_state.DECOMPILER)), "the decompiler wrote its folders elsewhere"


def _web_engine_bin():
    if os.path.exists(web_engine_binary.WEB_ENGINE_BIN):
        return web_engine_binary.WEB_ENGINE_BIN
    return shutil.which(externals.WEB_ENGINE_EXE)


def test_real_web_engine_version_check_leaves_only_narvy_in_home(home):
    binary = _web_engine_bin()
    if not binary:
        pytest.skip("web engine not installed")
    web_engine_binary.verify_web_engine(binary)
    _only_narvy_left(home)
    assert _tree(_state(home, tool_state.WEB_ENGINE)), "the web engine wrote its folders elsewhere"


# --- release text -------------------------------------------------------------

def _third_party_names():
    names = {externals.ENGINE_EXE, externals.DECOMPILER_EXE, externals.WEB_ENGINE_EXE,
             externals.AUDITOR_EXE, externals.OBJC_READER}
    for url in (externals.DECOMPILER_URL, externals.web_engine_url("x")):
        names.update(p for p in url.split("/")[3:5])
    return {n.lower() for n in names if n}


def _changelog_section(version):
    text = open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8").read()
    m = re.search(r"^## \[" + re.escape(version) + r"\]\n(.*?)(?=^## \[|\Z)", text, re.S | re.M)
    assert m, f"no CHANGELOG section for {version}"
    return m.group(1)


def test_changelog_names_no_third_party_tool():
    section = _changelog_section("1.3.16").lower()
    assert _changelog_section("1.3.15"), "the previous release keeps its heading"
    assert "narvy" in section
    found = sorted(n for n in _third_party_names() if n in section)
    assert not found, found
