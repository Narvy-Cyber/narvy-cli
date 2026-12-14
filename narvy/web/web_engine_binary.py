"""Resolve the web engine binary, downloading a pinned release if none on PATH."""

import logging
import os
import platform
import shutil
import subprocess

from narvy import externals, tool_downloads, tool_state

logger = logging.getLogger(__name__)

WEB_ENGINE_VERSION = externals.WEB_ENGINE_VERSION
TOOLS_DIR = os.path.expanduser("~/.narvy/tools")
WEB_ENGINE_HOME = os.path.join(TOOLS_DIR, f"web-engine-{WEB_ENGINE_VERSION}")
_IS_WINDOWS = platform.system() == "Windows"
_IS_MAC = platform.system() == "Darwin"
WEB_ENGINE_BIN = os.path.join(WEB_ENGINE_HOME, externals.WEB_ENGINE_EXE_WIN if _IS_WINDOWS else externals.WEB_ENGINE_EXE)
WEB_ENGINE_PINS = externals.WEB_ENGINE_PINS


def _release_asset_name() -> str:
    """Release asset name for this OS and CPU."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    elif machine in ("armv7l", "armv6l", "arm"):
        arch = "arm"
    elif machine in ("i386", "i686", "x86"):
        arch = "386"
    else:
        raise RuntimeError(
            f"No web engine build for CPU architecture {machine!r}."
        )

    if _IS_WINDOWS:
        os_name = "windows"
    elif _IS_MAC:
        os_name = "macOS"
    else:
        os_name = "linux"

    return externals.web_engine_asset(os_name, arch)


def web_engine_artifact() -> tool_downloads.Artifact:
    asset_name = _release_asset_name()
    pin = WEB_ENGINE_PINS.get(asset_name)
    if pin is None:
        raise tool_downloads.NoPinnedArtifact(
            f"no checksum-pinned web engine build {asset_name}.")
    zip_sha, size, bin_sha = pin
    return tool_downloads.Artifact(
        tool=f"web engine {WEB_ENGINE_VERSION}",
        url=externals.web_engine_url(asset_name),
        sha256=zip_sha, size=size, kind="zip",
        install_check={os.path.basename(WEB_ENGINE_BIN): bin_sha},
    )


def _download_web_engine(notify=None):
    art = web_engine_artifact()
    exe = os.path.basename(WEB_ENGINE_BIN)

    def _post(staging):
        path = os.path.join(staging, exe)
        if not os.path.exists(path):
            raise RuntimeError(
                f"web engine archive has no {exe} at its top level - unexpected archive layout.")
        if not _IS_WINDOWS:
            tool_downloads.make_executable(path)

    tool_downloads.install(art, WEB_ENGINE_HOME, timeout=120, notify=notify, post_extract=_post)


def resolve_web_engine_binary(notify=None) -> str:
    """Prefer the web engine on PATH, else download the pinned release to ~/.narvy/tools."""
    on_path = shutil.which(externals.WEB_ENGINE_EXE)
    if on_path:
        return on_path
    if os.path.exists(WEB_ENGINE_BIN) and tool_downloads.is_installed(WEB_ENGINE_HOME, web_engine_artifact()):
        return WEB_ENGINE_BIN
    _download_web_engine(notify)
    return WEB_ENGINE_BIN


def templates_dir() -> str:
    """Where the engine installs its templates when none are found elsewhere."""
    return os.path.join(tool_state.path(tool_state.WEB_ENGINE), "templates")


def templates_config_path() -> str:
    return os.path.join(tool_state.path(tool_state.WEB_ENGINE), "config", externals.WEB_ENGINE_EXE,
                        externals.WEB_ENGINE_TEMPLATES_CONFIG)


def web_engine_env() -> dict:
    """The engine's config and cache folders under Narvy's own, for its subprocess only."""
    env = os.environ.copy()
    state = tool_state.state_dir(tool_state.WEB_ENGINE)
    env.update(tool_state.xdg_env(state))
    env[externals.WEB_ENGINE_CONFIG_ENV] = os.path.dirname(templates_config_path())
    return env


def verify_web_engine(web_engine_bin: str) -> str:
    try:
        result = subprocess.run(
            [web_engine_bin, "-version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            env=web_engine_env(),
        )
    except Exception as e:
        raise RuntimeError(f"Could not run the web engine: {getattr(e, 'strerror', None) or type(e).__name__}")
    # The web engine prints its version banner to stderr and exits 0.
    out = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0 or not out.strip():
        raise RuntimeError(
            f"web engine did not run cleanly (exit {result.returncode}): {out[:300]}"
        )
    return out.strip()
