"""Where the bundled analysis tools keep their own files.

Left alone, each tool writes settings, caches and logs in the user's home, in
folders named after the tool. Narvy points them at its own cache folder,
$XDG_CACHE_HOME/narvy/tool-state/<tool> (~/.cache/narvy/tool-state/<tool>
without XDG_CACHE_HOME), next to the vulnerability database. Only the tool's
subprocess environment changes: Narvy's own HOME is never touched.
"""
from __future__ import annotations

import os
from typing import Dict

CODE_ENGINE = "code-engine"
DECOMPILER = "decompiler"
WEB_ENGINE = "web-engine"


def root() -> str:
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = os.path.expanduser(xdg) if xdg else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "narvy", "tool-state")


def path(tool: str) -> str:
    """The tool's folder, not created."""
    return os.path.join(root(), tool)


def state_dir(tool: str) -> str:
    """The tool's folder, created if missing. A failed mkdir is left to the tool to report."""
    folder = path(tool)
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        pass
    return folder


def xdg_env(path: str) -> Dict[str, str]:
    """XDG config and cache homes inside `path`, for tools that follow XDG."""
    return {
        "XDG_CONFIG_HOME": os.path.join(path, "config"),
        "XDG_CACHE_HOME": os.path.join(path, "cache"),
    }
