"""Keep the tools' settings, caches and logs in Narvy's own cache folder."""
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
    """Not created."""
    return os.path.join(root(), tool)


def state_dir(tool: str) -> str:
    """Created if missing."""
    folder = path(tool)
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        pass
    return folder


def xdg_env(path: str) -> Dict[str, str]:
    return {
        "XDG_CONFIG_HOME": os.path.join(path, "config"),
        "XDG_CACHE_HOME": os.path.join(path, "cache"),
    }
