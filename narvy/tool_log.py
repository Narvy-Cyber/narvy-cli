"""Raw tool output, written to ~/.narvy/logs/."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Optional

from . import secret_presentation as sp


def log_dir() -> Path:
    return Path.home() / ".narvy" / "logs"


def write(component: str, *parts: Optional[str]) -> Optional[str]:
    """Path of the new log, secrets masked, or None."""
    text = "\n\n".join(p.strip() for p in parts if p and p.strip())
    if not text:
        return None
    d = log_dir()
    name = "%s-%s-%d.log" % (component, time.strftime("%Y%m%d-%H%M%S"), os.getpid())
    try:
        d.mkdir(parents=True, exist_ok=True)
        path = d / name
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(sp.mask_text(text) + "\n")
        os.chmod(path, 0o600)
    except OSError:
        return None
    return str(path)


def details(path: Optional[str]) -> str:
    return "Details: %s" % path if path else ""
