"""Raw output of the tools a scan runs, written to ~/.narvy/logs/ instead of the terminal."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Optional

from . import secret_presentation as sp


def log_dir() -> Path:
    return Path.home() / ".narvy" / "logs"


def write(component: str, *parts: Optional[str]) -> Optional[str]:
    """Write `parts` (secrets masked) to a new log file; return its path, or None if it cannot be written."""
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
    """Line pointing at a log file, or an empty string when none was written."""
    return "Details: %s" % path if path else ""
