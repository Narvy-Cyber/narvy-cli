"""Machines the code engine does not support, and the message for them."""
from __future__ import annotations

import platform
import struct
import sys
from typing import Optional


def python_bits() -> int:
    return struct.calcsize("P") * 8


def machine() -> str:
    return (platform.machine() or "unknown").strip()


def is_windows() -> bool:
    return sys.platform == "win32"


def full_support_note() -> Optional[str]:
    """None on a supported machine."""
    bits = python_bits()
    mach = machine()
    if bits != 64:
        return (f"This Python is {bits}-bit ({mach}). Narvy needs a 64-bit Python for the "
                "deep structural pass, which has no 32-bit build. Regex, taint, "
                "dependency and native-library checks still run. Install 64-bit Python "
                "from python.org for the full analysis.")
    if is_windows() and mach.upper() not in ("AMD64", "X86_64"):
        return (f"Windows on {mach}: the deep structural pass has no build for "
                "this architecture, so it does not run here. Regex, taint, dependency and "
                "native-library checks still run. For the full analysis, use WSL or an "
                "x64 Windows machine.")
    return None
