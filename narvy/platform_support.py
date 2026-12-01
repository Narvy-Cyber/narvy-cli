"""Which machines get the full analysis, and the message for the others.

semgrep (the deep structural pass) publishes wheels for 64-bit Linux, macOS
and x64 Windows only. pyproject.toml leaves it out on Windows ARM64, where
pip would otherwise try to build it from source and fail. On those machines,
and with a 32-bit Python, narvy still runs its regex, taint, dependency and
native-library checks, and says that the structural pass did not run.
"""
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
    """None on a supported machine, else one sentence saying what is missing."""
    bits = python_bits()
    mach = machine()
    if bits != 64:
        return (f"This Python is {bits}-bit ({mach}). Narvy needs a 64-bit Python for the "
                "deep structural (Semgrep) pass, which has no 32-bit build. Regex, taint, "
                "dependency and native-library checks still run. Install 64-bit Python "
                "from python.org for the full analysis.")
    if is_windows() and mach.upper() not in ("AMD64", "X86_64"):
        return (f"Windows on {mach}: the deep structural (Semgrep) pass has no build for "
                "this architecture, so it does not run here. Regex, taint, dependency and "
                "native-library checks still run. For the full analysis, use WSL or an "
                "x64 Windows machine.")
    return None
