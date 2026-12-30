"""One spelling for the scan root (8.3 names, symlinks), so path filters match."""
from __future__ import annotations

import os

_IS_WINDOWS = os.name == "nt"


def _long_path_name(path: str) -> str:
    """Windows 8.3 names only."""
    if not _IS_WINDOWS or "~" not in path:
        return path
    try:
        import ctypes
        from ctypes import wintypes

        fn = ctypes.windll.kernel32.GetLongPathNameW
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        size = fn(path, None, 0)
        if not size:
            return path
        buf = ctypes.create_unicode_buffer(size)
        if not fn(path, buf, size):
            return path
        return buf.value or path
    except Exception:
        return path


def _is_unc(path: str) -> bool:
    return path.startswith("\\\\") or path.startswith("//")


def canonical_path(path: str) -> str:
    """On Windows, never swaps a drive letter for a UNC path."""
    if not path:
        return path
    absolute = _long_path_name(os.path.abspath(path))
    try:
        resolved = os.path.realpath(absolute)
    except (OSError, ValueError):
        return absolute
    resolved = _long_path_name(resolved)
    if _IS_WINDOWS and _is_unc(resolved) and not _is_unc(absolute):
        return absolute
    return resolved
