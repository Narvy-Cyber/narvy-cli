"""User-Agent of the CLI's own requests, not of those sent to a scanned site."""
from __future__ import annotations

from typing import Dict, Optional

from narvy import __version__

USER_AGENT = f"narvy-cli/{__version__}"


def with_ua(headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """A caller's own User-Agent wins."""
    out = {"User-Agent": USER_AGENT}
    if headers:
        out.update(headers)
    return out
