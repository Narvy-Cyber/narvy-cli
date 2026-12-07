"""The CLI's HTTP identity: ``narvy-cli/<version>``.

Every request the CLI makes on its own behalf (Narvy API, telemetry, vulnerability database,
tool downloads, cloud provider APIs) carries this User-Agent, so
the server can tell which CLI produced an upload. Requests to a web target
being scanned keep the browser User-Agent the scanner chose (narvy/web).
"""
from __future__ import annotations

from typing import Dict, Optional

from narvy import __version__

USER_AGENT = f"narvy-cli/{__version__}"


def with_ua(headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """``headers`` plus the CLI User-Agent (a caller's own User-Agent wins)."""
    out = {"User-Agent": USER_AGENT}
    if headers:
        out.update(headers)
    return out
