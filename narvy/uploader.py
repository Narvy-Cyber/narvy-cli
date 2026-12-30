import os
from urllib.parse import urlparse

import requests

from narvy import __version__
from narvy.useragent import with_ua

API_BASE = (os.environ.get("NARVY_URL") or "https://narvy.io").rstrip("/")


def server_host():
    """Host the CLI talks to, for messages (narvy.io unless NARVY_URL says otherwise)."""
    return urlparse(API_BASE).netloc or API_BASE


def _network_error(exc):
    """Status 0 never matches a real HTTP code."""
    return 0, {
        "error": (
            f"could not reach the Narvy server at {API_BASE} ({exc}). "
            "Check your internet connection, VPN/proxy or firewall, then retry."
        )
    }


def _json_or_error(r):
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"error": f"non-JSON response from server (HTTP {r.status_code})"}


def whoami(token):
    try:
        r = requests.get(
            f"{API_BASE}/api/v1/whoami",
            headers=with_ua({"X-API-Token": token}),
            timeout=15,
        )
    except requests.exceptions.RequestException as e:
        return _network_error(e)
    return _json_or_error(r)


def upload_scan(apk_path, token, platform="android", analysis_type="sast", confirm_warning=False):
    data = {"platform": platform, "type": analysis_type}
    if confirm_warning:
        data["confirm_warning"] = "true"
    try:
        with open(apk_path, "rb") as f:
            r = requests.post(
                f"{API_BASE}/api/v1/analyze",
                headers=with_ua({"X-API-Token": token}),
                data=data,
                files={"input_file": f},
                timeout=300,
            )
    except requests.exceptions.RequestException as e:
        return _network_error(e)
    return _json_or_error(r)


def ingest_results(token, app_name, platform, scan_mode, findings, version=None,
                   app=None, git_remote=None, git_branch=None, package_id=None,
                   sca_coverage=None, on_type_mismatch=None):
    """Sends the findings, never the app itself. Fields left None are not sent."""
    body = {
        "app_name": app_name,
        "platform": platform,
        "scan_mode": scan_mode,
        "version": version,
        "findings": findings,
        "cli_version": __version__,
    }
    for key, val in (("app", app), ("git_remote", git_remote), ("git_branch", git_branch),
                     ("package_id", package_id), ("on_type_mismatch", on_type_mismatch)):
        if val:
            body[key] = val
    if sca_coverage:
        body["summary"] = {"sca_coverage": sca_coverage}
    try:
        r = requests.post(
            f"{API_BASE}/api/v1/ingest",
            headers=with_ua({"X-API-Token": token, "Content-Type": "application/json"}),
            json=body,
            timeout=120,
        )
    except requests.exceptions.RequestException as e:
        return _network_error(e)
    return _json_or_error(r)


def ingest_body(token, body):
    if isinstance(body, dict) and "cli_version" not in body:
        body = dict(body, cli_version=__version__)
    try:
        r = requests.post(
            f"{API_BASE}/api/v1/ingest",
            headers=with_ua({"X-API-Token": token, "Content-Type": "application/json"}),
            json=body,
            timeout=120,
        )
    except requests.exceptions.RequestException as e:
        return _network_error(e)
    return _json_or_error(r)


def list_scans(token, limit=20, offset=0, status=None):
    params = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    try:
        r = requests.get(
            f"{API_BASE}/api/v1/scans",
            headers=with_ua({"X-API-Token": token}),
            params=params,
            timeout=15,
        )
    except requests.exceptions.RequestException as e:
        return _network_error(e)
    return _json_or_error(r)
