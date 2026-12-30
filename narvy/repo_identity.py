"""Git remote and branch sent with an upload. Never credentials or code."""
import os
import re
import shutil
import subprocess
from typing import Optional, Tuple

_GIT_TIMEOUT_S = 5


def _git(cwd: str, *args: str) -> Optional[str]:
    if not shutil.which("git"):
        return None
    try:
        out = subprocess.run(
            ["git", "-C", cwd, *args], capture_output=True, text=True,
            timeout=_GIT_TIMEOUT_S, check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_NETWORK_SCHEMES = ("https", "http", "ssh", "git", "git+ssh", "ssh+git")
_LOCAL_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[A-Za-z]:$|[\\/.~])")


def strip_credentials(url: Optional[str]) -> Optional[str]:
    """By hand: urlsplit leaks part of a password that holds "/", "#" or "?"."""
    raw = str(url or "").strip()
    if not raw or any(c.isspace() for c in raw):
        return None
    scheme = ""
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://(.*)$", raw)
    if m:
        scheme, raw = m.group(1).lower(), m.group(2)
        # Any other scheme names a path on this machine.
        if scheme not in _NETWORK_SCHEMES:
            return None
    elif _LOCAL_PATH_RE.match(raw):
        # A local path.
        return None
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    if scheme:
        authority, _sep, path = raw.partition("/")
        host, _c, port = authority.partition(":")
        if not host or not _HOST_RE.match(host) or not path:
            return None
        if port and not (port.isdigit() and 0 < int(port) < 65536):
            port = ""
        path = re.split(r"[?#]", path, 1)[0]
        return f"{scheme}://{host}{':' + port if port else ''}/{path}"
    scp = re.match(r"^([A-Za-z0-9.-]+):(?!//)([^?#]+)$", raw)
    if scp:
        return f"{scp.group(1)}:{scp.group(2)}"
    bare = re.match(r"^([A-Za-z0-9.-]+\.[A-Za-z]{2,})/([^?#]+)$", raw)
    if bare:
        return f"{bare.group(1)}/{bare.group(2)}"
    return None


def repo_name(remote: Optional[str]) -> Optional[str]:
    """A CI clone's folder is named by the runner, not after the repository."""
    raw = str(remote or "").strip().rstrip("/")
    if not raw:
        return None
    last = re.split(r"[/:]", raw)[-1]
    if last.lower().endswith(".git"):
        last = last[:-4]
    return last if last and last not in (".", "..") else None


def git_identity(target_path: str) -> Tuple[Optional[str], Optional[str]]:
    """(None, None) unless the folder is the root of a checkout."""
    try:
        return _git_identity(target_path)
    except Exception:  # noqa: BLE001
        return None, None


def _git_identity(target_path: str) -> Tuple[Optional[str], Optional[str]]:
    path = os.path.abspath(target_path)
    if not os.path.isdir(path):
        return None, None
    top = _git(path, "rev-parse", "--show-toplevel")
    if not top or os.path.realpath(top) != os.path.realpath(path):
        return None, None
    remote = _git(path, "config", "--get", "remote.origin.url")
    if not remote:
        names = (_git(path, "remote") or "").split()
        if names:
            remote = _git(path, "config", "--get", f"remote.{names[0]}.url")
    branch = _git(path, "symbolic-ref", "--short", "-q", "HEAD")
    if not branch:  # detached, as in CI
        branch = (os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME")
                  or os.environ.get("CI_COMMIT_REF_NAME") or None)
    return strip_credentials(remote), branch
