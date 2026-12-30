"""Download a pinned tool, check its SHA-256, then install it."""

from __future__ import annotations

import hashlib
import logging
import os
import posixpath
import re
import shutil
import stat
import tarfile
import unicodedata
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

import requests

from narvy.proc import stopping
from narvy.useragent import with_ua

logger = logging.getLogger(__name__)

MARKER = ".narvy-verified"


class ChecksumMismatch(RuntimeError):
    pass


class NoPinnedArtifact(RuntimeError):
    pass


@dataclass(frozen=True)
class Artifact:
    tool: str
    url: str
    sha256: str
    size: int  # bytes
    kind: str            # "zip" or "tar.gz"
    # path -> sha256, for an install without a marker.
    install_check: Dict[str, str] = field(default_factory=dict)

    @property
    def filename(self) -> str:
        return self.url.rsplit("/", 1)[-1].replace("%2B", "+")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fmt_mb(n: int) -> str:
    return "%.0f MB" % (n / 1e6) if n >= 1e6 else "%.1f MB" % (n / 1e6)


def marker_ok(home: str, art: Artifact) -> bool:
    try:
        with open(os.path.join(home, MARKER), encoding="utf-8") as fh:
            return fh.read().split()[0] == art.sha256
    except (OSError, IndexError):
        return False


def _write_marker(home: str, art: Artifact) -> None:
    with open(os.path.join(home, MARKER), "w", encoding="utf-8") as fh:
        fh.write("%s %s\n" % (art.sha256, art.url))


def adopt_legacy_install(home: str, art: Artifact) -> bool:
    """True when the files of an unmarked install match the pins."""
    if not art.install_check or not os.path.isdir(home):
        return False
    for rel, want in art.install_check.items():
        path = os.path.join(home, *rel.split("/"))
        try:
            if sha256_file(path) != want:
                return False
        except OSError:
            return False
    try:
        _write_marker(home, art)
    except OSError:
        pass
    return True


def is_installed(home: str, art: Artifact) -> bool:
    return marker_ok(home, art) or adopt_legacy_install(home, art)


def _download_to(art: Artifact, part_path: str, timeout: int,
                 notify: Optional[Callable[[str], None]]) -> None:
    h = hashlib.sha256()
    got = 0
    next_note = 0.25
    with requests.get(art.url, stream=True, timeout=timeout, allow_redirects=True,
                      headers=with_ua()) as resp:
        if resp.status_code >= 400:
            # Not raise_for_status(): its message holds the URL.
            raise requests.HTTPError("%s download: HTTP %d" % (art.tool, resp.status_code), response=resp)
        with open(part_path, "wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 20):
                if stopping():  # Ctrl-C reaches the main thread only
                    raise KeyboardInterrupt()
                fh.write(chunk)
                h.update(chunk)
                got += len(chunk)
                if notify and art.size and got / art.size >= next_note and next_note < 1:
                    notify("  %s: %d%%" % (art.tool, int(next_note * 100)))
                    next_note += 0.25
    digest = h.hexdigest()
    if digest != art.sha256:
        raise ChecksumMismatch(
            "%s: checksum mismatch, refusing to install it. Downloaded %d bytes, "
            "SHA-256 %s, expected %s. The file was deleted. Retry later; if it persists, "
            "something between you and the download server changed the file."
            % (art.tool, got, digest, art.sha256))


def _extract(archive: str, kind: str, dest: str) -> None:
    if kind == "zip":
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest)
        return
    with tarfile.open(archive) as t:
        members = t.getmembers()
        _check_tar_members(members, dest)
        # Not "data": some Python 3.10 and 3.11 releases refuse valid links (gh-107845).
        if hasattr(tarfile, "tar_filter"):
            t.extractall(dest, members=members, filter="tar")
        else:  # pragma: no cover
            t.extractall(dest, members=members)


def _inside(rel: str) -> bool:
    rel = rel.replace("\\", "/")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return False
    norm = posixpath.normpath(rel)
    return norm != ".." and not norm.startswith("../")


def _name_key(rel: str) -> str:
    return unicodedata.normalize("NFC", rel).casefold()


def _walk(path: str, is_link, final_may_be_link: bool) -> None:
    """One component at a time: a ".." after a link climbs from the link's target."""
    stack = []
    comps = [c for c in path.replace("\\", "/").split("/")]
    for i, comp in enumerate(comps):
        if comp in ("", "."):
            continue
        if comp == "..":
            if not stack:
                raise RuntimeError("%r leaves the install directory" % path)
            stack.pop()
            continue
        stack.append(comp)
        last = all(c in ("", ".") for c in comps[i + 1:])
        if is_link("/".join(stack)) and not (last and final_may_be_link):
            raise RuntimeError("%r goes through the link %r" % (path, "/".join(stack)))


def _check_tar_members(members, dest: Optional[str] = None) -> None:
    """Refuse entries and links that could land outside `dest`, chains of links included."""
    for m in members:
        # On Windows a backslash is a separator.
        if "\\" in m.name or (m.issym() and "\\" in m.linkname):
            raise RuntimeError("archive entry %r has a backslash in its name or link target"
                               % m.name)

    # On APFS and NTFS, "A" and "a" are the same file.
    links = {_name_key(posixpath.normpath(m.name)) for m in members if m.issym()}

    def is_link(rel: str) -> bool:
        return _name_key(rel) in links or bool(
            dest and os.path.islink(os.path.join(dest, *rel.split("/"))))

    for m in members:
        if not _inside(m.name):
            raise RuntimeError("archive entry %r leaves the install directory" % m.name)
        if m.islnk():
            raise RuntimeError("archive entry %r is a hard link (-> %r); hard links are refused"
                               % (m.name, m.linkname))
        if not (m.issym() or m.isfile() or m.isdir()):
            raise RuntimeError("archive entry %r is a device or fifo" % m.name)
        try:
            _walk(m.name, is_link, final_may_be_link=m.issym())
        except RuntimeError as e:
            raise RuntimeError("archive entry %s" % e)
        if m.issym():
            link = m.linkname
            target = posixpath.join(posixpath.dirname(m.name), link)
            if link.startswith("/") or re.match(r"^[A-Za-z]:", link) or not _inside(target):
                raise RuntimeError("archive link %r -> %r leaves the install directory"
                                   % (m.name, m.linkname))
            try:
                _walk(target, is_link, final_may_be_link=False)
            except RuntimeError as e:
                raise RuntimeError("archive link %r -> %r: %s" % (m.name, m.linkname, e))


def install(art: Artifact, home: str, timeout: int = 180,
            notify: Optional[Callable[[str], None]] = None,
            post_extract: Optional[Callable[[str], None]] = None) -> str:
    """Atomic: on any error `home` is left as it was."""
    parent = os.path.dirname(home)
    os.makedirs(parent, exist_ok=True)
    t0 = time.time()
    if notify:
        notify("Downloading %s (%s, first run only) to %s"
               % (art.tool, _fmt_mb(art.size), parent))
    fd, part = tempfile.mkstemp(prefix=".dl-", suffix=".part", dir=parent)
    os.close(fd)
    staging = None
    try:
        _download_to(art, part, timeout, notify)
        staging = tempfile.mkdtemp(prefix=".inst-", dir=parent)
        # mkdtemp gives 0700. Not umask: it is shared by the threads.
        os.chmod(staging, 0o755)
        _extract(part, art.kind, staging)
        if post_extract:
            post_extract(staging)
        _write_marker(staging, art)
        old = None
        if os.path.exists(home):
            old = tempfile.mkdtemp(prefix=".old-", dir=parent)
            os.rmdir(old)
            os.replace(home, old)
        try:
            os.replace(staging, home)
            staging = None
        except OSError:
            if old and not os.path.exists(home):
                os.replace(old, home)
                old = None
            # Another scan finished the same install first.
            if not marker_ok(home, art):
                raise
        if old:
            shutil.rmtree(old, ignore_errors=True)
    finally:
        try:
            os.remove(part)
        except OSError:
            pass
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
    if notify:
        notify("%s installed, SHA-256 verified (%.1f s)" % (art.tool, time.time() - t0))
    logger.info("%s installed to %s (sha256 %s)", art.tool, home, art.sha256)
    return home


def make_executable(path: str) -> None:
    st = os.stat(path)
    os.chmod(path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
