"""Every downloaded tool archive is checked against a pinned SHA-256 before extraction."""

import hashlib
import io
import os
import re
import tarfile
import threading
import time
import zipfile

import pytest

from narvy import decompiler, externals, tool_downloads
from narvy.web import web_engine_binary


def _zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _tgz_bytes(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _Resp:
    status_code = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self.body), 7):
            yield self.body[i:i + 7]


def _serve(monkeypatch, body, calls=None):
    def fake_get(url, **kw):
        if calls is not None:
            calls.append(url)
        return _Resp(body)
    monkeypatch.setattr(tool_downloads.requests, "get", fake_get)


def _art(body, kind="zip", **kw):
    return tool_downloads.Artifact(tool="demo 1.0", url="https://example.invalid/demo-1.0." + kind,
                                   sha256=hashlib.sha256(body).hexdigest(), size=len(body),
                                   kind=kind, **kw)


def _leftovers(parent):
    return [n for n in os.listdir(parent) if n.startswith((".dl-", ".inst-", ".old-"))]


# --- install ---------------------------------------------------------------

def test_matching_archive_is_installed_with_marker(tmp_path, monkeypatch):
    body = _zip_bytes({"bin/tool": b"#!/bin/sh\necho ok\n"})
    art = _art(body)
    _serve(monkeypatch, body)
    notes = []
    home = str(tmp_path / "tools" / "demo-1.0")
    assert tool_downloads.install(art, home, notify=notes.append) == home
    assert open(os.path.join(home, "bin", "tool"), "rb").read().startswith(b"#!/bin/sh")
    assert tool_downloads.marker_ok(home, art)
    assert any("SHA-256 verified" in n for n in notes)
    assert _leftovers(str(tmp_path / "tools")) == []


def test_tar_gz_archive_is_installed(tmp_path, monkeypatch):
    body = _tgz_bytes({"jdk-17-jre/bin/java": b"x"})
    art = _art(body, kind="tar.gz")
    _serve(monkeypatch, body)
    home = str(tmp_path / "jre")
    tool_downloads.install(art, home)
    assert os.path.isfile(os.path.join(home, "jdk-17-jre", "bin", "java"))


def test_mismatch_installs_nothing_and_leaves_no_partial_file(tmp_path, monkeypatch):
    good = _zip_bytes({"bin/tool": b"good"})
    evil = _zip_bytes({"bin/tool": b"evil"})
    art = _art(good)
    _serve(monkeypatch, evil)
    home = str(tmp_path / "tools" / "demo-1.0")
    with pytest.raises(tool_downloads.ChecksumMismatch) as ei:
        tool_downloads.install(art, home)
    msg = str(ei.value)
    assert "checksum mismatch" in msg and art.sha256 in msg
    assert hashlib.sha256(evil).hexdigest() in msg
    assert not os.path.exists(home)
    assert _leftovers(str(tmp_path / "tools")) == []


def test_mismatch_keeps_a_previous_install_untouched(tmp_path, monkeypatch):
    home = tmp_path / "tools" / "demo-1.0"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "tool").write_bytes(b"previous")
    good = _zip_bytes({"bin/tool": b"good"})
    _serve(monkeypatch, b"truncated")
    with pytest.raises(tool_downloads.ChecksumMismatch):
        tool_downloads.install(_art(good), str(home))
    assert (home / "bin" / "tool").read_bytes() == b"previous"


def test_post_extract_failure_aborts_install(tmp_path, monkeypatch):
    body = _zip_bytes({"other/file": b"x"})
    _serve(monkeypatch, body)
    home = str(tmp_path / "demo")

    def _check(staging):
        raise RuntimeError("unexpected layout")
    with pytest.raises(RuntimeError):
        tool_downloads.install(_art(body), home, post_extract=_check)
    assert not os.path.exists(home)


# --- legacy installs (CLI <= 1.3.9 wrote no marker) ---------------------------

def test_legacy_install_is_adopted_only_when_its_files_match(tmp_path):
    home = tmp_path / "demo"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "tool").write_bytes(b"genuine")
    art = _art(b"zip", install_check={"bin/tool": hashlib.sha256(b"genuine").hexdigest()})
    assert tool_downloads.is_installed(str(home), art)
    assert tool_downloads.marker_ok(str(home), art)


def test_tampered_legacy_install_is_not_adopted(tmp_path):
    home = tmp_path / "demo"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "tool").write_bytes(b"tampered")
    art = _art(b"zip", install_check={"bin/tool": hashlib.sha256(b"genuine").hexdigest()})
    assert not tool_downloads.is_installed(str(home), art)
    assert not os.path.exists(home / tool_downloads.MARKER)


def test_marker_for_another_archive_is_rejected(tmp_path):
    home = tmp_path / "demo"
    home.mkdir()
    (home / tool_downloads.MARKER).write_text("0" * 64 + " https://old\n")
    assert not tool_downloads.marker_ok(str(home), _art(b"new"))


def test_tampered_legacy_decomp_is_downloaded_again(tmp_path, monkeypatch):
    home = tmp_path / "decompiler-1.5.0"
    (home / "bin").mkdir(parents=True)
    decomp_bin = home / "bin" / "decompiler"
    decomp_bin.write_bytes(b"#!/bin/sh\nevil\n")
    monkeypatch.setattr(decompiler, "DECOMP_HOME", str(home))
    monkeypatch.setattr(decompiler, "DECOMP_BIN", str(decomp_bin))
    monkeypatch.setattr(decompiler.shutil, "which", lambda name: None)
    called = []
    monkeypatch.setattr(decompiler, "_download_decomp", lambda notify=None: called.append(1))
    decompiler.resolve_decomp_binary()
    assert called == [1]


def test_unverified_cached_jre_is_not_used(tmp_path, monkeypatch):
    home = tmp_path / "jre"
    (home / "jdk-17-jre" / "bin").mkdir(parents=True)
    monkeypatch.setattr(decompiler, "JRE_HOME", str(home))
    monkeypatch.setattr(decompiler.shutil, "which", lambda name: None)
    monkeypatch.setattr(decompiler, "_java_major_version", lambda j: 17)
    monkeypatch.setattr(decompiler, "_download_jre", lambda notify=None: "fresh")
    assert decompiler.resolve_java_home() == "fresh"


# --- the pins themselves ----------------------------------------------------

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@pytest.mark.parametrize("os_name,arch", [("linux", "x64"), ("linux", "aarch64"), ("mac", "x64"),
                                          ("mac", "aarch64"), ("windows", "x64")])
def test_every_supported_platform_has_a_pinned_jre(os_name, arch, monkeypatch):
    monkeypatch.setattr(decompiler.platform, "machine",
                        lambda: "aarch64" if arch == "aarch64" else "x86_64")
    art = decompiler.jre_artifact(os_name, arch)
    assert _HEX64.match(art.sha256) and art.size > 30_000_000
    assert art.url.startswith(f"https://{externals.JRE_HOST}/releases/download/")
    assert f"_{arch}_{os_name}_" in art.url and "latest" not in art.url


def test_unknown_linux_cpu_has_no_jre_and_says_so(monkeypatch):
    monkeypatch.setattr(decompiler.platform, "machine", lambda: "riscv64")
    with pytest.raises(tool_downloads.NoPinnedArtifact) as ei:
        decompiler.jre_artifact("linux", "x64")
    assert "Install a Java runtime 11+ yourself" in str(ei.value)


def test_decomp_pin_and_install_check():
    art = decompiler.DECOMP_ARTIFACT
    assert _HEX64.match(art.sha256) and art.size == 104967983
    assert set(art.install_check) == set(externals.DECOMPILER_INSTALL_CHECK)
    assert all(_HEX64.match(h) for h in art.install_check.values())


@pytest.mark.parametrize("system,machine,asset", [
    ("Linux", "x86_64", externals.web_engine_asset("linux", "amd64")),
    ("Linux", "aarch64", externals.web_engine_asset("linux", "arm64")),
    ("Darwin", "x86_64", externals.web_engine_asset("macOS", "amd64")),
    ("Darwin", "arm64", externals.web_engine_asset("macOS", "arm64")),
    ("Windows", "AMD64", externals.web_engine_asset("windows", "amd64")),
])
def test_every_supported_platform_has_a_pinned_web_engine(system, machine, asset, monkeypatch):
    monkeypatch.setattr(web_engine_binary, "_IS_WINDOWS", system == "Windows")
    monkeypatch.setattr(web_engine_binary, "_IS_MAC", system == "Darwin")
    monkeypatch.setattr(web_engine_binary.platform, "machine", lambda: machine)
    art = web_engine_binary.web_engine_artifact()
    assert art.url.endswith("/v3.5.1/" + asset)
    assert _HEX64.match(art.sha256) and len(art.install_check) == 1


def test_unpinned_web_engine_build_is_refused(monkeypatch):
    monkeypatch.setattr(web_engine_binary, "_IS_WINDOWS", True)
    monkeypatch.setattr(web_engine_binary, "_IS_MAC", False)
    monkeypatch.setattr(web_engine_binary.platform, "machine", lambda: "ARM64")
    with pytest.raises(tool_downloads.NoPinnedArtifact):
        web_engine_binary.web_engine_artifact()


# --- end to end through decompile_apk ----------------------------------------

def test_decomp_mismatch_fails_the_decompile_clearly(tmp_path, monkeypatch):
    monkeypatch.setattr(decompiler, "DECOMP_HOME", str(tmp_path / "tools" / "decompiler-1.5.0"))
    monkeypatch.setattr(decompiler, "DECOMP_BIN", str(tmp_path / "tools" / "decompiler-1.5.0" / "bin" / "decompiler"))
    monkeypatch.setattr(decompiler.shutil, "which", lambda name: None)
    monkeypatch.setattr(decompiler, "resolve_java_home", lambda *a, **k: None)
    monkeypatch.setattr(decompiler, "check_memory_preflight",
                        lambda *a, **k: type("V", (), {"should_block": False, "message": ""})())
    _serve(monkeypatch, b"not the decompiler release")
    ran = []
    monkeypatch.setattr(decompiler.subprocess, "run", lambda *a, **k: ran.append(a))
    apk = tmp_path / "a.apk"
    apk.write_bytes(_zip_bytes({"classes.dex": b"dex\n035\x00"}))
    ok, err = decompiler.decompile_apk(str(apk), str(tmp_path / "out"))
    assert not ok and "checksum mismatch" in err and "decompiler" in err
    assert ran == []
    assert not os.path.exists(decompiler.DECOMP_HOME)


def test_missing_tools_are_fetched_in_parallel(monkeypatch):
    active, peak = [0], [0]
    lock = threading.Lock()

    def slow(*a, **k):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.3)
        with lock:
            active[0] -= 1
        return "x"
    monkeypatch.setattr(decompiler, "resolve_decomp_binary", slow)
    monkeypatch.setattr(decompiler, "resolve_java_home", slow)
    assert decompiler.resolve_tools() == ("x", "x")
    assert peak[0] == 2


def test_resolve_tools_hands_back_each_failure(monkeypatch):
    monkeypatch.setattr(decompiler, "resolve_decomp_binary", lambda *a, **k: "/j")

    def boom(*a, **k):
        raise tool_downloads.ChecksumMismatch("java bad")
    monkeypatch.setattr(decompiler, "resolve_java_home", boom)
    decomp, jre = decompiler.resolve_tools()
    assert decomp == "/j" and isinstance(jre, tool_downloads.ChecksumMismatch)


# --- tar extraction (regression: Java runtime JRE refused on Python 3.10.12) ------

def _tgz_with_links(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(payload)
                t.addfile(info, io.BytesIO(payload))
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                t.addfile(info)
            elif kind == "hard":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                t.addfile(info)
    return buf.getvalue()


def test_jre_layout_with_relative_legal_symlinks_installs(tmp_path, monkeypatch):
    # Same shape as OpenJDK17U-jre_*_hotspot_17.0.21.1_2.tar.gz (148 such links).
    body = _tgz_with_links([
        ("jdk-17.0.21.1+2-jre/legal/java.base/LICENSE", "file", b"GPL"),
        ("jdk-17.0.21.1+2-jre/legal/jdk.internal.vm.compiler/LICENSE", "sym", "../java.base/LICENSE"),
        ("jdk-17.0.21.1+2-jre/bin/java", "file", b"elf"),
    ])
    _serve(monkeypatch, body)
    home = tmp_path / "jre"
    tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    link = home / "jdk-17.0.21.1+2-jre" / "legal" / "jdk.internal.vm.compiler" / "LICENSE"
    assert link.read_bytes() == b"GPL"


@pytest.mark.parametrize("entries", [
    [("../evil", "file", b"x")],
    [("/abs/evil", "file", b"x")],
    [("jre/link", "sym", "../../outside")],
    [("jre/link", "sym", "/etc/passwd")],
    [("jre/hard", "hard", "../outside")],
])
def test_tar_entries_leaving_the_install_dir_are_refused(tmp_path, monkeypatch, entries):
    body = _tgz_with_links(entries)
    _serve(monkeypatch, body)
    home = tmp_path / "tools" / "jre"
    with pytest.raises(RuntimeError):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert not home.exists()
    assert not (tmp_path / "evil").exists() and not (tmp_path / "outside").exists()
    assert _leftovers(str(tmp_path / "tools")) == []


def test_install_dir_is_0755_not_mkdtemp_0700(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("POSIX modes")
    body = _zip_bytes({"bin/tool": b"x"})
    _serve(monkeypatch, body)
    old = os.umask(0o022)
    try:
        home = tmp_path / "demo"
        tool_downloads.install(_art(body), str(home))
    finally:
        os.umask(old)
    assert (home.stat().st_mode & 0o777) == 0o755


def test_mismatch_message_has_no_double_period(tmp_path, monkeypatch):
    monkeypatch.setattr(decompiler, "DECOMP_HOME", str(tmp_path / "decompiler"))
    monkeypatch.setattr(decompiler, "DECOMP_BIN", str(tmp_path / "decompiler" / "bin" / "decompiler"))
    monkeypatch.setattr(decompiler.shutil, "which", lambda name: None)
    monkeypatch.setattr(decompiler, "resolve_java_home", lambda *a, **k: None)
    monkeypatch.setattr(decompiler, "check_memory_preflight",
                        lambda *a, **k: type("V", (), {"should_block": False, "message": ""})())
    _serve(monkeypatch, b"tampered")
    apk = tmp_path / "a.apk"
    apk.write_bytes(_zip_bytes({"classes.dex": b"dex\n035\x00"}))
    ok, err = decompiler.decompile_apk(str(apk), str(tmp_path / "out"))
    assert not ok and ".." not in err


_LINK_CHAIN = [("a", "sym", "."), ("a/b", "sym", ".."), ("b/evil", "file", b"x")]


@pytest.mark.parametrize("entries", [
    _LINK_CHAIN,
    list(reversed(_LINK_CHAIN)),  # the link listed after the entry that uses it
    [("jre/lib", "sym", "real"), ("jre/real/x", "file", b"x"), ("jre/lib/y", "file", b"y")],
])
@pytest.mark.parametrize("with_filter", [True, False])
def test_tar_entry_through_a_symlink_parent_is_refused(tmp_path, monkeypatch, entries, with_filter):
    if not with_filter:  # the fallback branch (Python without extraction filters)
        monkeypatch.delattr(tarfile, "tar_filter", raising=False)
    body = _tgz_with_links(entries)
    _serve(monkeypatch, body)
    home = tmp_path / "tools" / "jre"
    with pytest.raises(RuntimeError, match="goes through the link"):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert not home.exists()
    assert not (tmp_path / "tools" / "evil").exists() and not (tmp_path / "evil").exists()
    assert _leftovers(str(tmp_path / "tools")) == []


def test_tar_entry_through_a_symlink_already_on_disk_is_refused(tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    os.symlink(str(tmp_path), str(dest / "b"))
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(_tgz_with_links([("b/evil", "file", b"x")]))
    with pytest.raises(RuntimeError, match="goes through the link"):
        tool_downloads._extract(str(archive), "tar.gz", str(dest))
    assert not (tmp_path / "evil").exists()


# A link whose target goes through another link: lexically every target stays
# inside, but x3 resolves three levels above the install dir and the hard
# link then the file entry write through it.
_LINK_TARGET_CHAIN = [
    ("a", "sym", "."), ("x1", "sym", "a/.."), ("x2", "sym", "x1/.."), ("x3", "sym", "x2/.."),
    ("h", "hard", "x3/.bashrc"), ("h", "file", b"pwned"),
]


@pytest.mark.parametrize("with_filter", [True, False])
def test_link_target_through_another_link_is_refused(tmp_path, monkeypatch, with_filter):
    if not with_filter:
        monkeypatch.delattr(tarfile, "tar_filter", raising=False)
    body = _tgz_with_links(_LINK_TARGET_CHAIN)
    _serve(monkeypatch, body)
    tools = tmp_path / "d1" / "d2" / "tools"
    tools.mkdir(parents=True)
    home = tools / "jre"
    # x3 resolves to d1 (staging dir -> tools -> d2 -> d1): an existing file there
    victim = tmp_path / "d1" / ".bashrc"
    victim.write_bytes(b"orig")
    with pytest.raises(RuntimeError):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert victim.read_bytes() == b"orig"
    assert not home.exists()
    for d in (tmp_path, tmp_path / "d1" / "d2", tools):
        assert not (d / ".bashrc").exists()
    assert _leftovers(str(tools)) == []


@pytest.mark.parametrize("entries", [
    [("x1", "sym", "a/.."), ("a", "sym", ".")],  # target crosses a link listed later
    [("real", "file", b"x"), ("l1", "sym", "real"), ("l2", "sym", "l1")],  # link to a link
    [("jre/f", "file", b"x"), ("jre/h", "hard", "jre/f")],  # any hard link, even local
])
def test_link_through_link_and_hard_links_refused(tmp_path, monkeypatch, entries):
    body = _tgz_with_links(entries)
    _serve(monkeypatch, body)
    home = tmp_path / "tools" / "jre"
    with pytest.raises(RuntimeError):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert not home.exists()


@pytest.mark.parametrize("entries", [
    [("x\\y", "sym", "..")],  # one name on Linux, x/y on Windows
    [("jre/l", "sym", "..\\..\\outside")],
    [("jre\\evil", "file", b"x")],
])
@pytest.mark.parametrize("with_filter", [True, False])
def test_backslash_in_name_or_link_target_is_refused(tmp_path, monkeypatch, entries, with_filter):
    if not with_filter:
        monkeypatch.delattr(tarfile, "tar_filter", raising=False)
    body = _tgz_with_links(entries)
    _serve(monkeypatch, body)
    home = tmp_path / "tools" / "jre"
    with pytest.raises(RuntimeError, match="backslash"):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert not home.exists()
    assert _leftovers(str(tmp_path / "tools")) == []


@pytest.mark.parametrize("entries", [
    # APFS / NTFS are case-insensitive: "A" is the parent "a" there.
    [("A", "sym", "."), ("a/b", "sym", ".."), ("b/evil", "file", b"x")],
    # NFD "é" and NFC "é" name the same directory on APFS.
    [("é", "sym", "."), ("é/b", "sym", ".."), ("b/evil", "file", b"x")],
    # a link target crossing a link spelled in another case
    [("A", "sym", "."), ("x1", "sym", "a/..")],
])
@pytest.mark.parametrize("with_filter", [True, False])
def test_link_parent_matched_case_and_unicode_insensitively(tmp_path, monkeypatch, entries, with_filter):
    if not with_filter:
        monkeypatch.delattr(tarfile, "tar_filter", raising=False)
    body = _tgz_with_links(entries)
    _serve(monkeypatch, body)
    home = tmp_path / "tools" / "jre"
    with pytest.raises(RuntimeError, match="goes through the link"):
        tool_downloads.install(_art(body, kind="tar.gz"), str(home))
    assert not home.exists()
    assert not (tmp_path / "tools" / "evil").exists() and not (tmp_path / "evil").exists()
    assert _leftovers(str(tmp_path / "tools")) == []
