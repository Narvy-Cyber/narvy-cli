"""Resolve a `nuclei` binary, downloading a pinned release if none on PATH."""

import logging
import os
import platform
import shutil
import subprocess

from narvy import tool_downloads

logger = logging.getLogger(__name__)

# Pinned by hand: a floating version would change scan behaviour between runs.
NUCLEI_VERSION = "3.5.1"
TOOLS_DIR = os.path.expanduser("~/.narvy/tools")
NUCLEI_HOME = os.path.join(TOOLS_DIR, f"nuclei-{NUCLEI_VERSION}")
_IS_WINDOWS = platform.system() == "Windows"
_IS_MAC = platform.system() == "Darwin"
NUCLEI_BIN = os.path.join(NUCLEI_HOME, "nuclei.exe" if _IS_WINDOWS else "nuclei")

# asset name -> (zip sha256, zip size, sha256 of the binary inside). Zip hashes
# match the upstream nuclei_<version>_checksums.txt of the release.
NUCLEI_PINS = {
    "nuclei_3.5.1_linux_amd64.zip": ("556826f03583ac7c7c319240cfb9e4e90ab2461049d23ca954444f11ba16c1fb", 39545868,
                                     "2945404ff6e9c65c169d609c9b68e71dce8c74386dc2c3b7059518714d844c18"),
    "nuclei_3.5.1_linux_arm64.zip": ("c4c8a956b0c7a99137f49df5b5f0d701d1c6405b697a1b3993c9b7455f6f92a7", 35933392,
                                     "0a799c48ca12722c9fda9b72d006e306141c7b59fa999d7ff885a46b1e861eb1"),
    "nuclei_3.5.1_linux_arm.zip": ("a24b224b5b011b9d392a99e65a284611538afcf7d660bf0a84f0337ee673533d", 37505770,
                                   "bb8fe2a7aa62b0805179efe2632cbabcce5ac648fb255b2f57fecd7c7831ee5e"),
    "nuclei_3.5.1_linux_386.zip": ("81aa5c94f919b27c4be703c4e0d8daaba7aee5b13f6202d41236d4b7bc10c5e2", 37044831,
                                   "a464d542553adcec8004b7838be61657896d33d9bfd4e87d126a6c7c84d6d27d"),
    "nuclei_3.5.1_macOS_amd64.zip": ("068180a2edf692cc2a00702de699e76d7651675bcdbc800b8bd170abc7155a8e", 40406449,
                                     "417e4353fd8ed32327081d13edde96ac3f58c5843478f1a7e778677292297028"),
    "nuclei_3.5.1_macOS_arm64.zip": ("89e619089adc70184116aaa9a71b1d1bdc99702dba12944284666fed58e7fc17", 37684038,
                                     "3fda7946330034709867e8929d45f7d64b2e8d97216242e1858323c6bf979737"),
    "nuclei_3.5.1_windows_amd64.zip": ("27e36934c046b920f628d52706de1fbfe7f5b6e1624f59cebe3128f5ee6d599d", 39316782,
                                       "58b1164934438d5782a1991fc364d4dcdb1f3a9112698f115a1f4f7bf1167dd7"),
    "nuclei_3.5.1_windows_386.zip": ("a461a89bffebed2f36112db0ed076b26d715e20fb1593f66b6da312c0b5da8d4", 37442162,
                                     "4cffab14e8f037d60bbe3a659f96efbf51b925a489870653cc0c48b042e98515"),
}


def _release_asset_name() -> str:
    """Release zip filename: nuclei_<version>_<os>_<arch>.zip (os linux/macOS/windows)."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    elif machine in ("armv7l", "armv6l", "arm"):
        arch = "arm"
    elif machine in ("i386", "i686", "x86"):
        arch = "386"
    else:
        raise RuntimeError(
            f"No known nuclei release for CPU architecture {machine!r}. "
            "Install nuclei yourself and put it on PATH: "
            "https://github.com/projectdiscovery/nuclei/releases"
        )

    if _IS_WINDOWS:
        os_name = "windows"
    elif _IS_MAC:
        os_name = "macOS"
    else:
        os_name = "linux"

    return f"nuclei_{NUCLEI_VERSION}_{os_name}_{arch}.zip"


def nuclei_artifact() -> tool_downloads.Artifact:
    asset_name = _release_asset_name()
    pin = NUCLEI_PINS.get(asset_name)
    if pin is None:
        raise tool_downloads.NoPinnedArtifact(
            f"no checksum-pinned nuclei build {asset_name}. Install nuclei yourself "
            "and put it on PATH: https://github.com/projectdiscovery/nuclei/releases")
    zip_sha, size, bin_sha = pin
    return tool_downloads.Artifact(
        tool=f"nuclei {NUCLEI_VERSION}",
        url=(f"https://github.com/projectdiscovery/nuclei/releases/download/"
             f"v{NUCLEI_VERSION}/{asset_name}"),
        sha256=zip_sha, size=size, kind="zip",
        install_check={os.path.basename(NUCLEI_BIN): bin_sha},
    )


def _download_nuclei(notify=None):
    art = nuclei_artifact()
    exe = os.path.basename(NUCLEI_BIN)

    def _post(staging):
        path = os.path.join(staging, exe)
        if not os.path.exists(path):
            raise RuntimeError(
                f"nuclei archive has no {exe} at its top level - unexpected archive layout.")
        if not _IS_WINDOWS:
            tool_downloads.make_executable(path)

    tool_downloads.install(art, NUCLEI_HOME, timeout=120, notify=notify, post_extract=_post)


def resolve_nuclei_binary(notify=None) -> str:
    """Prefer nuclei on PATH, else download the pinned release to ~/.narvy/tools."""
    on_path = shutil.which("nuclei")
    if on_path:
        return on_path
    if os.path.exists(NUCLEI_BIN) and tool_downloads.is_installed(NUCLEI_HOME, nuclei_artifact()):
        return NUCLEI_BIN
    _download_nuclei(notify)
    return NUCLEI_BIN


def verify_nuclei(nuclei_bin: str) -> str:
    try:
        result = subprocess.run(
            [nuclei_bin, "-version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
        )
    except Exception as e:
        raise RuntimeError(f"Could not run nuclei ({nuclei_bin}): {e}")
    # nuclei prints its version banner to stderr and exits 0.
    out = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0 or not out.strip():
        raise RuntimeError(
            f"nuclei ({nuclei_bin}) did not run cleanly (exit {result.returncode}): {out[:300]}"
        )
    return out.strip()
