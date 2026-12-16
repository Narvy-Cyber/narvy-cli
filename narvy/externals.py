"""Names, addresses and pins fixed by external components."""

from __future__ import annotations

import os

# Code engine.
ENGINE_EXE = "semgrep"
ENGINE_EXE_WIN = "semgrep.exe"
ENGINE_ENV = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}


def engine_state_env(state_dir: str) -> dict:
    """Settings and version cache under `state_dir`; the debug log (it quotes scanned code) is discarded."""
    return {
        "SEMGREP_SETTINGS_FILE": os.path.join(state_dir, "settings.yml"),
        "SEMGREP_VERSION_CACHE_PATH": os.path.join(state_dir, "version"),
        "SEMGREP_LOG_FILE": os.devnull,
    }


ENGINE_IGNORE_FILE = ".semgrepignore"
ENGINE_NO_IGNORE_FILES_FLAG = "--x-ignore-semgrepignore-files"

# Decompiler.
DECOMPILER_VERSION = "1.5.0"
DECOMPILER_URL = ("https://github.com/skylot/jadx/releases/download/"
                  f"v{DECOMPILER_VERSION}/jadx-{DECOMPILER_VERSION}.zip")
DECOMPILER_EXE = "jadx"
DECOMPILER_EXE_WIN = "jadx.bat"
DECOMPILER_OPTS_ENV = "JADX_OPTS"
DECOMPILER_SHA256 = "c5a713fa4800cbb9e6df85ced1bef95ba329040c95cb87d54465f108483e4ef9"
DECOMPILER_SIZE = 104967983
DECOMPILER_INSTALL_CHECK = {
    f"lib/jadx-{DECOMPILER_VERSION}-all.jar": "c1290292e17ff6dcaa030d38b9173794c3eda4b844eaa90d17e82f9a8ab4429f",
    "bin/jadx": "3a615ef8b55b4d577783230402016394a0fed7b99bf003ed813a2806c39a406c",
    "bin/jadx.bat": "91fd0bfd3e1cb2fb38d5339154cbe7816814a01ea7f4290633829afb595495d4",
}

# Java runtime for the decompiler.
JRE_RELEASE = "jdk-17.0.21.1+2"
JRE_FILE_VERSION = "17.0.21.1_2"
JRE_HOST = "github.com/adoptium/temurin17-binaries"


def jre_url(os_name: str, arch: str, ext: str) -> str:
    fname = f"OpenJDK17U-jre_{arch}_{os_name}_hotspot_{JRE_FILE_VERSION}.{ext}"
    return f"https://{JRE_HOST}/releases/download/{JRE_RELEASE.replace('+', '%2B')}/{fname}"


# Web engine.
WEB_ENGINE_VERSION = "3.5.1"
WEB_ENGINE_EXE = "nuclei"
WEB_ENGINE_EXE_WIN = "nuclei.exe"
WEB_TEMPLATES_ENV = "NUCLEI_TEMPLATES_DIR"
WEB_TEMPLATES_DIRS = ("~/nuclei-templates", "~/.local/nuclei-templates")
WEB_ENGINE_CONFIG_ENV = "NUCLEI_CONFIG_DIR"
# Without it, every scan asks the vendor for the latest engine and template versions.
WEB_ENGINE_NO_UPDATE_CHECK_FLAG = "-disable-update-check"
# Templates dir of a run.
WEB_ENGINE_TEMPLATES_DIR_FLAG = "-update-template-dir"
# The engine's own template install asks the vendor's version server first; Narvy downloads
# the templates release from GitHub itself instead.
WEB_TEMPLATES_REPO = "projectdiscovery/nuclei-templates"
WEB_TEMPLATES_LATEST_URL = f"https://api.github.com/repos/{WEB_TEMPLATES_REPO}/releases/latest"
# Default ignore list the engine reads from its config folder.
WEB_ENGINE_IGNORE_FILE = ".nuclei-ignore"


def web_templates_tarball_url(tag: str) -> str:
    return f"https://codeload.github.com/{WEB_TEMPLATES_REPO}/tar.gz/refs/tags/{tag}"


# Records the installed templates version: left behind with an empty folder, it makes the
# engine skip the install.
WEB_ENGINE_TEMPLATES_CONFIG = ".templates-config.json"
# asset -> (zip sha256, zip size, sha256 of the binary inside)
WEB_ENGINE_PINS = {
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


def web_engine_asset(os_name: str, arch: str) -> str:
    return f"nuclei_{WEB_ENGINE_VERSION}_{os_name}_{arch}.zip"


def web_engine_url(asset: str) -> str:
    return f"https://github.com/projectdiscovery/nuclei/releases/download/v{WEB_ENGINE_VERSION}/{asset}"


# Host auditor.
AUDITOR_VERSION = "3.1.7"
AUDITOR_SHA256 = "b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c"
AUDITOR_HOST = "downloads.cisofy.com"
AUDITOR_URL = f"https://{AUDITOR_HOST}/lynis/lynis-{AUDITOR_VERSION}.tar.gz"
AUDITOR_TARBALL = f"lynis-{AUDITOR_VERSION}.tar.gz"
AUDITOR_EXE = "lynis"
AUDITOR_TREE = "lynis"
AUDITOR_VERSION_KEY = "lynis_version"
AUDITOR_SELF_TEST_ID = "LYNIS"

# Objective-C metadata reader (optional extra).
OBJC_READER = "icdump"
OBJC_READER_SCRIPT = (
    "import sys, json, icdump\n"
    "md = icdump.objc.parse(sys.argv[1])\n"
)


def __getattr__(name):
    if name == "binparse":
        try:
            import lief as mod
        except ImportError:
            mod = None
    elif name == "OBJC_READER_AVAILABLE":
        try:
            import icdump  # noqa: F401
            mod = True
        except ImportError:
            mod = False
    else:
        raise AttributeError(name)
    globals()[name] = mod
    return mod
