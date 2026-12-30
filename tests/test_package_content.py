"""The package holds the files of this repository and nothing else."""
import os
import subprocess
import sys
import tempfile
import zipfile

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tracked_files():
    out = subprocess.run(
        ["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout
    return [line for line in out.splitlines() if line]


def _kept_out(path):
    folders = path.split("/")[:-1]
    return "private" in folders or "PROVENANCE" in path or any(
        d.startswith("_") and not d.startswith("__") for d in folders)


def test_no_private_folder_is_tracked_by_git():
    assert not [rel for rel in _tracked_files() if _kept_out(rel)]


def test_built_wheel_contains_only_tracked_files():
    """Build a real wheel (isolated, needs setuptools>=61) and check its contents."""
    with tempfile.TemporaryDirectory() as out:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "wheel", ".", "-w", out,
             "--no-deps", "-q"],
            cwd=REPO, capture_output=True, text=True, timeout=900,
        )
        if proc.returncode != 0:
            pytest.skip(f"wheel build unavailable: {proc.stderr[-400:]}")
        wheels = [f for f in os.listdir(out) if f.endswith(".whl")]
        assert wheels, "no wheel produced"
        with zipfile.ZipFile(os.path.join(out, wheels[0])) as z:
            names = [n for n in z.namelist() if ".dist-info/" not in n]
        assert not [n for n in names if _kept_out(n)]
        extra = set(names) - set(_tracked_files())
        assert not extra, f"files that are not in the repository: {sorted(extra)}"
        assert any(n.endswith("rules/web/python.yml") for n in names), \
            "base rule packs missing from the wheel"


def test_base_rule_packs_load():
    from narvy.web import source_analyzer

    configs = source_analyzer._resolve_configs({"java", "python", "javascript"})
    assert configs, "no base rule pack resolved"
    defs = source_analyzer._load_all_rule_defs(configs)
    assert len(defs) > 100, f"only {len(defs)} rule defs loaded from base packs"
