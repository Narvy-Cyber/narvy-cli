"""Known secret formats in the .dart files of a Flutter app."""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Tuple

FORMAT_RULE_IDS = frozenset({
    "AND-S-003", "AND-S-004", "AND-S-005", "AND-S-006", "AND-S-007", "AND-S-008",
    "AND-S-009", "AND-S-013", "AND-S-014",
})
_SKIP_DIRS = frozenset({"build", "node_modules", "Pods", "vendor", "ephemeral"})
_MAX_FILES = 20000
_FLUTTER_RE = re.compile(r"^\s+sdk:\s*flutter\s*$", re.M)


def _in_flutter_app(path: str, target: str) -> bool:
    folder, top = os.path.dirname(os.path.abspath(path)), os.path.abspath(target)
    while True:
        try:
            with open(os.path.join(folder, "pubspec.yaml"), encoding="utf-8", errors="ignore") as fh:
                return bool(_FLUTTER_RE.search(fh.read()))
        except OSError:
            parent = os.path.dirname(folder)
            if folder == top or parent == folder:
                return False
            folder = parent


def scan(target: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(findings, rule_defs)."""
    from narvy.android.source_analyzer import ANDROID_RULES_DIR, _downrank_test_findings
    from narvy.rule_engine import load_rules_from_dir, run_rules_on_file

    rules = [r for r in load_rules_from_dir(ANDROID_RULES_DIR) if r.get("id") in FORMAT_RULE_IDS]
    out: List[Dict[str, Any]] = []
    seen = 0
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if not name.endswith(".dart"):
                continue
            seen += 1
            if seen > _MAX_FILES:
                return _downrank_test_findings(out), rules
            path = os.path.join(root, name)
            for f in run_rules_on_file(path, rules):
                f["file_path"] = os.path.relpath(path, target)
                f["engine"] = "regex"
                if f["rule_id"] == "AND-S-005" and _in_flutter_app(path, target):
                    f["secret_client_context"] = True  # a Google key is public in an app
                out.append(f)
    return _downrank_test_findings(out), rules
