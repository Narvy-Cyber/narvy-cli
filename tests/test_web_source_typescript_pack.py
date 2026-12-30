"""One rule pack covers JavaScript and TypeScript."""
from __future__ import annotations

import os

_WEB_RULES_DIR = os.path.join(
    os.path.dirname(__file__), "..", "narvy", "rules", "web",
)


def test_no_typescript_yml_that_merely_duplicates_javascript_yml():
    """typescript.yml must add rules javascript.yml lacks."""
    import yaml

    ts_path = os.path.join(_WEB_RULES_DIR, "typescript.yml")
    if not os.path.isfile(ts_path):
        return  # the expected state today

    js_path = os.path.join(_WEB_RULES_DIR, "javascript.yml")
    with open(js_path) as f:
        js_ids = {r["id"] for r in (yaml.safe_load(f) or {}).get("rules", [])}
    with open(ts_path) as f:
        ts_ids = {r["id"] for r in (yaml.safe_load(f) or {}).get("rules", [])}

    assert ts_ids - js_ids, (
        "typescript.yml is back but every one of its rule IDs is already in "
        "javascript.yml, so it only gives engine a second copy of each rule "
        "to deduplicate"
    )


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-v"]))
