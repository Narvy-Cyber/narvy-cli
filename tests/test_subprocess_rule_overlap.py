"""A request value in a shell=True subprocess call is one finding
(subprocess-shell-true-with-var), not also subprocess-list-arg-tainted."""
import json
import os
import subprocess
import textwrap

import pytest

from narvy import semgrep_engine

PACK = os.path.join(os.path.dirname(semgrep_engine.__file__), "rules", "web", "python.yml")

pytestmark = pytest.mark.skipif(not semgrep_engine.is_available(), reason="semgrep not installed")

CODE = """\
import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/a")
def a():
    subprocess.call("ping " + request.args["h"], shell=True)

@app.route("/b")
def b():
    subprocess.run(["ping", "-c", "1", request.args.get("h")])

@app.route("/c")
def c():
    subprocess.Popen(["git", "log", request.form["ref"]], shell=False)
"""


def _hits(tmp_path):
    src = tmp_path / "app.py"
    src.write_text(textwrap.dedent(CODE))
    p = subprocess.run([semgrep_engine.semgrep_bin(), "--metrics=off", "--quiet", "--json", "--jobs", "1",
                        "--no-git-ignore", "--config", PACK, str(src)],
                       capture_output=True, text=True, timeout=300, env=semgrep_engine.semgrep_env())
    out = json.loads(p.stdout)
    assert not out["errors"], out["errors"]
    return sorted((r["check_id"].rsplit(".", 1)[-1], r["start"]["line"]) for r in out["results"])


def test_shell_true_is_reported_once(tmp_path):
    hits = _hits(tmp_path)
    assert ("subprocess-shell-true-with-var", 7) in hits
    assert ("subprocess-list-arg-tainted", 7) not in hits


def test_list_form_calls_still_reported(tmp_path):
    lines = [line for rule, line in _hits(tmp_path) if rule == "subprocess-list-arg-tainted"]
    assert lines == [11, 15]
