"""User input compared with a hardcoded credential-like string (CWE-798).

`if (input.getText().toString().equals("<literal>"))` ships the expected value
in the APK. The literal must read as a credential and be more than the
keyword itself; a comparison that does not involve typed text is out.
"""
import json
import os
import subprocess

import pytest

from narvy import semgrep_engine

PACK = os.path.join(os.path.dirname(semgrep_engine.__file__), "rules", "android.yml")

pytestmark = pytest.mark.skipif(not semgrep_engine.is_available(), reason="semgrep not installed")

# Values are assembled so secret scanners do not flag this file.
V1 = "vendor" + "secret" + "key"
V2 = "Adm1n" + "Passw0rd"
V3 = "unlock" + "pin" + "1234"

JAVA = f"""\
class A {{
  void a(EditText field) {{
    if (field.getText().toString().equals("{V1}")) {{ ok(); }}
  }}
  void b(EditText e) {{
    String s = e.getText().toString();
    if ("{V2}".equalsIgnoreCase(s)) {{ ok(); }}
  }}
  void c(EditText e, String other) {{
    if (e.getText().toString().equals("password")) {{ ok(); }}
    if (e.getText().toString().equals("yes")) {{ ok(); }}
    if (other.equals("{V1}")) {{ ok(); }}
  }}
}}
"""

KOTLIN = f"""\
class B {{
  fun a(pin: EditText) {{
    if (pin.text.toString() == "{V3}") ok()
    if (pin.text.toString() == "hello") ok()
    if (pin.text.toString() == "token") ok()
  }}
}}
"""


def _hits(tmp_path):
    (tmp_path / "A.java").write_text(JAVA)
    (tmp_path / "B.kt").write_text(KOTLIN)
    p = subprocess.run([semgrep_engine.semgrep_bin(), "--metrics=off", "--quiet", "--json", "--jobs", "1",
                        "--no-git-ignore", "--config", PACK, str(tmp_path)],
                       capture_output=True, text=True, timeout=300, env=semgrep_engine.semgrep_env())
    out = json.loads(p.stdout)
    assert not out["errors"], out["errors"]
    return sorted((os.path.basename(r["path"]), r["start"]["line"]) for r in out["results"]
                  if "credential-compare" in r["check_id"])


def test_input_compared_with_a_credential_literal(tmp_path):
    assert _hits(tmp_path) == [("A.java", 3), ("A.java", 7), ("B.kt", 3)]
