"""android:allowBackup="true" is Medium, whatever the target or the backup rules."""
import pytest

from narvy.android.source_analyzer import ANDROID_RULES_DIR
from narvy.rule_engine import load_rules_from_dir, run_rules_on_file

RULES = ' android:dataExtractionRules="@xml/rules"'


def _found(tmp_path, attrs, sdk="35"):
    folder = tmp_path / "resources" / "res" / "xml"
    folder.mkdir(parents=True)
    (folder / "rules.xml").write_text('<data-extraction-rules><cloud-backup><exclude domain="sharedpref" '
                                      'path="login.xml"/></cloud-backup></data-extraction-rules>')
    manifest = tmp_path / "resources" / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                        f'package="org.example.app">\n<uses-sdk android:targetSdkVersion="{sdk}"/>\n'
                        f'<application{attrs}>\n</application>\n</manifest>\n')
    rules = [r for r in load_rules_from_dir(ANDROID_RULES_DIR) if r["id"] == "AND-CONF-002"]
    return run_rules_on_file(str(manifest), rules)


@pytest.mark.parametrize("attrs", ["", RULES, ' android:fullBackupContent="@xml/rules"',
                                   RULES + ' android:debuggable="true"'])
@pytest.mark.parametrize("sdk", ["29", "35"])
def test_medium_always(tmp_path, attrs, sdk):
    found = _found(tmp_path, ' android:allowBackup="true"' + attrs, sdk)
    assert [(f["severity"], f.get("original_severity"), f.get("severity_reason")) for f in found] == [
        ("MEDIUM", None, None)]


def test_off_is_not_reported(tmp_path):
    assert _found(tmp_path, ' android:allowBackup="false"') == []
