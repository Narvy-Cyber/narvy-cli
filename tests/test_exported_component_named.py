"""AND-CONF-004: the finding names the component; OS-only receivers are not reported."""
import os

import pytest

from narvy.rule_engine import load_rules_from_dir, run_rules_on_file

RULES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "narvy", "rules", "android",
)


def _run(tmp_path, manifest):
    p = tmp_path / "AndroidManifest.xml"
    p.write_text(manifest)
    rules = [r for r in load_rules_from_dir(RULES_DIR) if r["id"] == "AND-CONF-004"]
    return run_rules_on_file(str(p), rules)


def _manifest(body):
    return ('<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest package="com.example.app">\n    <application>\n'
            + body + '\n    </application>\n</manifest>\n')


BOOT_ONLY = _manifest('''        <receiver android:name="com.example.app.BootReceiver" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED"/>
                <action android:name="android.intent.action.MY_PACKAGE_REPLACED"/>
            </intent-filter>
        </receiver>''')

BOOT_AND_CUSTOM = _manifest('''        <receiver android:name="com.example.app.SyncReceiver" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED"/>
                <action android:name="com.example.app.ACTION_WIPE"/>
            </intent-filter>
        </receiver>''')

SERVICE_BOOT_ACTION = _manifest('''        <service android:name="com.example.app.Worker" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED"/>
            </intent-filter>
        </service>''')


def test_receiver_with_only_os_broadcasts_is_not_reported(tmp_path):
    assert _run(tmp_path, BOOT_ONLY) == []


def test_receiver_with_a_custom_action_is_reported_and_named(tmp_path):
    out = _run(tmp_path, BOOT_AND_CUSTOM)
    assert len(out) == 1
    assert 'Exported receiver: "com.example.app.SyncReceiver"' in out[0]["details"]["description"]
    assert out[0]["location_symbol"] == "com.example.app.SyncReceiver"


def test_the_exemption_is_for_receivers_only(tmp_path):
    out = _run(tmp_path, SERVICE_BOOT_ACTION)
    assert len(out) == 1
    assert 'Exported service: "com.example.app.Worker"' in out[0]["details"]["description"]


@pytest.mark.parametrize("tag,severity", [
    ("activity", "MEDIUM"), ("activity-alias", "MEDIUM"), ("receiver", "MEDIUM"),
    ("service", "HIGH"), ("provider", "HIGH"),
])
@pytest.mark.parametrize("attrs", [
    'android:name="com.example.app.Part" android:exported="true"',
    'android:exported="true"',
    'android:name="com.example.app.Part" android:exported="true" android:permission="android.permission.INTERNET"',
])
def test_the_severity_follows_the_kind_of_component(tmp_path, tag, severity, attrs):
    out = _run(tmp_path, _manifest(f"        <{tag} {attrs}/>"))
    assert [f["severity"] for f in out] == [severity]


def test_components_side_by_side_keep_their_own_severity(tmp_path):
    out = _run(tmp_path, _manifest('''        <activity android:name=".A" android:exported="true"/>
        <provider android:name=".activity.P" android:exported="true"/>
        <service android:name=".receiver.S" android:exported="true"/>'''))
    assert [(f["location_symbol"], f["severity"]) for f in out] == [
        (".A", "MEDIUM"), (".activity.P", "HIGH"), (".receiver.S", "HIGH")]
