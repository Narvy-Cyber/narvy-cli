"""Info.plist findings point at the line of the key, not a placeholder line 1."""
import plistlib

from narvy.ios.plist_checks import analyze_plist_and_entitlements

XML = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
\t<key>NSAppTransportSecurity</key>
\t<dict>
\t\t<key>NSAllowsArbitraryLoads</key>
\t\t<true/>
\t\t<key>NSExceptionDomains</key>
\t\t<dict>
\t\t\t<key>a.example.com</key>
\t\t\t<dict>
\t\t\t\t<key>NSIncludesSubdomains</key>
\t\t\t\t<true/>
\t\t\t</dict>
\t\t\t<key>b.example.com</key>
\t\t\t<dict>
\t\t\t\t<key>NSExceptionAllowsInsecureHTTPLoads</key>
\t\t\t\t<true/>
\t\t\t\t<key>NSExceptionMinimumTLSVersion</key>
\t\t\t\t<string>TLSv1.0</string>
\t\t\t</dict>
\t\t</dict>
\t</dict>
\t<key>CFBundleURLTypes</key>
\t<array>
\t\t<dict>
\t\t\t<key>CFBundleURLSchemes</key>
\t\t\t<array><string>myapp</string></array>
\t\t</dict>
\t</array>
</dict>
</plist>
"""


def _lines(tmp_path, data, binary=False):
    app = tmp_path / "App"
    app.mkdir()
    p = app / "Info.plist"
    if binary:
        p.write_bytes(plistlib.dumps(plistlib.loads(data.encode()), fmt=plistlib.FMT_BINARY))
    else:
        p.write_text(data)
    findings, _, _ = analyze_plist_and_entitlements(str(tmp_path))
    return {f["rule_id"]: f["line"] for f in findings}, findings


def test_xml_plist_lines_are_the_key_lines(tmp_path):
    lines, findings = _lines(tmp_path, XML)
    assert lines == {
        "IOS-PLIST-ATS-001": 6,
        "IOS-PLIST-ATS-003": 17,
        "IOS-PLIST-ATS-004": 19,
        "IOS-PLIST-URL-001": 27,
    }
    assert all("_domain" not in f for f in findings)


def test_binary_plist_keeps_line_one(tmp_path):
    lines, _ = _lines(tmp_path, XML, binary=True)
    assert set(lines.values()) == {1}
