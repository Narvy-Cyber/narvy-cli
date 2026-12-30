"""Dart secret formats, Kotlin forms of the shipped TLS / WebView / key rules, and the real line of a dependency."""
import os

import pytest

from narvy import code_engine, crypto_taint_lite, dart_secrets
from narvy.sca.locate import dependency_line

STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcQx"


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return str(p)


def test_dart_secret_formats(tmp_path):
    _w(tmp_path, "lib/api.dart", f"const stripeKey = '{STRIPE}';\n// const old = '{STRIPE}';\n"
                                 "const password = 'hello world 1234';\n")
    _w(tmp_path, "build/gen.dart", f"const k = '{STRIPE}';\n")
    found, defs = dart_secrets.scan(str(tmp_path))
    assert [(f["rule_id"], f["file_path"], f["line"]) for f in found] == [
        ("AND-S-007", os.path.join("lib", "api.dart"), 1)]
    assert {d["id"] for d in defs} == set(dart_secrets.FORMAT_RULE_IDS)


@pytest.mark.parametrize("code,hit", [
    ('private const val AES_KEY = "9f3bA71kQz0LmX4c"\nval s = SecretKeySpec(AES_KEY.toByteArray(), "AES")', True),
    ('private static final String K = "9f3bA71kQz0LmX4c";\nx = new SecretKeySpec(K.getBytes(), "AES");', True),
    ('val k = derive()\nval s = SecretKeySpec(k, "AES")', False),
    ('val k = "$prefix-12345678"\nval s = SecretKeySpec(k.toByteArray(), "AES")', False),
])
def test_key_from_a_constant(code, hit):
    assert bool(crypto_taint_lite.check_file(code)) is hit


KT = '''package a
val bad1 = object : X509TrustManager {
    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
}
class Bad2 : X509TrustManager {
    override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) = Unit
}
val bad3 = HostnameVerifier { _, _ -> true }
fun f(b: Builder) { b.hostnameVerifier { _, _ -> true } }
fun g(w: WebView) { w.settings.allowUniversalAccessFromFileURLs = true }
val ok1 = object : X509TrustManager {
    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) { tm.checkServerTrusted(c, a) }
}
val ok2 = HostnameVerifier { h, s -> h == "api.example.com" }
val ok3 = View.OnTouchListener { _, _ -> true }
fun h(w: WebView) { w.settings.allowUniversalAccessFromFileURLs = false }
'''


@pytest.mark.skipif(not code_engine.is_available(), reason="structural engine not installed")
def test_kotlin_tls_and_webview(tmp_path):
    _w(tmp_path, "sources/a/A.kt", KT)
    found = code_engine.run_engine(str(tmp_path), timeout=60)
    got = sorted((f["line"], f["rule_id"]) for f in found
                 if "trust-all" in f["rule_id"] or "universal" in f["rule_id"])
    assert got == [(3, "android-trust-all-certs-kotlin"), (6, "android-trust-all-certs-kotlin"),
                   (8, "android-trust-all-hostname-verifier-kotlin"),
                   (9, "android-trust-all-hostname-verifier-kotlin"),
                   (10, "android-webview-universal-file-access")]


@pytest.mark.parametrize("rel,text,name,version,line", [
    ("pubspec.lock", 'packages:\n  dio_web:\n    version: "4.0.0"\n  dio:\n    dependency: "direct main"\n'
                     '    description:\n      name: dio\n    source: hosted\n    version: "4.0.0"\n', "dio", "4.0.0", 4),
    ("package-lock.json", '{\n "packages": {\n  "node_modules/lodash.merge": {\n   "version": "4.17.4"\n  },\n'
                          '  "node_modules/lodash": {\n   "version": "4.17.4"\n  }\n }\n}\n', "lodash", "4.17.4", 6),
    ("yarn.lock", 'ws@^7.0.0:\n  version "7.4.0"\n\nws@^8.0.0:\n  version "8.1.0"\n', "ws", "8.1.0", 4),
    ("go.sum", "a.b/c v1.2.30 h1:x\na.b/c v1.2.3 h1:y\n", "a.b/c", "1.2.3", 2),
    ("requirements.txt", "flask-cors==3.0.0\nflask==1.0\n", "flask", "1.0", 2),
    ("Cargo.lock", '[[package]]\nname = "time"\nversion = "0.1.4"\n', "time", "0.1.4", 2),
    ("Gemfile.lock", "GEM\n  specs:\n    rack (2.0.1)\n", "rack", "2.0.1", 3),
    ("composer.lock", '{"packages": [\n {\n  "name": "a/b",\n  "version": "1.0.0"\n }]}\n', "a/b", "1.0.0", 3),
    ("pom.xml", "<project>\n<dependency>\n<groupId>g</groupId>\n<artifactId>log4j-core</artifactId>\n"
                "<version>2.14.1</version>\n", "g:log4j-core", "2.14.1", 4),
    ("absent.lock", None, "x", "1", 1),
])
def test_dependency_line(tmp_path, rel, text, name, version, line):
    if text is not None:
        _w(tmp_path, rel, text)
    assert dependency_line(str(tmp_path), rel, name, version, {}) == line
