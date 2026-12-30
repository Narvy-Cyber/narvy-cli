"""A build that passed must not fail on unchanged, correct code after an upgrade."""
import io

import pytest
from rich.console import Console

from narvy import baseline as bl
from narvy import crypto_taint_lite, dart_secrets, gitlab_report, reporter
from narvy import main as cli_main
from narvy.rule_engine import load_rules_from_dir, run_rules_on_file
from narvy.android.source_analyzer import ANDROID_RULES_DIR
from narvy.sca import web_deps


class _Client:
    """Every package has one advisory; the same id for all of them."""

    def has_any_vuln_batch(self, pairs, ecosystem=None):
        return {p: True for p in pairs}

    def query_dict(self, name, version, ecosystem=None, platform_grouping=False):
        return [{"cve": "CVE-2020-0001" if name != "added" else "CVE-2020-0002", "severity": "HIGH",
                 "fixed_version": "99.0.0", "summary": "x"}]


PY = "# pinned by the release job\nflask==1.0\n\nrequests==2.19.0\n"
NPM = ('{\n  "name": "shop",\n  "lockfileVersion": 3,\n  "packages": {\n    "": {"name": "shop"},\n'
       '    "node_modules/lodash": {\n      "version": "4.17.4"\n    },\n'
       '    "node_modules/minimist": {\n      "version": "0.0.8"\n    }\n  }\n}\n')
GO = ("module example.com/shop\n\ngo 1.20\n\nrequire (\n\tgolang.org/x/text v0.3.0\n"
      "\tgithub.com/gin-gonic/gin v1.6.0\n)\n")
FROZEN = [
    ("requirements.txt", PY, "\nadded==1.0\n", {"flask": (2, "d95fa5953ead21cd4abc48476c78c747"),
                                                 "requests": (4, "57daf5dbcaec4bbc1103fe6ecf592fb4")}),
    ("package-lock.json", NPM, None, {"lodash": (6, "933b7865cbccbad678a682b3a259f35e"),
                                      "minimist": (9, "5e529066ec7100d09441da8a4210142f")}),
    ("go.mod", GO, "\nrequire added v1.0.0\n", {
        "golang.org/x/text": (6, "e9684ac4a7affb55f53aa5b99bdd4f45"),
        "github.com/gin-gonic/gin": (7, "f5c8c32b2a86c038d1271c5c7ccc24f7")}),
]


@pytest.mark.parametrize("name,text,more,frozen", FROZEN, ids=[x[0] for x in FROZEN])
def test_dependency_fingerprints_of_1321(tmp_path, name, text, more, frozen):
    (tmp_path / name).write_text(text)
    found, _, _ = web_deps.scan(str(tmp_path), _Client())
    fps = bl.fingerprints(found, str(tmp_path))
    assert {f["sca"]["package"]: (f["line"], fps[id(f)]) for f in found} == frozen

    old = bl.Baseline("b", [{"fingerprint": fp} for _, fp in frozen.values()])
    assert bl.Triage(found, str(tmp_path), baseline=old).gated(found) == []
    if more is None:
        text = text.replace('"node_modules/minimist"',
                            '"node_modules/added": {\n      "version": "1.0.0"\n    },\n    "node_modules/minimist"')
    else:
        text += more
    (tmp_path / name).write_text(text)
    found, _, _ = web_deps.scan(str(tmp_path), _Client())
    new = bl.Triage(found, str(tmp_path), baseline=old).gated(found)
    assert [f["sca"]["package"] for f in new] == ["added"]


def test_a_second_package_with_a_known_advisory_is_new(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\n")
    found, _, _ = web_deps.scan(str(tmp_path), _Client())
    old = bl.Baseline("b", [{"fingerprint": fp} for fp in bl.fingerprints(found, str(tmp_path)).values()])
    (tmp_path / "requirements.txt").write_text("flask==1.0\nrequests==2.19.0\n")
    found, _, _ = web_deps.scan(str(tmp_path), _Client())
    assert len(bl.Triage(found, str(tmp_path), baseline=old).gated(found)) == 1


def test_reports_keep_the_identity_and_show_the_line(tmp_path):
    (tmp_path / "requirements.txt").write_text(PY)
    found, rules, _ = web_deps.scan(str(tmp_path), _Client())
    triage = bl.Triage(found, str(tmp_path))
    sarif = reporter.generate_sarif_report(found, rules, result_extra=triage.sarif_fields)
    got = [(r["locations"][0]["physicalLocation"]["region"]["startLine"], r["partialFingerprints"][bl.FINGERPRINT_KEY])
           for r in sarif["runs"][0]["results"]]
    assert got == list(FROZEN[0][3].values())
    gitlab = gitlab_report.sarif_to_gitlab_sast(sarif, analyzer_id="a", analyzer_name="A", analyzer_version="1",
                                                vendor="v")
    assert sorted(v["location"]["start_line"] for v in gitlab["vulnerabilities"]) == [2, 4]


def test_a_dependency_of_an_app_part_is_not_counted_again(tmp_path, monkeypatch):
    def dep(pkg, path, line):
        return {"rule_id": "SCA-" + pkg, "name": pkg, "severity": "HIGH", "file_path": path, "line": line,
                "engine": "sca", "details": {}}
    monkeypatch.setattr(cli_main, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(cli_main, "_run_android_source_scan",
                        lambda *a, **k: ([dep("a", "build.gradle", 5)], [], {}))
    main_pass = [dep("a", "android/build.gradle", 5), dep("b", "android/build.gradle", 9), dep("c", "yarn.lock", 3)]
    out, _, _ = cli_main._scan_app_parts(str(tmp_path), [("android-source", str(tmp_path / "android"))],
                                         "web-source", main_pass, [], {})
    assert sorted(f["name"] for f in out) == ["a", "c"]


LIT = '"9f3bA71kQz0LmX4c"'
PARAM = "fun enc(key: ByteArray) = Cipher.getInstance(T).init(1, SecretKeySpec(key, \"AES\"))\n"

NOT_CONSTANT = {
    "same name elsewhere": f'fun prefs() {{ val key = {LIT}; read(key) }}\n{PARAM}',
    "top level name, parameter": f'const val key = {LIT}\n{PARAM}',
    "string parameter": f'const val key = {LIT}\nfun enc(key: String): Any {{\n return SecretKeySpec(key.toByteArray(), "AES")\n}}',
    "string parameter, expression body": f'const val key = {LIT}\nfun enc(key: String) =\n    SecretKeySpec(key.toByteArray(), "AES")',
    "alias of another function": (f'fun a() {{ val key = {LIT}\n val k = key.toByteArray()\n use(k) }}\n'
                                  'fun b(k: ByteArray) { val s = SecretKeySpec(k, "AES") }'),
    "alias of a parameter": f'fun p() {{ val key = {LIT} }}\nfun b(key: String) {{ val k = key.toByteArray()\n SecretKeySpec(k, "AES") }}',
    "local from the keystore": f'fun p() {{ val key = {LIT} }}\nfun b() {{ val key = load()\n SecretKeySpec(key.toByteArray(), "AES") }}',
    "constructor parameter": f'object P {{ const val key = {LIT} }}\nclass C(private val key: ByteArray) {{ fun s() = SecretKeySpec(key, "AES") }}',
    "injected constructor": (f'class P {{ companion object {{ const val key = {LIT} }} }}\n'
                             'class C @Inject constructor(private val key: String) : Base(1), I {\n fun s() = SecretKeySpec(this.key.toByteArray(), "AES") }'),
    "lambda parameter": f'const val key = {LIT}\nval f = load().map {{ key -> SecretKeySpec(key.toByteArray(), "AES") }}',
    "loop": f'const val key = {LIT}\nfun f() {{ for (key in all) {{ SecretKeySpec(key.toByteArray(), "AES") }} }}',
    "destructured": f'const val key = {LIT}\nfun f() {{ val (key, iv) = split()\n SecretKeySpec(key.toByteArray(), "AES") }}',
    "parameter used in a block": (f'const val key = {LIT}\nfun enc(key: String) = Cipher.getInstance(T).apply {{\n'
                                  ' val iv = load()\n init(1, SecretKeySpec(key.toByteArray(), "AES"))\n}'),
    "getter": f'const val key = {LIT}\nclass C {{ val key: String get() = load()\n fun f() = SecretKeySpec(key.toByteArray(), "AES") }}',
    "lazy": f'const val key = {LIT}\nclass C {{ private val key by lazy {{ load() }}\n fun f() = SecretKeySpec(this.key.toByteArray(), "AES") }}',
    "reassigned": f'fun f() {{ var key = {LIT}\n key = prompt()\n SecretKeySpec(key.toByteArray(), "AES") }}',
    "literal prefix": f'fun f() {{ val key = {LIT} + deviceId()\n SecretKeySpec(key.toByteArray(), "AES") }}',
    "formatted": 'fun f() { val key = "%s-%s-%s".format(a, b, c)\n SecretKeySpec(key.toByteArray(), "AES") }',
    "with a salt": f'const val key = {LIT}\nfun f() = SecretKeySpec(key.toByteArray() + salt, "AES")',
    "only in a comment": f'// val key = {LIT}\nfun f() = SecretKeySpec(key.toByteArray(), "AES")',
    "lookup name": f'fun f() {{ val alias = {LIT}\n SecretKeySpec(alias.loadKey(), "AES") }}',
}

CONSTANT = {
    "top level": f'const val KEY = {LIT}\nfun f() = SecretKeySpec(KEY.toByteArray(), "AES")',
    "charset": f'const val KEY = {LIT}\nfun f() = SecretKeySpec(KEY.toByteArray(Charset.forName("UTF-8")), "AES")',
    "companion below": (f'class C(ctx: Context) {{\n fun f(data: String): Any {{\n  if (x) {{ return SecretKeySpec(KEY.toByteArray(), "AES") }}\n }}\n'
                        f' companion object {{\n  private const val KEY = {LIT}\n }}\n}}'),
    "local": f'fun f() {{\n val key: String = {LIT} // demo\n val s = SecretKeySpec(\n   key.toByteArray(Charsets.UTF_8), "AES")\n}}',
    "alias": f'const val KEY = {LIT}\nfun f() {{ val k = KEY.toByteArray()\n SecretKeySpec(k, "AES") }}',
    "alias cut": f'const val KEY = {LIT}\nfun f() {{ val k = KEY.toByteArray(Charsets.UTF_8).copyOf(16)\n SecretKeySpec(k, "AES") }}',
    "alias set later": f'class C {{ private lateinit var k: ByteArray\n init {{\n  k = KEY.toByteArray()\n }}\n fun f() = SecretKeySpec(k, "AES")\n companion object {{ const val KEY = {LIT} }} }}',
    "property": f'class C {{ private val key = {LIT}\n fun f() = SecretKeySpec(this.key.toByteArray(), "AES") }}',
    "cut": f'const val KEY = {LIT}\nfun f() = SecretKeySpec(KEY.substring(0, 16).toByteArray(), "AES")',
    "parameter of another function": f'const val key = {LIT}\nfun a(key: ByteArray) = 1\nfun f() = SecretKeySpec(key.toByteArray(), "AES")',
}


@pytest.mark.parametrize("case", NOT_CONSTANT)
def test_kotlin_key_that_is_not_a_constant(case):
    assert crypto_taint_lite.check_file(NOT_CONSTANT[case]) == []


@pytest.mark.parametrize("case", CONSTANT)
def test_kotlin_constant_key_is_found(case):
    code = CONSTANT[case]
    assert [(f["rule_id"], f["line"]) for f in crypto_taint_lite.check_file(code)] == [
        ("AND-CRYPTO-010", code[:code.index("SecretKeySpec(")].count("\n") + 1)]


def _rule_hits(tmp_path, name, code, rule):
    p = tmp_path / name
    p.write_text(code)
    return [f["line"] for f in run_rules_on_file(str(p), load_rules_from_dir(ANDROID_RULES_DIR))
            if f["rule_id"] == rule]


def test_kotlin_key_literal_in_place(tmp_path):
    code = ('SecretKeySpec("$pw".toByteArray(), "AES")\nSecretKeySpec("${u.id}:$pw".toByteArray(), "AES")\n'
            'IvParameterSpec("$iv".toByteArray())\n'
            f'SecretKeySpec({LIT}.toByteArray(), "AES")\nSecretKeySpec("pa\\$\\$w0rd1234567".toByteArray(), "AES")\n')
    assert _rule_hits(tmp_path, "A.kt", code, "AND-CRYPTO-010") == [4, 5]
    assert _rule_hits(tmp_path, "A.kt", code, "AND-CRYPTO-009") == []
    java = 'k = new SecretKeySpec("ab$cdefghijklmno".getBytes(), "AES");\n'
    assert _rule_hits(tmp_path, "A.java", java, "AND-CRYPTO-010") == [1]


URLS = [
    ("'https://$user:$pass@$host/api'", False),
    ("'https://${u.host}:${u.port}@x'", False),
    ("'https://admin:${await vault.read({'a': 'b'})}@$host'", False),
    ("'https://${f(a:1)}@$host/api'", False),
    ("'https://${enc(user)}:${enc(pass)}@$host/api'", False),
    ("{'https://example.com':'me@example.com'}", False),
    ("['https://$host:$port','me@example.com']", False),
    ("'https://user:password@example.com/dav'", False),
    ("'http://<user>:<password>@host'", False),
    ("'https://admin:password@intranet.acme.com'", True),
    ("'https://user:hunter2pass@example.com'", True),
    ("'https://admin:hunter2pass@example.com/api'", True),
    ("'https://admin:hunter2pass@$host/api'", True),
    ("'https://$user:hunter2pass@$host/api'", True),
    ('"https://admin:hunter2pass@${u.host}/api"', True),
    (r"'https://admin:\$ecret99@example.com'", True),
    ("['https://$user:$pass@$host/a', 'https://admin:hunter2pass@example.com']", True),
]


@pytest.mark.parametrize("expr,hit", URLS)
def test_dart_url_credentials(tmp_path, expr, hit):
    (tmp_path / "api.dart").write_text(f"final url = {expr};\n")
    assert [f["rule_id"] for f in dart_secrets.scan(str(tmp_path))[0]] == ["AND-S-009"] * hit


@pytest.mark.parametrize("name,code,hit", [
    ("A.kt", 'val u = "https://$user:$pass@$host/api"', False),
    ("A.kt", 'val u = "https://${c.user}:${c.pass}@$host/api"', False),
    ("A.kt", 'val u = "https://admin:hunter2pass@$host/api"', True),
    ("A.kt", """val u = "don't: https://admin:hunter2'pass@$host/api\"""", True),
    ("A.java", 'String u = "https://admin:$ecret99@example.com/api";', True),
])
def test_kotlin_and_java_url_credentials(tmp_path, name, code, hit):
    assert bool(_rule_hits(tmp_path, name, code, "AND-S-009")) is hit


@pytest.mark.parametrize("pubspec,severity", [
    ("name: a\ndependencies:\n  flutter:\n    sdk: flutter\n", "INFO"),
    ("name: a\ndependencies:\n  shelf: ^1.4.0\n", "HIGH"),  # a Dart server
])
def test_google_key_in_the_api_folder_of_a_flutter_app(tmp_path, pubspec, severity):
    from narvy import secret_output
    (tmp_path / "app" / "lib" / "api").mkdir(parents=True)
    (tmp_path / "app" / "pubspec.yaml").write_text(pubspec)
    (tmp_path / "app" / "lib" / "api" / "maps.dart").write_text(
        "const mapsKey = 'AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q';\n")
    found, _ = dart_secrets.scan(str(tmp_path))
    secret_output.present_cli_findings(found, str(tmp_path))
    assert [f["severity"].upper() for f in found] == [severity]
