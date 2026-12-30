"""android-weak-prng grading: HIGH, INFO or LOW by context, never dropped."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from narvy import code_engine, weak_prng_context

RULE_ID = "android-weak-prng"


FIXTURE_FIDO2 = """package com.example.identity.auth.device;

import java.util.Random;

public final class l6 extends xc {
    public static final Random f = new Random();

    public static PublicKeyCredentialCreationOptions a(String str, Promise promise) {
        PublicKeyCredentialCreationOptions.Builder builder = new PublicKeyCredentialCreationOptions.Builder();
        byte[] bArr = new byte[32];
        f.nextBytes(bArr);
        builder.setUser(new PublicKeyCredentialUserEntity(bArr, "Example User", null, "Example User"));
        builder.setChallenge(Base64.decode(str, 3));
        return builder.build();
    }
}
"""

FIXTURE_TOKEN = """package com.example.app;

import java.util.Random;

public class SessionManager {
    public String newSessionToken() {
        Random r = new Random();
        StringBuilder token = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            token.append(ALPHABET.charAt(r.nextInt(ALPHABET.length())));
        }
        return token.toString();
    }
}
"""

FIXTURE_CRYPTO_IV = """package com.example.app;

import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;

public class Crypto {
    public byte[] encrypt(byte[] data, javax.crypto.SecretKey k) throws Exception {
        byte[] iv = new byte[16];
        Random rng = new Random();
        for (int i = 0; i < 16; i++) {
            iv[i] = (byte) rng.nextInt(256);
        }
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(iv));
        return c.doFinal(data);
    }
}
"""

FIXTURE_OTP = """package com.example.app;

import java.util.Random;

public class PasswordReset {
    public String generateOtp() {
        int otp = 100000 + new Random().nextInt(900000);
        return String.valueOf(otp);
    }
}
"""


FIXTURE_JITTER = """package com.example.client.metrics;

public class AlarmUploadScheduler {
    protected int getJitterTimerInMillis() {
        return (int) (Math.random() * 3600000.0d);
    }
}
"""

FIXTURE_SAMPLING = """package com.example.reporting;

public class Reporter {
    boolean shouldRecordEvent(double rate) {
        return Math.random() < rate;
    }
}
"""

FIXTURE_BACKOFF = """package com.example.net;

public class ImageFetcher {
    public void retrySending(int attempt) {
        if (attempt == 0) {
            try {
                Thread.sleep(((int) (Math.random() * 6000.0d)) + 5000);
            } catch (InterruptedException e) {
            }
        }
    }
}
"""

FIXTURE_SLEEP_IN_CRYPTO_PACKAGE = """package com.example.core.crypto.android.keystore;

public final class b {
    public static Object e(String str, Exception exc, Runnable r) {
        try {
            Thread.sleep((long) (Math.random() * 100.0d));
        } catch (InterruptedException unused) {
        }
        r.run();
        return null;
    }
}
"""

FIXTURE_COLOR = """package com.example.views.categories;

import java.util.Random;

public class CategoryController {
    public static int getBackgroundColour(Context context, String str) {
        return Color.HSVToColor(new float[]{new Random(str.hashCode()).nextFloat() * 360.0f, 0.4f, 0.5f});
    }
}
"""

FIXTURE_UNKNOWN = """package com.example.model;

import java.util.Random;

public class NodeIdInt {
    private int id = -1;

    public NodeIdInt(int i, int i2) {
        this.id = (i2 & 1) != 0 ? new Random().nextInt() : i;
    }
}
"""


SECURITY_FIXTURES = {
    "l6.java": FIXTURE_FIDO2,
    "SessionManager.java": FIXTURE_TOKEN,
    "Crypto.java": FIXTURE_CRYPTO_IV,
    "PasswordReset.java": FIXTURE_OTP,
}
NON_SECURITY_FIXTURES = {
    "AlarmUploadScheduler.java": FIXTURE_JITTER,
    "Reporter.java": FIXTURE_SAMPLING,
    "ImageFetcher.java": FIXTURE_BACKOFF,
    "b.java": FIXTURE_SLEEP_IN_CRYPTO_PACKAGE,
    "CategoryController.java": FIXTURE_COLOR,
}
UNKNOWN_FIXTURES = {
    "NodeIdInt.java": FIXTURE_UNKNOWN,
}


def _classify_all(fixtures, rel_dir):
    """Grade each fixture's weak-PRNG lines directly, no engine needed."""
    out = {}
    for fname, content in fixtures.items():
        rel = os.path.join(rel_dir(fname), fname)
        lines = content.split("\n")
        for i, ln in enumerate(lines, start=1):
            if "new Random(" in ln or "Math.random()" in ln:
                out[f"{fname}:{i}"] = weak_prng_context.classify(content, i, rel)
    return out


def _pkg_dir(content):
    first = content.strip().split("\n", 1)[0]
    return first.replace("package", "").replace(";", "").strip().replace(".", "/")


def test_security_context_stays_high():
    """Credentials, tokens, IVs and OTPs from a weak PRNG stay HIGH."""
    graded = _classify_all(
        SECURITY_FIXTURES,
        lambda f: "sources/" + _pkg_dir(SECURITY_FIXTURES[f]),
    )
    bad = {k: v for k, v in graded.items() if v["context"] != "security"}
    assert not bad, (
        "security-sensitive weak-PRNG use was not graded 'security': "
        f"{bad}"
    )
    assert all(v["severity"] == "HIGH" for v in graded.values()), graded


def test_non_security_context_downgraded_to_info():
    """Jitter, sampling, backoff and colours are not CWE-338."""
    graded = _classify_all(
        NON_SECURITY_FIXTURES,
        lambda f: "sources/" + _pkg_dir(NON_SECURITY_FIXTURES[f]),
    )
    bad = {k: v for k, v in graded.items() if v["context"] != "non_security"}
    assert not bad, f"non-security weak-PRNG use not downgraded: {bad}"
    assert all(v["severity"] == "INFO" for v in graded.values()), graded


def test_sink_evidence_beats_security_package_path():
    """A sleep jitter in a crypto package isn't HIGH because of the path."""
    v = weak_prng_context.classify(
        FIXTURE_SLEEP_IN_CRYPTO_PACKAGE, 6,
        "sources/com/example/core/crypto/android/keystore/b.java",
    )
    assert v["context"] == "non_security", v
    assert "sleep" in v["evidence"].lower(), v


def test_unknown_stays_visible_at_low():
    """No evidence either way must be neither dropped nor promoted to HIGH."""
    graded = _classify_all(
        UNKNOWN_FIXTURES,
        lambda f: "sources/" + _pkg_dir(UNKNOWN_FIXTURES[f]),
    )
    assert graded, "fixture produced no weak-PRNG line"
    for k, v in graded.items():
        assert v["context"] == "unknown", (k, v)
        assert v["severity"] == "LOW", (k, v)


def test_duplicate_same_file_line_collapsed():
    """Many matches on one line collapse to one finding."""
    dupes = [
        {"rule_id": RULE_ID, "file_path": "sources/a/B.java", "line": 219}
        for _ in range(11)
    ]
    dupes.append({"rule_id": RULE_ID, "file_path": "sources/a/B.java", "line": 220})
    dupes.append({"rule_id": "other-rule", "file_path": "sources/a/B.java", "line": 219})
    out = weak_prng_context.dedupe_by_location(dupes)
    assert len(out) == 3, out


def test_nothing_is_dropped():
    """Grading must never reduce the finding count, only re-severity it."""
    findings = [
        {"rule_id": RULE_ID, "file_path": "sources/x/Y.java", "line": 1,
         "severity": "CRITICAL"},
    ]
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "sources", "x"))
        with open(os.path.join(d, "sources", "x", "Y.java"), "w") as fh:
            fh.write("int a = new java.util.Random().nextInt();\n")
        out = weak_prng_context.apply(findings, d)
    assert len(out) == 1
    assert out[0]["severity"] in ("HIGH", "LOW", "INFO")
    assert out[0]["original_severity"] == "CRITICAL"
    assert out[0]["details"]["prng_context"]


def test_unreadable_file_keeps_original_severity():
    """Unreadable file: keep the original severity."""
    findings = [
        {"rule_id": RULE_ID, "file_path": "does/not/exist.java", "line": 1,
         "severity": "CRITICAL"},
    ]
    out = weak_prng_context.apply(findings, "/tmp")
    assert out[0]["severity"] == "CRITICAL"
    assert out[0]["details"]["prng_context"] == "unreadable"


def test_end_to_end_grading_through_engine():
    """The full path: engine fires the rule, run_engine grades it."""
    if not code_engine.is_available():
        return  # engine not installed here
    with tempfile.TemporaryDirectory() as d:
        sec_dir = os.path.join(d, "sources", "com", "example", "identity", "auth", "device")
        os.makedirs(sec_dir)
        with open(os.path.join(sec_dir, "l6.java"), "w") as fh:
            fh.write(FIXTURE_FIDO2)
        ns_dir = os.path.join(d, "sources", "com", "example", "net")
        os.makedirs(ns_dir)
        with open(os.path.join(ns_dir, "ImageFetcher.java"), "w") as fh:
            fh.write(FIXTURE_BACKOFF)
        results = code_engine.run_engine(d, timeout=120) or []
    prng = [r for r in results if r["rule_id"] == RULE_ID]
    assert prng, "android-weak-prng did not fire at all through engine"
    by_ctx = {r["details"]["prng_context"] for r in prng}
    assert "security" in by_ctx, (
        f"FIDO2 nextBytes case lost through the engine path: {prng}")
    assert "non_security" in by_ctx, (
        f"retry-sleep case not downgraded through the engine path: {prng}")
    for r in prng:
        assert r["details"]["prng_context_evidence"], r


FIXTURE_CACHE_BUSTER = """package com.example.app;

public class Player {
    public String url(String channel, String token) {
        return "https://video.example.org/" + channel + "?token=" + token
            + "&p=" + ((int) (Math.random() * 9999999.0d));
    }
}
"""


def _apply(tmp_path, content, line):
    (tmp_path / "A.java").write_text(content)
    return weak_prng_context.apply(
        [{"rule_id": RULE_ID, "file_path": "A.java", "line": line, "severity": "MEDIUM"}], str(tmp_path))[0]


def test_the_text_says_what_is_known_and_the_severity_stays(tmp_path):
    f = _apply(tmp_path, FIXTURE_CACHE_BUSTER, 6)
    assert f["severity"] == "HIGH"
    text = f["details"]["description"]
    assert "security-material identifier near the call site ('token')" in text
    assert "is not proven" in text and "reaches" not in text and "{" not in text
    assert f["details"]["recommendation"] == "Use java.security.SecureRandom if it does."
    assert "used for" not in f["name"]


def test_every_security_reason_is_written_out(tmp_path):
    for content, line, word in ((FIXTURE_FIDO2, 6, "nextBytes"), (FIXTURE_CRYPTO_IV, 10, "Cipher.getInstance"),
                                (FIXTURE_OTP, 7, "otp")):
        f = _apply(tmp_path, content, line)
        assert (f["severity"], word in f["details"]["description"]) == ("HIGH", True)


def test_the_earlier_title_is_kept_for_baselines(tmp_path):
    assert _apply(tmp_path, FIXTURE_TOKEN, 7)["_identity_title"] == "Predictable random number used for security material"
    assert "_identity_title" not in _apply(tmp_path, FIXTURE_UNKNOWN, 9)


if __name__ == "__main__":
    test_security_context_stays_high()
    test_non_security_context_downgraded_to_info()
    test_sink_evidence_beats_security_package_path()
    test_unknown_stays_visible_at_low()
    test_duplicate_same_file_line_collapsed()
    test_nothing_is_dropped()
    test_unreadable_file_keeps_original_severity()
    test_end_to_end_grading_through_engine()
    print("PASS: android-weak-prng usage-context grading OK "
          "(security kept HIGH, non-security -> INFO, unknown -> LOW, "
          "nothing dropped)")
