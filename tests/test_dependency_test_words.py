from narvy.sca.android_deps import _is_valid_dependency as ok


def test_a_word_holding_test_is_a_real_dependency():
    assert ok("com.acme.attestation", "client")
    assert ok("com.acme", "latest-news")
    assert ok("org.demolition", "core")
    assert not ok("com.acme.test", "core")
    assert not ok("com.example", "lib")
    assert not ok("org.acme", "chart-demo")
