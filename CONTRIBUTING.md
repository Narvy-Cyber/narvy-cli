# Contributing to narvy-cli

Bug reports, false positives, missed findings and new rules are welcome.

## Run the tests

```bash
git clone https://github.com/Narvy-Cyber/narvy-cli.git
cd narvy-cli
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[sign]" pytest
python -m pytest -q tests
```

Tests that need Java or the Android decompiler skip themselves when those
are missing. `narvy doctor` shows what your machine has.

## Add or fix a rule

Rules live in `narvy/rules/`:

| Path | Kind | Targets |
|---|---|---|
| `rules/android.yml`, `rules/ios_swift.yml` | structural | Java/Kotlin, Swift |
| `rules/android/*.yml`, `rules/ios/objc/*.yml` | pattern (regex) | decompiled APK, Objective-C |
| `rules/web/*.yml` | structural | JavaScript/TypeScript, Python, PHP, Go, Ruby, Java, Kotlin, Rust, secrets |

Copy the shape of an existing rule in the same file. A rule change comes with:

1. A test in `tests/` with one snippet the rule must report and one it must
   not (`tests/test_subprocess_rule_overlap.py` is a short example).
2. A `metadata.title` when the message is longer than one short sentence.
3. A message that says what was found, why it matters and what to do. Sentences
   that start with an instruction ("Use ...") are shown as the recommendation.
4. A CWE in `metadata.cwe`.

Build fake secrets in tests from fragments (`"AKIA" + "..."`).

Run the rule on a real project before opening the pull request and say in
the description what it reports there.

## Report an issue

Include `narvy --version`, `narvy doctor`, the command you ran, what you
expected and, for a false positive or a missed finding, the smallest snippet
that shows it (never real credentials or private code).

Security problems in the CLI: [SECURITY.md](SECURITY.md).

## License

Contributions are accepted under the Apache License 2.0.
