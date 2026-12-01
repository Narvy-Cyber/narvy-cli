# Contributing to narvy-cli

Thanks for taking the time. Bug reports, false positives, missed findings
and new rules are all welcome.

## Run the tests

```bash
git clone https://github.com/Narvy-Cyber/narvy-cli.git
cd narvy-cli
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[sign]" pytest
python -m pytest -q tests
```

A few tests need Java and jadx (APK decompilation) and skip themselves when
those are missing. `narvy doctor` shows what your machine has.

## Add or fix a rule

Rules live in `narvy/rules/`:

| Path | Engine | Targets |
|---|---|---|
| `rules/android.yml`, `rules/ios_swift.yml` | Semgrep | Java/Kotlin, Swift |
| `rules/android/*.yml`, `rules/ios/objc/*.yml` | Narvy pattern engine (regex) | decompiled APK, Objective-C |
| `rules/web/*.yml` | Semgrep | JavaScript/TypeScript, Python, PHP, Go, Ruby, Java, Kotlin, Rust, secrets |

A good rule change comes with:

1. A test in `tests/` with at least one snippet the rule must report and
   one it must not. `tests/test_subprocess_rule_overlap.py` is a short
   example that runs semgrep on a temporary file.
2. A `metadata.title` when the rule's message is longer than one short
   sentence: it is the title shown in the results table.
3. A message that says what was found, why it matters, and what to do
   instead. The sentences that start with an instruction ("Use ...",
   "Validate ...") are shown as the recommendation.
4. A CWE in `metadata.cwe`.

Fake secrets in tests must be built from fragments
(`"AKIA" + "..."`), so secret scanners do not flag the repository.

Check your rule on a real project or app before opening the pull request,
and say in the description what it reports there and what it no longer
reports.

## Report an issue

Open an issue on GitHub with:

- the `narvy --version` and `narvy doctor` output;
- the command you ran and what you expected;
- for a false positive or a missed finding, the smallest code snippet that
  shows it (never real credentials or private code).

Security problems in the CLI itself: see [SECURITY.md](SECURITY.md) instead
of a public issue.

## License

Contributions are accepted under the Apache License 2.0, the license of
this repository.
