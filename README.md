# narvy-cli

You build. We secure.

[![PyPI](https://img.shields.io/pypi/v/narvy-cli)](https://pypi.org/project/narvy-cli/)
[![Python](https://img.shields.io/pypi/pyversions/narvy-cli)](https://pypi.org/project/narvy-cli/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/Narvy-Cyber/narvy-cli/blob/main/LICENSE)

Open source security scanner for Android and iOS apps, source code,
dependencies, websites, cloud accounts and servers, with Google Play and App
Store upload checks. Runs on your machine.

![narvy scan](https://raw.githubusercontent.com/Narvy-Cyber/narvy-cli/main/docs/demo/scan.gif)

## Install

```bash
pipx install narvy-cli
```

Python 3.10 or later.

Windows: run Narvy in WSL.

## Quick start

```bash
narvy scan app-release.apk            # APK, AAB, IPA or a source folder
narvy store-check app-release.aab     # Google Play and App Store upload checks
narvy scan . --output sarif --file results.sarif --fail-on high   # CI gate
narvy doctor                          # check this machine
```

## What it finds

- **Android and iOS apps**: manifest and Info.plist settings, hardcoded
  secrets, weak cryptography, insecure storage, TLS trust bypass, native
  library hardening.
- **Source code**: JavaScript, TypeScript, Python, PHP, Go, Ruby, Rust, Java,
  Kotlin, Swift and Objective-C. C# for secrets and dependencies.
- **Supabase and Firebase apps**: tables and rules open to everyone, server
  keys and paid AI APIs exposed to clients.
- **Dependencies**: known vulnerabilities in npm, PyPI, Maven, Go, RubyGems,
  Packagist, crates.io, NuGet, Swift and Pub packages.
- **Store readiness** (`store-check`): Google Play and App Store upload
  requirements, offline.
- **Live websites** (`web-scan`): passive by default, 20 requests per second
  (`--rate-limit`, up to 50). Checks the site throttles are run again more
  slowly; what still gets no answer is reported as incomplete coverage.
  Local or private target you own: `SSRF_GUARD_ALLOW_HOSTS=127.0.0.1:8080 narvy web-scan http://127.0.0.1:8080/` (host:port, comma-separated).
- **Cloud accounts** (`cloud-scan`): AWS and GCP, with your own credentials.
- **Servers** (`host-audit`): over SSH.
- **SBOM and CBOM** (`sbom`, `cbom`).

## Baseline and ignore file

On an existing project, gate only on new findings:

```bash
narvy scan . -o json -f narvy-results.json        # once, on the main branch
narvy baseline create narvy-results.json          # writes .narvy-baseline.json, commit it
narvy scan . --baseline .narvy-baseline.json --fail-on high
```

Findings already in the baseline are still reported but do not fail the
build. Any earlier `-o json` report also works as `--baseline`. Moving code
does not make a finding new; changing the flagged line does.

Accepted findings go in `.narvyignore` at the root of the scanned folder (or
`--ignore-file FILE`), one per line, reason required:

```
# rule_id              path_glob         reason
weak-hash-create-hash  src/legacy/**    checksum only, not used for security
*                      test/fixtures/** test data
```

Ignored findings are listed with their reason and do not count for
`--fail-on`. An entry that matches nothing is named in the output.

## HTML report

```bash
narvy scan . -o html -f report.html
```

One self-contained file to hand over or print to PDF from a browser: summary
by severity, what the scan did not cover, and each finding with its
description, recommendation and location. Secret values are masked and paths
are relative to the scanned folder.

## Your code stays local

No account needed. Nothing is uploaded without `--upload` or `upload-all`.

Help us improve Narvy: `narvy telemetry on` (off by default). Then `scan`,
`web-scan`, `host-audit`, `cloud-scan`, `login`, `logout`, `scans`, `doctor`,
`init-ci` and `upload-all` each send one anonymous event to narvy.io: a random
install id, the CLI and Python versions, the OS family, whether it runs in CI,
the command and scan type, duration and finding counts per severity as ranges,
the exit code and, on an unexpected error, the error type. Never code, file or
project names, paths, URLs, hosts, findings or account details. Nothing is sent
with `--offline`, `DO_NOT_TRACK=1` or `NARVY_TELEMETRY=0`.

## Found. Fixed.

Connect a repository on [narvy.io](https://narvy.io) and Narvy opens the pull
request that fixes it.

## License

[Apache 2.0](https://github.com/Narvy-Cyber/narvy-cli/blob/main/LICENSE)
