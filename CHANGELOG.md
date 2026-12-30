# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.22] - 2026-12-30

### Before you upgrade

- `--fail-on high` no longer fails on libraries needed only for development, on exported activities and receivers, `allowBackup` or RSA with PKCS#1 v1.5 padding. It can now fail on Kotlin code that accepts any TLS certificate or uses a constant AES key, and on known secrets in Dart files.
- An older baseline still works, but can show new alerts: more Gradle files and npm aliases are read, and a line with both RSA and AES in ECB mode has two findings.
- JSON: `summary.premium_checks_not_run` is now `summary.checks_not_run`. For a repository with several apps, `summary.structural_coverage.status` is now `partial`.
- `--upload`: when a library with a published advisory has no version to look up, the dashboard keeps your dependency alerts open instead of closing them.

### Added

- Dart files are checked for known secret formats. The rest of the Dart code is not analysed.
- `--on-type-mismatch new|replace`: with `--upload`, what to do when the app holds another type of project.
- JSON: `summary.scan_status` and `summary.coverage_notes`. SARIF: `scanStatus` and `notCovered`.
- An entry of the ignore file that has no effect is named, and `--upload` says how many ignored findings arrive as open on the dashboard.

### Changed

- Libraries needed only for development are Low and say why: npm, yarn, pnpm, Poetry, Gradle and Go test modules.
- When a library has several advisories, the version advised closes them all if there is one.
- A scan that did not read everything says so in every report and names what is missing: files with no rules (Terraform, Dockerfile...) when they are a large part of the project, other apps, or more than 20% of the libraries with no version to look up. Exit codes do not change.
- "Binary Missing Code Signature" is Medium. "Missing Stack Canary" is Low on a Rust library. RSA is no longer reported as ECB.

### Fixed

- Go: `replace` lines of go.mod are applied. A library replaced by a folder or a fork is named as not checked. Imports written on one line, `import ("a"; "b")`, are read.
- Gradle: `releaseImplementation` and other variants, and `group:, name:, version:`, are now checked. npm: aliases of `package-lock.json` too.
- Kotlin: a TrustManager or HostnameVerifier that accepts everything, and a WebView open to all origins from local files, were only found in Java.
- Fewer false alerts: `http://` names of XML formats in Swift and Objective-C, RELRO and stack canary on the Dart library of Flutter.
- APK: a library with "test" inside its name, such as `attestation`, is now checked.
- Dependency findings point to the right line. GitLab may show them once as new.
- CBOM: each entry shows the algorithm found, no longer the whole source line, which could hold a key.
- Reports no longer contain an absolute local path, and Ctrl-C stops every tool and removes the temporary files.

## [1.3.21] - 2026-12-19

### Added

- `narvy scan --baseline FILE`: FILE is an earlier JSON report (`-o json`). Findings already in it are still reported, marked as baseline, and do not count for `--fail-on`: only new findings fail the build. The summary prints `Baseline: N new, M already in baseline`. A finding is matched by a fingerprint that does not depend on its line number, so moving code does not make it new; editing the flagged line does. JSON findings carry `fingerprint` and `baseline_state`; SARIF results carry `partialFingerprints` and `baselineState` (`new` or `unchanged`). A missing or invalid baseline file stops the scan with exit code 3.
- `narvy baseline create report.json -o .narvy-baseline.json` writes a smaller baseline file from a JSON report.
- `.narvyignore` in the scanned folder (or `--ignore-file FILE`): one `rule_id path_glob reason` per line, the reason is required. Ignored findings are listed with their reason, marked `ignored` in JSON and as accepted suppressions in SARIF, and do not count for `--fail-on`. An entry without a reason stops the scan with exit code 3.
- `narvy scan -o html` writes one self-contained HTML file (no script, no external resource) to hand over or print to PDF: summary by severity, what the scan did not cover, every finding with its description, recommendation and location, and the baseline and ignored findings when used. Secret values are masked as in the other outputs.
- The `init-ci` templates show how to add a baseline.

### Fixed

- The JSON report no longer contains absolute local paths: finding paths are relative to the scanned folder and the scanned folder is given by name only (`scan_root_name`; `target` also gives the folder name when scanning `.`). A local vulnerability database path is written from `~`.

## [1.3.20] - 2026-12-18

### Fixed

- "Component is Exported without Permission" now names the component (`Exported receiver: "com.example.SyncReceiver"`). A receiver whose intent filters list only broadcasts that Android itself sends (boot completed, package removed, app widget update and similar) is no longer reported: it has to be exported and no other app can trigger it. The platform already applied this rule.
- "PendingIntent without FLAG_IMMUTABLE" no longer fires inside a compatibility wrapper that adds FLAG_IMMUTABLE on Android 12+ and forwards the caller's flags unchanged only below Android 12 or when the caller asked for FLAG_MUTABLE. This is recognised in source and in decompiled code.
- iOS Info.plist findings (App Transport Security, URL schemes) point at the line of the key in an XML plist instead of line 1. Binary plists still report line 1.

## [1.3.19] - 2026-12-18

### Fixed

- Secret masking: a connection string written with spaces (`User Id=...; Password=...`) and a short password holding punctuation (`Pa$$w0rd!;`) are now masked everywhere they appear in a report, including copies quoted in other findings. A weak credential pulled from a connection string (`Password=admin`) is masked only inside the secret finding, so ordinary words elsewhere stay readable. A long stretch of minified code is never taken for a masked value's clear copy.
- The note printed when C/C++ files are present now says what is true: this local scan does not analyse them, and the Narvy platform reads them with its C/C++ rules when the source ZIP is uploaded there.

## [1.3.18] - 2026-12-18

### Changed

- `web-scan` sends 20 requests per second by default instead of 50. Many sites throttle a client above about 20 req/s; at 50, a scan of such a site lost part of its checks. `--rate-limit` still sets any rate up to 50.

### Fixed

- `web-scan` no longer loses findings silently on a target that rate-limits it. The web engine counted an HTTP 429 as an answer and a timed-out request as "no match", so two identical scans of the same site could give different findings while both claimed full coverage. Every answer and every failed HTTP request is now checked: the checks that got HTTP 429 or 503 or no answer are run again (up to twice, after the target's `Retry-After`, at 80% of the rate the target really answered at, never more than half the previous rate). A finding matched on a throttle page is dropped; the check's real answer, when it gets one, decides. Checks that still get no real answer are reported: the text report prints `WARNING: Incomplete coverage: the target rate-limited the scanner (N HTTP 429/503 responses), so coverage is reduced.` (the platform's wording), the JSON output sets `coverage_incomplete` and lists `coverage_notes`, the SARIF run carries `coverage: partial`, and `--fail-on` exits 2 instead of 0 when nothing reached the threshold.
- A site that answers 503 when it throttles is recognised from the first pass: the checks it still answers 503 at the end are reported, even when there are only a few.
- TLS checks of `web-scan --active` (old TLS versions, weak cipher suites) are not counted as unanswered when the site refuses the handshake: the refusal is their answer.
- The answers the web engine stores during a scan are read and deleted every 2 seconds, so they never fill the disk, and they are removed if the scan is stopped (Ctrl-C or SIGTERM).

## [1.3.17]

### Fixed

- `web-scan` stays on the scheme, host and port of the URL you give, passive and `--active` alike. Some templates also tried other ports of the same host (80, 4040, 9091, 9182) or switched to `http://`: they are no longer run. A template counts only when every request it sends goes to the scanned scheme, host and port; requests built from a value read in the response are not run either. `--active` now runs the HTTP templates that pass this check (and the TLS ones on an https URL) instead of every installed template, so the templates that probe other ports or protocols are left out.
- `web-scan --active` now runs only HTTP checks, and TLS checks on an https URL, against the host and port you give.
- `web-scan` looks up names only through this machine's DNS resolvers. The web engine used public resolvers of its own and sent them the target's name. Without a resolver in `/etc/resolv.conf`, `web-scan` stops with an error instead of scanning (on Windows, run Narvy in WSL).
- Templates whose Host header names an out-of-band or other outside domain are not run: the engine looks that name up before the request. A Host that is the target's name (with or without a port), `localhost`, an IP address or a random name still runs; the target's name with anything glued to it, or the target's URL, does not.
- Installing and refreshing the web templates no longer contacts the web engine vendor's version server. Narvy reads the latest templates release from GitHub and downloads it from GitHub. A refresh downloads nothing when the installed release is already the latest.
- The error for a loopback or private target (exit code 3) now shows how to allow a target you own: `SSRF_GUARD_ALLOW_HOSTS=host:port`. The README says it too.
- The text report of `web-scan` names the missing header: `HTTP Missing Security Headers: Content-Security-Policy` instead of the same title repeated.

## [1.3.16]

### Fixed

- Bundled analysis tools keep their state under Narvy's own folders: `~/.cache/narvy/tool-state/` (or `$XDG_CACHE_HOME/narvy/tool-state/`). `scan` and `doctor` no longer create folders named after these tools in your home. Only the tools' own environment changes; Narvy's `HOME` is untouched.
- The code engine's debug log, which quoted lines of the scanned code, is no longer written. Its settings file, which held a random user id that was never sent, moves under Narvy's folder.
- `web-scan` no longer asks the web engine's vendor for the latest versions on every scan. The templates are installed in `~/.cache/narvy/tool-state/web-engine/templates` by a separate step that sends nothing about the target, before the first scan, and again before a scan when they are more than 7 days old. The scan itself never checks for updates. If an update fails, the scan uses the templates already installed and prints a warning with their age. A templates folder installed before 1.3.16 is used until it is 7 days old, then replaced by Narvy's copy; a folder you set yourself is used as it is and never updated.
- A templates folder without templates in it (only empty folders) counts as missing: the templates are installed in Narvy's folder.
- The first `web-scan` on a machine without templates ran the passive set unfiltered, non-GET templates included. A passive scan now runs only from a filtered set. When the templates cannot be installed, `web-scan` stops with an error (exit code 4) instead of scanning; a passive scan also stops when no passive template is found, instead of running every template.
- The passive set keeps only templates whose requests all go to the target. A template that sent a value read from the target to another host (for example a key checked against its provider's API) is excluded.

## [1.3.15]

### Fixed

- Source scans: the coverage notice names every package whose language the scan does not analyse, at any depth: Dart packages (`pubspec.yaml` with code in `lib/` or `bin/`) in every mode, and Rust, Go, Python, Ruby, PHP, C# and JavaScript/TypeScript packages in an Android or iOS scan. A Flutter app in a subfolder of the repository (`app/`) is named; before, only a Flutter app at the scanned folder's root was. The packages of another app of the repository keep that app's own note.
- Build and CI tooling is not counted as unanalysed code: Ruby, Python and JavaScript in `scripts/`, `ci_scripts/`, `tools/`, `tool/`, `taskcluster/`, `website/`; a Gemfile that only pins build and release tools (CocoaPods, fastlane, Danger...); a `requirements.txt` of lint and test tools; a `pyproject.toml` with only `[tool.*]` tables; JavaScript config files (`*.config.js`, `.eslintrc.js`...). Folders named `Dependencies/` are vendored code. In an Android or iOS scan, `desktop/`, `linux/` and `windows*/` folders are not part of the app.
- A package at the scanned folder's root is named by the folders holding its code, not as "the repository root".
- A Flutter app under `plugins/` or `platforms/` is named.
- The C/C++ note looks at any depth (it stopped at 4 levels), skips test, fixture and sample folders (`test-fixtures/` included) and stub files (under 100 bytes, no code), and stops after 50,000 folders like the package walk.
- Test and sample folders: `test-fixtures` / `test_fixtures` are recognised.
- Source scans: when the coverage notice names code that was not analysed, `structural_coverage` is `partial` (JSON summary, SARIF `structuralCoverage`), with the lines in `unanalysed_code`. A scan that analysed everything stays `complete`. `--fail-on` is unchanged and works as for a Flutter APK: it fails on the findings, and the partial coverage does not exit with code 2.
- SARIF: the coverage lines of a source scan are written as tool notifications, like those of a binary scan.
- `--output gitlab`: a scan whose structural coverage is not complete carries a `warn` scan message (`Structural coverage: partial`) and one per coverage line.

### Changed

- `init-ci` templates (GitHub, GitLab, Bitbucket) install the exact version of the CLI that wrote them (`narvy-cli==1.3.15`).
- `.pre-commit-hooks.yaml`: the example `rev` is the current release tag.
- README and SETUP: on Windows, run Narvy in WSL. The native Windows instructions are removed.

## [1.3.14]

### Changed

- APK / AAB: a library at a vulnerable version is reported as Low and stays listed, with the reason "Vulnerable version present, call not verified."
- `--fail-on` still gates these libraries at their advisory severity: a critical library shown as Low fails `--fail-on high`.
- JSON keeps the previous severity in `original_severity` and the reason in `severity_reason` / `severity_reason_text`. SARIF carries them in the result properties, with level `note`.
- `--upload` and `upload-all` help, the empty `narvy scans` message, SETUP.md and the `init-ci` templates: free accounts include 3 uploads. `--upload-binary` help: needs a paid plan.

## [1.3.13]

### Breaking

- JSON / SARIF: code findings report `engine: "narvy-code"` (was the name of the underlying engine).
- JSON / SARIF: the fallback rule id of a code finding is `narvy-code-finding`.
- JSON: `web-scan` findings carry `source: "narvy-web"`.
- JSON: dependency coverage counters and reason codes are prefixed `vulndb_` (`vulndb_unreachable`, `vulndb_dependencies_unresolved`, `vulndb_unsupported_ecosystem`, `vulndb_stale_cache_served`, `vulndb_stale_cache`, `vulndb_dependency_cap`).
- JSON: the remediation of a dependency finding without a fix reads "No fixed version is listed by the vulnerability database yet".
- JSON: `host-audit` findings carry `engine: "Narvy host audit"`; `meta.auditor_version` replaces the previous version key; `scan_engine` is `Narvy host checks + hardening baseline`.
- SARIF: a `host-audit` finding without a location points to `host-audit`.
- The opt-in network lookup flag is now `--vulndb-api`.
- Environment variables renamed: `NARVY_VULNDB_DIR`, `NARVY_VULNDB_EXPORT_URL`, `NARVY_VULNDB_MAX_AGE_HOURS`, `NARVY_VULNDB_API_URL`, `NARVY_VULNDB_BATCH_API_URL`, `NARVY_ENGINE_JOBS`, `NARVY_ENGINE_MAX_MEMORY_MB`, `NARVY_ENGINE_TIMEOUT`, `NARVY_ENGINE_BATCH_FILES`, `NARVY_ENGINE_BATCH_THRESHOLD`. The old names are no longer read.
- The vulnerability database cache moves to `~/.cache/narvy/vulndb/` and the online lookup cache to `~/.narvy/vulndb_cache.db`; the first scan downloads the database again.
- Downloaded tools move to `~/.narvy/tools/decompiler-1.5.0` and `~/.narvy/tools/web-engine-3.5.1`; the first APK scan and the first `web-scan` download them again.
- `init-ci` templates install `narvy-cli>=1.3.13` and cache `~/.cache/narvy/vulndb` (`.narvy-vulndb/` on GitLab).
- The vulnerability database is downloaded from `https://narvy.io/api/v1/vulndb/export/<ecosystem>` and checked against its SHA-256; a download without a checksum is refused. A server set with `NARVY_VULNDB_EXPORT_URL` must send the `X-Narvy-Vulndb-Sha256` header.
- JSON: `web-scan` output no longer carries the web engine's raw `stderr`.
- JSON: `host-audit` findings carry an empty `reference`.
- The opt-in direct advisory lookup for Swift dependencies is removed: they are checked against the vulnerability database only.

### Changed

- `--vulndb-api` queries `https://narvy.io/api/v1/vulndb`.
- When the decompiler, the code engine, the web engine or the host audit fails, the CLI prints a short message and writes the raw output to a log file in `~/.narvy/logs/`, whose path it prints.
- `-v` / `--verbose` on `web-scan` and `host-audit` writes the raw engine output to `~/.narvy/logs/` instead of the terminal.
- iOS rule `IOS-BIN-RASP-001`: the description and the advice name no product.
- `narvy doctor` reports each component by its role.
- `web-scan` reports an error, not a clean result, when the web engine exits with an error and writes no result.
- `web-scan`: the technology detection finding is titled `Technology Detection`.
- iOS source scans: a code engine crash marks the structural pass as failed instead of complete.
- README, SETUP and CONTRIBUTING rewritten; the README demo is a scan of a published open source app.
- `NOTICE` holds only the license notice the reused code requires.
- Dependency findings: the severity note reads "Rated with the reviewed advisory severity instead of the highest mirror score."
- `web-scan` no longer prints a TLS warning for its own probe requests.
- The telemetry notice names the OS family, which is what is sent, not the OS version.

## [1.3.12]

### Added

- Backend access-control checks for Supabase and Firebase apps: tables without Row Level Security, permissive policies and security rules, secrets behind a public build prefix, a committed `service_role` key, paid AI APIs called from client code or from unchecked server functions. Rule ids `BAAS_*`, engine `baas`.

### Changed

- The unmodified shadcn/ui chart component is reported as Info.
- Flutter Firebase config files are client code: their web key is worded as a public client key.

## [1.3.11]

### Added

- Dart / Flutter dependencies: `pubspec.lock` in the dependency check and the SBOM (`pkg:pub/...`), against the local database.

### Fixed

- A scan in which a part did not run never prints "No issues found"; it lists what was not covered (`summary.not_covered` in JSON).
- `narvy db update` on an empty cache exits 4 and names the command to run; SCA notes give the exact `db update` command.
- Flutter manifest placeholders are no longer listed as package roots.
- Narrow terminals wrap the file path instead of cutting it.

## [1.3.10]

### Security

- Every downloaded tool is pinned to one version and one SHA-256 per platform, checked before extraction; no fallback to an unchecked copy.
- Installs are atomic, and archive entries or links that leave the install folder are refused.

### Changed

- The first APK scan downloads its tools in parallel and shows size, progress and verification.

### Fixed

- Flutter and React Native apps: the parts not analysed (Dart code, JavaScript bundle) are listed and structural coverage reads `partial`.
- `libapp.so` is the app's own code; `libappmodules.so` and `App.framework` next to `Flutter.framework` too.
- Findings that rest only on strings of compiled Dart or a JavaScript bundle are lowered to LOW and marked for review.

## [1.3.9]

### Changed

- Usage telemetry is opt-in.
- Finding titles use the rule's short title or the first sentence of its message; the recommendation is the advice part of the message.

### Added

- Rules for user input compared with a hardcoded credential (Java, Kotlin).
- Windows ARM64 and 32-bit Python: the scan says the structural pass did not run.
- Public CI and `CONTRIBUTING.md`.

### Fixed

- One finding instead of two for a `shell=True` call.
- The lookup cache falls back to the system temporary directory on Windows.

## [1.3.8]

### Added

- `--upload` sends the CLI version.

### Fixed

- Source scans: app packages named `test`, `vendor`, `build` or `dist` under a production source root are scanned; real test source sets stay excluded or lowered.

### Changed

- Every request the CLI makes on its own behalf uses the User-Agent `narvy-cli/<version>`.

## [1.3.7]

### Fixed

- App inventory: Xcode projects, XcodeGen specs, demo and sample apps, build-output folders and cross-platform app folders are told apart correctly; the main app is the one scanned.
- Config-secret pass: a symbolic link no longer drops a batch, and any engine error there makes the scan degraded, never clean.

### Changed

- The config-secret pass reads configuration files only (3 to 7 s instead of 19 to 69 s).
- Secret masking follows narvy.io; `web-scan` masks the response bodies it reports.

## [1.3.6]

### Security

- Secret values in configuration lines are masked whole; `web-scan` masks credentials found in exposed files and responses.

### Added

- Secret rules for `.env`, YAML, `.properties`, INI / conf and compose files.

### Fixed

- iOS repositories with root build tooling are scanned as iOS.
- React Native, Capacitor and Flutter apps: the `android/` shell is scanned with the app.
- Generated and minified JavaScript bundles no longer produce code-pattern noise; secrets there are still reported.

### Changed

- One scan analyses one app; other apps in the tree are named with the command to scan them.

## [1.3.5]

### Security

- Secret values are masked everywhere in the output, with a short prefix/suffix, the length and a SHA-256 fingerprint.

## [1.3.4]

### Fixed

- Precision fixes: public keys named `*PUBKEY`, Java zip-slip, iOS UserDefaults setting names, Python deserialization request sources.

## [1.3.3]

### Fixed

- Dependency check: JS, Cargo and Go workspace members are read again; one dependency per package@version, with every manifest listed.

### Changed

- `--fail-on`: Info never fails the build; `any` means Low and above.
- `--upload` says when an app was reactivated.

## [1.3.2]

### Changed

- `--upload --fail-on`: findings your team dismissed in Narvy no longer fail the build.
- Dependency findings get the same severity calibration as narvy.io (`severity_advisory`, `severity_calibration` in JSON).
- `init-ci` templates install `narvy-cli>=1.3.2`; Bitbucket also runs on pull requests.

## [1.3.1]

### Added

- `scan --upload --app`, git remote and branch sent with the upload, `package_id` for APK/AAB/IPA, `version_source` and relative manifest paths on dependency findings, `summary.sca_coverage`.
- `scans`: App ID column. `NARVY_API_TOKEN` alias.
- `init-ci` templates add `--upload` when `NARVY_TOKEN` is set.

### Fixed

- One finding per package version across manifests; SCA coverage `degraded` on a stale database copy.
- `--upload` sends the repository name as app name and never a local-path remote; the token is checked before the scan.
- `cloud-scan` (AWS): failed checks count in `checks_skipped` and make coverage `partial`.

### Changed

- Dependency findings use CWE-1395 (CWE-1035 secondary).
- Code finding severities follow narvy.io: ERROR is HIGH, WARNING is MEDIUM, INFO is LOW.
- Secret masking of 8 to 19 character values shows 2 characters at each end.

## [1.3.0]

### Added

- `cloud-scan --upload`, `cloud-scan --provider gcp`, `cloud-scan --profile`, `scans --status cancelled`.
- `scan --offline`, `narvy db update` and `narvy db status`.
- `narvy sbom` (CycloneDX 1.6, optional Ed25519 signature), `narvy verify-sbom`, `narvy cbom` with a post-quantum score.
- `scan --output gitlab` (GitLab SAST report).
- `store-check`: four Google Play policy changes effective 2027-01-27; VpnService declaration.

### Changed

- Dependency check: matched locally against a downloaded vulnerability database; nothing about your dependencies is sent. The network lookup stays available as an option.
- `cloud-scan` runs the same AWS checks and severities as the Narvy platform.
- `store-check` summary uses real plurals; report version 0.3.0.

## [1.2.1]

### Fixed

- `store-check`: each check has a title per status, citing the value read.

### Changed

- `store-check --json`: the rule text moves to `requirement`; `title` describes the result.

## [1.2.0]

### Added

- `narvy store-check`: Google Play and App Store upload requirements for APK, AAB, split APKs and IPA, offline, in English and French.

### Changed

- Secret findings say "potential" and "not tested"; values are masked in every output.

## [1.1.5]

### Changed

- The dependency check queries Narvy's EU-hosted vulnerability database; batch requests, a 20,000 dependency cap and pacing.

### Fixed

- A dependency check without a usable answer is INCOMPLETE, never clean; unverified dependencies are counted.
- APK scans size the decompiler heap per app and retry once on memory errors instead of refusing.
- Container memory limits and Windows available memory are read correctly.
- JSON and SARIF say whether the structural pass completed.

## [1.1.4]

### Fixed

- APK scans: the structural pass no longer misses the app's files through symlinks or a parent VCS folder.
- Secrets detected by variable name only are graded by their value.

### Changed

- The end-of-scan line counts the rules executed per engine; the summary table groups hits per rule and file (`--no-group`).

## [1.1.3]

### Fixed

- APK scans run with a smaller heap instead of refusing on low memory; macOS free memory is read correctly.
- A failed structural pass is reported incomplete, never clean.

## [1.1.2]

### Added

- `python -m narvy`, with a one-time PATH hint.

### Fixed

- The code engine is found in an off-PATH user install.
- macOS and ARM Linux Java runtime layout; Windows paths with spaces; UTF-8 tool output on Windows.
- SCA checks every version of a package in a lockfile; yarn berry resolutions are read correctly.
- Taint rules run in a single worker so no result is dropped.

### Changed

- Community rule precision round (PHP, JavaScript, Go, Java, Python, Ruby).

## [1.1.1]

### Added

- Flask cookie checks, unreadable path warnings, `scan --format` alias.

### Fixed

- Narvy's own reports are never scanned; upload and web-scan messages name the right server and reason; JSON `tool` field.

## [1.1.0]

First release of the community rule set; the 1.0.x previews were withdrawn.

### Added

- PHP, Python and Ruby rules; web repositories with an iOS app in a subdirectory; dashboard link after `--upload`; CI progress lines; telemetry.

### Changed

- Framework-specific rules and C#/.NET code rules run on Narvy paid plans.
- Distinct exit codes (0 to 4).
- The structural pass is capped at 4 workers and a memory ceiling.

### Fixed

- Deterministic PHP results, PHP command injection, private-key and entropy false positives, cancelled scans leaving workers behind, offline stalls, `web-scan --active` timeouts, exit codes for corrupt files and invalid targets.
