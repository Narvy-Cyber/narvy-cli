# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.10]

### Security

- Every tool the CLI downloads and runs is pinned to one exact version and
  one SHA-256 per platform (Linux x64/arm64, macOS x64/arm64, Windows x64):
  jadx 1.5.0, the Java runtime (Temurin 17.0.21.1+2, a fixed release
  instead of "latest") and nuclei 3.5.1 (also Linux arm/386, Windows 386).
  The hash is checked on the downloaded file before anything is extracted.
  On a mismatch nothing is installed, the file is deleted and the scan stops
  with the expected and actual hashes; there is no fallback to an unchecked
  copy. A platform without a pinned build gets a clear message to install
  the tool itself.
- Installs are atomic: extracted to a staging folder, then moved into place
  with a marker naming the verified archive. A jadx or nuclei left by an
  older CLI is reused only when the files that run match their pinned
  hashes; otherwise it is downloaded again. A Java runtime left by an older
  CLI (unpinned) is not reused.
- Archive entries and links that would land outside the install folder are
  refused, including an entry whose parent path goes through a symbolic link
  (in the archive, listed before or after it, or already on disk), such as
  the chain `a -> .`, `a/b -> ..`, `b/evil`.

### Changed

- First APK scan: jadx and the Java runtime are downloaded in parallel, with
  their size, progress and a "SHA-256 verified" line, instead of a silent
  wait behind "Decompiling APK...". `web-scan` shows the same for nuclei.
- The Java runtime now comes from the Temurin GitHub release
  (github.com); api.adoptium.net is no longer contacted.

### Fixed

- Flutter and React Native apps: the scan now says which part of the app it
  did not analyse. On an APK, the Dart code (`lib/<abi>/libapp.so`) and a
  React Native bundle (`assets/index.android.bundle`, Hermes bytecode or
  plain JavaScript) are not decompiled; on an IPA, the Dart code
  (`Frameworks/App.framework/App`) is read for strings only and a
  `.jsbundle` is not read. Each part gets one line in the terminal
  COVERAGE NOTICE, in JSON (`summary.uncovered_surfaces`,
  `summary.structural_coverage.compiled_bundles`) and in SARIF
  (`invocations[0].toolExecutionNotifications`, `run.properties`), and
  structural coverage reads `partial` instead of `complete`.
- `libapp.so` was listed as a "[Third-party/bundled library]". It is the
  app's own Dart code compiled ahead of time, recognised by the Dart snapshot
  symbols it exports (not by its name). It is no longer checked for NX,
  RELRO or a stack canary: it is written by the Dart compiler, imports no
  symbol, has no relocation and holds no C code, so these C/C++ toolchain
  checks do not apply and the developer cannot change them. PIE and RPATH
  are still checked; every other native library keeps all five checks.
- `libappmodules.so` (React Native, new architecture) is now counted as the
  app's own native code; it was matched as third-party by its name prefix.
- On an IPA, `App.framework` next to `Flutter.framework` is the app's own
  code, no longer tagged "[Unconfirmed Origin]".
- A finding that rests only on the strings of compiled Dart code or a
  React Native bundle is lowered to LOW, named "[Strings only] ...", and
  marked for review (`review`, `original_severity`, `severity_reason` in
  JSON and SARIF). An execution claim, a hard-coded secret value, a
  TLS / certificate validation bypass and the binary header checks (Mach-O
  PIE, canary, ARC, code signature; ELF build flags) are never lowered.

## [1.3.9]

### Changed

- Usage telemetry is now opt-in: nothing is sent unless you run
  `narvy telemetry on` or set `NARVY_TELEMETRY=1`. `DO_NOT_TRACK=1` and
  `NARVY_TELEMETRY=0` keep it off whatever else is set. An existing
  `~/.narvy/config.json` that never had `narvy telemetry on` is now off.
- Finding titles: the rule's own short title, else the first sentence of
  its message, never a message cut at 120 characters in the middle of a
  word. 168 rules got a short title.
- The recommendation of a structural (Semgrep) finding is the advice part
  of the rule message ("Use ...", "Validate ..."); the rest is the
  description. A rule message with no advice sentence has no separate
  recommendation, so the same text is no longer printed twice. In SARIF,
  `fullDescription` falls back to the description.
- Rule notes no longer mention the hosted dashboard's "show all" view.

### Added

- `android-hardcoded-credential-compare` (Java) and
  `android-hardcoded-credential-compare-kotlin`: text typed by the user
  compared with a hardcoded string that reads as a credential
  (`input.getText().toString().equals("...")`), CWE-798. The value is never
  printed.
- Windows ARM64 and 32-bit Python: semgrep has no build there, so it is no
  longer a dependency on Windows ARM64. The scan, `narvy doctor` and the
  JSON `structural_coverage` note say that the structural pass did not run
  and why; pattern, taint, dependency and native-library checks still run.
- Public CI: pytest on Linux and a real source scan on Windows
  (`.github/workflows/tests.yml`).
- `CONTRIBUTING.md`.

### Fixed

- `subprocess-list-arg-tainted` no longer fires on a `shell=True` call, which
  `subprocess-shell-true-with-var` already reports (one finding instead of
  two on the same line).
- The OSV response cache falls back to the system temporary directory
  (`tempfile.gettempdir()`) instead of `/tmp`, which does not exist on
  Windows.
- `tools/ci/platform_check.py` no longer fails on the Windows runner console
  (cp1252) when it echoes CLI output.

## [1.3.8]

### Added

- `--upload` sends the CLI version: the `/api/v1/ingest` body carries
  `cli_version` (the installed narvy-cli version), so the uploaded scan states
  which CLI produced it. Earlier versions sent nothing and their uploads state
  no engine version.

### Fixed

- Source scans: a package of the app named `test`, `tests`, `vendor`,
  `build` or `dist` under a production source root
  (`src/main/java/com/acme/app/test/`, `src/main/kotlin/...`, SwiftPM
  `Sources/<Target>/`) is the app's own code. A finding there was missing
  (semgrep's default ignore list drops those folder names at any depth, and
  the web pass excluded `vendor` / `build` by bare name), and one in a
  package named `fixtures` or `mocks` was lowered to LOW as test code. Real
  test source sets (`src/test`, `src/androidTest`), a root `build/` or
  `vendor/`, Go and PHP `vendor/` and vendored C under a SwiftPM target stay
  excluded. A production flavor or build type (`src/release/java`,
  `src/dev/java`) is read like `src/main`; a `<name>Test` source set
  declared as a flavor or build type in a `build.gradle(.kts)` (`abTest`)
  is production code. Known test source sets (`androidTest`, `testDebug`,
  `integrationTest`...) and an undeclared `<name>Test` set are lowered to
  LOW like test code, never removed (`testDebug` and `integrationTest` were
  reported at full severity). APK / AAB scans: every package
  of the decompiled app is scanned, `test` and `vendor` included (an APK
  has no test source set). A project with its own `.semgrepignore` keeps it. Needs the
  pinned semgrep 1.152; with another semgrep version the scan behaves as in
  1.3.7.

### Changed

- Every request the CLI makes on its own behalf goes out with the User-Agent
  `narvy-cli/<version>` (was `python-requests/<x.y.z>`): Narvy API (whoami,
  upload, ingest, scans), usage telemetry, jadx / JRE / nuclei downloads,
  GitHub advisory lookups, Lynis download, GCP and AWS API calls (AWS:
  appended to the boto3 User-Agent). The OSV client already did. Requests to
  a web target being scanned keep the browser User-Agent.

## [1.3.7]

### Fixed

- App inventory (one scan = one app):
  - An Xcode project whose targets cannot be read, or an XcodeGen spec
    (`project.yml` with `targets:` or `include:`) with no `.xcodeproj`, is an
    app identified by its folder. It gets the "another app" note when it is
    not the scanned app. Both were not counted, so their findings went into
    the scanned app with no note. A project whose targets are all frameworks,
    libraries or legacy / aggregate targets is not an app, and a
    `project.yml` that is not an XcodeGen spec (spaCy, CI tooling) is not an
    Xcode project.
  - Test-host, demo and sample apps are recognised by their last word, not
    by substrings: Test, Tests, Tester, Demo, Sample, Example, Playground,
    Host... (after App, UI, iOS). `Contest`, `Latest`, `Attestation` and
    `TestFlight` are app names. An app with an applicationId or bundle id is
    auxiliary only when its name AND its id say so (the id judged the same
    way on its last word, without Example): a `rider` module shipping
    `com.acme.rider.demo` and a `DriverDemo` target shipping `com.acme.driver`
    are apps, `com.example.shop` and `com.withsecure.example.sieve` are apps,
    a `RiderDemo` module shipping `com.acme.rider.demo` is a demo. A name
    that starts with Sample, Demo, Example or Test as a whole word
    (`SampleBrowser`, `DemoShop`) is auxiliary too; `TestFlight` is not.
  - The scanned app is the main one, not the first in path order: the app
    with the most source files, then one with a readable bundle id or
    applicationId, then one with no auxiliary word, then path order. A sample
    app placed before the product (`SampleBrowser/` next to `firefox-ios/`)
    no longer takes its place.
  - A folder named like build output (`www/`, `build/`, `dist/`, `target/`,
    `out/`, `coverage/`, `platforms/`, `plugins/`, `fastlane/`) is read when it
    holds an app identity up to 3 levels down (300 folders read): an Android
    applicationId, an Xcode or XcodeGen app, or a web app's `package.json`.
    An app kept there is another app with its note, and is never analysed
    ahead of an app at a regular place. Without such an identity the folder is
    still skipped. `node_modules/`, `Pods/`, `Carthage/`, `vendor/`,
    `DerivedData/` and virtualenvs are always skipped.
  - A cross-platform app owns its `android/`, `ios/`, `www/`, `build/`,
    `dist/`, `platforms/` and `plugins/` folders: Cordova's generated
    `platforms/ios` and `platforms/android`, a Capacitor `www/package.json`
    copy and a Flutter `build/ios` copy are the same app, not other apps.
- Android and iOS source scans, config-secret pass:
  - A configuration file that is a symbolic link made semgrep reject the
    whole batch of 400 files: 0 findings and a clean result. Links are not
    handed to semgrep (the file they point to is read where it lives, under
    the scan root), and any semgrep error in that pass makes the scan
    degraded (coverage notice, `--fail-on` exit 2), never clean.
  - The pass reads what the whole-tree pass read: the root `.semgrepignore`
    is applied, `test/` and `tests/` are skipped (semgrep's default), and the
    files of a folder named `.env/` (`.env/local`) are read.

### Changed

- Android and iOS source scans: the config-secret pass reads only the
  configuration files (`.env`, YAML, `.properties`, INI / conf) instead of
  the whole tree. Findings are unchanged on the repositories measured; the
  pass took 19 to 69 s and now takes 3 to 7 s. A whole Android or iOS source
  scan is back to its 1.3.5 duration (37 to 46 s on the three repositories
  measured; 1.3.6 took 51 to 80 s).
- `narvy/secret_presentation.py` follows narvy.io again: the config-line
  masking of 1.3.6, the masking of credential assignments in stored HTTP
  responses, and Discord webhook URLs recognised as a secret format (the whole
  URL is masked). `narvy web-scan` masks the bodies it reports with that same
  HTTP masking (a key in a query string inside code, `password=...` with
  punctuation), then with its own config-file forms; an INI value ends at
  `; ` or an inline comment.

## [1.3.6]

### Security

- Secret values in configuration lines are masked whole, as on narvy.io: a
  value starting with `#` or `##` (`API_SECRET=#...`), a base64 key starting
  with `/`, and a value containing `***` or `...`. The description used to
  name only the part before `#` (wrong length and fingerprint), or no value.
- `narvy web-scan`: credentials a site exposes are masked in the JSON report,
  in the response body and in the extracted results nuclei copies into a
  finding. They were in clear. This covers `.env`, `.properties` and INI
  `key = value` lines (AWS credentials, `config.ini`), credential assignments
  anywhere in a body (`DB_PASSWORD=...`, `"auth_token": "..."`), npm registry
  tokens (`//host/:_authToken=`), PHP `define('DB_PASSWORD', '...')` /
  `AUTH_KEY` / salts (`wp-config.php`) and the user and password of a URL
  (`https://user:password@host`). For a template that exposes credentials,
  each extracted result is masked whole.

### Added

- Secrets in repository configuration files, the narvy.io rules: `.env`
  (`dotenv-credential`, including a value that starts with `#` and a base64
  `SESSION_KEY`), YAML (`yaml-config-credential`), `.properties`
  (`properties-credential`), INI / conf (`ini-config-secret`) and compose
  `environment:` entries (`compose-env-secret`). Placeholders, variable
  references, comments, URLs and template files (`.env.example`...) are not
  reported. They run on web, Android and iOS source scans.

### Fixed

- An iOS repository with a `Gemfile` or `package.json` that only pins build
  tooling (fastlane, CocoaPods) at the root and its Xcode projects in
  sub-folders (up to 4 levels) is scanned as iOS. It was scanned as web
  source. A real web app at the root (Rails routes or `config.ru`, Express,
  Django...) stays web.
- React Native, Capacitor and Flutter apps: the `android/` shell is scanned
  with the JavaScript code and `ios/` (it only got a note). The app is
  uploaded as one app.
- Generated React Native bundles (`index.android.bundle`, `main.jsbundle`,
  Hermes `.hbc`) are no longer read. In a minified JavaScript file (most lines
  of 2000+ characters, or at least 5 lines and 10 KB with a median line over
  200 characters) only code-pattern findings are left out, with a note giving
  their number; a secret there is still reported.

### Changed

- One scan analyses one app, as on narvy.io. Apps are told apart by their
  identity: Android applicationId, iOS bundle id of an application target, web
  app folder (package name). Two Android apps of one Gradle build, two iOS
  apps, two web apps, a web app and an iOS app, a native app and a React
  Native app: the scan analyses one, reports nothing located in the others,
  and a note names each of them with the `narvy scan` command for it. Phone
  and Wear modules sharing an applicationId are one app; library, framework,
  test-host, demo and sample targets are not apps; `examples/` and `samples/`
  folders are ignored. The whole tree is searched (up to 50,000 folders; past
  that bound a note says the search stopped). 1.1.0 scanned a nested iOS
  project as a second surface and uploaded it as a second app.

## [1.3.5]

### Security

- Secret values are masked everywhere they appear in the output (JSON, SARIF,
  GitLab, HTML): unquoted values (YAML, `.env`), cut values, values copied into
  other findings, URL passwords and PEM blocks. A finding keeps a short visible
  prefix/suffix, the length and a SHA-256 fingerprint.

## [1.3.4]

### Fixed

- Secrets: a high-entropy value whose name ends in `PUBKEY` / `PUB_KEY` (a
  public key) is no longer reported. Names like `SIGNING_SECRET_KEY` still are.
- Java zip-slip: the rule needs a real zip or jar entry (`getNextEntry()`,
  `getNextJarEntry()`, a `ZipEntry`/`JarEntry` variable, loop or parameter) and
  accepts a braceless `if (...) throw` check. A plain `File` is no longer
  reported.
- iOS UserDefaults (Swift and Objective-C): setting names such as
  `passwordMinLength` or `tokenExpiryInterval` are no longer reported as
  sensitive data.
- Python deserialization (pickle, marshal, jsonpickle, shelve, zipfile
  extractall): `request` counts only as request input (`body`, `data`, `GET`,
  `POST`, `files`, `args`, `form`, `json`...). `request.session`,
  `request.user` and `request.META` are no longer reported;
  `self.request.POST` now is.

## [1.3.3]

### Fixed

- Dependency check: `packages/` folders are read again. JS workspaces (npm,
  yarn, pnpm, Lerna, Nx, Turborepo) lost the dependencies of their members.
  The members declared in `package.json` `workspaces`, `pnpm-workspace.yaml`,
  `lerna.json`, Cargo `[workspace] members` and `go.work` are read even in a
  folder the walk skips. A package@version found in the root lockfile and in
  member manifests is one dependency; a finding lists every manifest that
  declares it (`sca.manifests`). A NuGet restore folder named `packages/` is
  still skipped.
- `package-lock.json`: the lock entry of a workspace member (`packages/a`) is
  no longer read as a dependency named `packages/a`.

### Changed

- `--fail-on`: an Info finding never fails the build, `any` means Low and
  above (the narvy.io gate rule). Low findings fail `--fail-on low`.
- `scan --upload`: the upload line says `reactivated` when the scan brought
  back an app removed in Narvy, and how it was matched.
- Info findings stay in the upload (narvy.io keeps them out of the default
  view). Locked by a test; 1.3.2 already sent them.

## [1.3.2]

### Changed

- `scan --upload --fail-on`: findings your team dismissed in Narvy (false
  positive, accepted risk, won't fix) no longer fail the build. The CLI
  reads them from the `dismissed` field of the upload response and prints
  how many it left out. Without `--upload`, or when the server does not
  send that field, the gate uses every local finding as before. A failed
  upload still exits 4 before the gate runs. Reports and the upload itself
  keep every finding.
- Dependency findings of a source scan get the same severity as on
  narvy.io: the platform's calibration is ported as is
  (`narvy/sca/severity_calibration.py`). A CVE fixed by a release that the
  declared range already admits does not set the severity, and a package
  whose CVEs are all in that case is Low (morgan@1.9.0 with `^1.9.0`: Low,
  was Critical). Also ported: the GitHub-reviewed advisory rating, the
  local or physical attack vector cap (Medium), dev-only dependencies
  (Low) and Go packages whose affected import path is not imported (Low).
  Not ported: the build-only scope (lockfile graph) and the advisory
  preconditions (proxy-addr, ws, nanoid). The advisory's own rating is kept
  in `severity_advisory`, the reasons in `severity_calibration`.
- `init-ci` templates install `narvy-cli>=1.3.2`. The Bitbucket template
  also runs on pull requests (`pull-requests: '**'`, same step), and
  `init-ci` says when each template runs.

## [1.3.1]

### Added

- `scan --upload --app NAME_OR_ID`: adds the results to an existing app.
  Without it, the upload sends the git remote (credentials stripped) and
  branch of the scanned folder when it is the root of a checkout, and the
  platform matches the app on the remote, then on the folder name with and
  without an archive suffix (`-main`, `-<sha>`...).
- `scans`: App ID column.
- `scan --upload` prints the app ID and how the platform matched it (package
  id, repository, name, cloud account, `--app`, or new app); no qualifier
  when the platform does not say.
- `scan app.apk|app.aab|app.ipa --upload` sends the package name from the
  decoded manifest, or CFBundleIdentifier from Info.plist, as `package_id`,
  so the server can match the results to an app with the same package id.
  Source scans send no `package_id`.
- Dependency findings (SCA) carry `version_source`: `lockfile`,
  `declared_exact` (exact pin in a manifest) or `declared_range` (lower bound
  of a range such as `^0.4.0` in package.json, composer.json or Cargo.toml).
  A `declared_range` finding says the installed version may be newer. The
  platform applies the same default view as for its own scans.
- Source-scan dependency findings name their manifest or lockfile by its
  path relative to the scanned folder (`backend/package.json`, was
  `package.json`), with `/` separators, never absolute.
- `scan --upload` sends the dependency check status as
  `summary.sca_coverage` (`complete`, `partial`, `degraded` or `none`).
  The platform closes dependency findings missing from an upload only when
  it is `complete`; no earlier CLI sent it.
- `NARVY_API_TOKEN` is read as an alias of `NARVY_TOKEN` (used when
  `NARVY_TOKEN` is not set).
- `init-ci` templates (GitHub, GitLab, Bitbucket): the scan adds `--upload`
  when a `NARVY_TOKEN` secret or variable is set. The comments say that
  `--upload` needs a paid plan. The GitLab template installs `narvy-cli>=1.3.1`. The Bitbucket template
  now caches the OSV database.

### Fixed

- A package version declared in several manifests is reported once, on the
  manifest the platform's own scan picks: the first one in a top-down walk
  (the root before its subfolders), unless another one has a stronger
  version proof (lockfile, then exact pin, then range). A lockfile drops
  the manifest versions of its directory and the ones below it that it
  locks, and any declared range there (`package.json`, `composer.json`,
  `Gemfile`), as the platform does.
- SCA coverage is `degraded` (was `partial`) when results came from a
  stale vulnerability database copy.
- `scan . --upload` sent "." as the app name; it now sends the directory
  name. The SBOM and CBOM component name had the same issue.
- `scan --upload` from the root of a git checkout with a remote sends the
  repository name (last path segment of the remote, without `.git`) as the
  app name, not the clone directory: Bitbucket (`build`), Azure Pipelines
  (`s`) and CircleCI (`project`) sent the same name for every repository.
- A local-path remote (`C:/...`, `\\server\...`, `/srv/...`) or a `file://`
  remote is no longer sent as `git_remote`.
- `scan --upload` checks the token before the scan: a rejected token
  (401), an account the server refuses (403, with the server's reason,
  for example an expired subscription), a missing login or an unreachable
  server exits 4 before scanning instead of after.
- After a local scan, a logged-in user is told to add `--upload`, not to
  run `narvy login`.

- `cloud-scan` (AWS): a WAF error (regional or global), an S3 bucket ACL
  error, an IAM login profile error, a CIS 1.2 MFA error or a CIS 1.3
  credential report error was logged and dropped, and the scan reported
  `coverage: complete, checks_skipped: 0`. Each one now counts in
  `checks_skipped` with its reason in `coverage.errors`, coverage is
  `partial`, and `--fail-on` exits 2 when nothing else breached.
- Upload "asset limit reached" (402): says which app it looked for and how to
  target one with `--app`.
- SCA summary: one count, distinct advisories.

### Changed

- Vulnerable-dependency findings name CWE-1395 (Dependency on Vulnerable
  Third-Party Component), with CWE-1035 as secondary, as narvy.io does (was
  CWE-1104). An iOS advisory's own CWE (curated list, GitHub) is kept in
  `sca.advisory_cwe`.
- Code findings use the same severity mapping as narvy.io: a Semgrep rule
  of severity ERROR is reported HIGH (was CRITICAL), WARNING is MEDIUM (was
  HIGH), INFO is LOW (was MEDIUM). A `--fail-on` threshold therefore trips
  on fewer structural findings than in 1.3.0. Pattern rules and SCA keep
  their own severities.
- `login`, `scans` and the upload line show the plan by its public name
  (`Pro`, not `titan`).
- SETUP.md: PyPI install (`pipx install narvy-cli`), `narvy-cli[...]`
  extras, Python 3.10+, `scans` documented as available, exit codes 3 and
  4, `NARVY_TOKEN` for CI. README: `NARVY_TOKEN` and the OSV cache
  directory (`XDG_CACHE_HOME`, `NARVY_OSV_DB_DIR`).
- Secret masking, same as the platform: a value of 8 to 19 characters shows
  its first 2 and last 2 characters and the description gives its length
  (fully masked before). Below 8 characters the value stays fully masked;
  from 20 characters, first 4 and last 4 as before.

## [1.3.0]

1.2.2 was not published on its own; its changes ship in 1.3.0.

### Added

- `cloud-scan --upload`: sends the findings and the scan metadata (provider,
  account or project id, coverage status and count) to your Narvy dashboard.
  Never a credential: the body is built from an allow-list of finding
  fields, and an upload is refused when any of its text carries a secret of
  the credentials the scan used (AWS key id, secret and session token from
  the boto3 chain, profile and SSO included; Google access and refresh
  token), a credential environment variable value, or a credential shape
  (AWS key id, private key, `ya29.`, `GOCSPX-`, `1//`).
- `cloud-scan --provider gcp`: GCP project posture checks with Application
  Default Credentials (`--project`, else the gcloud project). A check whose
  API answers permission denied, 429, 5xx or nothing is reported as PARTIAL
  coverage, never as clean; a 404 (service not enabled or not in use) is not
  a gap.
- `cloud-scan --profile`: AWS named profile (SSO and assume-role profiles).
- `scans --status cancelled`: lists scans their user cancelled on the
  platform; shown dimmed in the table.

### Changed

- `cloud-scan` runs the same AWS checks and severities as the Narvy
  platform (one fixed severity per check, with its reference); the JSON
  output adds `provider`, `account_id` and `findings`.

- Dependency check (SCA): dependencies are matched locally against the
  public OSV database. No package name or version is sent. For each
  ecosystem a scan needs, the CLI downloads
  `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`
  (the request names the ecosystem only), checks it (size, md5, zip
  integrity), stores it as SQLite in `~/.cache/narvy/osv/` with a sha256
  checked on each use, and downloads it again when older than 24 hours.
  A failed refresh keeps the previous copy and the scan reports its age; a
  copy older than 7 days is not used and the check is reported INCOMPLETE
  (exit 2 with `--fail-on`). A damaged file is moved aside as
  `<ecosystem>.db.corrupt` and downloaded again. npm is about 220 MB to
  download and 301 MB on disk; a refresh needs about 820 MB free while it
  runs.
- NuGet and crates.io package names match case-insensitively, as on
  api.osv.dev.
- An error inside the dependency check reports it INCOMPLETE (exit 2 with
  `--fail-on`) instead of skipping it.
- The network lookup of earlier releases (Narvy's EU mirror, or
  `OSV_API_URL`) is available with `narvy scan --osv-api`, off by default.
  It prints a warning that dependency names and versions are sent.
- `init-ci --github` caches `~/.cache/narvy/osv` (one key per UTC day);
  `init-ci --gitlab` caches it in `.narvy-osv/`.
- `narvy store-check`: the summary line uses real plurals in English and
  French ("1 blocker, 2 warnings", "0 bloquant, 2 avertissements") instead
  of "blocker(s)".
- The store-check report's `tool_version` is `0.3.0`. Results of the checks
  present in 1.2.1 are unchanged, except `PLAY-PERMISSION-DECLARATION` on
  apps that declare a VpnService.
- README rewritten (install, quick start with real output, what each
  command sends), store-check demo, PyPI summary and project URLs.

### Added

- `narvy scan --offline`: nothing leaves the machine (no database or tool
  download, no usage event, no GitHub advisory lookup; `--upload` is
  refused). An ecosystem with no usable cached copy is reported not checked
  (SCA INCOMPLETE). An APK scan without jadx or Java installed skips the
  code analysis, reported not run (exit 2 with `--fail-on`); `narvy doctor`
  installs them while online.
- `narvy db update [--ecosystem ...] [--all]` and `narvy db status`.
- `narvy sbom`: CycloneDX 1.6 SBOM of a source directory, APK/AAB or IPA,
  built offline from the dependencies the dependency check reads. Licenses
  only where recorded locally (package-lock.json, node_modules,
  composer.lock). `--sign-key` signs it with Ed25519 (JSF); unsigned
  otherwise, and said so. Signing needs `pip install 'narvy-cli[sign]'`.
- `narvy verify-sbom`: checks the signature; `--public-key` also checks the
  signer. Exit 1 when unsigned, modified or signed by another key.
- `narvy cbom`: CycloneDX 1.6 CBOM, a basic open crypto inventory (source
  call sites, dex string constants, iOS crypto symbols) with a post-quantum
  readiness score per algorithm family. No score when no asymmetric
  algorithm is found. Post-quantum names shipped by a bundled Bouncy Castle
  are listed, not scored.
- `narvy scan --sbom FILE [--sign-key KEY] --cbom FILE` writes both after
  the scan.

- `narvy scan --output gitlab`: GitLab SAST report (`gl-sast-report.json`,
  security report schema 15.2.1) for `artifacts:reports:sast`, read by the
  merge request security widget and the pipeline Security tab. The
  `init-ci --gitlab` template uses it; GitLab ingests a report only from a
  job that succeeds, so the `--fail-on` exit code now fails a second
  `narvy_gate` job.
- `narvy store-check`: four Google Play policy changes that take effect on
  2027-01-27, each citing the Play Console Help article it comes from:
  - `PLAY-CONTACTS-PERMISSION`: an app that targets API 37+ and requests
    `READ_CONTACTS` needs a Play Console declaration explaining why the
    Android Contact Picker is not enough.
  - `PLAY-PRECISE-LOCATION`: `ACCESS_FINE_LOCATION` without the
    `onlyForLocationButton` flag needs the precise location declaration;
    from target API 37, one-time precise location must go through the
    location button. The flag passes the check.
  - `PLAY-FGS-GEOFENCING`: geofencing is no longer an approved foreground
    service use. A service of type `location` is reported as not
    determined, since its use is not in the binary.
  - `PLAY-CALL-LOG-VERIFICATION`: `READ_CALL_LOG` is no longer accepted for
    account verification by phone call. Reported as not determined when
    the permission is requested.
  Before 2027-01-27 (or the `--as-of` date) their titles start with
  "Required from 2027-01-27". None of them is ever a blocker: what Google
  requires (an approved declaration, or a use it no longer allows) cannot
  be read from a binary.
- `PLAY-PERMISSION-DECLARATION` now detects a `VpnService` (a service
  protected by `BIND_VPN_SERVICE` or with an `android.net.VpnService`
  intent filter): Google Play requires the VpnService declaration for it.

## [1.2.1]

### Fixed

- `narvy store-check`: a failed check was titled with the wording of the
  rule it failed, so the terminal printed contradictions such as
  `[BLOCKER] PLAY-TARGET-SDK: Target API level meets Google Play's current
  requirement`. Every check now has a title per status, in English and
  French, citing the value read when it helps: `Target API 33 is below
  Google Play's requirement (API 36)` on a failure, `Target API 36 meets
  Google Play's requirement (API 36)` on a pass, `Target API level not
  determined (targetSdkVersion unresolved)` when the binary does not settle
  it. Check ids, statuses, severities, messages and exit codes are
  unchanged.

### Changed

- `narvy store-check --json`: `title` keeps its shape (`{"en", "fr"}`) and
  now describes the result for its status. The rule text that `title`
  carried in 1.2.0 moves to a new `requirement` field (`{"en", "fr"}`), the
  same for every status. `tool_version` of the store-check report is
  `0.2.0`. A consumer that used `title` as a fixed label per check id
  should read `requirement` instead.

## [1.2.0]

### Added

- `narvy store-check <file>`: store readiness checks for an APK, AAB,
  split-APK set (`.apks`, `.xapk`, `.apkm`) or IPA against the Google Play
  and App Store upload requirements: target API level, 16 KB page size
  (ELF segment alignment and zip alignment of native libraries),
  `android:exported` on components with intent filters, debuggable builds,
  cleartext traffic, foreground service types, permissions that need a Play
  Console declaration, iOS SDK and minimum OS version, required-reason APIs
  against the privacy manifests, listed third-party SDKs without a privacy
  manifest, App Transport Security and purpose strings. Every finding cites
  the value read in the binary and the official page the rule comes from;
  a question the binary cannot settle is reported `not determined`, never
  guessed. Options: `--json` (both languages), `--lang fr`, `--as-of DATE`
  (store requirements are dated), `--fail-on warning`, `--verbose`. Exit
  codes: 0 no blocker, 1 blocker (or warning with `--fail-on warning`),
  3 file not analysable. The check runs offline, reads the archive in
  memory, writes nothing to disk and sends no telemetry. Python standard
  library only, no new dependency. It is not a security scan.

### Changed

- Secret findings are worded for what they are: "Potential secret: <kind>
  (format match, not tested)" or "(pattern match, not tested)". Narvy never
  tests a secret (no login, no API call, no revocation check). Findings
  carry `secret_confidence` (`likely` or `potential`) and `secret_tested:
  false` in JSON and SARIF. Public client keys shipped in app code (Firebase
  configuration, Google API keys restricted by design) are reported as
  Info.
- Secret values are masked in every output: console table, JSON, SARIF,
  the upload payload, raw tool output (`--verbose`) and log records. The
  wording and masking are the same as the Narvy dashboard, so dashboard
  fingerprints of uploaded findings do not change.

## [1.1.5]

### Changed

- The dependency check (SCA) now queries Narvy's EU-hosted vulnerability
  database, a mirror of OSV.dev, instead of api.osv.dev and api.github.com.
  It sends package names, ecosystems and versions only, never code, file
  paths or findings, and says so when it starts. `OSV_API_URL` points it
  at another OSV-compatible server; it accepts a base URL or, as before,
  the full `/query` URL. The batch URL now follows `OSV_API_URL` (it used
  to stay on api.osv.dev unless `OSV_BATCH_API_URL` was also set).
- iOS: the direct GitHub Advisory lookup is off by default. All 63 reviewed
  GitHub `swift` advisories are in OSV as `SwiftURL`, so the database above
  carries them. `NARVY_GITHUB_ADVISORIES=1` turns the direct lookup back on,
  and it now uses `GITHUB_TOKEN` when set (the rate-limit message already
  told users to set it, but it was not read).
- Batch pre-filter requests carry up to 1000 dependencies and stay under
  1 MB. A batch the server refuses as too large (HTTP 413) is split in
  halves and retried, down to a single dependency; one that is still
  refused is looked up on its own and counted unresolved if that fails.
- A scan now checks up to 20,000 unique dependencies (was 400, which left
  projects such as a Django app with a JavaScript front end reported as
  partial). Past that cap the check is still reported partial, with the
  number not queried. Requests to Narvy's database are paced to stay under
  its per-IP limits, so a very large project waits instead of being cut
  off by a rate limit; small scans are not slowed.

### Fixed

- A dependency check that got no usable answer is reported INCOMPLETE,
  never clean, in every case: server unreachable, 503 (database data older
  than 48 hours, or unavailable), 429 after one retry that honours
  `Retry-After` (at most 10 s), 400, 404 or an unreadable response. After
  the first such failure the rest of the run stops querying and counts the
  remaining dependencies as unresolved, with one log line for the outage
  instead of one per dependency. The end-of-scan message names the server
  and the reason.
- iOS libraries with no known source repository URL (most CocoaPods pods
  and embedded frameworks) were reported with 0 CVEs as if checked. They
  are now looked up by bare name (a few advisories are published that way)
  and counted as unverified in the SCA coverage note.
- Ecosystems the database does not carry are no longer sent (the server
  would reject the whole batch); those dependencies are counted as
  unverified.
- Results served from an expired local cache while the database was
  unavailable are now flagged in the coverage note.
- JSON output: `summary.sca_coverage` gains `dependencies_unverified`,
  `dependencies_from_stale_cache` and `vulnerability_db` (server host,
  database snapshot time and age when the server reports them, last error).
- Android: an APK scan is no longer refused for lack of memory. 1.1.2 to
  1.1.4 refused a 6,300-class app on a laptop with 1.1 GB free ("--max-mem
  4g asks JADX for 4.0 GB of Java heap ... run it anyway with --force"),
  and the `--max-mem 1g` it suggested was refused the same way. The jadx
  heap is now sized for each app: the smallest of `--max-mem` (new default
  `auto`), what fits in the memory free right now, and twice the app's
  estimate. The JVM's own memory is counted as about 250 MB plus 5% of the
  heap (measured on real apps), not a fixed 1 GB reserve plus 30%. When the
  app's estimate does not fit, the scan runs with the largest heap that
  does and says so before jadx starts. If jadx runs out of Java heap it is
  retried once with a bigger heap when memory allows; when the operating
  system refuses memory (commit limit, OOM killer) it is retried once with
  a smaller heap and one thread; then the scan fails with the numbers and
  what to do. `--force` now means: exactly `--max-mem`, no sizing, no retry.
- A generous `--max-mem` no longer inflates memory use: `-Xmx4g` on a
  6.5k-class app peaked at 1.56 GB of RAM against 0.99 GB with the 1 GB
  heap now chosen, for the same decompiled output.
- Linux and macOS: jadx no longer runs under an address-space limit
  (RLIMIT_AS). With a small heap it stopped the JVM from starting its
  threads, and jadx then exited 0 without writing any source, which would
  have been scanned as an empty app. A jadx run that exits 0 without
  writing sources, or that printed an OutOfMemoryError, is now a failure,
  never a clean scan.
- Linux: free memory honours a container or cgroup memory limit (Docker
  `--memory`, CI runners, systemd `MemoryMax`); `/proc/meminfo` shows the
  whole host there, so a 2 GB container used to size jadx for the host.
- Windows: free memory is `ullAvailPhys` (Task Manager's "Available",
  standby cache included), now also bounded by the commit charge left.
- Split bundles (.apkm/.xapk/.apks): the heap estimate counts the feature
  modules jadx decompiles together with the base APK.
- The line printed after decompiling gives the heap used and how many
  methods jadx could not fully decompile (kept as low-level code, so
  findings inside them can be missed); a tight heap raises that number.
- JSON and SARIF output say whether the structural (Semgrep) pass
  completed: `summary.structural_coverage` and
  `runs[0].properties.structuralCoverage` (`complete`, `incomplete` with
  the reason, or `not_run`). A timed-out pass was only visible on the
  console.
- Messages no longer send users to `--upload` for something it cannot do:
  it sends findings only, so it neither decompiles a large app nor finishes
  a timed-out structural pass. The memory messages point to an upload from
  the Narvy dashboard, the structural-pass note to `--upload-binary`.
- The SCA result line no longer reads "checked N ..., found 0 known
  CVE(s)" when the lookups failed; it says their CVE status is unknown.
- A jadx failure message is printed as text: brackets in jadx output were
  read as console markup.

## [1.1.4]

### Fixed

- APK scans: the structural (Semgrep) pass could match none of the app's
  own files and report "Deep analysis INCOMPLETE" (seen on Windows with
  Python 3.10). Two ways to get there were reproduced: a scan folder
  reached through a symlink (a Windows 8.3 short name such as `RUNNER~1`
  or a junction gives the folder a second spelling in the same way), and a
  `.git`/`.hg`/`.svn` folder in any parent of the scan folder, which moves
  semgrep's project root above it so the `sources/...` path filter no
  longer matched. The scan folder is now resolved to one long-name,
  physical path for every tool and every relative path, the path filters
  match at any depth, and if they still match nothing the app's own
  package folders are scanned as explicit roots.
- Secret findings that fired only on a variable NAME (key, secret,
  password, token, credential) were CRITICAL whatever the value was.
  The value is now checked: a known provider credential format (AWS,
  Google, Stripe, GitHub, Slack, ...) or key material of a real key length
  keeps the rule's severity; a plain non-secret (URL, path, dotted or
  snake_case identifier, UPPER_CASE constant, label repeating the word
  "password", format string, regex, sentence, placeholder) is dropped;
  anything else is capped at MEDIUM with LOW confidence and says why.
  Applies to Android (APK and source), iOS Objective-C and Swift source,
  and iOS binary strings. Provider-format rules are unchanged. JSON output
  carries `original_severity` and `value_evidence` for re-graded findings.

### Changed

- End-of-scan message: "Scanned ... with N local rules" counted only the
  pattern rules (APK) or mixed in one entry per dependency advisory found
  (source). It now gives the number of rules actually executed, by engine
  (pattern, taint, structural, native-library, config), and separately how
  many of them produced findings and how many dependency advisories
  matched. A structural pass that did not complete is not counted. JSON
  output: `summary.rules_executed`, `rules_executed_by_engine`,
  `rules_matched`, `sca_advisories_matched`.
- Console summary table: hits of the same rule in the same file are one
  row with a hit count and the lines involved. `--no-group` restores one
  row per hit. SARIF and JSON output still list every hit.
- Platform CI harness prints `narvy doctor` output.

## [1.1.3]

### Fixed

- APK scans were refused before decompiling on machines with less free
  memory than `--max-mem` needs (about 1.3x the heap plus 1 GB), even for
  small apps. On an 8 GB laptop at the default `--max-mem 4g` that was
  nearly every app, and on macOS the free-memory reading was low by
  several GB. `--max-mem` is a ceiling: when it does not fit but a smaller
  heap still covers the app's estimated need by 1.5x, jadx now runs with
  that smaller heap and the scan says so. A machine that cannot hold even
  that is still refused, with the same advice as before.
- macOS: available memory comes from the kernel's own figure
  (`kern.memorystatus_level`, what `memory_pressure` reports), which counts
  memory the compressor can reclaim. The `vm_stat` page count is the
  fallback and now includes speculative pages.
- APK scans: a structural (Semgrep) pass that failed was reported as
  complete with 0 findings when semgrep exited with an error but still
  printed JSON. It is now reported as incomplete with the error, after one
  retry with a single worker. A run whose path filters matched none of the
  app's own source files is reported the same way instead of as a clean
  pass. Rule ids no longer depend on where the package is installed.

### Changed

- Platform CI: the check removes the user Scripts/bin directory from PATH
  before running scans (hosted runners ship with it on PATH, a new user's
  shell does not), and prints the APK scan output on success so the
  structural-pass status is in the log.

## [1.1.2]

### Added

- `python -m narvy` (`py -m narvy` on Windows) runs the CLI. It works when
  pip put the `narvy` command in a directory that is not on PATH, the
  default for a user install on Windows and macOS. Run that way, Narvy
  prints once the command that adds the directory to PATH (PowerShell on
  Windows, your shell rc file elsewhere). It never changes PATH itself;
  `NARVY_NO_PATH_HINT=1` turns the hint off.
- README: install steps for Windows, macOS (Homebrew
  `externally-managed-environment`) and Linux, with pipx first.

### Fixed

- A user install run as `python -m narvy` (or by the launcher's full path)
  did not find semgrep in the same off-PATH directory, skipped the code pass
  and reported only dependency CVEs. semgrep is now looked up there and its
  directory is put on the PATH it runs with (it starts `pysemgrep` through
  PATH).
- macOS: when no Java 11+ was installed, the downloaded JRE was never found
  ("no bin/ dir found inside"), so APK scans failed on every such Mac. The
  macOS layout (`Contents/Home/bin`) is handled, Apple Silicon and ARM Linux
  get the native aarch64 JRE instead of x64, and a cached JRE that does not
  run is downloaded again.
- Windows: jadx failed to start when its path contained a space (a user name
  like `Jean Dupont`, or `C:\Program Files`), because `cmd /c` stripped the
  wrong quotes. The jadx command line now goes through `cmd /d /s /c` as one
  quoted string.
- Windows: tool output (semgrep, jadx, nuclei, ssh) is decoded as UTF-8
  instead of the console code page, semgrep runs in Python UTF-8 mode, and
  output redirected to a file or pipe replaces a character the code page
  cannot encode instead of stopping the scan with `UnicodeEncodeError`.
- A file still locked in a temporary directory (antivirus, a slow child
  process) no longer fails the scan at cleanup.
- SCA: only one version of each package was checked. A lockfile that holds
  `minimist 1.2.8` and a nested `minimist 0.0.8` now checks both. A version
  taken from a manifest range is still dropped when a lockfile resolves that
  package.
- yarn.lock (berry): the package comes from the `resolution:` line, so
  aliases (`string-width-cjs@npm:string-width@...`) and `patch:` entries
  name the real package, and `__metadata`, workspace, git and local entries
  are no longer sent to OSV as packages.
- semgrep with more than one worker drops taint-mode results at random with
  no error. Every rule pack that holds a taint rule now runs in its own
  single-worker semgrep process (packs still run side by side). Files where
  a rule hit the per-file timeout are named in the scan notes.

### Changed

- Community rule precision round (PHP, JavaScript, Go, Java, Python, Ruby):
  fewer findings on code that is not reachable by an attacker. Informational
  rules are lowered to LOW with the reason.

## [1.1.1]

### Added

- Flask cookie checks: `set_cookie()` without `httponly=True` or
  `secure=True`, the same checks Django already had.
- `scan` warns when files or folders could not be read (permissions) instead
  of skipping them silently; `-v` lists them and the JSON report has
  `summary.unreadable_paths`.
- `scan --format` is accepted as an alias of `--output`, like the other
  commands.

### Fixed

- A second `scan` of the same folder picked up the report written by the
  first one (`narvy.sarif`, the JSON report) and flagged the rule text quoted
  in it as secrets. Narvy reports are now recognized by their content, and
  the `--file` target is never scanned.
- `--upload` with only `NARVY_TOKEN` set printed "Uploading ... to  for
  server-side curation". The line now names the server (`narvy.io`, or
  `NARVY_URL`), and a failed upload or login says which server refused it.
- `web-scan http://localhost` said "internal/metadata addresses"; it now says
  the address is loopback and explains why local and private targets are
  refused.
- The web-scan, host-audit and cloud-scan JSON output carries a `tool` field.
- `narvy doctor` documents its exit codes (0 all required checks pass, 1 one
  failed).

## [1.1.0]

First release of the community rule set. The 1.0.x preview releases were
withdrawn; 1.1.0 replaces them.

### Added

- PHP: reflected XSS where request input is concatenated or interpolated into
  an HTML string, and an `include`/`require` of a variable that is set in
  another file (reported as HIGH, to review).
- Python and Ruby rules: tainted module import, deprecated `ssl.wrap_socket`,
  response header CRLF injection, SSRF from a request-controlled host.
- A web repository that also holds an iOS app in a subdirectory (an Xcode
  project, workspace or `Package.swift` next to a server directory) is now
  scanned on both surfaces, and the report lists them. Sample, test and
  vendored projects are skipped.
- `--upload` prints a direct link to the scan in the dashboard.
- Outside a terminal (CI logs), a "still running" line every 30 seconds
  (`NARVY_PROGRESS_INTERVAL`, 0 = off).
- Anonymous usage telemetry, listed field by field in the README, with a
  notice on first run. Off with `narvy telemetry off`, `NARVY_TELEMETRY=0` or
  `DO_NOT_TRACK=1`.

### Changed

- Framework-specific rules and the C#/.NET code rules are no longer in the
  CLI; they run on Narvy paid plans. The CLI states in one line when a scanned
  project uses one of those frameworks. C#/.NET projects get secrets and NuGet
  dependency checks.
- Exit codes are distinct and listed in `--help`: 0 completed, 1 `--fail-on`
  threshold reached, 2 `--fail-on` could not certify the result (part of the
  scan did not run), 3 target or arguments not usable, 4 scan, login, upload
  or write failure. Exit 1 on `--fail-on` is unchanged.
- The structural analysis uses at most 4 workers and a memory ceiling, and
  trees above 20,000 files are scanned in directory batches. On the Linux
  kernel tree, peak memory went from 13 GB to 2.2 GB with the same findings
  (the scan takes longer). `NARVY_SEMGREP_JOBS`,
  `NARVY_SEMGREP_MAX_MEMORY_MB`, `NARVY_SEMGREP_BATCH_FILES` override.
- Help for `--upload` and `--fail-on` rewritten; the `.narvy-scope.yml` tip
  links to the public documentation.
- The FairPlay notice no longer says dynamic analysis always covers an
  encrypted app's own code: it does for most apps, and strongly protected apps
  can block it.

### Fixed

- PHP findings changed from one run to the next (49 to 52 on the same code):
  the PHP parser is not safe with parallel workers. PHP rules now run in a
  single worker.
- PHP command injection with a trailing concatenation
  (`shell_exec('ping ' . $target)`) was not detected, and escaping functions
  were not recognized as sanitizers. Values checked with `is_numeric()`,
  `ctype_digit()` or `filter_var()` are now treated as safe.
- Private-key detection no longer fires on a lone `BEGIN PRIVATE KEY`
  delimiter string; keys embedded as a single escaped string are still found.
  The high-entropy secret rule ignores public keys, constant names and path
  values. Rust: DDL statements built with `format!` are no longer reported as
  SQL injection.
- A web repository with an iOS app in a subdirectory was reported as web only,
  with a coverage note pointing to a directory that did not exist.
- SCA on an app with no identifiable dependency versions printed "0 known
  CVEs across 0 dependencies", which reads as clean. It now says the check
  was not applicable (`applicable: false` in JSON).
- Upgrade links returned by the server as relative paths are printed as full
  URLs.
- semgrep installed by pipx or in a non-activated virtualenv was not found,
  and the scan fell back to regex rules only.
- Cancelling a scan (SIGTERM/SIGHUP, CI cancel) left semgrep workers running,
  including workers that ignore SIGTERM.
- Without network access, each semgrep pass stalled for about 100 seconds on
  semgrep's own version check. The version check and semgrep metrics are now
  off.
- `web-scan --active` always timed out: its time budget assumed a third of the
  real template set.
- A corrupt or truncated APK/AAB/IPA exits 3 (unusable target) instead of 4.
  `host-audit` rejects an invalid host, user or port before connecting (exit 3).
- An output path that is a directory, or in a missing directory, is refused
  before the scan starts, for `web-scan`, `host-audit` and `cloud-scan` too.
- `narvy doctor` printed raw color codes from nuclei's version banner.
- C/C++ files are reported as not analyzed instead of being silently skipped.
- Plain APK results uploaded with `--upload` were filed as source scans.
