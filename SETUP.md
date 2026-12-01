# Setup and troubleshooting

This page covers installation, a first scan, and the problems people run
into most often. The [README](README.md) describes what the CLI checks and
every option.

## Install

```bash
pipx install narvy-cli      # recommended: an isolated install of the `narvy` command
pip install narvy-cli       # also works, inside a virtualenv or with --user
```

Requirements:

- Python 3.10 or later, 64-bit.
- Android scans need Java 11 or later. If none is found, the CLI downloads a
  JRE and jadx into `~/.narvy/tools` on the first APK scan.
- Everything else (semgrep, LIEF) is installed with the package.

Upgrade with `pipx upgrade narvy-cli` or `pip install --upgrade narvy-cli`.

`narvy doctor` checks Java, jadx, semgrep, memory, disk and network access
and tells you what is missing. Run it first when something does not work,
and include its output in a bug report.

### Windows

```powershell
py -m pip install --user pipx
py -m pipx ensurepath          # then open a new terminal
pipx install narvy-cli
narvy doctor
```

Without pipx, `py -m pip install narvy-cli` then `py -m narvy scan app.apk`.
`py -m narvy` works even when pip's Scripts directory is not on PATH, and
prints the command that adds it.

- Use 64-bit Python on x64 Windows. On Windows ARM64, or with a 32-bit
  Python, semgrep cannot be installed: the CLI still runs its pattern,
  taint, dependency and native-library checks and says that the structural
  pass did not run. WSL gives the full analysis on those machines.
- `icdump` (fuller Objective-C detail on IPA scans) has no Windows build.
  IPA scans still work without it.
- A decompiled file whose full path passes 260 characters is read only when
  Windows long-path support (`LongPathsEnabled`) is on.
- If `venv\Scripts\python.exe` gives "Permission denied", the project is
  probably in a OneDrive-synced folder. Move it out, or retry once the sync
  has released the file.

### macOS and Linux

Homebrew Python, Debian 12+ and Ubuntu 23.04+ refuse `pip install` outside a
virtualenv (`externally-managed-environment`). Use pipx
(`brew install pipx` or `sudo apt install pipx`, then `pipx ensurepath`), or
a virtualenv. A `pip install --user` puts `narvy` in `~/.local/bin` (Linux)
or `~/Library/Python/3.x/bin` (macOS); add that directory to PATH or run
`python3 -m narvy`.

### Working on the CLI itself

```bash
git clone https://github.com/Narvy-Cyber/narvy-cli.git
cd narvy-cli
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[sign]" pytest
python -m pytest -q tests
```

If you delete or move a virtualenv and the shell keeps pointing at the old
`python`, run `hash -r` (bash caches command paths).

See [CONTRIBUTING.md](CONTRIBUTING.md) for adding a rule.

## First scan

```bash
narvy scan app-release.apk          # APK, AAB, split APKs or IPA
narvy scan ./my-repo                # Android, iOS or web/backend source
```

The first APK scan downloads jadx (about 30 MB) and, if needed, a JRE, so it
takes longer. A scan shows its steps (decompile, pattern rules, structural
analysis, dependency check) and ends with a table of findings or
"No issues found". The structural pass can take several minutes on a large
app.

Nothing is sent anywhere by a scan except the OSV database download for the
ecosystems it needs. `narvy scan --offline` sends nothing at all. The README
lists every network call in "What leaves your machine".

## Account, upload and CI

```bash
narvy login                                 # paste the API token from narvy.io > Profile > API Credentials
narvy scan app-release.apk --upload         # send the findings (never code or binary) to your account
narvy scans                                 # recent scans on your account
narvy upload-all ./folder-of-apps           # scan and upload every APK/AAB/IPA in a folder
```

Uploading needs a paid plan. In CI, set `NARVY_TOKEN` instead of running
`narvy login`; `narvy init-ci --github`, `--gitlab` or `--bitbucket` writes
a pipeline that caches the OSV database and adds `--upload` only when
`NARVY_TOKEN` is set.

## iOS

`narvy scan` picks the engine from what you pass it:

| Target | What runs |
|---|---|
| `.ipa` | Mach-O and Info.plist checks (LIEF), Objective-C class data with `icdump` when installed |
| folder with `.xcodeproj`, `.xcworkspace`, `Package.swift`, `.swift` or `.m` files | Swift structural rules, Objective-C pattern rules, Info.plist and entitlements checks |

Scan your own builds (development, ad-hoc or TestFlight exports). An App
Store download is FairPlay-encrypted: the CLI detects it, runs the checks
that do not need the decrypted code, and says the result is partial.

`pip install 'narvy-cli[ios-full]'` adds `icdump` on Linux and macOS.

## `.narvy-scope.yml`: mark code as yours or as a vendor's

The Android and IPA scanners decide which code is the app's own and which is
a third-party SDK. When that guess is wrong for your project, write it down
once in `.narvy-scope.yml`, in the directory you run `narvy` from or next to
the scanned file or folder:

```yaml
own:
  - com.example.internal
  - MyInternalFramework
vendor:
  - com.vendor.sdk
  - name: LegacyVendoredLib
    reason: "vendored copy, not maintained here"
```

- `own` entries are scanned as first-party code.
- `vendor` entries are left out of the content checks.
- Entries match exactly (case-insensitive); a trailing `*` makes a prefix
  match (`com.example.*`). A dotted package name also covers the packages
  under it.
- A malformed file prints one warning and the scan continues without
  overrides. An entry listed under both keys is ignored with a warning.

The file applies to APK/AAB and IPA scans. iOS source scans leave vendored
code out by directory (`Pods/`, `Carthage/`) and lockfile instead.

## Common problems

| Symptom | Cause and fix |
|---|---|
| `narvy: command not found` | pip's script directory is not on PATH. Use `python -m narvy` (`py -m narvy` on Windows), which prints the fix. |
| "Deep analysis INCOMPLETE" | The structural pass timed out. Raise `NARVY_SEMGREP_TIMEOUT` (seconds). |
| "semgrep not found" | The install is incomplete; reinstall the CLI. On Windows ARM64 or 32-bit Python this is expected (see Windows above). |
| APK scan fails for memory | The jadx heap is sized from the memory free when the scan starts. Close other programs and retry; `narvy doctor` shows how much is available. |
| Exit code 2 with `--fail-on` | Part of the scan did not run (structural pass, dependency database, encrypted IPA), so the result cannot be called clean. The reason is printed. |
| Exit code 4 with `--upload` | The token was rejected or the server could not be reached. Check `NARVY_TOKEN` or run `narvy login`. |

Exit codes: 0 done, 1 `--fail-on` threshold reached, 2 incomplete scan under
`--fail-on`, 3 unusable target or option, 4 scan, login or upload failure,
130 interrupted.
