# Setup and troubleshooting

## Install

```bash
pipx install narvy-cli      # recommended
pip install narvy-cli       # inside a virtualenv or with --user
```

- Python 3.10 or later, 64-bit.
- Android scans need Java 11 or later. If none is found, the first APK scan
  downloads a Java runtime and the decompiler into `~/.narvy/tools`.
- Everything else installs with the package.

Upgrade: `pipx upgrade narvy-cli` or `pip install --upgrade narvy-cli`.

Run `narvy doctor` first when something does not work, and include its
output in a bug report.

Optional extras:

```bash
pip install 'narvy-cli[ios-full]'  # Obj-C method and property analysis on IPA scans (Linux, macOS)
pip install 'narvy-cli[cloud]'     # needed for cloud-scan
pip install 'narvy-cli[sign]'      # SBOM signing
```

### Windows

```powershell
py -m pip install --user pipx
py -m pipx ensurepath          # then open a new terminal
pipx install narvy-cli
narvy doctor
```

Without pipx: `py -m pip install narvy-cli`, then `py -m narvy scan app.apk`.
`py -m narvy` works when pip's Scripts directory is not on PATH and prints the
command that adds it.

- Use 64-bit Python on x64 Windows. On Windows ARM64 or 32-bit Python the
  structural pass does not run and the scan says so; WSL gives the full
  analysis.
- The `ios-full` extra has no Windows build.
- Paths longer than 260 characters need Windows long-path support
  (`LongPathsEnabled`).
- "Permission denied" on `venv\Scripts\python.exe` usually means a
  OneDrive-synced folder: move the project out of it.

### macOS and Linux

Homebrew Python, Debian 12+ and Ubuntu 23.04+ refuse `pip install` outside a
virtualenv (`externally-managed-environment`). Use pipx (`brew install pipx`
or `sudo apt install pipx`, then `pipx ensurepath`) or a virtualenv. A
`pip install --user` puts `narvy` in `~/.local/bin` (Linux) or
`~/Library/Python/3.x/bin` (macOS); add it to PATH or run `python3 -m narvy`.

## First scan

```bash
narvy scan app-release.apk          # APK, AAB, split APKs or IPA
narvy scan ./my-repo                # Android, iOS or web/backend source
```

The first APK scan downloads its tools, so it takes longer. A scan ends with
a table of findings, "No issues found", or the list of what it could not
cover.

## Account, upload and CI

```bash
narvy login                                 # API token from narvy.io > Profile > API Credentials
narvy scan app-release.apk --upload         # findings only, never code or binary
narvy scans                                 # recent scans on your account
narvy upload-all ./folder-of-apps           # scan and upload every APK/AAB/IPA in a folder
```

Free accounts include 3 uploads; after that, uploading needs a paid plan.
`--upload-binary` always needs a paid plan. In CI, set `NARVY_TOKEN`.
`narvy init-ci --github`, `--gitlab` or `--bitbucket` writes a pipeline that
caches the vulnerability database and adds `--upload` only when `NARVY_TOKEN`
is set.

## iOS

Scan your own builds (development, ad-hoc or TestFlight exports). An App
Store download is FairPlay-encrypted: the CLI detects it, runs the checks
that do not need the decrypted code, and says the result is partial.

## `.narvy-scope.yml`: mark code as yours or as a vendor's

When Narvy classifies your code as a third-party SDK, or the reverse, write
it once in `.narvy-scope.yml`, in the directory you run `narvy` from or next
to the scanned file or folder:

```yaml
own:
  - com.example.internal
  - MyInternalFramework
vendor:
  - com.vendor.sdk
  - name: LegacyVendoredLib
    reason: "vendored copy, not maintained here"
```

- `own` entries are scanned as first-party code; `vendor` entries are left out.
- Matches are exact and case-insensitive; a trailing `*` matches a prefix. A
  dotted package name covers the packages under it.
- A malformed file prints one warning and is ignored.

It applies to APK/AAB and IPA scans. iOS source scans leave out `Pods/` and
`Carthage/`.

## Settings

| Variable | Effect |
|---|---|
| `NARVY_TOKEN` | API token for `--upload` (`NARVY_API_TOKEN` is an alias) |
| `NARVY_VULNDB_DIR` | Vulnerability database directory (default `~/.cache/narvy/vulndb`) |
| `NARVY_ENGINE_JOBS` | Workers of the structural pass (default up to 4) |
| `NARVY_ENGINE_MAX_MEMORY_MB` | Memory ceiling per analyzed file, 0 = none (default 3072) |
| `NARVY_ENGINE_TIMEOUT` | Time limit of the structural pass, in seconds |
| `NARVY_PROGRESS_INTERVAL` | Progress line interval outside a terminal, 0 = off (default 30) |
| `NARVY_TELEMETRY` | `1` on, `0` off |

## Common problems

| Symptom | Fix |
|---|---|
| `narvy: command not found` | Use `python -m narvy` (`py -m narvy` on Windows); it prints the PATH fix. |
| "Deep analysis INCOMPLETE" | The structural pass timed out. Raise `NARVY_ENGINE_TIMEOUT`. |
| "engine not found" | Incomplete install: `pip install --force-reinstall narvy-cli`. Expected on Windows ARM64 or 32-bit Python. |
| APK scan fails for memory | Close other programs and retry; `narvy doctor` shows the memory available. |
| Exit code 2 with `--fail-on` | Part of the scan did not run; the reason is printed. |
| Exit code 4 with `--upload` | Token rejected or server unreachable. Check `NARVY_TOKEN` or run `narvy login`. |
