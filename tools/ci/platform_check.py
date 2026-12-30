"""Cross-platform install check for the built wheel (used by .github/workflows/platform.yml)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import urllib.request

APK_URL = "https://github.com/dineshshetty/Android-InsecureBankv2/raw/master/InsecureBankv2.apk"
APK_SHA256 = "b18af2a0e44d7634bbcdf93664d9c78a2695e050393fcfbb5e8b91f902d194a4"

FAILURES = []


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what, flush=True)
    if not cond:
        FAILURES.append(what)


def run(args, **kw):
    print("$ " + " ".join(args), flush=True)
    env = dict(os.environ, NARVY_TELEMETRY="0", **kw.pop("env", {}))
    env.pop("PYTHONIOENCODING", None)
    p = subprocess.run(args, capture_output=True, env=env, timeout=kw.pop("timeout", 1800), **kw)
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    if p.returncode not in (0,):
        print(out[-3000:])
        print(err[-6000:])
    return p.returncode, out, err


def make_source_repo(root):
    os.makedirs(os.path.join(root, "api"), exist_ok=True)
    with open(os.path.join(root, "api", "app.py"), "w", encoding="utf-8") as f:
        f.write(
            "import sqlite3, subprocess\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.route('/q')\n"
            "def q():\n"
            "    name = request.args.get('name')\n"
            "    conn = sqlite3.connect('x.db')\n"
            "    conn.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")  # Łódź ✓\n"
            "    subprocess.call('ping ' + request.args.get('h'), shell=True)\n"
            "    return 'ok'\n"
        )
    with open(os.path.join(root, "requirements.txt"), "w", encoding="utf-8") as f:
        f.write("flask==0.12\n")
    with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as f:
        f.write('{"name": "app", "dependencies": {"minimist": "^1.2.0"}}\n')
    berry = (
        "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n"
        '"minimist@npm:0.0.8":\n  version: 0.0.8\n  resolution: "minimist@npm:0.0.8"\n'
        "  languageName: node\n  linkType: hard\n\n"
        '"minimist@npm:^1.2.0":\n  version: 1.2.5\n  resolution: "minimist@npm:1.2.5"\n'
        "  languageName: node\n  linkType: hard\n\n"
        '"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n'
        "  languageName: unknown\n  linkType: soft\n"
    )
    with open(os.path.join(root, "yarn.lock"), "wb") as f:
        f.write(berry.replace("\n", "\r\n").encode())


def launcher_path():
    """The `narvy` launcher pip wrote for a --user install (not on PATH on purpose)."""
    name = "narvy.exe" if os.name == "nt" else "narvy"
    for scheme in (sysconfig.get_preferred_scheme("user"), None):
        d = sysconfig.get_path("scripts", scheme) if scheme else sysconfig.get_path("scripts")
        cand = os.path.join(d, name)
        if os.path.isfile(cand):
            return cand
    return None


def strip_launcher_dirs_from_path():
    """Drop every PATH entry holding a `narvy` launcher, for this process and its children."""
    names = ("narvy.exe", "narvy") if os.name == "nt" else ("narvy",)
    kept, dropped = [], []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        d = entry.strip().strip('"')
        if d and any(os.path.isfile(os.path.join(d, n)) for n in names):
            dropped.append(entry)
        else:
            kept.append(entry)
    os.environ["PATH"] = os.pathsep.join(kept)
    for entry in dropped:
        print(f"harness: removed {entry} from PATH (a new user does not have it)", flush=True)
    return dropped


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    work = tempfile.mkdtemp(prefix="narvy ci ")  # a space in every path below
    py = sys.executable
    strip_launcher_dirs_from_path()

    rc, out, _ = run([py, "-m", "narvy", "--version"])
    check(rc == 0 and out.strip().startswith("narvy "), "python -m narvy --version")

    exe = launcher_path()
    check(exe is not None, f"narvy launcher installed ({exe})")
    if exe:
        rc, out, _ = run([exe, "--version"])
        check(rc == 0, "narvy launcher by full path runs")
    check(shutil.which("narvy") is None, "harness: user Scripts dir is off PATH (the new-user situation)")

    rc, out, err = run([py, "-m", "narvy", "doctor"])
    print(out[-3000:])
    print(err[-3000:])

    src = os.path.join(work, "my repo")
    make_source_repo(src)
    sarif_path = os.path.join(work, "out dir", "results file.sarif")
    os.makedirs(os.path.dirname(sarif_path), exist_ok=True)
    rc, out, err = run([py, "-m", "narvy", "scan", src, "--output", "sarif", "--file", sarif_path])
    check(rc == 0, "source scan exit 0")
    check("execvp" not in err and "engine not found" not in err.lower(), "engine pass ran (not skipped)")
    rules = set()
    if os.path.isfile(sarif_path):
        with open(sarif_path, encoding="utf-8") as f:
            sarif = json.load(f)
        results = sarif["runs"][0]["results"]
        rules = {r["ruleId"] for r in results}
        print("source rules:", sorted(rules))
    check("formatted-sql-string-to-execute" in rules, "source: SQL injection found (engine)")
    check("subprocess-shell-true-with-var" in rules, "source: shell=True injection found (engine)")

    json_path = os.path.join(work, "out dir", "results.json")
    rc, out, err = run([py, "-m", "narvy", "scan", src, "-o", "json", "-f", json_path])
    check(rc == 0, "source scan json exit 0")
    sca = set()
    if os.path.isfile(json_path):
        with open(json_path, encoding="utf-8") as f:
            findings = json.load(f).get("findings", [])
        for x in findings:
            text = json.dumps(x)
            if "minimist@0.0.8" in text:
                sca.add("0.0.8")
            if "minimist@1.2.5" in text:
                sca.add("1.2.5")
    check(sca == {"0.0.8", "1.2.5"}, f"SCA: both minimist versions from the berry lock reported ({sorted(sca)})")

    rc, out, err = run([py, "-m", "narvy", "scan", src])
    check(rc == 0 and "Unexpected error" not in err and "UnicodeEncodeError" not in err,
          "console output through a pipe does not crash on a non-cp1252 snippet")

    apk_dir = os.path.join(work, "My Apps")
    os.makedirs(apk_dir, exist_ok=True)
    apk = os.path.join(apk_dir, "Insecure Bank v1.3.7.apk")
    urllib.request.urlretrieve(APK_URL, apk)
    with open(apk, "rb") as f:
        check(hashlib.sha256(f.read()).hexdigest() == APK_SHA256, "APK download checksum")
    home_env = {}
    if os.name == "nt":
        home = os.path.join(work, "Jean Dupont")
        os.makedirs(home, exist_ok=True)
        home_env = {"USERPROFILE": home}
    apk_sarif = os.path.join(work, "out dir", "apk results.sarif")
    rc, out, err = run([py, "-m", "narvy", "scan", apk, "--max-mem", "3g", "--output", "sarif",
                        "--file", apk_sarif], env=home_env, timeout=3000)
    if rc == 0:
        print(out[-3000:])
        print(err[-6000:])
    check(rc == 0, "APK scan exit 0")
    flat = " ".join((out + err).split())
    check("Deep analysis INCOMPLETE" not in flat and "structural pass is time-bounded" not in flat
          and "structural pass failed" not in flat,
          "APK: structural pass reported complete")
    apk_rules = set()
    n = 0
    if os.path.isfile(apk_sarif):
        with open(apk_sarif, encoding="utf-8") as f:
            res = json.load(f)["runs"][0]["results"]
        n = len(res)
        apk_rules = {r["ruleId"] for r in res}
        print("apk rules:", sorted(apk_rules))
    check(n >= 15, f"APK: >= 15 findings (Linux baseline 19), got {n}")
    check("AND-CONF-001" in apk_rules, "APK: manifest check ran")
    check("android-webview-js-enabled" in apk_rules, "APK: engine pass over decompiler output ran")

    uni_dir = os.path.join(work, "Données été")
    os.makedirs(uni_dir, exist_ok=True)
    uni_apk = os.path.join(uni_dir, "appli é.apk")
    shutil.copyfile(apk, uni_apk)
    lm_json = os.path.join(work, "out dir", "low memory.json")
    rc, out, err = run([py, "-m", "narvy", "scan", uni_apk, "-o", "json", "-f", lm_json],
                       env=dict(home_env, NARVY_ASSUME_AVAILABLE_MB="1126"), timeout=3000)
    flat = " ".join(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out + err).split())
    print(flat[-1500:])
    check(rc == 0, "low memory (1.1 GB free): APK scan exit 0")
    check("Decompilation Failed" not in flat and "--force" not in flat,
          "low memory: not refused, no --force advice")
    m = re.search(r"Decompiler heap (\d+) MB", flat)
    check(m is not None and 384 <= int(m.group(1)) <= 768,
          f"low memory: heap sized to what is free ({m.group(0) if m else 'no heap line'})")
    n_lm = 0
    if os.path.isfile(lm_json):
        with open(lm_json, encoding="utf-8") as f:
            n_lm = len(json.load(f).get("findings", []))
    check(n_lm >= 15, f"low memory: same findings as a roomy run (>= 15), got {n_lm}")

    ws = os.environ.get("GITHUB_WORKSPACE", "")
    if os.name == "nt" and ws and os.path.splitdrive(ws)[0].upper() != os.path.splitdrive(work)[0].upper():
        other = os.path.join(ws, "narvy other drive")
        os.makedirs(other, exist_ok=True)
        od_apk = os.path.join(other, "app.apk")
        shutil.copyfile(apk, od_apk)
        od_json = os.path.join(work, "out dir", "other drive.json")
        rc, out, err = run([py, "-m", "narvy", "scan", od_apk, "-o", "json", "-f", od_json],
                           env=home_env, timeout=3000, cwd=work)
        n_od = 0
        if os.path.isfile(od_json):
            with open(od_json, encoding="utf-8") as f:
                n_od = len(json.load(f).get("findings", []))
        check(rc == 0 and n_od >= 15, f"APK on another drive ({od_apk[:2]}) scans (>= 15 findings, got {n_od})")
        src_od = os.path.join(other, "my repo")
        make_source_repo(src_od)
        rc, out, err = run([py, "-m", "narvy", "scan", src_od, "-o", "json", "-f",
                            os.path.join(work, "out dir", "src other drive.json")], cwd=work)
        check(rc == 0 and "Traceback" not in err, "source repo on another drive scans")
    else:
        print("skip: other-drive scenario needs Windows with a workspace on another drive")

    rc, out, err = run([py, "-m", "narvy", "scan", apk, "--max-mem", "lots"])
    check(rc == 3, "invalid --max-mem is a usage error (exit 3)")

    rc, out, err = run([py, "-m", "narvy", "doctor"], env=dict(NARVY_ASSUME_AVAILABLE_MB="1126"))
    flat = " ".join((out + err).split())
    check(rc == 0 and "1.1 GB available" in flat, "doctor reports the free memory it sizes the heap from")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} check(s) failed:")
        for f_ in FAILURES:
            print("  - " + f_)
        sys.exit(1)
    print("all platform checks passed")


if __name__ == "__main__":
    main()
