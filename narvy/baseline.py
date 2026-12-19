"""Baseline and ignore file for `narvy scan`.

A baseline is an earlier `-o json` report (or the file `narvy baseline create`
writes from one). A finding already in it is reported as unchanged and does
not count for --fail-on; only new findings can fail the build.

A finding is matched by its fingerprint: rule id, path relative to the scan
root, and an anchor that does not depend on the line number (the code symbol,
the masked secret value, or a hash of the source line's text), plus its rank
among identical hits in the same file. Moving code up or down keeps the
fingerprint; editing the flagged line changes it. A report without
fingerprints (1.3.20 and earlier) is matched on rule id, path and symbol,
masked value or title.

`.narvyignore` lists accepted findings, one per line:

    rule_id  path_glob  reason

The reason is mandatory. An ignored finding is still reported, with its
reason, and does not count for --fail-on.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

FINGERPRINT_KEY = "narvy/v1"
IGNORE_FILE_NAME = ".narvyignore"
DEFAULT_BASELINE_FILE = ".narvy-baseline.json"
_MAX_LINE_FILE_BYTES = 5 * 1024 * 1024


class BaselineError(Exception):
    """The baseline or ignore file cannot be used (missing, unreadable, invalid)."""


# ------------------------------------------------------------------ paths

def report_path(file_path: Any, target_path: str) -> str:
    """`file_path` relative to the scan root, with forward slashes.

    A finding path is normally relative already. An absolute one is made
    relative to the scanned folder (or to the folder of a scanned file); one
    outside it keeps its file name only, so no local path leaves the machine.
    """
    if file_path is None:
        return ""
    fp = str(file_path)
    if not fp:
        return fp
    if os.path.isabs(fp) or re.match(r"^[A-Za-z]:[\\/]", fp):
        roots = []
        if target_path:
            base = target_path if os.path.isdir(target_path) else os.path.dirname(target_path)
            for r in (os.path.abspath(base), os.path.realpath(base)):
                if r not in roots:
                    roots.append(r)
        rel = None
        for root in roots:
            for cand in (os.path.abspath(fp), os.path.realpath(fp)):
                try:
                    if os.path.commonpath([cand, root]) == root:
                        rel = os.path.relpath(cand, root)
                        break
                except ValueError:
                    continue
            if rel is not None:
                break
        fp = rel if rel is not None else os.path.basename(fp.replace("\\", "/"))
    fp = fp.replace("\\", "/")
    while fp.startswith("./"):
        fp = fp[2:]
    return fp


def scrub_text(text: str, target_path: str) -> str:
    """Replace the absolute scan root and the home folder in a message."""
    if not isinstance(text, str) or not text:
        return text
    if target_path:
        base = target_path if os.path.isdir(target_path) else os.path.dirname(target_path)
        name = os.path.basename(os.path.abspath(target_path)) or "."
        for root in sorted({os.path.abspath(base), os.path.realpath(base)}, key=len, reverse=True):
            if root and root != os.sep and root in text:
                text = text.replace(root + os.sep, "").replace(root, name if os.path.isdir(target_path) else ".")
    home = os.path.expanduser("~")
    if home and home != os.sep and home in text:
        text = text.replace(home, "~")
    return text


def scrub(value: Any, target_path: str) -> Any:
    """`scrub_text` over every string of a JSON-like value."""
    if isinstance(value, str):
        return scrub_text(value, target_path)
    if isinstance(value, list):
        return [scrub(v, target_path) for v in value]
    if isinstance(value, dict):
        return {k: scrub(v, target_path) for k, v in value.items()}
    return value


# ------------------------------------------------------------ fingerprints

def _norm_line(text: str) -> str:
    return " ".join(text.split())


class _LineReader:
    def __init__(self, target_path: str):
        self.root = target_path if target_path and os.path.isdir(target_path) else None
        self._cache: Dict[str, Optional[List[str]]] = {}

    def line(self, rel: str, line: Any) -> Optional[str]:
        if not self.root or not rel or not isinstance(line, int) or line < 1:
            return None
        if rel not in self._cache:
            lines = None
            full = os.path.join(self.root, rel)
            try:
                if os.path.isfile(full) and os.path.getsize(full) <= _MAX_LINE_FILE_BYTES:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().splitlines()
            except OSError:
                lines = None
            self._cache[rel] = lines
        lines = self._cache[rel]
        if lines is None or line > len(lines):
            return None
        text = _norm_line(lines[line - 1])
        return text or None


def _title(f: Dict[str, Any]) -> str:
    return str(f.get("title") if f.get("secret_presentation") and f.get("title") else
               f.get("name") or f.get("rule_id") or "")


def loose_key(rule_id: Any, path: str, location_symbol: Any, secret_masked: Any,
              title: Any) -> Tuple[str, str, str]:
    """Key of a report entry without a fingerprint (reports before 1.3.21)."""
    if location_symbol:
        anchor = "sym:" + str(location_symbol)
    elif secret_masked:
        anchor = "secret:" + str(secret_masked)
    else:
        anchor = "title:" + str(title or "")
    return (str(rule_id or ""), path, anchor)


def _anchor(f: Dict[str, Any], rel: str, reader: _LineReader) -> str:
    if f.get("location_symbol"):
        return "sym:" + str(f["location_symbol"])
    if f.get("secret_masked"):
        return "secret:" + str(f.get("secret_kind") or "") + ":" + str(f["secret_masked"])
    text = reader.line(rel, f.get("line"))
    if text is not None:
        return "code:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
    return "title:" + _title(f)


def fingerprints(findings: Iterable[Dict[str, Any]], target_path: str) -> Dict[int, str]:
    """id(finding) -> stable fingerprint (32 hex characters)."""
    reader = _LineReader(target_path)
    keyed = []
    for f in findings:
        rel = report_path(f.get("file_path"), target_path)
        keyed.append((f, (str(f.get("rule_id") or ""), rel, _anchor(f, rel, reader))))
    groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for f, key in keyed:
        groups.setdefault(key, []).append(f)
    out: Dict[int, str] = {}
    for key, members in groups.items():
        members.sort(key=lambda f: f.get("line") if isinstance(f.get("line"), int) else 0)
        for idx, f in enumerate(members):
            raw = "|".join(("v1",) + key + (str(idx),))
            out[id(f)] = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]
    return out


# ---------------------------------------------------------------- baseline

class Baseline:
    def __init__(self, source: str, entries: List[Dict[str, Any]]):
        self.source = source
        self.entries = entries
        self.fingerprints = {e["fingerprint"] for e in entries if e.get("fingerprint")}
        self._loose_total = Counter(
            loose_key(e.get("rule_id"), report_path(e.get("file_path"), ""),
                      e.get("location_symbol"), e.get("secret_masked"), e.get("name"))
            for e in entries if not e.get("fingerprint"))


def load_baseline(path: str) -> Baseline:
    if not os.path.exists(path):
        raise BaselineError(f"baseline file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError) as e:
        raise BaselineError(f"cannot read baseline file {path}: {e}")
    except ValueError as e:
        raise BaselineError(f"baseline file {path} is not valid JSON ({e})")
    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        raise BaselineError(f"baseline file {path} is a SARIF report. Use a JSON report "
                            "(`narvy scan ... -o json`) as the baseline.")
    if not (isinstance(data, dict) and str(data.get("tool") or "").startswith("Narvy")
            and isinstance(data.get("findings"), list)):
        raise BaselineError(f"baseline file {path} is not a Narvy JSON report "
                            "(`narvy scan ... -o json`).")
    entries = [e for e in data["findings"] if isinstance(e, dict)]
    # An ignored finding is not part of what was accepted as baseline.
    entries = [e for e in entries if not e.get("ignored")]
    return Baseline(path, entries)


def write_baseline(baseline: Baseline, out_path: str, version: str) -> int:
    keep = ("fingerprint", "rule_id", "name", "severity", "file_path", "line",
            "location_symbol", "secret_masked")
    findings = [{k: e.get(k) for k in keep if e.get(k) is not None} for e in baseline.entries]
    doc = {"tool": "Narvy CLI", "version": version, "kind": "baseline", "findings": findings}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return len(findings)


# ------------------------------------------------------------- ignore file

class IgnoreEntry:
    def __init__(self, rule: str, glob: str, reason: str, line_no: int):
        self.rule = rule
        self.glob = glob
        self.reason = reason
        self.line_no = line_no
        self._re = re.compile(_glob_to_regex(glob))

    def matches(self, rule_id: str, rel_path: str) -> bool:
        if self.rule != "*" and self.rule != rule_id:
            return False
        return bool(self._re.match(rel_path))


def _glob_to_regex(glob: str) -> str:
    """`**` crosses folders, `*` and `?` stay within one path segment."""
    g = glob.replace("\\", "/")
    while g.startswith("./"):
        g = g[2:]
    out, i = [], 0
    while i < len(g):
        if g.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif g.startswith("**", i):
            out.append(".*")
            i += 2
        elif g[i] == "*":
            out.append("[^/]*")
            i += 1
        elif g[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(g[i]))
            i += 1
    return "^" + "".join(out) + "$"


def load_ignore_file(path: str) -> List[IgnoreEntry]:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError) as e:
        raise BaselineError(f"cannot read ignore file {path}: {e}")
    entries = []
    for n, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[2].strip():
            raise BaselineError(
                f"{path}:{n}: an entry needs a rule id, a path glob and a reason "
                f"(`rule_id path_glob reason`); the reason is missing: {line}")
        entries.append(IgnoreEntry(parts[0], parts[1], parts[2].strip(), n))
    return entries


# ----------------------------------------------------------------- triage

class Triage:
    """Per-finding state for one scan: fingerprint, baseline state, ignore reason."""

    def __init__(self, findings: List[Dict[str, Any]], target_path: str,
                 baseline: Optional[Baseline] = None,
                 ignore_entries: Optional[List[IgnoreEntry]] = None,
                 ignore_source: Optional[str] = None):
        self.target_path = target_path
        self.baseline = baseline
        self.ignore_source = ignore_source
        self.fingerprint = fingerprints(findings, target_path)
        self.ignored: Dict[int, str] = {}
        self.state: Dict[int, str] = {}
        for f in findings:
            rel = report_path(f.get("file_path"), target_path)
            for entry in ignore_entries or []:
                if entry.matches(str(f.get("rule_id") or ""), rel):
                    self.ignored[id(f)] = entry.reason
                    break
        self.absent = 0
        if baseline is not None:
            loose_left = Counter(baseline._loose_total)
            matched_fps = set()
            for f in findings:
                fp = self.fingerprint[id(f)]
                if fp in baseline.fingerprints:
                    self.state[id(f)] = "unchanged"
                    matched_fps.add(fp)
                    continue
                key = loose_key(f.get("rule_id"), report_path(f.get("file_path"), target_path),
                                f.get("location_symbol"), f.get("secret_masked"), _title(f))
                key_name = loose_key(f.get("rule_id"), report_path(f.get("file_path"), target_path),
                                     f.get("location_symbol"), f.get("secret_masked"), f.get("name"))
                hit = key if loose_left.get(key) else (key_name if loose_left.get(key_name) else None)
                if hit:
                    loose_left[hit] -= 1
                    self.state[id(f)] = "unchanged"
                else:
                    self.state[id(f)] = "new"
            self.absent = (len(baseline.fingerprints - matched_fps)
                           + sum(v for v in loose_left.values() if v > 0))

    @property
    def uses_baseline(self) -> bool:
        return self.baseline is not None

    def is_ignored(self, f: Dict[str, Any]) -> bool:
        return id(f) in self.ignored

    def is_baselined(self, f: Dict[str, Any]) -> bool:
        return self.state.get(id(f)) == "unchanged"

    def gated(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The findings --fail-on may count: neither ignored nor in the baseline."""
        return [f for f in findings if not self.is_ignored(f) and not self.is_baselined(f)]

    def counts(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        ignored = sum(1 for f in findings if self.is_ignored(f))
        unchanged = sum(1 for f in findings if not self.is_ignored(f) and self.is_baselined(f))
        new = len(findings) - ignored - unchanged
        return {"new": new, "unchanged": unchanged, "ignored": ignored, "absent": self.absent}

    def json_fields(self, f: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {"fingerprint": self.fingerprint.get(id(f))}
        if self.uses_baseline:
            out["baseline_state"] = self.state.get(id(f), "new")
        if self.is_ignored(f):
            out["ignored"] = True
            out["ignore_reason"] = self.ignored[id(f)]
        return out

    def sarif_fields(self, f: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        fp = self.fingerprint.get(id(f))
        if fp:
            out["partialFingerprints"] = {FINGERPRINT_KEY: fp}
        if self.uses_baseline:
            out["baselineState"] = self.state.get(id(f), "new")
        if self.is_ignored(f):
            out["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": self.ignored[id(f)]}]
        return out
