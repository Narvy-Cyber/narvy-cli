"""`narvy scan -o html`: one self-contained HTML file to hand over or print.

Built from the JSON report, so it carries exactly the same masked secret
values and relative paths. Inline CSS only: no script, no external fetch.
Every value from the scan is escaped (finding text comes from the scanned
code and can hold markup).
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

GENERATOR = "Narvy CLI"
_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(_SEV_ORDER)}

_CSS = """
*{box-sizing:border-box}
body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:#1a1d23;margin:0;padding:32px;max-width:1100px;margin:0 auto}
h1{font-size:24px;margin:0 0 4px}
h2{font-size:18px;margin:32px 0 8px;padding-bottom:4px;border-bottom:1px solid #d8dbe2}
.meta{color:#5a6070;margin:0 0 16px}
.meta span{margin-right:16px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #e6e8ee}
th{background:#f4f5f8;font-weight:600}
.counts td,.counts th{text-align:center}
.sev{display:inline-block;min-width:72px;text-align:center;font-weight:600;font-size:12px;
padding:2px 6px;border-radius:4px;color:#fff}
.sev-CRITICAL{background:#8b1020}.sev-HIGH{background:#c2410c}.sev-MEDIUM{background:#a16207}
.sev-LOW{background:#2563eb}.sev-INFO{background:#6b7280}.sev-OTHER{background:#6b7280}
.loc{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;word-break:break-all}
.finding{border:1px solid #e0e3ea;border-radius:6px;padding:12px 14px;margin:10px 0;page-break-inside:avoid}
.finding h3{font-size:15px;margin:0 0 6px}
.finding p{margin:6px 0;white-space:pre-wrap;word-wrap:break-word}
.label{color:#5a6070;font-weight:600}
.notice{background:#fff8e6;border:1px solid #f0d58c;border-radius:6px;padding:10px 14px}
.notice ul{margin:4px 0 0;padding-left:20px}
.state{font-size:12px;color:#5a6070}
.foot{margin-top:40px;color:#5a6070;font-size:12px}
@media print{body{padding:0;max-width:none}h2{page-break-after:avoid}}
"""


def _e(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v).strip() for v in value if v)
    return html.escape(str(value), quote=True)


def _sev(f: Dict[str, Any]) -> str:
    s = str(f.get("severity") or "").upper()
    return s if s in _SEV_RANK else "OTHER"


def _sort_key(f: Dict[str, Any]):
    line = f.get("line") if isinstance(f.get("line"), int) else 0
    return (_SEV_RANK.get(_sev(f), len(_SEV_ORDER)), str(f.get("file_path") or ""), line,
            str(f.get("rule_id") or ""))


def _location(f: Dict[str, Any]) -> str:
    path = str(f.get("file_path") or "")
    if f.get("location_symbol"):
        return f"{path} ({f['location_symbol']})"
    if f.get("line") is not None:
        return f"{path}:{f['line']}"
    return path


def _title(f: Dict[str, Any]) -> str:
    return str(f.get("title") or f.get("name") or f.get("rule_id") or "Finding")


def _finding_block(f: Dict[str, Any], show_state: bool) -> str:
    sev = _sev(f)
    parts = [f'<div class="finding"><h3><span class="sev sev-{sev}">{_e(sev)}</span> {_e(_title(f))}</h3>',
             f'<div class="loc">{_e(_location(f))}</div>']
    if show_state and f.get("baseline_state"):
        state = "new" if f["baseline_state"] == "new" else "already in baseline"
        parts.append(f'<div class="state">{_e(state)}</div>')
    if f.get("description"):
        parts.append(f'<p>{_e(f["description"])}</p>')
    rec = f.get("remediation") or f.get("recommendation")
    if rec and rec != f.get("description"):
        parts.append(f'<p><span class="label">Recommendation:</span> {_e(rec)}</p>')
    refs = [r for r in (_e(f.get("cwe")), _e(f.get("masvs"))) if r]
    meta = []
    if f.get("confidence"):
        meta.append(f'Confidence: {_e(f.get("confidence"))}')
    meta.extend(refs)
    if meta:
        parts.append(f'<p class="state">{" &middot; ".join(meta)}</p>')
    parts.append("</div>")
    return "\n".join(parts)


def render(report: Dict[str, Any], coverage_lines: Optional[List[str]] = None,
           generated_at: Optional[datetime] = None) -> str:
    """The HTML document for a JSON scan report (see main._scan_to_json)."""
    when = (generated_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    shown = sorted((f for f in findings if not f.get("ignored")), key=_sort_key)
    ignored = sorted((f for f in findings if f.get("ignored")), key=_sort_key)
    summary = report.get("summary") or {}
    baseline = summary.get("baseline")
    target = report.get("scan_root_name") or report.get("target") or ""

    counts = {s: 0 for s in _SEV_ORDER}
    for f in shown:
        s = _sev(f)
        counts[s] = counts.get(s, 0) + 1

    out: List[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta name="generator" content="{_e(GENERATOR)} {_e(report.get("version"))}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Security report: {_e(target)}</title>",
        f"<style>{_CSS}</style></head><body>",
        f"<h1>Security report: {_e(target)}</h1>",
        '<p class="meta">'
        f"<span>Date: {_e(when)}</span>"
        f"<span>Scan type: {_e(report.get('scan_mode'))}</span>"
        f"<span>{_e(GENERATOR)} {_e(report.get('version'))}</span></p>",
        "<h2>Summary</h2>",
        '<table class="counts"><tr>'
        + "".join(f'<th>{_e(s.title())}</th>' for s in _SEV_ORDER)
        + ("<th>Other</th>" if counts.get("OTHER") else "")
        + "<th>Total</th></tr><tr>"
        + "".join(f"<td>{counts[s]}</td>" for s in _SEV_ORDER)
        + (f"<td>{counts['OTHER']}</td>" if counts.get("OTHER") else "")
        + f"<td>{len(shown)}</td></tr></table>",
    ]
    if isinstance(baseline, dict):
        out.append(f"<p>Baseline: {_e(baseline.get('new', 0))} new, "
                   f"{_e(baseline.get('unchanged', 0))} already in baseline, "
                   f"{_e(baseline.get('absent', 0))} in the baseline no longer found.</p>")
    if ignored:
        out.append(f"<p>{len(ignored)} finding(s) ignored by the ignore file (listed below with their reason).</p>")

    if coverage_lines:
        out.append("<h2>Coverage</h2>")
        out.append('<div class="notice"><ul>'
                   + "".join(f"<li>{_e(line)}</li>" for line in coverage_lines)
                   + "</ul></div>")

    out.append("<h2>Findings</h2>")
    if not shown:
        if coverage_lines:
            out.append("<p>Nothing found in what was analysed. The parts listed under Coverage "
                       "were not analysed: their state is unknown.</p>")
        else:
            out.append("<p>No issues found based on the current rule set.</p>")
    else:
        rows = "".join(
            f'<tr><td><span class="sev sev-{_sev(f)}">{_e(_sev(f))}</span></td>'
            f"<td>{_e(_title(f))}</td><td class=\"loc\">{_e(_location(f))}</td>"
            + (f"<td>{'new' if f.get('baseline_state') == 'new' else 'baseline'}</td>"
               if baseline is not None else "")
            + "</tr>"
            for f in shown)
        head = ("<tr><th>Severity</th><th>Finding</th><th>Location</th>"
                + ("<th>Status</th>" if baseline is not None else "") + "</tr>")
        out.append(f"<table>{head}{rows}</table>")
        out.append("<h2>Details</h2>")
        out.extend(_finding_block(f, baseline is not None) for f in shown)

    if ignored:
        out.append("<h2>Ignored</h2>")
        rows = "".join(
            f'<tr><td><span class="sev sev-{_sev(f)}">{_e(_sev(f))}</span></td>'
            f"<td>{_e(_title(f))}</td><td class=\"loc\">{_e(_location(f))}</td>"
            f"<td>ignored ({_e(f.get('ignore_reason'))})</td></tr>"
            for f in ignored)
        out.append("<table><tr><th>Severity</th><th>Finding</th><th>Location</th>"
                   f"<th>Reason</th></tr>{rows}</table>")

    out.append(f'<p class="foot">Static analysis report generated by {_e(GENERATOR)} '
               f"{_e(report.get('version'))}. Secret values are masked. Paths are relative "
               "to the scanned folder.</p>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"
