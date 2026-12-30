"""Severity of a cloud finding: the rule table's, else the report's, else "undetermined"."""

from __future__ import annotations

from typing import Any, Dict, Iterator, List, Optional, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "info")
UNDETERMINED = "undetermined"
UNDETERMINED_TITLE = "Undetermined"

_ALIASES = {
    "informational": "info", "information": "info",
    # French level names.
    "critique": "critical", "eleve": "high", "élevé": "high",
    "moyen": "medium", "faible": "low",
}

# Report keys that hold no findings.
NON_FINDING_KEYS = frozenset({
    'summary', 'severity_summary', 'total_findings', 'passed_checks',
    'passing_checks', 'general_recommendations', '_general_recommendations',
    'timestamp', 'error', 'metadata', 'scan_info', 'denied_apis',
    'scan_incomplete', 'scan_incomplete_reason',
    'permission_warnings', 'permission_warning_message',
})


def _stated_severity(item: Dict[str, Any]) -> Optional[str]:
    raw = str(item.get("severity") or item.get("Severity") or "").strip().lower()
    raw = _ALIASES.get(raw, raw)
    return raw if raw in SEVERITIES else None


def report_severity(item: Any, category: Any = None) -> str:
    if not isinstance(item, dict):
        return UNDETERMINED
    from .rule_severity import resolve_severity, rule_id_for
    sev = resolve_severity(_stated_severity(item), rule_id_for(item, category))
    return sev if sev in SEVERITIES else UNDETERMINED


def report_severity_title(item: Any, category: Any = None) -> str:
    return report_severity(item, category).capitalize()


def iter_finding_lists(report: Any) -> Iterator[Tuple[str, List[Any]]]:
    """(category, items) for every non-empty finding list."""
    if not isinstance(report, dict):
        return
    for category, items in report.items():
        if category in NON_FINDING_KEYS:
            continue
        if isinstance(items, list):
            if items:
                yield category, items
        elif isinstance(items, dict):
            for sub_cat, sub_items in items.items():
                if sub_cat in NON_FINDING_KEYS:
                    continue
                if isinstance(sub_items, list) and sub_items:
                    yield f"{category} / {sub_cat}", sub_items


def normalize_cloud_finding(cat: str, item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {'severity': UNDETERMINED, 'title': str(item), 'service': cat}
    resource = (item.get('UserName') or item.get('GroupName') or item.get('GroupId')
                or item.get('FunctionName') or item.get('BucketName')
                or item.get('DBInstanceIdentifier') or item.get('TableName')
                or item.get('resource') or item.get('resource_id')
                or item.get('Name') or item.get('Id') or item.get('Arn'))
    rec = (item.get('Recommendation') or item.get('recommendation')
           or item.get('description') or item.get('issue') or '')
    region = item.get('Region') or item.get('region') or item.get('resource_region')
    label = str(cat).replace('_', ' ').title()
    title = (f"{label}: {resource}" if resource
             else (str(rec)[:70] if rec else f"{label} finding"))
    from .rule_severity import rule_id_for
    return {'severity': report_severity(item, cat), 'cloud_rule_id': rule_id_for(item, cat),
            'title': title, 'description': rec,
            'resource': resource, 'region': region, 'service': cat,
            'recommendation': rec}


def cloud_findings_by_category(report: Any) -> Dict[str, List[Dict[str, Any]]]:
    return {cat: [normalize_cloud_finding(cat, it) for it in items]
            for cat, items in iter_finding_lists(report)}


def cloud_findings(report: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for norm in cloud_findings_by_category(report).values():
        out.extend(norm)
    return out


def severity_counts(findings: Any) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES + (UNDETERMINED,)}
    n = 0
    for f in findings or []:
        sev = (f.get('severity') if isinstance(f, dict) else None) or UNDETERMINED
        sev = str(sev).lower()
        counts[sev if sev in counts else UNDETERMINED] += 1
        n += 1
    counts['total'] = n
    return counts


def report_counts(report: Any) -> Dict[str, int]:
    return severity_counts(cloud_findings(report))
