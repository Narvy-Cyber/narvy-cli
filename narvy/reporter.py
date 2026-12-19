import json
from typing import Any, Callable, Dict, List, Optional

from narvy import __version__
from narvy.secret_output import sarif_secret_properties

# Canonical SARIF severity mapping, shared by every emitter (scan + web/host/cloud).
# level = SARIF's per-result rank; security-severity = GitHub/GitLab 0-10 code-scanning score.
_SARIF_LEVEL_BY_SEV = {
    "critical": "error", "high": "error",
    "medium": "warning",
    "low": "note", "info": "note",
}
_SARIF_SECURITY_SEVERITY_BY_SEV = {
    "critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.0",
}


def sarif_level(severity: str) -> str:
    """SARIF result level (error/warning/note) for a finding severity."""
    return _SARIF_LEVEL_BY_SEV.get(str(severity or "").strip().lower(), "warning")


def sarif_security_severity(severity: str) -> str:
    """GitHub/GitLab code-scanning security-severity (0-10 string) for a finding severity."""
    return _SARIF_SECURITY_SEVERITY_BY_SEV.get(str(severity or "").strip().lower(), "0.0")


_FAIRPLAY_RULE_ID = "IOS-FAIRPLAY-ENCRYPTED"
_FAIRPLAY_COVERAGE_TEXT = (
    "Partial coverage: this iOS binary is FairPlay-encrypted (App Store DRM, "
    "cryptid=1), so its __TEXT code section is ciphertext and could not be read "
    "statically. Info.plist, entitlements, URL schemes/ATS, load commands and "
    "Objective-C metadata WERE analyzed. The app's own code and string literals "
    "were NOT. Zero findings from the code/string rules on this run means 'not "
    "visible', not 'clean' - do not treat this scan as a clean bill of health."
)


def generate_sarif_report(findings: List[Dict[str, Any]], rules: List[Dict[str, Any]],
                          encrypted: bool = False,
                          encrypted_artifact_uri: str = None,
                          coverage_notes: List[str] = None,
                          result_extra: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
                          uri_for: Optional[Callable[[Any], str]] = None) -> Dict[str, Any]:
    """Generate a SARIF v2.1.0 report. ``coverage_notes``: parts of the target
    the scan did not analyse (Flutter Dart AOT, React Native bundles), written
    as invocation notifications and run.properties.coverageNotes.
    ``result_extra(finding)``: extra result keys (partialFingerprints,
    baselineState, suppressions). ``uri_for(file_path)``: the artifact URI."""
    _SARIF_PRECISION = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}

    # SARIF's standard per-result field; properties.severity keeps our own label.
    _SARIF_LEVEL = {
        "CRITICAL": "error", "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note", "INFO": "note",
    }

    results = []
    for finding in findings:
        confidence = finding.get('confidence', 'MEDIUM')
        _sev = str(finding.get('severity', '') or '').upper()
        results.append({
            "ruleId": finding['rule_id'],
            "level": _SARIF_LEVEL.get(_sev, "warning"),
            "message": {
                # A presented secret leads with its honest title ("Potential secret: ...
                # (format match, not tested)"); every other finding keeps its description.
                "text": (finding.get('title') if finding.get('secret_presentation')
                         and finding.get('title') else finding['details']['description'])
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri_for(finding['file_path']) if uri_for else finding['file_path']
                    },
                    "region": {
                        "startLine": finding.get('line', 1)
                    }
                }
            }],
            "properties": {
                "confidence": confidence,
                "precision": _SARIF_PRECISION.get(confidence, "medium"),
                "severity": _sev or "UNKNOWN",
                "security-severity": sarif_security_severity(_sev),
                **({"prngContext": finding['details']['prng_context'],
                    "prngContextEvidence": finding['details'].get('prng_context_evidence', '')}
                   if isinstance(finding.get('details'), dict)
                   and finding['details'].get('prng_context') else {}),
                **sarif_secret_properties(finding),
                **({"originalSeverity": str(finding['original_severity']).upper()}
                   if finding.get('original_severity') else {}),
                **({"severityReason": finding['severity_reason'],
                    "severityReasonText": finding.get('severity_reason_text', '')}
                   if finding.get('severity_reason') else {}),
                **({"review": True} if finding.get('review') else {}),
            }
        })
        if result_extra:
            results[-1].update(result_extra(finding))

    if encrypted:
        _coverage_result: Dict[str, Any] = {
            "ruleId": _FAIRPLAY_RULE_ID,
            "level": "note",
            "message": {"text": _FAIRPLAY_COVERAGE_TEXT},
            "properties": {
                "confidence": "HIGH",
                "precision": "very-high",
                "severity": "INFO",
            },
        }
        if encrypted_artifact_uri:
            _coverage_result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": encrypted_artifact_uri},
                    "region": {"startLine": 1},
                }
            }]
        results.append(_coverage_result)

    tool_rules = []
    for rule in rules:
        rule_confidence = rule.get('confidence', 'MEDIUM')
        _rule_sev = str(rule.get('severity', '') or '').lower()
        tool_rules.append({
            "id": rule['id'],
            "name": rule['name'],
            "shortDescription": {
                "text": rule['details']['description']
            },
            "fullDescription": {
                "text": (rule['details'].get('recommendation') or rule['details'].get('description')
                         or rule['name'])
            },
            "help": {
                "text": f"CWE: {rule['details'].get('cwe')}\nMASVS: {rule['details'].get('masvs')}"
            },
            "defaultConfiguration": {"level": sarif_level(_rule_sev)},
            "properties": {
                "tags": ["security", "android", rule.get('masvs', '').lower()],
                "precision": _SARIF_PRECISION.get(rule_confidence, "medium"),
                "problem.severity": rule.get('severity', 'UNKNOWN').lower(),
                "security-severity": sarif_security_severity(_rule_sev),
            }
        })

    if encrypted:
        # GitHub's SARIF ingester resolves results[].ruleId against
        # tool.driver.rules[].id, so the result above needs this descriptor.
        tool_rules.append({
            "id": _FAIRPLAY_RULE_ID,
            "name": "FairPlayEncryptedBinaryPartialCoverage",
            "shortDescription": {
                "text": "Binary is FairPlay-encrypted - static analysis coverage is partial."
            },
            "fullDescription": {"text": _FAIRPLAY_COVERAGE_TEXT},
            "help": {
                "text": "Scan a decrypted binary (jailbroken-device dump) to analyze the "
                        "app's own code and string literals. This is a property of App "
                        "Store distribution, not a defect in the app."
            },
            "properties": {
                "tags": ["security", "ios", "coverage"],
                "precision": "very-high",
                "problem.severity": "note",
            },
        })

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Narvy CLI",
                "version": __version__,
                "informationUri": "https://narvy.io",
                "rules": tool_rules
            }
        },
        "results": results
    }
    notifications = []
    if encrypted:
        notifications.append({"level": "note", "message": {"text": _FAIRPLAY_COVERAGE_TEXT}})
    for note in coverage_notes or []:
        notifications.append({"level": "note", "message": {"text": "Partial coverage: " + note}})
    if notifications:
        run["invocations"] = [{
            # The invocation object's only required property (SARIF 2.1.0).
            "executionSuccessful": True,
            "toolExecutionNotifications": notifications,
        }]
    if coverage_notes:
        run["properties"] = {"coverageNotes": list(coverage_notes)}

    report = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [run]
    }
    return report