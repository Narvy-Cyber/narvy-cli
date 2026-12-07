"""iOS dependency CVEs from Podfile.lock, Package.resolved and embedded frameworks."""

from __future__ import annotations

import json
import logging
import os
import plistlib
import re
import zipfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .vulndb_client import (SCA_DEPENDENCY_CWE, SCA_DEPENDENCY_CWE_SECONDARY, VulnDBClient,
                         coverage_after, coverage_before, get_default_client)
from ..ios.third_party_filter import (
    get_vendored_pods_with_versions,
    IOS_THIRD_PARTY_FRAMEWORK_PREFIXES,
    is_third_party_framework_name,
)

logger = logging.getLogger(__name__)


# Zero-network fallback. Every entry must be a real published CVE or GHSA id.
KNOWN_VULNERABLE_IOS_LIBS: Dict[str, List[Dict[str, Any]]] = {
    "AFNetworking": [
        {
            "less_than": "2.6.0",
            "cve": "CVE-2016-4817",
            "severity": "HIGH",
            "title": "AFNetworking SSL certificate validation bypass",
            "description": "AFNetworking before 2.6.0 does not properly validate SSL/TLS "
                            "certificates in certain configurations, allowing man-in-the-middle "
                            "attacks against the app's network traffic.",
            "fixed_version": "2.6.0",
            "cwe": "CWE-295",
        },
    ],
    "Alamofire": [
        {
            "less_than": "4.7.2",
            "cve": "CVE-2018-1000814",
            "severity": "HIGH",
            "title": "Alamofire certificate-pinning bypass",
            "description": "Alamofire before 4.7.2 contains a certificate-pinning bypass that "
                            "can allow a man-in-the-middle attacker to intercept TLS traffic "
                            "the app believed was pinned.",
            "fixed_version": "4.7.2",
            "cwe": "CWE-295",
        },
    ],
    "SDWebImage": [
        {
            "less_than": "5.0.0",
            "cve": "CVE-2019-10752",
            "severity": "HIGH",
            "title": "SDWebImage out-of-bounds read via crafted image",
            "description": "SDWebImage before 5.0.0 is vulnerable to an out-of-bounds read "
                            "when decoding a maliciously crafted image, which can crash the "
                            "app (denial of service) and, depending on memory layout, "
                            "potentially leak adjacent memory contents.",
            "fixed_version": "5.0.0",
            "cwe": "CWE-125",
        },
    ],
}

# Pod name to the vulnerability database "SwiftURL" package name (bare `github.com/<owner>/<repo>`) for
# Podfile.lock projects with no source URL. A wrong entry queries the wrong repo.
_POD_NAME_TO_GITHUB_REPO: Dict[str, str] = {
    "AFNetworking": "github.com/AFNetworking/AFNetworking",
    "Alamofire": "github.com/Alamofire/Alamofire",
    "SDWebImage": "github.com/SDWebImage/SDWebImage",
    "Realm": "github.com/realm/realm-swift",
    "RealmSwift": "github.com/realm/realm-swift",
    "Kingfisher": "github.com/onevcat/Kingfisher",
    "SnapKit": "github.com/SnapKit/SnapKit",
    "SwiftyJSON": "github.com/SwiftyJSON/SwiftyJSON",
    "Firebase": "github.com/firebase/firebase-ios-sdk",
    "RxSwift": "github.com/ReactiveX/RxSwift",
    "RxCocoa": "github.com/ReactiveX/RxSwift",
    "Moya": "github.com/Moya/Moya",
    "PromiseKit": "github.com/mxcl/PromiseKit",
    "CryptoSwift": "github.com/krzyzanowskim/CryptoSwift",
    "KeychainSwift": "github.com/evgenyneu/keychain-swift",
    "Sparkle": "github.com/sparkle-project/Sparkle",
    "ZIPFoundation": "github.com/weichsel/ZIPFoundation",
    "lottie-ios": "github.com/airbnb/lottie-ios",
    "SwiftLint": "github.com/realm/SwiftLint",
    "Starscream": "github.com/daltoniam/Starscream",
}


def _normalize_repo_url_to_swifturl_name(url: str) -> Optional[str]:
    """An HTTPS or SSH repo URL as the vulnerability database's SwiftURL package-name format."""
    if not url:
        return None
    u = url.strip()
    u = re.sub(r'^(https?://|ssh://)', '', u)
    u = re.sub(r'^git@', '', u)
    if re.match(r'^[^/]+:[^/]', u):
        u = u.replace(':', '/', 1)
    u = u.rstrip('/')
    if u.endswith('.git'):
        u = u[:-4]
    return u or None


@dataclass(frozen=True)
class _IOSDep:
    name: str
    version: str
    source: str
    vulndb_package_name: Optional[str] = None


def extract_source_dependencies(source_dir: str) -> List[_IOSDep]:
    """Podfile.lock + Package.resolved, for the `ios-source` scan mode."""
    deps: List[_IOSDep] = []

    pods = get_vendored_pods_with_versions(source_dir)
    for name, version in pods.items():
        vulndb_name = _POD_NAME_TO_GITHUB_REPO.get(name)
        deps.append(_IOSDep(name=name, version=version, source="podfile.lock", vulndb_package_name=vulndb_name))

    for resolved_path in _find_package_resolved_files(source_dir):
        deps.extend(_parse_package_resolved(resolved_path))

    return deps


_PKG_RESOLVED_MAX_DEPTH = 8
_VENDOR_DIR_SKIP = {"Pods", "Carthage", "DerivedData", ".build", "ModuleCache.noindex", ".git", "node_modules"}


def _find_package_resolved_files(source_dir: str) -> List[str]:
    found = []
    base_depth = source_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(source_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= _PKG_RESOLVED_MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in _VENDOR_DIR_SKIP]
        if "Package.resolved" in files:
            found.append(os.path.join(root, "Package.resolved"))
    return found


def _parse_package_resolved(path: str) -> List[_IOSDep]:
    """Dependencies from a Package.resolved, in either SwiftPM lockfile schema."""
    deps = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.debug(f"[SCA] Could not parse {path}: {e}")
        return deps

    pins = data.get("pins")
    if pins is None:
        pins = (data.get("object") or {}).get("pins", [])

    for pin in pins or []:
        name = pin.get("identity") or pin.get("package")
        state = pin.get("state") or {}
        version = state.get("version")
        location = pin.get("location") or pin.get("repositoryURL") or ""
        if name and version:
            vulndb_name = _normalize_repo_url_to_swifturl_name(location) or _POD_NAME_TO_GITHUB_REPO.get(name)
            deps.append(_IOSDep(name=name, version=version, source="package.resolved", vulndb_package_name=vulndb_name))
    return deps


def extract_binary_dependencies(ipa_path: str) -> List[_IOSDep]:
    """Embedded Frameworks/*/Info.plist, scoped to known third-party SDK names."""
    deps: List[_IOSDep] = []
    try:
        with zipfile.ZipFile(ipa_path, "r") as ipa:
            framework_plists = [
                n for n in ipa.namelist()
                if "Frameworks/" in n and n.endswith("/Info.plist")
            ]
            for plist_path in framework_plists:
                parts = plist_path.split("/")
                framework_folder = next((p for p in parts if p.endswith(".framework")), None)
                if not framework_folder:
                    continue
                framework_name = framework_folder[: -len(".framework")]
                if not is_third_party_framework_name(framework_name):
                    continue
                try:
                    plist_dict = plistlib.loads(ipa.read(plist_path))
                except Exception:
                    continue
                version = (plist_dict.get("CFBundleShortVersionString")
                           or plist_dict.get("CFBundleVersion"))
                if not version:
                    continue
                vulndb_name = _POD_NAME_TO_GITHUB_REPO.get(framework_name)
                deps.append(_IOSDep(name=framework_name, version=str(version),
                                     source="framework", vulndb_package_name=vulndb_name))
    except (zipfile.BadZipFile, OSError) as e:
        logger.error(f"[SCA] Error reading {ipa_path}: {e}")
    return deps


def _severity_style_default(sev: str) -> str:
    sev = (sev or "MEDIUM").upper()
    return sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM"


def _finding_from_cve(dep: _IOSDep, cve_dict: Dict[str, Any], source_label: str) -> Dict[str, Any]:
    cve_id = cve_dict.get("cve") or cve_dict.get("advisory_id") or "UNKNOWN"
    severity = _severity_style_default(cve_dict.get("severity", "MEDIUM"))
    fixed_version = cve_dict.get("fixed_version")
    summary = cve_dict.get("summary") or (cve_dict.get("details") or "")[:400] or "No summary available."

    description = (
        f"{dep.name}@{dep.version} is affected by {cve_id} "
        f"(detected via {dep.source}, matched by {source_label}). {summary}"
    )
    recommendation = (
        f"Update {dep.name} to version {fixed_version} or later."
        if fixed_version
        else f"No fixed version is listed for {dep.name} yet. Check the framework's "
             f"release notes / consider an alternative library."
    )

    rule_id = f"SCA-{cve_id}"
    finding = {
        "rule_id": rule_id,
        "file_path": dep.name,
        "name": f"{cve_id}: {dep.name}@{dep.version} (vulnerable dependency)",
        "severity": severity,
        "details": {
            "description": description,
            "recommendation": recommendation,
            # The finding's CWE is the dependency weakness, as on the platform;
            # the advisory's own CWE stays in advisory_cwe.
            "cwe": SCA_DEPENDENCY_CWE,
            "cwe_secondary": SCA_DEPENDENCY_CWE_SECONDARY,
            "masvs": "MSTG-CODE-5",
        },
        "line": 1,
        "engine": "sca",
        "sca": {
            "package": dep.name,
            "version": dep.version,
            "detected_via": dep.source,
            "fixed_version": fixed_version,
            "references": cve_dict.get("references", []),
            "ecosystem": "SwiftURL" if dep.vulndb_package_name else "swift",
            "cve_source": source_label,
        },
    }
    if cve_dict.get("cwe") and cve_dict["cwe"] != SCA_DEPENDENCY_CWE:
        finding["sca"]["advisory_cwe"] = cve_dict["cwe"]
    # Podfile.lock / Package.resolved give the resolved version; a version
    # read from a framework binary has no version_source (as on the platform).
    if dep.source in ("podfile.lock", "package.resolved"):
        finding["version_source"] = "lockfile"
        finding["sca"]["version_source"] = "lockfile"
    return finding


def _rule_def_from_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": finding["rule_id"],
        "name": finding["name"],
        "severity": finding["severity"],
        "masvs": finding["details"]["masvs"],
        "details": dict(finding["details"]),
    }


def _check_local_curated_db(dep: _IOSDep) -> List[Dict[str, Any]]:
    entries = KNOWN_VULNERABLE_IOS_LIBS.get(dep.name)
    if not entries:
        return []
    hits = []
    raw_parts = re.findall(r'\d+', dep.version)[:3]
    if not raw_parts:
        return []
    try:
        dep_parts = [int(x) for x in raw_parts]
    except ValueError:
        return []
    while len(dep_parts) < 3:
        dep_parts.append(0)
    for entry in entries:
        target = [int(x) for x in re.findall(r'\d+', entry["less_than"])[:3]]
        while len(target) < 3:
            target.append(0)
        if dep_parts < target:
            hits.append({
                "cve": entry["cve"],
                "severity": entry["severity"],
                "summary": entry["title"],
                "details": entry["description"],
                "fixed_version": entry["fixed_version"],
                "cwe": entry["cwe"],
                "references": [],
            })
    return hits


def _check_all_sources(
    dep: _IOSDep,
    vulndb_client: VulnDBClient,
    vulndb_has_vuln: Optional[Dict[tuple, bool]] = None,
) -> List[Tuple[Dict[str, Any], str]]:
    """(cve_dict, source_label) pairs deduplicated by CVE id across all sources."""
    if not dep.version or dep.version.lower() == "unknown":
        return []

    seen_cves: set = set()
    results: List[Tuple[Dict[str, Any], str]] = []

    # SwiftURL is keyed by repo path (github.com/<owner>/<repo>). A few
    # advisories are published under a bare package name instead (e.g.
    # "CocoaMQTT"), so a dep with no repo mapping is still queried by name;
    # a miss there proves nothing and the caller counts it unverified.
    vulndb_name = dep.vulndb_package_name or dep.name
    flagged = True if vulndb_has_vuln is None else vulndb_has_vuln.get((vulndb_name, dep.version), True)
    for f in (vulndb_client.query_dict(vulndb_name, dep.version, ecosystem="SwiftURL") if flagged else []):
        cve_id = f.get("cve") or f.get("advisory_id")
        if cve_id and cve_id not in seen_cves:
            seen_cves.add(cve_id)
            results.append((f, "narvy-vulndb"))

    for f in _check_local_curated_db(dep):
        cve_id = f.get("cve")
        if cve_id and cve_id not in seen_cves:
            seen_cves.add(cve_id)
            results.append((f, "curated local DB"))

    return results


def _scan_deps(deps: List[_IOSDep], vulndb_client: Optional[VulnDBClient] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    client = vulndb_client or get_default_client()

    seen_keys: set = set()
    unique_deps: List[_IOSDep] = []
    for d in deps:
        key = (d.name, d.version)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_deps.append(d)

    findings: List[Dict[str, Any]] = []
    rule_defs: List[Dict[str, Any]] = []
    vulnerable_names: set = set()

    cov_before = coverage_before(client)

    unmapped = 0

    # Id-only batch pre-filter; anything it could not answer stays True so the
    # detail query runs and records the failure.
    vulndb_has_vuln: Optional[Dict[tuple, bool]] = None
    batch_fn = getattr(client, "has_any_vuln_batch", None)
    if callable(batch_fn):
        pairs = sorted({(d.vulndb_package_name or d.name, d.version) for d in unique_deps
                        if d.version and d.version.lower() != "unknown"})
        if pairs:
            vulndb_has_vuln = batch_fn(pairs, ecosystem="SwiftURL")

    for dep in unique_deps:
        cve_hits = _check_all_sources(dep, client, vulndb_has_vuln)
        if not dep.vulndb_package_name and dep.version and dep.version.lower() != "unknown":
            unmapped += 1
        for cve_dict, source_label in cve_hits:
            finding = _finding_from_cve(dep, cve_dict, source_label)
            findings.append(finding)
            rule_defs.append(_rule_def_from_finding(finding))
            vulnerable_names.add(dep.name)

    stats = {
        "total_dependencies_detected": len(deps),
        "unique_dependencies_checked": len(unique_deps),
        "cves_found": len(findings),
        "advisories_found": len({f["rule_id"] for f in findings}),
        "vulnerable_dependencies": len(vulnerable_names),
        # No repo URL known: only a bare-name lookup ran, so these are unverified.
        "dependencies_unmapped": unmapped,
    }
    stats.update(coverage_after(client, cov_before))
    return findings, rule_defs, stats


def scan_source(source_dir: str, vulndb_client: Optional[VulnDBClient] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Entry point for `ios-source` scan mode."""
    deps = extract_source_dependencies(source_dir)
    return _scan_deps(deps, vulndb_client)


def scan_binary(ipa_path: str, vulndb_client: Optional[VulnDBClient] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Entry point for `ios-binary` scan mode."""
    deps = extract_binary_dependencies(ipa_path)
    return _scan_deps(deps, vulndb_client)
