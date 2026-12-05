"""Trivy JSON report parser (image, filesystem and repository scans; SchemaVersion 2)."""
from __future__ import annotations

import json

from app.ingestion.schema import AssetRef, NormalizedFinding, ParseResult, ident_image, normalise_severity

CONFIG_SCOPE = "__config__"
OS_TYPES = {"debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "fedora", "suse",
            "opensuse", "opensuse.leap", "sles", "photon", "cbl-mariner", "azurelinux", "wolfi", "chainguard"}


def detect(doc) -> bool:
    return isinstance(doc, dict) and "SchemaVersion" in doc and "Results" in doc and "ArtifactName" in doc


def parse(raw: bytes) -> ParseResult:
    doc = json.loads(raw)
    res = ParseResult(scanner="trivy", metadata={"artifact": doc.get("ArtifactName"), "type": doc.get("ArtifactType"),
                                                 "created": doc.get("CreatedAt")})
    meta = doc.get("Metadata", {}) or {}
    os_info = meta.get("OS") or {}
    os_name = f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip() or None
    art_type = doc.get("ArtifactType", "container_image")
    name = doc.get("ArtifactName", "unknown")
    if art_type == "container_image":
        asset = res.add_asset(AssetRef(identifier=ident_image(name), name=name, asset_type="container_image", os=os_name))
    else:
        asset = res.add_asset(AssetRef(identifier=f"repo:{name.lower()}", name=name, asset_type="repository", os=os_name))
    covered: set[str] = set()
    for result in doc.get("Results", []) or []:
        rtype = (result.get("Type") or "").lower()
        if rtype in OS_TYPES:
            ecosystem = f"{os_info.get('Family', rtype)}:{os_info.get('Name', '')}".rstrip(":")
        else:
            ecosystem = rtype
        covered.add(CONFIG_SCOPE if result.get("Class") == "config" else ecosystem)
        for v in result.get("Vulnerabilities", []) or []:
            vid = v.get("VulnerabilityID", "")
            cvss = v.get("CVSS") or {}
            score = next((c.get("V3Score") for c in cvss.values() if c.get("V3Score")), None)
            cwes = v.get("CweIDs") or []
            res.findings.append(NormalizedFinding(
                asset=asset, scanner="trivy", title=v.get("Title") or f"{vid} in {v.get('PkgName')}", rule_id=vid,
                cve_id=vid if vid.startswith("CVE-") else None, cwe_id=cwes[0] if cwes else None,
                description=v.get("Description"), severity=normalise_severity(v.get("Severity")), scanner_score=score,
                package_name=v.get("PkgName"), installed_version=v.get("InstalledVersion"),
                fixed_version=v.get("FixedVersion") or None, ecosystem=ecosystem,
                purl=(v.get("PkgIdentifier") or {}).get("PURL"), target=result.get("Target"),
                evidence={"status": v.get("Status"), "class": result.get("Class"), "primary_url": v.get("PrimaryURL"),
                          "aliases": [a for a in ([vid] + (v.get("VendorIDs") or [])) if a != vid],
                          "pkg_path": v.get("PkgPath")},
            ))
        for m in result.get("Misconfigurations", []) or []:
            if m.get("Status") == "PASS":
                continue
            res.findings.append(NormalizedFinding(
                asset=asset, scanner="trivy", title=m.get("Title") or m.get("ID", "misconfiguration"),
                rule_id=f"TRIVY-{m.get('ID') or m.get('AVDID')}", description=m.get("Description"),
                severity=normalise_severity(m.get("Severity")), target=result.get("Target"),
                solution=m.get("Resolution"), evidence={"message": m.get("Message"), "references": m.get("References")}))
    # fs / rootfs / image scans of one artifact see different package types: the verification loop may only
    # close findings of ecosystems this report actually covered.
    res.metadata["covered_ecosystems"] = sorted(covered)
    return res
