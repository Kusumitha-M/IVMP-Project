"""Tenable Nessus (.nessus v2 XML) parser."""
from __future__ import annotations

from defusedxml import ElementTree as ET

from app.ingestion.schema import AssetRef, NormalizedFinding, ParseResult, ident_host

SEV = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}


def detect_xml(root) -> bool:
    return root.tag == "NessusClientData_v2"


def parse(raw: bytes) -> ParseResult:
    root = ET.fromstring(raw)
    res = ParseResult(scanner="nessus")
    for rh in root.iter("ReportHost"):
        props = {t.get("name"): t.text for t in rh.findall("HostProperties/tag")}
        ip = props.get("host-ip") or rh.get("name")
        hn = props.get("host-fqdn") or props.get("netbios-name")
        asset = res.add_asset(AssetRef(identifier=ident_host(ip, hn), name=hn or ip, asset_type="host", hostname=hn,
                                       ip_address=ip, os=props.get("operating-system")))
        for item in rh.findall("ReportItem"):
            sev = SEV.get(item.get("severity", "0"), "info")
            cves = [c.text for c in item.findall("cve") if c.text]
            if sev == "info" and not cves:
                continue
            score = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score")
            base = dict(asset=asset, scanner="nessus", title=item.get("pluginName") or item.findtext("plugin_name") or "Nessus finding",
                        description=item.findtext("description"), severity=sev,
                        scanner_score=float(score) if score else None, port=int(item.get("port") or 0) or None,
                        protocol=item.get("protocol"), solution=item.findtext("solution"),
                        evidence={"plugin_id": item.get("pluginID"), "output": (item.findtext("plugin_output") or "")[:2000]})
            if cves:
                for cve in cves:
                    res.findings.append(NormalizedFinding(rule_id=cve, cve_id=cve, **base))
            else:
                res.findings.append(NormalizedFinding(rule_id=f"NESSUS-{item.get('pluginID')}", **base))
    return res
