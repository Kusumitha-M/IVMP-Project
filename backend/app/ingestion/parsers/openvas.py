"""OpenVAS / Greenbone (GMP) XML report parser."""
from __future__ import annotations

from defusedxml import ElementTree as ET

from app.ingestion.schema import AssetRef, NormalizedFinding, ParseResult, ident_host, normalise_severity, severity_from_cvss


def detect_xml(root) -> bool:
    return root.tag in ("report", "get_reports_response") and root.find(".//results/result/nvt") is not None


def parse(raw: bytes) -> ParseResult:
    root = ET.fromstring(raw)
    res = ParseResult(scanner="openvas")
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else None
        hn = host_el.findtext("hostname") if host_el is not None else None
        asset = res.add_asset(AssetRef(identifier=ident_host(ip, hn), name=hn or ip or "unknown", asset_type="host",
                                       hostname=hn or None, ip_address=ip or None))
        port_txt = (r.findtext("port") or "").strip()  # e.g. "443/tcp" or "general/tcp"
        port, proto = None, None
        if "/" in port_txt:
            p, proto = port_txt.split("/", 1)
            port = int(p) if p.isdigit() else None
        try:
            score = float(r.findtext("severity") or nvt.findtext("cvss_base") or 0)
        except ValueError:
            score = None
        cves = [ref.get("id") for ref in nvt.findall("refs/ref") if ref.get("type") == "cve"]
        sol = nvt.find("solution")
        base = dict(asset=asset, scanner="openvas", title=nvt.findtext("name") or "OpenVAS finding",
                    description=(r.findtext("description") or "").strip()[:4000],
                    severity=normalise_severity(r.findtext("threat")) or severity_from_cvss(score),
                    scanner_score=score, port=port, protocol=proto,
                    solution=(sol.text or "").strip() if sol is not None and sol.text else None,
                    evidence={"nvt_oid": nvt.get("oid"), "qod": r.findtext("qod/value"),
                              "solution_type": sol.get("type") if sol is not None else None})
        if score is not None and score == 0 and not cves:
            continue  # informational log entries
        if cves:
            for cve in cves:
                res.findings.append(NormalizedFinding(rule_id=cve, cve_id=cve, **base))
        else:
            res.findings.append(NormalizedFinding(rule_id=f"OPENVAS-{nvt.get('oid')}", **base))
    return res
