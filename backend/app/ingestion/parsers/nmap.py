"""Nmap XML parser – feeds the asset inventory (hosts, OS, open services) and exposure findings."""
from __future__ import annotations

from defusedxml import ElementTree as ET

from app.ingestion.schema import AssetRef, NormalizedFinding, ParseResult, ServiceRef, ident_host

# Rule-based exposure findings for risky clear-text / remote-admin services.
RISKY_SERVICES = {
    "telnet": ("Telnet service exposed (clear-text credentials)", "CWE-319", "high"),
    "ftp": ("FTP service exposed (clear-text credentials)", "CWE-319", "medium"),
    "microsoft-ds": ("SMB service exposed", "CWE-284", "medium"),
    "ms-wbt-server": ("RDP service exposed", "CWE-284", "medium"),
    "vnc": ("VNC service exposed", "CWE-284", "medium"),
    "mysql": ("Database service (MySQL) exposed", "CWE-284", "medium"),
    "postgresql": ("Database service (PostgreSQL) exposed", "CWE-284", "medium"),
    "redis": ("Redis service exposed", "CWE-306", "high"),
    "mongodb": ("MongoDB service exposed", "CWE-306", "high"),
}


def detect_xml(root) -> bool:
    return root.tag == "nmaprun"


def parse(raw: bytes) -> ParseResult:
    root = ET.fromstring(raw)
    res = ParseResult(scanner="nmap", metadata={"args": root.get("args"), "start": root.get("startstr")})
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        osmatch = host.find("os/osmatch")
        asset = res.add_asset(AssetRef(identifier=ident_host(ip, hostname), name=hostname or ip or "unknown",
                                       asset_type="host", hostname=hostname, ip_address=ip,
                                       os=osmatch.get("name") if osmatch is not None else None))
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            sname = svc.get("name") if svc is not None else None
            ref = ServiceRef(asset=asset, port=int(port.get("portid")), protocol=port.get("protocol", "tcp"),
                             state="open", service=sname,
                             product=svc.get("product") if svc is not None else None,
                             version=svc.get("version") if svc is not None else None)
            res.services.append(ref)
            if sname in RISKY_SERVICES:
                title, cwe, sev = RISKY_SERVICES[sname]
                res.findings.append(NormalizedFinding(
                    asset=asset, scanner="nmap", title=title, rule_id=f"NMAP-EXPOSED-{sname.upper()}", cwe_id=cwe,
                    severity=sev, port=ref.port, protocol=ref.protocol,
                    description=f"{sname} detected on {ref.port}/{ref.protocol} ({ref.product or ''} {ref.version or ''}).",
                    solution=f"Restrict {ref.port}/{ref.protocol} with a firewall/security group or disable the service; "
                             f"use an encrypted alternative where applicable.",
                    evidence={"product": ref.product, "version": ref.version}))
    return res
