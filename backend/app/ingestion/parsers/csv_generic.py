"""Generic CSV import. Required columns: asset, (cve or title). Optional: asset_type, package, installed_version,
fixed_version, ecosystem, severity, port, protocol, cwe, description, solution."""
from __future__ import annotations

import csv
import io

from app.ingestion.schema import CVE_RE, AssetRef, NormalizedFinding, ParseResult, normalise_severity

REQUIRED = {"asset"}


def detect_text(text: str) -> bool:
    header = text.splitlines()[0].lower() if text else ""
    return "asset" in header and ("cve" in header or "title" in header)


def parse(raw: bytes) -> ParseResult:
    text = raw.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    cols = {c.strip().lower() for c in (reader.fieldnames or [])}
    if not REQUIRED <= cols or not ({"cve", "title"} & cols):
        raise ValueError("CSV must contain columns 'asset' and 'cve' or 'title'")
    res = ParseResult(scanner="csv")
    for i, row in enumerate(reader, start=2):
        row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        name = row["asset"]
        if not name:
            raise ValueError(f"row {i}: empty asset")
        atype = row.get("asset_type") or "host"
        prefix = {"container_image": "image", "web_app": "url", "repository": "repo"}.get(atype, "host")
        asset = res.add_asset(AssetRef(identifier=f"{prefix}:{name.lower()}", name=name, asset_type=atype,
                                       ip_address=name if prefix == "host" and name.replace(".", "").isdigit() else None))
        cve = row.get("cve", "").upper() or None
        if cve and not CVE_RE.match(cve):
            raise ValueError(f"row {i}: invalid CVE id {cve!r}")
        res.findings.append(NormalizedFinding(
            asset=asset, scanner="csv", title=row.get("title") or f"{cve} in {row.get('package') or name}",
            rule_id=cve or f"CSV-{row.get('title')}", cve_id=cve, cwe_id=row.get("cwe") or None,
            description=row.get("description") or None, severity=normalise_severity(row.get("severity") or None),
            package_name=row.get("package") or None, installed_version=row.get("installed_version") or None,
            fixed_version=row.get("fixed_version") or None, ecosystem=row.get("ecosystem") or None,
            port=int(row["port"]) if row.get("port", "").isdigit() else None, protocol=row.get("protocol") or None,
            solution=row.get("solution") or None))
    return res
