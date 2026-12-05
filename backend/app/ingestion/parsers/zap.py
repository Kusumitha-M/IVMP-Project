"""OWASP ZAP report parser (traditional JSON and XML reports)."""
from __future__ import annotations

import html
import json
import re

from defusedxml import ElementTree as ET

from app.ingestion.schema import AssetRef, NormalizedFinding, ParseResult, ident_url

RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
_TAG = re.compile(r"<[^>]+>")


def _clean(s: str | None) -> str:
    return html.unescape(_TAG.sub(" ", s or "")).strip()


def detect(doc) -> bool:
    return isinstance(doc, dict) and "site" in doc and ("@programName" in doc or "@version" in doc)


def detect_xml(root) -> bool:
    return root.tag == "OWASPZAPReport"


def _site_asset(res: ParseResult, name: str, host: str | None) -> AssetRef:
    return res.add_asset(AssetRef(identifier=ident_url(name), name=name, asset_type="web_app", hostname=host))


def _alert(res: ParseResult, asset: AssetRef, a: dict, port: int | None) -> None:
    cwe = str(a.get("cweid") or "").strip()
    instances = a.get("instances") or []
    res.findings.append(NormalizedFinding(
        asset=asset, scanner="zap", title=a.get("name") or a.get("alert"), rule_id=f"ZAP-{a.get('pluginid')}",
        cwe_id=f"CWE-{cwe}" if cwe and cwe not in ("-1", "0") else None, description=_clean(a.get("desc")),
        severity=RISK.get(str(a.get("riskcode")), "info"), port=port, protocol="tcp",
        solution=_clean(a.get("solution")),
        evidence={"confidence": a.get("confidence"), "count": int(a.get("count") or len(instances) or 1),
                  "instances": [{k: i.get(k) for k in ("uri", "method", "param", "evidence")} for i in instances[:20]],
                  "reference": _clean(a.get("reference"))[:1000], "wascid": a.get("wascid")}))


def parse(raw: bytes) -> ParseResult:
    doc = json.loads(raw)
    res = ParseResult(scanner="zap", metadata={"version": doc.get("@version"), "generated": doc.get("@generated")})
    for site in doc.get("site", []):
        asset = _site_asset(res, site.get("@name"), site.get("@host"))
        port = int(site["@port"]) if str(site.get("@port", "")).isdigit() else None
        for a in site.get("alerts", []):
            _alert(res, asset, a, port)
    return res


def parse_xml(raw: bytes) -> ParseResult:
    root = ET.fromstring(raw)
    res = ParseResult(scanner="zap", metadata={"version": root.get("version")})
    for site in root.findall("site"):
        asset = _site_asset(res, site.get("name"), site.get("host"))
        port = int(site.get("port")) if (site.get("port") or "").isdigit() else None
        for item in site.findall("alerts/alertitem"):
            a = {child.tag: child.text for child in item if child.tag != "instances"}
            a["instances"] = [{c.tag: c.text for c in inst} for inst in item.findall("instances/instance")]
            _alert(res, asset, a, port)
    return res
