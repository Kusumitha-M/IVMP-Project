"""SBOM parsers: CycloneDX JSON and SPDX JSON (synopsis Module 9). Produces components, not findings;
vulnerability matching is done by the ingestion service through OSV."""
from __future__ import annotations

import json

from app.ingestion.schema import AssetRef, Component, ParseResult, ident_image

PURL_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
                  "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "deb": "Debian", "apk": "Alpine",
                  "rpm": "Red Hat"}


def purl_ecosystem(purl: str | None) -> str | None:
    if not purl or not purl.startswith("pkg:"):
        return None
    ptype = purl[4:].split("/", 1)[0]
    return PURL_ECOSYSTEM.get(ptype, ptype)


def detect_cyclonedx(doc) -> bool:
    return isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX"


def detect_spdx(doc) -> bool:
    return isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX")


def _asset(res: ParseResult, name: str, container: bool = True) -> AssetRef:
    """Same identity convention as the Trivy parser: images -> image:<ref>, filesystems/repos -> repo:<name>."""
    if container:
        return res.add_asset(AssetRef(identifier=ident_image(name), name=name, asset_type="container_image"))
    return res.add_asset(AssetRef(identifier=f"repo:{name.lower()}", name=name, asset_type="repository"))


def parse_cyclonedx(raw: bytes) -> ParseResult:
    doc = json.loads(raw)
    meta_comp = (doc.get("metadata") or {}).get("component") or {}
    name = meta_comp.get("name") or "sbom-artifact"
    if meta_comp.get("version") and ":" not in name and meta_comp.get("type") == "container":
        name = f"{name}:{meta_comp['version']}"
    res = ParseResult(scanner="sbom", sbom_format="cyclonedx", sbom_spec_version=doc.get("specVersion"))
    asset = _asset(res, name, container=meta_comp.get("type") == "container")

    def walk(components):
        for c in components or []:
            if c.get("type") in ("library", "framework", "application", "operating-system") and c.get("purl"):
                res.components.append(Component(asset=asset, name=c.get("name"), version=c.get("version"),
                                                ecosystem=purl_ecosystem(c.get("purl")), purl=c.get("purl")))
            walk(c.get("components"))
    walk(doc.get("components"))
    return res


def parse_spdx(raw: bytes) -> ParseResult:
    doc = json.loads(raw)
    res = ParseResult(scanner="sbom", sbom_format="spdx", sbom_spec_version=doc.get("spdxVersion"))
    asset = _asset(res, doc.get("name") or "sbom-artifact")
    for p in doc.get("packages", []):
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), None)
        if purl:
            res.components.append(Component(asset=asset, name=p.get("name"), version=p.get("versionInfo"),
                                            ecosystem=purl_ecosystem(purl), purl=purl))
    return res
