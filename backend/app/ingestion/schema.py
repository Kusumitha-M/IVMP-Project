"""Common normalised schema produced by every scanner parser (synopsis Module 3)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class AssetRef:
    identifier: str
    name: str
    asset_type: str = "host"
    hostname: str | None = None
    ip_address: str | None = None
    os: str | None = None


@dataclass
class ServiceRef:
    asset: AssetRef
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None
    product: str | None = None
    version: str | None = None


@dataclass
class NormalizedFinding:
    asset: AssetRef
    scanner: str
    title: str
    rule_id: str                      # CVE id, or scanner rule id for non-CVE findings
    cve_id: str | None = None
    cwe_id: str | None = None
    description: str | None = None
    severity: str | None = None       # critical/high/medium/low/info
    scanner_score: float | None = None
    package_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    ecosystem: str | None = None
    purl: str | None = None
    target: str | None = None
    port: int | None = None
    protocol: str | None = None
    evidence: dict = field(default_factory=dict)
    solution: str | None = None

    @property
    def fingerprint(self) -> str:
        """asset + vulnerability + component (synopsis: de-duplication fingerprint)."""
        component = self.package_name or (f"{self.port}/{self.protocol}" if self.port else "") or ""
        key = "|".join([self.asset.identifier.lower(), self.rule_id.upper(), component.lower()])
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass
class Component:
    asset: AssetRef
    name: str
    version: str | None
    ecosystem: str | None
    purl: str | None


@dataclass
class ParseResult:
    scanner: str
    assets: list[AssetRef] = field(default_factory=list)
    findings: list[NormalizedFinding] = field(default_factory=list)
    services: list[ServiceRef] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    sbom_format: str | None = None
    sbom_spec_version: str | None = None
    covered_scope: set[str] = field(default_factory=set)  # asset identifiers fully covered by this scan
    metadata: dict = field(default_factory=dict)

    def add_asset(self, ref: AssetRef) -> AssetRef:
        for a in self.assets:
            if a.identifier == ref.identifier:
                return a
        self.assets.append(ref)
        self.covered_scope.add(ref.identifier)
        return ref


def normalise_severity(value: str | None) -> str | None:
    if value is None:
        return None
    v = str(value).strip().lower()
    return {"crit": "critical", "critical": "critical", "high": "high", "medium": "medium", "moderate": "medium",
            "low": "low", "informational": "info", "info": "info", "none": "info", "log": "info",
            "negligible": "info", "unknown": "unknown", "important": "high"}.get(v, v)


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def ident_host(ip: str | None, hostname: str | None) -> str:
    return f"host:{(ip or hostname or 'unknown').lower()}"


def ident_image(name: str) -> str:
    return f"image:{name.lower()}"


def ident_url(url: str) -> str:
    m = re.match(r"^(https?)://([^/]+)", url.strip(), re.I)
    return f"url:{m.group(1).lower()}://{m.group(2).lower()}" if m else f"url:{url.lower()}"
