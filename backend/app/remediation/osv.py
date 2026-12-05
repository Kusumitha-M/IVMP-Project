"""OSV.dev client with a database cache (remediation knowledge source)."""
from __future__ import annotations

import logging
import re
from datetime import timedelta

import httpx
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import OsvCache

log = logging.getLogger(__name__)
OSV_URL = "https://api.osv.dev/v1"
TTL = timedelta(hours=24)
SIMPLE = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go", "cargo": "crates.io", "rubygems": "RubyGems",
          "nuget": "NuGet", "packagist": "Packagist"}


def osv_ecosystem(ecosystem: str | None) -> str | None:
    """Map scanner ecosystem strings to OSV ecosystem names (None if OSV cannot be used reliably)."""
    from app.remediation.versions import normalise_ecosystem
    if not ecosystem:
        return None
    norm = normalise_ecosystem(ecosystem)
    if norm in SIMPLE:
        return SIMPLE[norm]
    raw = ecosystem.lower()
    m = re.match(r"debian:(\d+)", raw)
    if m:
        return f"Debian:{m.group(1)}"
    m = re.match(r"alpine:(\d+)\.(\d+)", raw)
    if m:
        return f"Alpine:v{m.group(1)}.{m.group(2)}"
    return None


class OsvClient:
    def __init__(self, db: Session, http: httpx.Client | None = None):
        self.db = db
        self.http = http or httpx.Client(timeout=30, headers={"User-Agent": "ivmp/1.0"})

    def _cached(self, key: str):
        row = self.db.get(OsvCache, key)
        if row and utcnow() - row.fetched_at < TTL:
            return row.payload
        return None

    def _store(self, key: str, payload: dict) -> None:
        row = self.db.get(OsvCache, key)
        if row:
            row.payload, row.fetched_at = payload, utcnow()
        else:
            self.db.add(OsvCache(key=key, payload=payload, fetched_at=utcnow()))
        self.db.flush()

    def query(self, ecosystem: str, name: str, version: str) -> list[dict]:
        key = f"query:{ecosystem}:{name}:{version}"[:400]
        hit = self._cached(key)
        if hit is not None:
            return hit.get("vulns", [])
        try:
            r = self.http.post(f"{OSV_URL}/query", json={"package": {"ecosystem": ecosystem, "name": name}, "version": version})
            r.raise_for_status()
            payload = r.json()
            vulns = payload.get("vulns", [])
            while payload.get("next_page_token"):
                r = self.http.post(f"{OSV_URL}/query", json={"package": {"ecosystem": ecosystem, "name": name},
                                                            "version": version, "page_token": payload["next_page_token"]})
                payload = r.json()
                vulns += payload.get("vulns", [])
        except httpx.HTTPError as exc:
            log.warning("OSV query failed for %s/%s@%s: %s", ecosystem, name, version, exc)
            return []
        self._store(key, {"vulns": vulns})
        return vulns

    def query_purl(self, purl: str) -> list[dict]:
        key = f"purl:{purl}"[:400]
        hit = self._cached(key)
        if hit is not None:
            return hit.get("vulns", [])
        try:
            r = self.http.post(f"{OSV_URL}/query", json={"package": {"purl": purl}})
            r.raise_for_status()
            vulns = r.json().get("vulns", [])
        except httpx.HTTPError as exc:
            log.warning("OSV purl query failed for %s: %s", purl, exc)
            return []
        self._store(key, {"vulns": vulns})
        return vulns


def vuln_matches(vuln: dict, cve_id: str | None, rule_id: str | None) -> bool:
    ids = {vuln.get("id", "").upper(), *[a.upper() for a in vuln.get("aliases", [])]}
    return bool(ids & {x.upper() for x in (cve_id, rule_id) if x})


def affected_ranges(vuln: dict, package: str, ecosystem_osv: str) -> list[dict]:
    """Return [{introduced, fixed, last_affected}] intervals for one package from an OSV record."""
    out = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("name", "").lower() != package.lower() or not pkg.get("ecosystem", "").startswith(ecosystem_osv.split(":")[0]):
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            cur = {"introduced": None, "fixed": None, "last_affected": None}
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    if cur["introduced"] is not None:
                        out.append(cur)
                    cur = {"introduced": ev["introduced"], "fixed": None, "last_affected": None}
                elif "fixed" in ev:
                    cur["fixed"] = ev["fixed"]
                    out.append(cur)
                    cur = {"introduced": None, "fixed": None, "last_affected": None}
                elif "last_affected" in ev:
                    cur["last_affected"] = ev["last_affected"]
                    out.append(cur)
                    cur = {"introduced": None, "fixed": None, "last_affected": None}
            if cur["introduced"] is not None:
                out.append(cur)  # open-ended: no fix
    return out
