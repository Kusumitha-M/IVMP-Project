"""Scan ingestion pipeline (synopsis Modules 2-3 + the rescan verification loop).

upload -> store (sha256-addressed) -> parse (auto-detected connector) -> resolve assets -> de-duplicate findings by
fingerprint -> record observations -> close findings not seen again in a covering rescan (verification loop)
-> ensure CVE records (local / on-demand NVD / scanner-metadata stub) -> ML + risk scoring -> remediation
-> notifications -> audit.
"""
from __future__ import annotations

import hashlib
import logging
import re
from collections import defaultdict
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.config import get_settings
from app.db.base import utcnow
from app.ingestion.parsers import UnsupportedFormat, parse_report
from app.ingestion.schema import CVE_RE, AssetRef, NormalizedFinding, ParseResult
from app.models import (
    Asset, AssetService, Cve, Finding, FindingEvent, FindingObservation, ScanImport, SbomComponent, SbomDocument,
)
from app.models.findings import OPEN_STATUSES

log = logging.getLogger(__name__)
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0, None: 0}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class IngestionError(Exception):
    pass


# ----------------------------------------------------------------------------- upload
def store_upload(db: Session, tenant_id: int, filename: str, raw: bytes, *, user_id: int | None = None,
                 source: str = "upload", scanner: str | None = None) -> ScanImport:
    settings = get_settings()
    if len(raw) > settings.ivmp_max_upload_mb * 1024 * 1024:
        raise IngestionError(f"file exceeds {settings.ivmp_max_upload_mb} MB limit")
    if not raw.strip():
        raise IngestionError("empty file")
    from app.ingestion.parsers import PARSERS, detect_format
    fmt = scanner
    if fmt is None:
        try:
            fmt = detect_format(raw)
        except UnsupportedFormat as exc:
            raise IngestionError(str(exc)) from exc
    elif fmt not in PARSERS:
        raise IngestionError(f"unknown scanner format {fmt}")
    sha = hashlib.sha256(raw).hexdigest()
    folder = Path(settings.ivmp_storage_dir) / "scans" / str(tenant_id)
    folder.mkdir(parents=True, exist_ok=True)
    safe = _SAFE_NAME.sub("_", Path(filename or "report").name)[:120]
    path = folder / f"{sha[:16]}_{safe}"
    if not path.exists():
        path.write_bytes(raw)
    scan = ScanImport(tenant_id=tenant_id, scanner=fmt, filename=safe, file_sha256=sha, stored_path=str(path),
                      status="queued", uploaded_by=user_id, source=source, stats={})
    db.add(scan)
    db.flush()
    return scan


# ----------------------------------------------------------------------------- assets
def resolve_asset(db: Session, tenant_id: int, ref: AssetRef, cache: dict[str, Asset]) -> tuple[Asset, bool]:
    """Match by identifier, then by IP / hostname for hosts; create an 'unclassified' asset otherwise."""
    if ref.identifier in cache:
        return cache[ref.identifier], False
    asset = db.execute(select(Asset).where(Asset.tenant_id == tenant_id, Asset.identifier == ref.identifier)).scalar()
    if asset is None and ref.asset_type == "host":
        for col, val in ((Asset.ip_address, ref.ip_address), (Asset.hostname, ref.hostname)):
            if val:
                asset = db.execute(select(Asset).where(Asset.tenant_id == tenant_id, col == val,
                                                       Asset.asset_type == "host")).scalars().first()
                if asset:
                    break
    created = False
    now = utcnow()
    if asset is None:
        asset = Asset(tenant_id=tenant_id, identifier=ref.identifier, name=ref.name[:255], asset_type=ref.asset_type,
                      hostname=ref.hostname, ip_address=ref.ip_address, os=ref.os, status="unclassified",
                      criticality=3, exposure="internal", environment="production", tags={}, first_seen=now)
        db.add(asset)
        db.flush()
        created = True
    else:
        asset.hostname = asset.hostname or ref.hostname
        asset.ip_address = asset.ip_address or ref.ip_address
        asset.os = ref.os or asset.os
    asset.last_seen = now
    cache[ref.identifier] = asset
    return asset, created


# ----------------------------------------------------------------------------- CVE records
def ensure_cves(db: Session, findings: list[NormalizedFinding], allow_network: bool) -> dict:
    from app.threat_intel.service import get_or_fetch_cve
    ids = sorted({f.cve_id for f in findings if f.cve_id})
    have = {c.cve_id: c for c in db.execute(select(Cve).where(Cve.cve_id.in_(ids))).scalars()} if ids else {}
    stats = {"known": 0, "fetched": 0, "stub": 0}
    meta = {}
    for f in findings:
        if f.cve_id and f.cve_id not in meta:
            meta[f.cve_id] = f
    for cid in ids:
        c = have.get(cid)
        if c is not None and c.source == "nvd":
            stats["known"] += 1
            continue
        if allow_network:
            c = get_or_fetch_cve(db, cid, allow_network=True)
            if c is not None and c.source == "nvd":
                stats["fetched"] += 1
                continue
        if c is None:  # stub from scanner metadata so the finding can still be scored
            nf = meta[cid]
            c = Cve(cve_id=cid, description=(nf.description or nf.title or "")[:20000], source="stub",
                    cvss_score=nf.scanner_score, cwe_ids=[nf.cwe_id] if nf.cwe_id else [])
            db.add(c)
        stats["stub"] += 1
    db.flush()
    return stats


# ----------------------------------------------------------------------------- findings
def _merge(dups: list[NormalizedFinding]) -> NormalizedFinding:
    """Same fingerprint inside one report (e.g. package in several layers): keep the most severe, merge targets."""
    best = max(dups, key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.scanner_score or 0))
    targets = sorted({f.target for f in dups if f.target})
    if len(targets) > 1:
        best.evidence = {**best.evidence, "targets": targets}
    return best


def _event(db: Session, finding: Finding, to_status: str, reason: str, user_id: int | None = None) -> None:
    db.add(FindingEvent(finding_id=finding.id, from_status=finding.status, to_status=to_status, reason=reason[:500],
                        user_id=user_id))
    finding.status = to_status


def upsert_findings(db: Session, scan: ScanImport, result: ParseResult, assets: dict[str, Asset]) -> dict:
    groups: dict[str, list[NormalizedFinding]] = defaultdict(list)
    for nf in result.findings:
        groups[nf.fingerprint].append(nf)
    fps = list(groups)
    existing = {}
    for i in range(0, len(fps), 500):
        existing.update({f.fingerprint: f for f in db.execute(select(Finding).where(
            Finding.tenant_id == scan.tenant_id, Finding.fingerprint.in_(fps[i:i + 500]))).scalars()})
    now = utcnow()
    stats = {"new": 0, "updated": 0, "reopened": 0, "duplicates_merged": len(result.findings) - len(groups)}
    touched: list[Finding] = []
    for fp, dups in groups.items():
        nf = _merge(dups)
        asset = assets[nf.asset.identifier]
        cve_id = nf.cve_id if nf.cve_id and CVE_RE.match(nf.cve_id) else None
        f = existing.get(fp)
        if f is None:
            f = Finding(tenant_id=scan.tenant_id, asset_id=asset.id, fingerprint=fp, status="new", first_seen=now,
                        reopen_count=0, risk_score=0.0, risk_band="Low")
            db.add(f)
            stats["new"] += 1
        else:
            stats["updated"] += 1
        f.cve_id, f.cwe_id = cve_id, nf.cwe_id
        f.title, f.description = (nf.title or nf.rule_id)[:500], nf.description
        f.scanner, f.scanner_severity, f.scanner_score = nf.scanner, nf.severity, nf.scanner_score
        f.package_name, f.installed_version = nf.package_name, nf.installed_version
        f.fixed_version_scanner, f.ecosystem, f.purl = nf.fixed_version, nf.ecosystem, nf.purl
        f.target, f.port, f.protocol = nf.target, nf.port, nf.protocol
        f.evidence, f.solution = {**nf.evidence, "rule_id": nf.rule_id}, nf.solution
        f.last_seen, f.last_scan_id = now, scan.id
        f.asset = asset
        db.flush()
        if f.status == "fixed":  # regression: fixed earlier, detected again
            f.reopen_count = (f.reopen_count or 0) + 1
            f.fixed_at = None
            _event(db, f, "reopened", f"Detected again by {scan.scanner} scan #{scan.id}")
            stats["reopened"] += 1
        elif f.status == "new" and fp in existing:
            _event(db, f, "open", f"Confirmed by {scan.scanner} scan #{scan.id}")
        db.add(FindingObservation(finding_id=f.id, scan_id=scan.id, seen_at=now))
        touched.append(f)
    db.flush()
    return {"stats": stats, "touched": touched}


def verify_missing(db: Session, scan: ScanImport, result: ParseResult, assets: dict[str, Asset],
                   seen_ids: set[int]) -> list[Finding]:
    """Verification loop: an open finding on a fully covered asset that the *same scanner* no longer reports is fixed."""
    covered = [assets[i].id for i in result.covered_scope if i in assets]
    if not covered:
        return []
    scanner_family = result.scanner  # e.g. "zap" for both ZAP JSON and XML reports
    q = select(Finding).where(Finding.tenant_id == scan.tenant_id, Finding.asset_id.in_(covered),
                              Finding.status.in_(OPEN_STATUSES), Finding.scanner == scanner_family)
    eco_scope = result.metadata.get("covered_ecosystems")
    fixed = []
    now = utcnow()
    for f in db.execute(q).scalars():
        if f.id in seen_ids:
            continue
        if eco_scope is not None and (f.ecosystem or "__config__") not in eco_scope:
            continue  # this report did not inspect that package type (e.g. fs scan vs JAR findings)
        _event(db, f, "fixed", f"Not detected by rescan #{scan.id} ({scan.scanner}) – verified fixed")
        f.fixed_at = now
        fixed.append(f)
    db.flush()
    return fixed


def store_services_and_sbom(db: Session, scan: ScanImport, result: ParseResult, assets: dict[str, Asset]) -> dict:
    now = utcnow()
    n_services = 0
    for s in result.services:
        asset = assets[s.asset.identifier]
        row = db.execute(select(AssetService).where(AssetService.asset_id == asset.id, AssetService.port == s.port,
                                                    AssetService.protocol == s.protocol)).scalar()
        if row is None:
            row = AssetService(asset_id=asset.id, port=s.port, protocol=s.protocol, first_seen=now)
            db.add(row)
        row.state, row.service, row.product, row.version, row.last_seen = s.state, s.service, s.product, s.version, now
        n_services += 1
    n_components = 0
    if result.components:
        by_asset = defaultdict(list)
        for c in result.components:
            by_asset[c.asset.identifier].append(c)
        for ident, comps in by_asset.items():
            doc = SbomDocument(tenant_id=scan.tenant_id, asset_id=assets[ident].id,
                               format=result.sbom_format or scan.scanner, spec_version=result.sbom_spec_version,
                               component_count=len(comps))
            db.add(doc)
            db.flush()
            db.add_all([SbomComponent(sbom_id=doc.id, name=c.name[:255], version=c.version, ecosystem=c.ecosystem,
                                      purl=c.purl) for c in comps])
            n_components += len(comps)
    db.flush()
    return {"services": n_services, "components": n_components}


# ----------------------------------------------------------------------------- orchestration
def process_scan(db: Session, scan_id: int, *, use_osv: bool | None = None, allow_network: bool | None = None) -> dict:
    """Run the whole pipeline for one stored upload. Commits on success; marks the scan failed on error."""
    from app.integrations.notify import notify_new_criticals
    from app.remediation.engine import generate_for_tenant
    from app.risk.service import recompute_asset_risk, score_findings

    settings = get_settings()
    allow_network = settings.ivmp_nvd_on_demand if allow_network is None else allow_network
    use_osv = allow_network if use_osv is None else use_osv
    scan = db.get(ScanImport, scan_id)
    if scan is None:
        raise IngestionError(f"scan {scan_id} not found")
    scan.status = "processing"
    db.commit()
    try:
        raw = Path(scan.stored_path).read_bytes()
        fmt, result = parse_report(raw, scan.scanner)
        cache: dict[str, Asset] = {}
        new_assets = 0
        refs = list(result.assets) + [f.asset for f in result.findings] + [s.asset for s in result.services] \
            + [c.asset for c in result.components]
        for ref in refs:
            _, created = resolve_asset(db, scan.tenant_id, ref, cache)
            new_assets += int(created)
        cve_stats = ensure_cves(db, result.findings, allow_network)
        up = upsert_findings(db, scan, result, cache)
        fixed = verify_missing(db, scan, result, cache, {f.id for f in up["touched"]})
        extra = store_services_and_sbom(db, scan, result, cache)
        scored = score_findings(db, [f for f in up["touched"] if f.status in OPEN_STATUSES], scan.tenant_id)
        recompute_asset_risk(db, {f.asset_id for f in fixed})
        rem_stats = generate_for_tenant(db, scan.tenant_id, use_osv=use_osv)
        new_crit = [f for f in up["touched"] if f.risk_band == "Critical" and f.first_seen >= scan.created_at]
        notified = notify_new_criticals(db, scan.tenant_id, new_crit, scan)
        scan.stats = {"format": fmt, "assets": len(cache), "new_assets": new_assets, "findings_in_report": len(result.findings),
                      **up["stats"], "verified_fixed": len(fixed), "scored": scored, "cves": cve_stats, **extra,
                      "remediation": rem_stats, "notifications": notified, "metadata": result.metadata}
        scan.status, scan.completed_at, scan.error = "completed", utcnow(), None
        write_audit(db, "scan.processed", tenant_id=scan.tenant_id, entity_type="scan", entity_id=scan.id,
                    details={k: v for k, v in scan.stats.items() if k != "metadata"})
        db.commit()
        return scan.stats
    except Exception as exc:  # noqa: BLE001 - a bad report must never take the platform down
        db.rollback()
        log.exception("scan %s failed", scan_id)
        scan = db.get(ScanImport, scan_id)
        scan.status, scan.error, scan.completed_at = "failed", f"{type(exc).__name__}: {exc}"[:2000], utcnow()
        write_audit(db, "scan.failed", tenant_id=scan.tenant_id, entity_type="scan", entity_id=scan.id,
                    details={"error": scan.error})
        db.commit()
        raise IngestionError(scan.error) from exc
