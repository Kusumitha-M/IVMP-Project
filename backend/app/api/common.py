"""Shared API helpers: pagination, serialisers, tenant/asset scoping."""
from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.deps import Principal, asset_scope_clause
from app.models import Asset, Finding, Remediation, User


class Page:
    def __init__(self, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500)):
        self.page, self.size = page, size

    def apply(self, db: Session, q, serialise) -> dict:
        total = db.execute(select(func.count()).select_from(q.order_by(None).subquery())).scalar()
        rows = db.execute(q.limit(self.size).offset((self.page - 1) * self.size)).unique().scalars().all()
        return {"items": [serialise(r) for r in rows], "total": total, "page": self.page, "size": self.size}


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def scoped(q, p: Principal):
    """Apply tenant + (for developers) asset-ownership scope to a query joined with Asset."""
    clause = asset_scope_clause(p)
    return q.where(clause) if clause is not None else q


def get_asset_or_404(db: Session, p: Principal, asset_id: int) -> Asset:
    q = scoped(select(Asset).where(Asset.id == asset_id, Asset.tenant_id == p.tenant_id), p)
    a = db.execute(q).scalar()
    if a is None:
        raise HTTPException(404, "asset not found")
    return a


def get_finding_or_404(db: Session, p: Principal, finding_id: int) -> Finding:
    q = scoped(select(Finding).join(Asset, Asset.id == Finding.asset_id)
               .where(Finding.id == finding_id, Finding.tenant_id == p.tenant_id), p)
    f = db.execute(q).unique().scalar()
    if f is None:
        raise HTTPException(404, "finding not found")
    return f


def get_remediation_or_404(db: Session, p: Principal, rem_id: int) -> Remediation:
    r = db.execute(select(Remediation).where(Remediation.id == rem_id, Remediation.tenant_id == p.tenant_id)).scalar()
    if r is None:
        raise HTTPException(404, "remediation not found")
    if p.scoped:
        allowed = {a.id for a in db.execute(scoped(select(Asset).where(Asset.tenant_id == p.tenant_id), p)).scalars()}
        if not any(f.asset_id in allowed for f in r.findings):
            raise HTTPException(404, "remediation not found")
    return r


def user_out(u: User) -> dict:
    return {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role, "team": u.team,
            "is_active": u.is_active, "mfa_enabled": u.mfa_enabled, "last_login": iso(u.last_login),
            "created_at": iso(u.created_at), "locked": bool(u.locked_until and u.locked_until > datetime.now(u.locked_until.tzinfo))}


def asset_out(a: Asset, counts: dict | None = None) -> dict:
    return {"id": a.id, "name": a.name, "identifier": a.identifier, "asset_type": a.asset_type, "hostname": a.hostname,
            "ip_address": a.ip_address, "os": a.os, "environment": a.environment, "business_unit": a.business_unit,
            "owner_id": a.owner_id, "owner_team": a.owner_team, "criticality": a.criticality, "exposure": a.exposure,
            "data_classification": a.data_classification, "status": a.status, "tags": a.tags or {}, "notes": a.notes,
            "risk_score": a.risk_score, "first_seen": iso(a.first_seen), "last_seen": iso(a.last_seen),
            "controls": [{"control_type": c.control_type, "verified": c.verified, "notes": c.notes} for c in a.controls],
            **({"finding_counts": counts} if counts is not None else {})}


def finding_out(f: Finding) -> dict:
    return {"id": f.id, "asset_id": f.asset_id, "asset_name": f.asset.name if f.asset else None,
            "asset_exposure": f.asset.exposure if f.asset else None, "cve_id": f.cve_id, "cwe_id": f.cwe_id,
            "title": f.title, "scanner": f.scanner, "scanner_severity": f.scanner_severity,
            "scanner_score": f.scanner_score, "package_name": f.package_name, "installed_version": f.installed_version,
            "fixed_version_scanner": f.fixed_version_scanner, "ecosystem": f.ecosystem, "target": f.target,
            "port": f.port, "protocol": f.protocol, "status": f.status, "risk_score": f.risk_score,
            "risk_band": f.risk_band, "due_date": iso(f.due_date), "first_seen": iso(f.first_seen),
            "last_seen": iso(f.last_seen), "fixed_at": iso(f.fixed_at), "reopen_count": f.reopen_count}


def remediation_out(r: Remediation, with_findings: bool = False) -> dict:
    d = {"id": r.id, "group_key": r.group_key, "action_type": r.action_type, "title": r.title,
         "package_name": r.package_name, "ecosystem": r.ecosystem, "target_version": r.target_version,
         "command": r.command, "rollback": r.rollback, "verification": r.verification, "details": r.details or {},
         "sources": r.sources or [], "confidence": r.confidence, "risk_reduction": r.risk_reduction,
         "effort": r.effort, "priority": r.priority, "status": r.status, "approved_by": r.approved_by,
         "approved_at": iso(r.approved_at), "assignee_team": r.assignee_team, "ticket_key": r.ticket_key,
         "ticket_url": r.ticket_url, "status_note": r.status_note, "created_at": iso(r.created_at),
         "updated_at": iso(r.updated_at), "finding_count": len(r.findings),
         "open_finding_count": sum(1 for f in r.findings if f.status in ("new", "open", "in_progress", "reopened"))}
    if with_findings:
        d["findings"] = [finding_out(f) for f in sorted(r.findings, key=lambda x: -x.risk_score)]
    return d
