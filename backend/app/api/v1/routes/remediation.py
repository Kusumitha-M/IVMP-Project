"""Remediation workflow (synopsis Module 7): proposed -> approved (human) -> in_progress -> resolved -> verified (rescan).

IVMP never executes remediation. Approval is mandatory before scripts/tickets are produced; 'verified' is only set
by the rescan verification loop.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import Page, get_remediation_or_404, remediation_out, scoped
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, Finding, FindingEvent, Remediation, remediation_findings
from app.models.findings import OPEN_STATUSES

router = APIRouter(prefix="/remediations", tags=["remediation"])
# manual transitions (verified is reserved for the rescan loop)
TRANSITIONS = {"approved": {"in_progress", "resolved", "proposed"}, "in_progress": {"resolved", "approved"},
               "resolved": {"in_progress"}}


class DecisionIn(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class RejectIn(BaseModel):
    note: str = Field(min_length=5, max_length=2000)


class StatusIn(BaseModel):
    status: str
    note: str | None = Field(default=None, max_length=2000)


class WhatIfIn(BaseModel):
    remediation_ids: list[int]


@router.get("")
def list_remediations(page: Page = Depends(), status: str | None = Query(None), action_type: str | None = None,
                      p: Principal = Depends(require("remediation:read")), db: Session = Depends(get_db)):
    q = select(Remediation).where(Remediation.tenant_id == p.tenant_id)
    if status:
        q = q.where(Remediation.status.in_(status.split(",")))
    if action_type:
        q = q.where(Remediation.action_type == action_type)
    if p.scoped:
        allowed = select(Asset.id).where(Asset.tenant_id == p.tenant_id)
        allowed = scoped(allowed, p)
        q = q.where(Remediation.id.in_(select(remediation_findings.c.remediation_id).join(
            Finding, Finding.id == remediation_findings.c.finding_id).where(Finding.asset_id.in_(allowed))))
    q = q.order_by(Remediation.priority.desc(), Remediation.id)
    return page.apply(db, q, remediation_out)


@router.post("/regenerate")
def regenerate(request: Request, p: Principal = Depends(require("remediation:approve")), db: Session = Depends(get_db)):
    from app.core.config import get_settings
    from app.remediation.engine import generate_for_tenant
    stats = generate_for_tenant(db, p.tenant_id, use_osv=get_settings().ivmp_nvd_on_demand)
    write_audit(db, "remediation.regenerated", user=p.user, details=stats, ip=client_ip(request))
    db.commit()
    return stats


@router.post("/what-if")
def what_if(body: WhatIfIn, p: Principal = Depends(require("remediation:read")), db: Session = Depends(get_db)):
    from app.risk.service import what_if as sim
    return sim(db, p.tenant_id, body.remediation_ids)


@router.get("/{rem_id}")
def get_remediation(rem_id: int, p: Principal = Depends(require("remediation:read")), db: Session = Depends(get_db)):
    from app.risk.service import what_if as sim
    r = get_remediation_or_404(db, p, rem_id)
    impact = sim(db, p.tenant_id, [r.id])
    return {**remediation_out(r, with_findings=True),
            "impact": {k: impact[k] for k in ("total_risk_before", "total_risk_after", "total_risk_reduction_pct",
                                              "org_risk_before", "org_risk_after")}}


@router.post("/{rem_id}/approve")
def approve(rem_id: int, body: DecisionIn, request: Request, p: Principal = Depends(require("remediation:approve")),
            db: Session = Depends(get_db)):
    r = get_remediation_or_404(db, p, rem_id)
    if r.status != "proposed":
        raise HTTPException(409, f"only proposed remediations can be approved (status: {r.status})")
    r.status, r.approved_by, r.approved_at, r.status_note = "approved", p.id, utcnow(), body.note
    write_audit(db, "remediation.approved", user=p.user, entity_type="remediation", entity_id=r.id,
                details={"title": r.title, "note": body.note, "findings": [f.id for f in r.findings]}, ip=client_ip(request))
    db.commit()
    return remediation_out(r)


@router.post("/{rem_id}/reject")
def reject(rem_id: int, body: RejectIn, request: Request, p: Principal = Depends(require("remediation:approve")),
           db: Session = Depends(get_db)):
    r = get_remediation_or_404(db, p, rem_id)
    if r.status not in ("proposed", "approved"):
        raise HTTPException(409, f"cannot reject a {r.status} remediation")
    r.status, r.status_note = "rejected", body.note
    write_audit(db, "remediation.rejected", user=p.user, entity_type="remediation", entity_id=r.id,
                details={"note": body.note}, ip=client_ip(request))
    db.commit()
    return remediation_out(r)


@router.post("/{rem_id}/status")
def set_status(rem_id: int, body: StatusIn, request: Request, p: Principal = Depends(require("remediation:update")),
               db: Session = Depends(get_db)):
    r = get_remediation_or_404(db, p, rem_id)
    if body.status not in TRANSITIONS.get(r.status, set()):
        hint = " ('verified' is set automatically by a rescan)" if body.status == "verified" else ""
        raise HTTPException(409, f"cannot move {r.status} -> {body.status}{hint}")
    if body.status == "proposed" and not p.can("remediation:approve"):
        raise HTTPException(403, "only approvers can revoke an approval")
    old = r.status
    r.status, r.status_note = body.status, body.note
    if body.status == "in_progress":  # mirror on linked findings
        for f in r.findings:
            if f.status in ("new", "open", "reopened"):
                db.add(FindingEvent(finding_id=f.id, from_status=f.status, to_status="in_progress", user_id=p.id,
                                    reason=f"Remediation #{r.id} in progress"))
                f.status = "in_progress"
    if body.status == "proposed":
        r.approved_by = r.approved_at = None
    write_audit(db, "remediation.status_changed", user=p.user, entity_type="remediation", entity_id=r.id,
                details={"from": old, "to": body.status, "note": body.note}, ip=client_ip(request))
    db.commit()
    return remediation_out(r)


@router.get("/{rem_id}/script", response_class=PlainTextResponse)
def script(rem_id: int, request: Request, p: Principal = Depends(require("remediation:read")), db: Session = Depends(get_db)):
    """Approval-gated script TEXT for human review. Never executed by IVMP."""
    from app.remediation.engine import script_text
    r = get_remediation_or_404(db, p, rem_id)
    try:
        text = script_text(r)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from None
    write_audit(db, "remediation.script_downloaded", user=p.user, entity_type="remediation", entity_id=r.id,
                ip=client_ip(request))
    db.commit()
    return text


@router.post("/{rem_id}/ticket")
def create_ticket(rem_id: int, request: Request, p: Principal = Depends(require("remediation:approve")),
                  db: Session = Depends(get_db)):
    from app.integrations import jira
    r = get_remediation_or_404(db, p, rem_id)
    if r.status not in ("approved", "in_progress"):
        raise HTTPException(409, "tickets are created only for approved remediations")
    if r.ticket_key:
        return remediation_out(r)
    if not jira.configured():
        raise HTTPException(503, "Jira integration is not configured (set JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN, "
                                 "JIRA_PROJECT_KEY)")
    try:
        r.ticket_key, r.ticket_url = jira.create_issue(r)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Jira error: {exc}") from None
    write_audit(db, "remediation.ticket_created", user=p.user, entity_type="remediation", entity_id=r.id,
                details={"ticket": r.ticket_key}, ip=client_ip(request))
    db.commit()
    return remediation_out(r)


@router.get("/stats/summary")
def summary(p: Principal = Depends(require("remediation:read")), db: Session = Depends(get_db)):
    from sqlalchemy import func
    rows = dict(db.execute(select(Remediation.status, func.count()).where(Remediation.tenant_id == p.tenant_id)
                           .group_by(Remediation.status)).all())
    open_findings = db.execute(select(func.count()).select_from(Finding).where(
        Finding.tenant_id == p.tenant_id, Finding.status.in_(OPEN_STATUSES))).scalar()
    return {"by_status": rows, "open_findings": open_findings}
