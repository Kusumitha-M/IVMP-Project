"""Risk configuration (versioned weights / SLA), rescoring, risk-acceptance decisions."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import Page, finding_out, iso
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.db.session import get_db
from app.models import Finding, RiskAcceptance, ScoringConfig, User
from app.risk.scoring import DEFAULT_SLA_DAYS, DEFAULT_WEIGHTS, validate_weights

router = APIRouter(tags=["risk"])


class ConfigIn(BaseModel):
    weights: dict[str, float]
    sla_days: dict[str, float]


class DecisionIn(BaseModel):
    approve: bool
    note: str | None = None


def cfg_out(c: ScoringConfig) -> dict:
    return {"version": c.version, "weights": c.weights, "sla_days": c.sla_days, "is_active": c.is_active,
            "created_by": c.created_by, "created_at": iso(c.created_at)}


@router.get("/risk/config")
def get_config(p: Principal = Depends(require("dashboard:read")), db: Session = Depends(get_db)):
    from app.risk.service import active_config
    c = active_config(db, p.tenant_id)
    db.commit()
    history = db.execute(select(ScoringConfig).where(ScoringConfig.tenant_id == p.tenant_id)
                         .order_by(ScoringConfig.version.desc())).scalars().all()
    return {"active": cfg_out(c), "defaults": {"weights": DEFAULT_WEIGHTS, "sla_days": DEFAULT_SLA_DAYS},
            "history": [cfg_out(h) for h in history],
            "formula": "Risk = 100 x min(1, max(0, w1*P + w2*S + w3*A + w4*E + w5*T - w6*C))",
            "overrides": ["KEV + internet-facing -> score >= 85", "T = 0 and isolated asset -> score <= 64"]}


@router.put("/risk/config")
def set_config(body: ConfigIn, request: Request, p: Principal = Depends(require("config:write")), db: Session = Depends(get_db)):
    try:
        validate_weights(body.weights)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if set(body.sla_days) != set(DEFAULT_SLA_DAYS) or any(v <= 0 for v in body.sla_days.values()):
        raise HTTPException(422, f"sla_days needs positive values for {sorted(DEFAULT_SLA_DAYS)}")
    from app.risk.service import active_config, rescore_tenant
    cur = active_config(db, p.tenant_id)
    cur.is_active = False
    new = ScoringConfig(tenant_id=p.tenant_id, version=cur.version + 1, weights=body.weights, sla_days=body.sla_days,
                        is_active=True, created_by=p.id)
    db.add(new)
    db.flush()
    n = rescore_tenant(db, p.tenant_id)
    write_audit(db, "risk.config_changed", user=p.user, entity_type="scoring_config", entity_id=new.version,
                details={"before": {"weights": cur.weights, "sla_days": cur.sla_days},
                         "after": {"weights": new.weights, "sla_days": new.sla_days}, "rescored": n},
                ip=client_ip(request))
    db.commit()
    return {**cfg_out(new), "rescored_findings": n}


@router.post("/risk/rescore")
def rescore(request: Request, p: Principal = Depends(require("findings:override")), db: Session = Depends(get_db)):
    from app.risk.service import rescore_tenant
    n = rescore_tenant(db, p.tenant_id)
    write_audit(db, "risk.rescored", user=p.user, details={"findings": n}, ip=client_ip(request))
    db.commit()
    return {"rescored_findings": n}


@router.get("/risk-acceptances")
def list_acceptances(page: Page = Depends(), status: str | None = None, p: Principal = Depends(require("findings:read")),
                     db: Session = Depends(get_db)):
    q = select(RiskAcceptance).where(RiskAcceptance.tenant_id == p.tenant_id)
    if status:
        q = q.where(RiskAcceptance.status == status)
    q = q.order_by(RiskAcceptance.id.desc())
    emails = dict(db.execute(select(User.id, User.email).where(User.tenant_id == p.tenant_id)).all())

    def out(a: RiskAcceptance):
        f = db.get(Finding, a.finding_id)
        return {"id": a.id, "status": a.status, "justification": a.justification, "expires_at": iso(a.expires_at),
                "requested_by": emails.get(a.requested_by), "approver": emails.get(a.approver_id),
                "decision_note": a.decision_note, "created_at": iso(a.created_at), "decided_at": iso(a.decided_at),
                "finding": finding_out(f) if f else None}
    return page.apply(db, q, out)


@router.post("/risk-acceptances/{acc_id}/decision")
def decide(acc_id: int, body: DecisionIn, request: Request, p: Principal = Depends(require("remediation:approve")),
           db: Session = Depends(get_db)):
    from app.risk.acceptance import AcceptanceError
    from app.risk.acceptance import decide as do_decide
    ra = db.get(RiskAcceptance, acc_id)
    if ra is None or ra.tenant_id != p.tenant_id:
        raise HTTPException(404, "acceptance request not found")
    try:
        do_decide(db, ra, p.user, body.approve, body.note)
    except AcceptanceError as exc:
        raise HTTPException(409, str(exc)) from None
    db.commit()
    return {"id": ra.id, "status": ra.status}
