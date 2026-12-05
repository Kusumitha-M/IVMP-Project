"""Risk acceptance workflow (Stretch): request -> approve/reject by a *different* privileged user -> automatic expiry."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.db.base import utcnow
from app.models import Finding, FindingEvent, RiskAcceptance
from app.models.findings import OPEN_STATUSES

MAX_DAYS = 365


class AcceptanceError(ValueError):
    pass


def request_acceptance(db: Session, finding: Finding, user, justification: str, days: int) -> RiskAcceptance:
    if finding.status not in OPEN_STATUSES:
        raise AcceptanceError(f"finding is {finding.status}; only open findings can be risk-accepted")
    if len((justification or "").strip()) < 20:
        raise AcceptanceError("justification must be at least 20 characters")
    if not 1 <= days <= MAX_DAYS:
        raise AcceptanceError(f"duration must be 1..{MAX_DAYS} days")
    pending = db.execute(select(RiskAcceptance).where(RiskAcceptance.finding_id == finding.id,
                                                      RiskAcceptance.status == "pending")).scalar()
    if pending:
        raise AcceptanceError("an acceptance request is already pending for this finding")
    ra = RiskAcceptance(tenant_id=finding.tenant_id, finding_id=finding.id, requested_by=user.id,
                        justification=justification.strip(), status="pending", expires_at=utcnow() + timedelta(days=days))
    db.add(ra)
    db.flush()
    write_audit(db, "risk_acceptance.requested", user=user, entity_type="finding", entity_id=finding.id,
                details={"acceptance_id": ra.id, "days": days})
    return ra


def decide(db: Session, ra: RiskAcceptance, user, approve: bool, note: str | None) -> RiskAcceptance:
    if ra.status != "pending":
        raise AcceptanceError(f"request already {ra.status}")
    if ra.requested_by == user.id:
        raise AcceptanceError("four-eyes rule: the requester cannot approve their own acceptance")
    ra.status, ra.approver_id, ra.decision_note, ra.decided_at = ("approved" if approve else "rejected"), user.id, note, utcnow()
    f = db.get(Finding, ra.finding_id)
    if approve and f.status in OPEN_STATUSES:
        db.add(FindingEvent(finding_id=f.id, from_status=f.status, to_status="accepted_risk", user_id=user.id,
                            reason=f"Risk accepted until {ra.expires_at:%Y-%m-%d} (request #{ra.id})"))
        f.status = "accepted_risk"
        from app.risk.service import recompute_asset_risk
        db.flush()
        recompute_asset_risk(db, {f.asset_id})
    write_audit(db, f"risk_acceptance.{ra.status}", user=user, entity_type="finding", entity_id=f.id,
                details={"acceptance_id": ra.id, "note": note})
    return ra


def expire_acceptances(db: Session, tenant_id: int) -> int:
    from app.risk.service import score_findings
    now = utcnow()
    due = list(db.execute(select(RiskAcceptance).where(RiskAcceptance.tenant_id == tenant_id,
                                                       RiskAcceptance.status == "approved",
                                                       RiskAcceptance.expires_at <= now)).scalars())
    reopened = []
    for ra in due:
        ra.status = "expired"
        f = db.get(Finding, ra.finding_id)
        if f.status == "accepted_risk":
            db.add(FindingEvent(finding_id=f.id, from_status=f.status, to_status="open",
                                reason=f"Risk acceptance #{ra.id} expired"))
            f.status = "open"
            reopened.append(f)
        write_audit(db, "risk_acceptance.expired", tenant_id=tenant_id, entity_type="finding", entity_id=f.id,
                    details={"acceptance_id": ra.id})
    db.flush()
    if reopened:
        score_findings(db, reopened, tenant_id)
    return len(due)
