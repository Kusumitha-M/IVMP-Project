"""Administration: audit log (+ chain verification), notifications, anomaly alerts, CI security gate, system info."""
from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.common import Page, iso
from app.auth.deps import Principal, client_ip, require
from app.core.audit import verify_chain, write_audit
from app.db.session import get_db
from app.models import AnomalyAlert, Asset, AuditLog, Finding, KevEntry, Notification, ScanImport
from app.models.findings import OPEN_STATUSES

router = APIRouter(tags=["admin"])


def audit_out(a: AuditLog) -> dict:
    return {"id": a.id, "at": iso(a.created_at), "user_email": a.user_email, "action": a.action,
            "entity_type": a.entity_type, "entity_id": a.entity_id, "details": a.details, "ip": a.ip_address,
            "hash": a.hash}


@router.get("/audit")
def audit(page: Page = Depends(), action: str | None = None, user: str | None = None, entity_type: str | None = None,
          p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    q = select(AuditLog).where(or_(AuditLog.tenant_id == p.tenant_id, AuditLog.tenant_id.is_(None)))
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    if user:
        q = q.where(func.lower(AuditLog.user_email).like(f"%{user.lower()}%"))
    if entity_type:
        q = q.where(AuditLog.entity_type == entity_type)
    return page.apply(db, q.order_by(AuditLog.id.desc()), audit_out)


@router.get("/audit/verify")
def audit_verify(p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    return verify_chain(db)


@router.get("/audit/export.csv")
def audit_export(request: Request, p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "at", "user", "action", "entity_type", "entity_id", "ip", "details", "prev_hash", "hash"])
    for a in db.execute(select(AuditLog).where(or_(AuditLog.tenant_id == p.tenant_id, AuditLog.tenant_id.is_(None)))
                        .order_by(AuditLog.id)).scalars():
        w.writerow([a.id, iso(a.created_at), a.user_email, a.action, a.entity_type, a.entity_id, a.ip_address,
                    a.details, a.prev_hash, a.hash])
    write_audit(db, "audit.exported", user=p.user, ip=client_ip(request))
    db.commit()
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=ivmp_audit.csv"})


# ----------------------------------------------------------------------------- notifications
@router.get("/notifications")
def notifications(page: Page = Depends(), unread: bool = False, p: Principal = Depends(require("notifications:read")),
                  db: Session = Depends(get_db)):
    q = select(Notification).where(Notification.tenant_id == p.tenant_id, Notification.channel == "in_app")
    if unread:
        q = q.where(Notification.is_read.is_(False))
    res = page.apply(db, q.order_by(Notification.id.desc()), lambda n: {
        "id": n.id, "event": n.event, "subject": n.subject, "body": n.body, "is_read": n.is_read, "at": iso(n.created_at)})
    res["unread"] = db.execute(select(func.count()).select_from(Notification).where(
        Notification.tenant_id == p.tenant_id, Notification.channel == "in_app", Notification.is_read.is_(False))).scalar()
    return res


@router.post("/notifications/read")
def mark_read(ids: list[int] | None = None, p: Principal = Depends(require("notifications:read")), db: Session = Depends(get_db)):
    q = select(Notification).where(Notification.tenant_id == p.tenant_id, Notification.is_read.is_(False))
    if ids:
        q = q.where(Notification.id.in_(ids))
    n = 0
    for row in db.execute(q).scalars():
        row.is_read = True
        n += 1
    db.commit()
    return {"marked": n}


@router.get("/notifications/deliveries")
def deliveries(page: Page = Depends(), p: Principal = Depends(require("config:read")), db: Session = Depends(get_db)):
    q = select(Notification).where(Notification.tenant_id == p.tenant_id, Notification.channel != "in_app")
    return page.apply(db, q.order_by(Notification.id.desc()), lambda n: {
        "id": n.id, "channel": n.channel, "recipient": n.recipient, "event": n.event, "subject": n.subject,
        "status": n.status, "error": n.error, "at": iso(n.created_at)})


# ----------------------------------------------------------------------------- anomaly detection
@router.get("/anomalies")
def anomalies(page: Page = Depends(), p: Principal = Depends(require("anomaly:read")), db: Session = Depends(get_db)):
    q = select(AnomalyAlert, Asset.name).join(Asset, Asset.id == AnomalyAlert.asset_id).where(
        AnomalyAlert.tenant_id == p.tenant_id).order_by(AnomalyAlert.id.desc())
    total = db.execute(select(func.count()).select_from(AnomalyAlert).where(AnomalyAlert.tenant_id == p.tenant_id)).scalar()
    rows = db.execute(q.limit(page.size).offset((page.page - 1) * page.size)).all()
    return {"items": [{"id": a.id, "asset_id": a.asset_id, "asset_name": name, "day": iso(a.day), "score": a.score,
                       "features": a.features, "message": a.message, "acknowledged": a.acknowledged}
                      for a, name in rows], "total": total, "page": page.page, "size": page.size}


@router.post("/anomalies/run")
def run_anomalies(request: Request, p: Principal = Depends(require("anomaly:run")), db: Session = Depends(get_db)):
    from app.ml_serving.anomaly import run_anomaly_detection
    res = run_anomaly_detection(db, p.tenant_id)
    write_audit(db, "anomaly.run", user=p.user, details=res, ip=client_ip(request))
    db.commit()
    return res


@router.post("/anomalies/{alert_id}/ack")
def ack(alert_id: int, p: Principal = Depends(require("anomaly:run")), db: Session = Depends(get_db)):
    a = db.get(AnomalyAlert, alert_id)
    if a is None or a.tenant_id != p.tenant_id:
        raise HTTPException(404, "alert not found")
    a.acknowledged = True
    db.commit()
    return {"ok": True}


# ----------------------------------------------------------------------------- CI/CD security gate
class GateIn(BaseModel):
    scan_id: int
    fail_on_band: str = "Critical"
    fail_on_kev: bool = True


@router.post("/gate/check")
def gate(body: GateIn, p: Principal = Depends(require("gate:check")), db: Session = Depends(get_db)):
    """Pass/fail for a pipeline: fails if the scan's open findings reach the band threshold or include a KEV CVE."""
    s = db.get(ScanImport, body.scan_id)
    if s is None or s.tenant_id != p.tenant_id:
        raise HTTPException(404, "scan not found")
    if s.status != "completed":
        raise HTTPException(409, f"scan status is {s.status}")
    order = ["Low", "Medium", "High", "Critical"]
    if body.fail_on_band not in order:
        raise HTTPException(422, f"fail_on_band must be one of {order}")
    threshold = order.index(body.fail_on_band)
    findings = db.execute(select(Finding).where(Finding.tenant_id == p.tenant_id, Finding.last_scan_id == s.id,
                                                Finding.status.in_(OPEN_STATUSES))).scalars().all()
    kev = set(db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_({f.cve_id for f in findings if f.cve_id}))).scalars())
    blocking = [f for f in findings if order.index(f.risk_band) >= threshold or (body.fail_on_kev and f.cve_id in kev)]
    return {"scan_id": s.id, "passed": not blocking, "policy": body.model_dump(), "open_findings": len(findings),
            "blocking": [{"id": f.id, "cve_id": f.cve_id, "title": f.title, "risk_score": f.risk_score,
                          "band": f.risk_band, "kev": f.cve_id in kev} for f in sorted(blocking, key=lambda f: -f.risk_score)[:50]]}


@router.get("/system/info")
def system_info(p: Principal = Depends(require("config:read")), db: Session = Depends(get_db)):
    from app.core.config import get_settings
    from app.integrations import jira
    from app.ml_serving.predictor import model_info
    s = get_settings()
    mi = model_info()
    return {"environment": s.ivmp_env, "task_backend": s.ivmp_task_backend, "nvd_on_demand": s.ivmp_nvd_on_demand,
            "nvd_api_key_configured": bool(s.nvd_api_key), "smtp_configured": bool(s.smtp_host),
            "slack_configured": bool(s.slack_webhook_url), "jira_configured": jira.configured(),
            "database": db.bind.dialect.name, "model": {"version": mi["version"], "available": mi["available"],
                                                         "load_error": mi["load_error"]}}
