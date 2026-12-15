"""Findings: prioritised list, Fix-First, explainable detail, lifecycle, analyst override, risk acceptance."""
from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.common import Page, finding_out, get_finding_or_404, iso, remediation_out, scoped
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import (
    Asset, AttackTechnique, Cve, CweEntry, EpssScore, Exploit, Finding, FindingEvent, FindingObservation, KevEntry,
    MlPrediction, Remediation, RiskAcceptance, RiskScore, ScanImport, ScoreOverride, remediation_findings,
)
from app.models.findings import OPEN_STATUSES

router = APIRouter(prefix="/findings", tags=["findings"])
MANUAL_TRANSITIONS = {
    "new": {"open", "in_progress", "false_positive"}, "open": {"in_progress", "false_positive"},
    "in_progress": {"open", "false_positive"}, "reopened": {"in_progress", "open", "false_positive"},
    "false_positive": {"open"}, "fixed": set(), "accepted_risk": set(),
}


class StatusIn(BaseModel):
    status: str
    reason: str = Field(min_length=3, max_length=500)


class OverrideIn(BaseModel):
    score: float = Field(ge=0, le=100)
    justification: str = Field(min_length=20, max_length=4000)
    feedback: str | None = Field(default=None, pattern=r"^(too_high|too_low)$")


class AcceptIn(BaseModel):
    justification: str = Field(min_length=20, max_length=4000)
    days: int = Field(ge=1, le=365)


def filtered(p: Principal, *, status: str | None = "open", band: str | None = None, asset_id: int | None = None,
             cve: str | None = None, search: str | None = None, scanner: str | None = None, kev: bool | None = None,
             overdue: bool | None = None, exposure: str | None = None, cvss_min: float | None = None,
             cvss_max: float | None = None):
    q = select(Finding).join(Asset, Asset.id == Finding.asset_id).where(Finding.tenant_id == p.tenant_id,
                                                                        Asset.status != "decommissioned")
    q = scoped(q, p)
    if status == "open":
        q = q.where(Finding.status.in_(OPEN_STATUSES))
    elif status and status != "all":
        q = q.where(Finding.status.in_(status.split(",")))
    if band:
        q = q.where(Finding.risk_band.in_(band.split(",")))
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    if cve:
        q = q.where(Finding.cve_id == cve.upper())
    if scanner:
        q = q.where(Finding.scanner == scanner)
    if exposure:
        q = q.where(Asset.exposure == exposure)
    if search:
        like = f"%{search.lower()}%"
        q = q.where(or_(func.lower(Finding.title).like(like), func.lower(func.coalesce(Finding.cve_id, "")).like(like),
                        func.lower(func.coalesce(Finding.package_name, "")).like(like),
                        func.lower(Asset.name).like(like)))
    if kev is not None:
        sub = select(KevEntry.cve_id)
        q = q.where(Finding.cve_id.in_(sub)) if kev else q.where(or_(Finding.cve_id.is_(None), Finding.cve_id.notin_(sub)))
    if overdue:
        q = q.where(Finding.status.in_(OPEN_STATUSES), Finding.due_date < utcnow())
    if cvss_min is not None or cvss_max is not None:
        nvd = select(Cve.cvss_score).where(Cve.cve_id == Finding.cve_id).scalar_subquery()
        score = func.coalesce(nvd, Finding.scanner_score)  # same precedence as the dashboard CVSS histogram
        if cvss_min is not None:
            q = q.where(score >= cvss_min)
        if cvss_max is not None:
            q = q.where(score <= cvss_max)
    return q


SORTS = {"risk_score": Finding.risk_score, "due_date": Finding.due_date, "first_seen": Finding.first_seen,
         "cve_id": Finding.cve_id, "asset": Asset.name}


@router.get("")
def list_findings(page: Page = Depends(), status: str | None = "open", band: str | None = None,
                  asset_id: int | None = None, cve: str | None = None, search: str | None = None,
                  scanner: str | None = None, kev: bool | None = None, overdue: bool | None = None,
                  exposure: str | None = None, cvss_min: float | None = Query(None, ge=0, le=10),
                  cvss_max: float | None = Query(None, ge=0, le=10),
                  sort: str = Query("-risk_score", pattern=r"^-?(risk_score|due_date|first_seen|cve_id|asset)$"),
                  p: Principal = Depends(require("findings:read")), db: Session = Depends(get_db)):
    from app.api.v1.routes.dashboard import cvss_scores
    q = filtered(p, status=status, band=band, asset_id=asset_id, cve=cve, search=search, scanner=scanner, kev=kev,
                 overdue=overdue, exposure=exposure, cvss_min=cvss_min, cvss_max=cvss_max)
    col = SORTS[sort.lstrip("-")]
    q = q.order_by(col.desc().nullslast() if sort.startswith("-") else col.asc().nullslast(), Finding.id)
    rows: list[Finding] = []
    out = page.apply(db, q, lambda f: rows.append(f) or finding_out(f))
    scores = cvss_scores(db, rows)
    for item in out["items"]:
        item["cvss"] = scores.get(item["id"])
    return out


@router.get("/export.csv")
def export_csv(status: str | None = "open", band: str | None = None, asset_id: int | None = None,
               p: Principal = Depends(require("findings:read")), db: Session = Depends(get_db)):
    q = filtered(p, status=status, band=band, asset_id=asset_id).order_by(Finding.risk_score.desc())
    cols = ["id", "risk_score", "risk_band", "status", "cve_id", "title", "asset_name", "package_name",
            "installed_version", "fixed_version_scanner", "scanner", "scanner_severity", "due_date", "first_seen"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for f in db.execute(q).unique().scalars():
        row = finding_out(f)
        # neutralise spreadsheet formula injection
        w.writerow({k: (f"'{v}" if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in row.items()})
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=ivmp_findings.csv"})


@router.get("/fix-first")
def fix_first(limit: int = Query(20, ge=1, le=200), p: Principal = Depends(require("findings:read")),
              db: Session = Depends(get_db)):
    """Ranked list: highest risk first, earliest SLA deadline breaks ties; each with its top reasons."""
    q = filtered(p).order_by(Finding.risk_score.desc(), Finding.due_date.asc().nullslast(), Finding.id).limit(limit)
    findings = db.execute(q).unique().scalars().all()
    scores = {r.finding_id: r for r in db.execute(select(RiskScore).where(
        RiskScore.finding_id.in_([f.id for f in findings]), RiskScore.is_current.is_(True))).scalars()}
    out = []
    for i, f in enumerate(findings, 1):
        rs = scores.get(f.id)
        reasons = []
        if rs:
            ex = rs.explanation or {}
            if ex.get("kev"):
                reasons.append("Listed in CISA KEV (known exploited)")
            elif ex.get("public_exploit"):
                reasons.append("Public exploit code available")
            if rs.override_rule:
                reasons.append(f"Override rule: {rs.override_rule}")
            contrib = sorted((ex.get("contributions") or {}).items(), key=lambda kv: -kv[1])[:2]
            names = {"P": "exploit likelihood", "S": "severity", "A": "asset criticality", "E": "exposure", "T": "threat intel"}
            reasons += [f"High {names.get(k, k)} (+{v:.1f})" for k, v in contrib if k in names and v > 0]
        out.append({"rank": i, **finding_out(f), "reasons": reasons})
    return out


@router.get("/{finding_id}")
def finding_detail(finding_id: int, p: Principal = Depends(require("findings:read")), db: Session = Depends(get_db)):
    f = get_finding_or_404(db, p, finding_id)
    rs = db.execute(select(RiskScore).where(RiskScore.finding_id == f.id, RiskScore.is_current.is_(True))
                    .order_by(RiskScore.id.desc())).scalars().first()
    history = db.execute(select(RiskScore.final_score, RiskScore.band, RiskScore.computed_at)
                         .where(RiskScore.finding_id == f.id).order_by(RiskScore.id)).all()
    cve = db.get(Cve, f.cve_id) if f.cve_id else None
    intel = None
    prediction = None
    if f.cve_id:
        kev = db.get(KevEntry, f.cve_id)
        epss = db.execute(select(EpssScore).where(EpssScore.cve_id == f.cve_id).order_by(EpssScore.score_date.desc())).scalars().all()
        exploits = db.execute(select(Exploit).where(Exploit.cve_id == f.cve_id).order_by(Exploit.date_published)).scalars().all()
        cwe_ids = list(dict.fromkeys(([f.cwe_id] if f.cwe_id else []) + list((cve.cwe_ids if cve else []) or [])))
        cwes = db.execute(select(CweEntry).where(CweEntry.cwe_id.in_(cwe_ids))).scalars().all() if cwe_ids else []
        capecs = sorted({c for w in cwes for c in (w.capec_ids or [])})
        techniques = db.execute(select(AttackTechnique).where(AttackTechnique.capec_id.in_(capecs))).scalars().all() if capecs else []
        intel = {
            "kev": {"date_added": str(kev.date_added), "due_date": str(kev.due_date) if kev.due_date else None,
                    "ransomware_use": kev.ransomware_use, "required_action": kev.required_action,
                    "name": kev.name} if kev else None,
            "epss": [{"date": str(e.score_date), "epss": e.epss, "percentile": e.percentile} for e in epss],
            "exploits": [{"source": e.source, "id": e.source_id, "title": e.title, "date": str(e.date_published) if e.date_published else None,
                          "type": e.exploit_type, "verified": e.verified} for e in exploits],
            "cwes": [{"cwe_id": w.cwe_id, "name": w.name} for w in cwes],
            "attack_techniques": sorted({(t.technique_id, t.technique_name) for t in techniques}),
            "capec": sorted({(t.capec_id, t.capec_name) for t in techniques}),
        }
        intel["attack_techniques"] = [{"id": a, "name": b} for a, b in intel["attack_techniques"]]
        intel["capec"] = [{"id": a, "name": b} for a, b in intel["capec"]]
        pred = db.execute(select(MlPrediction).where(MlPrediction.cve_id == f.cve_id)
                          .order_by(MlPrediction.created_at.desc())).scalars().first()
        if pred:
            prediction = {"model_version": pred.model_version, "p_ml": pred.p_ml, "p_epss_cal": pred.p_epss_cal,
                          "epss_raw": pred.epss_raw, "p_final": pred.p_final, "source": pred.source,
                          "base_value": pred.base_value, "top_factors": pred.top_factors, "computed_at": iso(pred.created_at)}
    rems = db.execute(select(Remediation).join(remediation_findings, remediation_findings.c.remediation_id == Remediation.id)
                      .where(remediation_findings.c.finding_id == f.id).order_by(Remediation.id.desc())).scalars().all()
    events = db.execute(select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id)).scalars().all()
    obs = db.execute(select(FindingObservation.scan_id, FindingObservation.seen_at, ScanImport.filename)
                     .join(ScanImport, ScanImport.id == FindingObservation.scan_id)
                     .where(FindingObservation.finding_id == f.id).order_by(FindingObservation.id)).all()
    overrides = db.execute(select(ScoreOverride).where(ScoreOverride.finding_id == f.id).order_by(ScoreOverride.id.desc())).scalars().all()
    acc = db.execute(select(RiskAcceptance).where(RiskAcceptance.finding_id == f.id).order_by(RiskAcceptance.id.desc())).scalars().all()
    return {
        **finding_out(f), "description": f.description, "solution": f.solution, "evidence": f.evidence, "purl": f.purl,
        "asset": {"id": f.asset.id, "name": f.asset.name, "criticality": f.asset.criticality, "exposure": f.asset.exposure,
                  "environment": f.asset.environment, "asset_type": f.asset.asset_type},
        "risk": {"p": rs.p, "s": rs.s, "a": rs.a, "e": rs.e, "t": rs.t, "c": rs.c, "p_source": rs.p_source,
                 "weights": rs.weights, "weights_version": rs.weights_version, "raw_score": rs.raw_score,
                 "final_score": rs.final_score, "band": rs.band, "override_rule": rs.override_rule,
                 "analyst_override": rs.analyst_override, "explanation": rs.explanation,
                 "computed_at": iso(rs.computed_at)} if rs else None,
        "risk_history": [{"score": h.final_score, "band": h.band, "at": iso(h.computed_at)} for h in history],
        "cve": {"cve_id": cve.cve_id, "description": cve.description, "published": iso(cve.published),
                "cvss_version": cve.cvss_version, "cvss_score": cve.cvss_score, "cvss_vector": cve.cvss_vector,
                "cwe_ids": cve.cwe_ids, "references": (cve.reference_urls or [])[:20], "source": cve.source,
                "vendors": cve.cpe_vendors, "products": cve.cpe_products} if cve else None,
        "threat_intel": intel, "prediction": prediction,
        "remediations": [remediation_out(r) for r in rems],
        "events": [{"from": e.from_status, "to": e.to_status, "reason": e.reason, "user_id": e.user_id,
                    "at": iso(e.created_at)} for e in events],
        "observations": [{"scan_id": o.scan_id, "seen_at": iso(o.seen_at), "filename": o.filename} for o in obs],
        "overrides": [{"score": o.score, "justification": o.justification, "feedback": o.feedback, "active": o.active,
                       "user_id": o.user_id, "at": iso(o.created_at)} for o in overrides],
        "acceptances": [{"id": a.id, "status": a.status, "justification": a.justification, "requested_by": a.requested_by,
                         "approver_id": a.approver_id, "expires_at": iso(a.expires_at), "note": a.decision_note}
                        for a in acc],
    }


@router.post("/{finding_id}/status")
def change_status(finding_id: int, body: StatusIn, request: Request, p: Principal = Depends(require("findings:write")),
                  db: Session = Depends(get_db)):
    """Manual lifecycle changes. 'fixed' is NOT allowed manually: only a rescan can verify a fix."""
    f = get_finding_or_404(db, p, finding_id)
    if body.status not in MANUAL_TRANSITIONS.get(f.status, set()):
        raise HTTPException(409, f"cannot move a {f.status} finding to {body.status}"
                                 + (" (fixes are verified by rescan)" if body.status == "fixed" else ""))
    old = f.status
    db.add(FindingEvent(finding_id=f.id, from_status=old, to_status=body.status, reason=body.reason, user_id=p.id))
    f.status = body.status
    db.flush()
    from app.risk.service import recompute_asset_risk, score_findings
    if body.status in OPEN_STATUSES:
        score_findings(db, [f], p.tenant_id)
    else:
        recompute_asset_risk(db, {f.asset_id})
    write_audit(db, "finding.status_changed", user=p.user, entity_type="finding", entity_id=f.id,
                details={"from": old, "to": body.status, "reason": body.reason}, ip=client_ip(request))
    db.commit()
    return finding_out(f)


@router.post("/{finding_id}/override")
def override_score(finding_id: int, body: OverrideIn, request: Request, p: Principal = Depends(require("findings:override")),
                   db: Session = Depends(get_db)):
    """Analyst override with mandatory justification; recorded for audit and as model feedback."""
    f = get_finding_or_404(db, p, finding_id)
    for o in db.execute(select(ScoreOverride).where(ScoreOverride.finding_id == f.id, ScoreOverride.active.is_(True))).scalars():
        o.active = False
    db.add(ScoreOverride(finding_id=f.id, user_id=p.id, score=body.score, justification=body.justification,
                         feedback=body.feedback, active=True))
    old = f.risk_score
    db.flush()
    from app.risk.service import score_findings
    score_findings(db, [f], p.tenant_id)
    write_audit(db, "finding.score_override", user=p.user, entity_type="finding", entity_id=f.id,
                details={"from": old, "to": body.score, "justification": body.justification, "feedback": body.feedback},
                ip=client_ip(request))
    db.commit()
    return finding_out(f)


@router.delete("/{finding_id}/override")
def clear_override(finding_id: int, request: Request, p: Principal = Depends(require("findings:override")),
                   db: Session = Depends(get_db)):
    f = get_finding_or_404(db, p, finding_id)
    n = 0
    for o in db.execute(select(ScoreOverride).where(ScoreOverride.finding_id == f.id, ScoreOverride.active.is_(True))).scalars():
        o.active = False
        n += 1
    db.flush()
    from app.risk.service import score_findings
    score_findings(db, [f], p.tenant_id)
    write_audit(db, "finding.score_override_cleared", user=p.user, entity_type="finding", entity_id=f.id,
                details={"cleared": n}, ip=client_ip(request))
    db.commit()
    return finding_out(f)


@router.post("/{finding_id}/accept-risk", status_code=201)
def request_acceptance(finding_id: int, body: AcceptIn, p: Principal = Depends(require("risk_acceptance:request")),
                       db: Session = Depends(get_db)):
    from app.risk.acceptance import AcceptanceError
    from app.risk.acceptance import request_acceptance as req
    f = get_finding_or_404(db, p, finding_id)
    try:
        ra = req(db, f, p.user, body.justification, body.days)
    except AcceptanceError as exc:
        raise HTTPException(409, str(exc)) from None
    db.commit()
    return {"id": ra.id, "status": ra.status, "expires_at": iso(ra.expires_at)}


@router.get("/stats/summary")
def stats(p: Principal = Depends(require("findings:read")), db: Session = Depends(get_db)):
    base = filtered(p).subquery()
    by_band = dict(db.execute(select(base.c.risk_band, func.count()).group_by(base.c.risk_band)).all())
    by_scanner = dict(db.execute(select(base.c.scanner, func.count()).group_by(base.c.scanner)).all())
    by_status = dict(db.execute(select(Finding.status, func.count()).join(Asset, Asset.id == Finding.asset_id).where(
        and_(Finding.tenant_id == p.tenant_id, Asset.status != "decommissioned")).group_by(Finding.status)).all())
    return {"by_band": {b: by_band.get(b, 0) for b in ("Critical", "High", "Medium", "Low")}, "by_scanner": by_scanner,
            "by_status": by_status}
