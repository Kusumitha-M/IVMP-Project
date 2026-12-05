"""Reports & analytics: executive PDF, technical CSV, compliance mapping (synopsis Module 8 / Stretch)."""
from __future__ import annotations

import csv
import io
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import scoped
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, Finding, KevEntry, Remediation
from app.models.findings import OPEN_STATUSES
from app.risk.scoring import aggregate_risk

router = APIRouter(prefix="/reports", tags=["reports"])
BANDS = ("Critical", "High", "Medium", "Low")

# Compliance mapping: which IVMP evidence supports which control (documentation aid, not a certification)
COMPLIANCE = [
    {"framework": "ISO/IEC 27001:2022", "control": "A.8.8 Management of technical vulnerabilities",
     "evidence": "Scan imports, risk-ranked findings, SLA tracking, remediation workflow, rescan verification"},
    {"framework": "ISO/IEC 27001:2022", "control": "A.8.15 Logging", "evidence": "Hash-chained audit log of all actions"},
    {"framework": "ISO/IEC 27001:2022", "control": "A.5.15 / A.8.2 Access control",
     "evidence": "RBAC roles, MFA, account lockout, scoped API keys"},
    {"framework": "NIST CSF 2.0", "control": "ID.RA-01 Vulnerabilities in assets are identified",
     "evidence": "Trivy/Nmap/ZAP/OpenVAS/Nessus/CSV/SBOM ingestion"},
    {"framework": "NIST CSF 2.0", "control": "ID.RA-04/05 Likelihood & impact used to prioritise",
     "evidence": "ML exploit likelihood (P) + asset criticality/exposure in the risk formula"},
    {"framework": "NIST CSF 2.0", "control": "PR.PS-02 Software is maintained / patched",
     "evidence": "Verified upgrade recommendations and SLA compliance"},
    {"framework": "CIS Controls v8", "control": "7.1-7.7 Continuous Vulnerability Management",
     "evidence": "Automated scans, risk-based remediation, rescan verification"},
    {"framework": "PCI DSS v4.0", "control": "6.3.1 / 6.3.3 / 11.3", "evidence": "Risk ranking, patch SLAs, internal scans"},
]


def _data(db: Session, p: Principal) -> dict:
    now = utcnow()
    fq = scoped(select(Finding).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == p.tenant_id, Asset.status != "decommissioned"), p)
    allf = db.execute(fq).unique().scalars().all()
    open_f = [f for f in allf if f.status in OPEN_STATUSES]
    assets = db.execute(scoped(select(Asset).where(Asset.tenant_id == p.tenant_id, Asset.status != "decommissioned"), p)).scalars().all()
    kev = set(db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_({f.cve_id for f in open_f if f.cve_id}))).scalars())
    fixed_30 = [f for f in allf if f.status == "fixed" and f.fixed_at and f.fixed_at >= now - timedelta(days=30)]
    new_30 = [f for f in allf if f.first_seen >= now - timedelta(days=30)]
    rems = db.execute(select(Remediation).where(Remediation.tenant_id == p.tenant_id).order_by(Remediation.priority.desc())).scalars().all()
    fixed_all = [f for f in allf if f.status == "fixed" and f.fixed_at]
    on_time = [f for f in fixed_all if f.due_date and f.fixed_at <= f.due_date]
    return {"now": now, "open": open_f, "assets": assets, "kev": kev, "fixed_30": fixed_30, "new_30": new_30,
            "rems": rems, "org_risk": aggregate_risk([a.risk_score for a in assets]),
            "overdue": [f for f in open_f if f.due_date and f.due_date < now],
            "sla_compliance": round(100 * len(on_time) / len(fixed_all), 1) if fixed_all else None}


@router.get("/summary")
def summary(p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    d = _data(db, p)
    return {"generated_at": d["now"].isoformat(), "org_risk": d["org_risk"], "assets": len(d["assets"]),
            "open_findings": len(d["open"]), "band_counts": {b: sum(1 for f in d["open"] if f.risk_band == b) for b in BANDS},
            "kev_findings": sum(1 for f in d["open"] if f.cve_id in d["kev"]), "overdue": len(d["overdue"]),
            "new_last_30d": len(d["new_30"]), "fixed_last_30d": len(d["fixed_30"]), "sla_compliance_pct": d["sla_compliance"],
            "remediation_by_status": dict(db.execute(select(Remediation.status, func.count()).where(
                Remediation.tenant_id == p.tenant_id).group_by(Remediation.status)).all()),
            "top_assets": [{"name": a.name, "risk_score": a.risk_score} for a in sorted(d["assets"], key=lambda a: -a.risk_score)[:10]],
            "compliance": COMPLIANCE}


@router.get("/executive.pdf")
def executive_pdf(request: Request, p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    d = _data(db, p)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.6 * cm,
                            bottomMargin=1.6 * cm, title="IVMP Executive Risk Report")
    st = getSampleStyleSheet()
    esc = lambda s: (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                       ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                       ("VALIGN", (0, 0), (-1, -1), "TOP")])
    story = [Paragraph("Intelligent Vulnerability Management Platform", st["Title"]),
             Paragraph(f"Executive risk report &middot; generated {d['now']:%Y-%m-%d %H:%M} UTC", st["Normal"]), Spacer(1, 12)]
    band = {b: sum(1 for f in d["open"] if f.risk_band == b) for b in BANDS}
    kpis = [["Organisation risk", "Open findings", "Critical", "High", "KEV-listed", "Overdue (SLA)", "Fixed (30 d)", "SLA compliance"],
            [f"{d['org_risk']:.1f}/100", len(d["open"]), band["Critical"], band["High"],
             sum(1 for f in d["open"] if f.cve_id in d["kev"]), len(d["overdue"]), len(d["fixed_30"]),
             f"{d['sla_compliance']}%" if d["sla_compliance"] is not None else "n/a"]]
    story += [Table(kpis, style=grid), Spacer(1, 14), Paragraph("Fix first (top 15 by risk)", st["Heading2"])]
    rows = [["#", "Risk", "Band", "Vulnerability", "Asset", "Due"]]
    for i, f in enumerate(sorted(d["open"], key=lambda f: -f.risk_score)[:15], 1):
        rows.append([i, f"{f.risk_score:.1f}", f.risk_band, Paragraph(esc(f"{f.cve_id or ''} {f.title}")[:160], st["BodyText"]),
                     Paragraph(esc(f.asset.name), st["BodyText"]), f"{f.due_date:%Y-%m-%d}" if f.due_date else "-"])
    story += [Table(rows, colWidths=[0.7 * cm, 1.2 * cm, 1.6 * cm, 8 * cm, 3.6 * cm, 2.1 * cm], style=grid, repeatRows=1),
              Spacer(1, 14), Paragraph("Top remediation actions (risk reduction per effort)", st["Heading2"])]
    rr = [["Action", "Status", "Confidence", "Risk reduction"]]
    for r in [r for r in d["rems"] if r.status not in ("rejected", "verified")][:10]:
        rr.append([Paragraph(esc(r.title), st["BodyText"]), r.status, r.confidence, f"{r.risk_reduction:.1f}"])
    story += [Table(rr, colWidths=[10.5 * cm, 2.2 * cm, 2.4 * cm, 2.1 * cm], style=grid, repeatRows=1), Spacer(1, 14),
              Paragraph("Highest-risk assets", st["Heading2"])]
    ar = [["Asset", "Exposure", "Criticality", "Risk"]] + [[Paragraph(esc(a.name), st["BodyText"]), a.exposure, a.criticality, f"{a.risk_score:.1f}"]
                                                           for a in sorted(d["assets"], key=lambda a: -a.risk_score)[:10]]
    story += [Table(ar, colWidths=[9 * cm, 3 * cm, 2.5 * cm, 2.5 * cm], style=grid, repeatRows=1), Spacer(1, 14),
              Paragraph("Method", st["Heading2"]),
              Paragraph("Risk = 100 &times; min(1, max(0, 0.30P + 0.15S + 0.20A + 0.15E + 0.20T &minus; 0.15C)), where P is the "
                        "calibrated probability of the CVE being added to CISA KEV within 30 days (ML model blended with "
                        "calibrated EPSS; 1.0 if already in KEV). Remediation is recommended only; every action requires "
                        "human approval and is verified by rescanning.", st["BodyText"])]
    doc.build(story)
    write_audit(db, "report.executive_pdf", user=p.user, tenant_id=p.tenant_id, ip=client_ip(request))
    db.commit()
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/pdf",
                             headers={"Content-Disposition": f"attachment; filename=ivmp_executive_{d['now']:%Y%m%d}.pdf"})


@router.get("/remediation.csv")
def remediation_csv(p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    rems = db.execute(select(Remediation).where(Remediation.tenant_id == p.tenant_id).order_by(Remediation.priority.desc())).scalars()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "priority", "status", "action_type", "title", "target_version", "confidence", "risk_reduction",
                "effort", "findings", "ticket"])
    for r in rems:
        row = [r.id, r.priority, r.status, r.action_type, r.title, r.target_version, r.confidence, r.risk_reduction,
               r.effort, len(r.findings), r.ticket_key]
        w.writerow([f"'{v}" if isinstance(v, str) and v[:1] in "=+-@" else v for v in row])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=ivmp_remediation.csv"})


@router.get("/trend")
def trend(days: int = Query(90, ge=7, le=365), p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    from app.api.v1.routes.dashboard import trend as t
    return t(db, p, days)
