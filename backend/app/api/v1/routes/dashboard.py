"""Dashboard, SLA monitoring, threat-intel and ML information endpoints (synopsis Module 8)."""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import finding_out, iso, scoped
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.core.config import get_settings
from app.db.base import utcnow
from app.db.session import get_db
from app.models import Asset, Cve, EpssScore, Finding, KevEntry, MlPrediction, Remediation, ScanImport
from app.models.findings import OPEN_STATUSES
from app.risk.scoring import aggregate_risk

router = APIRouter(tags=["dashboard"])
BANDS = ("Critical", "High", "Medium", "Low")


def _open_findings(db: Session, p: Principal):
    q = select(Finding).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == p.tenant_id, Finding.status.in_(OPEN_STATUSES), Asset.status != "decommissioned")
    return scoped(q, p)


def trend(db: Session, p: Principal, days: int) -> list[dict]:
    """Daily open-finding counts and risk, reconstructed from first_seen / fixed_at.

    Scores and bands are the findings' *current* values (no per-day score history is stored), so the series shows
    how the current risk picture built up over time. org_risk applies the same aggregation as the live organisation
    score: per-asset 1 - prod(1 - r/100), then across assets.
    """
    q = select(Finding.first_seen, Finding.fixed_at, Finding.risk_score, Finding.risk_band, Finding.status,
               Finding.asset_id).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == p.tenant_id, Asset.status != "decommissioned")
    rows = [r for r in db.execute(scoped(q, p)).all() if r.status != "false_positive"]
    today = utcnow().replace(hour=23, minute=59, second=59, microsecond=0)
    out = []
    for d in range(days - 1, -1, -1):
        t = today - timedelta(days=d)
        live = [r for r in rows if r.first_seen <= t and (r.fixed_at is None or r.fixed_at > t)
                and (r.fixed_at is not None or r.status in OPEN_STATUSES)]
        per_asset: dict[int, list[float]] = {}
        for r in live:
            per_asset.setdefault(r.asset_id, []).append(r.risk_score)
        out.append({"date": t.date().isoformat(), "open": len(live), "risk_sum": round(sum(r.risk_score for r in live), 1),
                    "org_risk": aggregate_risk([aggregate_risk(v) for v in per_asset.values()]),
                    **{b: sum(1 for r in live if r.risk_band == b) for b in BANDS},
                    "fixed": sum(1 for r in rows if r.fixed_at and r.fixed_at.date() == t.date()),
                    "new": sum(1 for r in rows if r.first_seen.date() == t.date()),
                    "total": sum(1 for r in rows if r.first_seen <= t),
                    "fixed_total": sum(1 for r in rows if r.fixed_at and r.fixed_at <= t)})
    return out


def cvss_range(score: float) -> str:
    """CVSS v3 qualitative severity rating."""
    return "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


def cvss_scores(db: Session, findings) -> dict[int, float | None]:
    """finding id -> NVD base score, else the scanner's CVSS score, else None."""
    ids = {f.cve_id for f in findings if f.cve_id}
    nvd = dict(db.execute(select(Cve.cve_id, Cve.cvss_score).where(Cve.cve_id.in_(ids))).all()) if ids else {}
    return {f.id: nvd.get(f.cve_id) if nvd.get(f.cve_id) is not None else f.scanner_score for f in findings}


def cvss_histogram(db: Session, findings: list[Finding]) -> dict:
    """Open findings per 1-point CVSS bin, each bin tagged with the severity range of its lower bound."""
    scores = list(cvss_scores(db, findings).values())
    known = [s for s in scores if s is not None]
    bins = [{"bucket": f"{i}–{i + 1}", "from": i, "to": i + 1, "range": cvss_range(max(i, 0.1)),
             "count": sum(1 for s in known if i <= s < i + 1 or (i == 9 and s == 10.0))} for i in range(10)]
    by_range = {r: sum(1 for s in known if cvss_range(s) == r) for r in ("Critical", "High", "Medium", "Low", "None")}
    return {"bins": bins, "by_range": by_range, "scored": len(known), "unscored": len(scores) - len(known)}


@router.get("/dashboard/overview")
def overview(days: int = Query(30, ge=7, le=365), p: Principal = Depends(require("dashboard:read")),
             db: Session = Depends(get_db)):
    findings = db.execute(_open_findings(db, p)).unique().scalars().all()
    aq = scoped(select(Asset).where(Asset.tenant_id == p.tenant_id, Asset.status != "decommissioned"), p)
    assets = db.execute(aq).scalars().all()
    now = utcnow()
    kev_ids = set(db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_({f.cve_id for f in findings if f.cve_id}))).scalars())
    rem_counts = dict(db.execute(select(Remediation.status, func.count()).where(Remediation.tenant_id == p.tenant_id)
                                 .group_by(Remediation.status)).all())
    last_scan = db.execute(select(ScanImport).where(ScanImport.tenant_id == p.tenant_id).order_by(ScanImport.id.desc())).scalars().first()
    top_assets = sorted(assets, key=lambda a: -a.risk_score)[:10]
    per_asset: dict[int, dict] = {}
    for f in findings:
        e = per_asset.setdefault(f.asset_id, {"id": f.asset_id, "name": f.asset.name, "risk_score": f.asset.risk_score,
                                              "open_findings": 0, **{b: 0 for b in BANDS}})
        e["open_findings"] += 1
        e[f.risk_band] = e.get(f.risk_band, 0) + 1
    sq = scoped(select(Finding.status, func.count()).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == p.tenant_id, Asset.status != "decommissioned"), p).group_by(Finding.status)
    status_counts = dict(db.execute(sq).all())
    from app.ml_serving.predictor import model_info
    from app.threat_intel.service import feed_health
    mi = model_info()
    return {
        "org_risk": aggregate_risk([a.risk_score for a in assets]),
        "totals": {"assets": len(assets), "open_findings": len(findings),
                   "unique_cves": len({f.cve_id for f in findings if f.cve_id}),
                   "kev_findings": sum(1 for f in findings if f.cve_id in kev_ids),
                   "overdue": sum(1 for f in findings if f.due_date and f.due_date < now),
                   "unclassified_assets": sum(1 for a in assets if a.status == "unclassified"),
                   "internet_facing_assets": sum(1 for a in assets if a.exposure == "internet")},
        "band_counts": {b: sum(1 for f in findings if f.risk_band == b) for b in BANDS},
        "score_histogram": [{"bucket": f"{i * 10}-{i * 10 + 9}", "count": sum(1 for f in findings if i * 10 <= f.risk_score < (i + 1) * 10 or (i == 9 and f.risk_score == 100))} for i in range(10)],
        "top_fix_first": [finding_out(f) for f in sorted(findings, key=lambda f: (-f.risk_score, f.due_date or now))[:10]],
        "top_assets": [{"id": a.id, "name": a.name, "risk_score": a.risk_score, "exposure": a.exposure,
                        "criticality": a.criticality} for a in top_assets],
        "top_assets_by_findings": sorted(per_asset.values(), key=lambda e: (-e["open_findings"], -e["risk_score"]))[:8],
        "status_counts": status_counts,
        "cvss": cvss_histogram(db, findings),
        "remediation": rem_counts,
        "trend": trend(db, p, days),
        "last_scan": {"id": last_scan.id, "filename": last_scan.filename, "status": last_scan.status,
                      "created_at": iso(last_scan.created_at)} if last_scan else None,
        "feeds": feed_health(db),
        "model": {"version": mi["version"], "available": mi["available"], "algorithm": mi["algorithm"]},
    }


@router.get("/sla")
def sla(p: Principal = Depends(require("sla:read")), db: Session = Depends(get_db)):
    from app.risk.service import active_config
    cfg = active_config(db, p.tenant_id)
    db.commit()
    now = utcnow()
    open_f = db.execute(_open_findings(db, p)).unique().scalars().all()
    q = select(Finding).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == p.tenant_id, Finding.status == "fixed", Finding.fixed_at.is_not(None))
    fixed = db.execute(scoped(q, p)).unique().scalars().all()
    per_band = {}
    for b in BANDS:
        o = [f for f in open_f if f.risk_band == b]
        fx = [f for f in fixed if f.risk_band == b]
        on_time = [f for f in fx if f.due_date and f.fixed_at <= f.due_date]
        mttr = [(f.fixed_at - f.first_seen).total_seconds() / 86400 for f in fx]
        per_band[b] = {"sla_days": cfg.sla_days.get(b), "open": len(o),
                       "breached": sum(1 for f in o if f.due_date and f.due_date < now),
                       "due_7d": sum(1 for f in o if f.due_date and now <= f.due_date < now + timedelta(days=7)),
                       "fixed": len(fx), "fixed_on_time": len(on_time),
                       "compliance_pct": round(100 * len(on_time) / len(fx), 1) if fx else None,
                       "mttr_days": round(sum(mttr) / len(mttr), 2) if mttr else None}
    breached = sorted([f for f in open_f if f.due_date and f.due_date < now], key=lambda f: f.due_date)
    upcoming = sorted([f for f in open_f if f.due_date and now <= f.due_date < now + timedelta(days=7)], key=lambda f: f.due_date)
    all_fixed = [f for b in BANDS for f in fixed if f.risk_band == b]
    on_time_all = sum(1 for f in all_fixed if f.due_date and f.fixed_at <= f.due_date)
    return {"per_band": per_band,
            "overall_compliance_pct": round(100 * on_time_all / len(all_fixed), 1) if all_fixed else None,
            "breached": [finding_out(f) for f in breached[:100]], "upcoming": [finding_out(f) for f in upcoming[:100]]}


# ----------------------------------------------------------------------------- threat intelligence
@router.get("/intel/feeds")
def feeds(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    from app.threat_intel.service import feed_health
    return feed_health(db)


@router.post("/intel/sync", status_code=202)
def sync(request: Request, p: Principal = Depends(require("intel:sync")), db: Session = Depends(get_db)):
    from app.workers.tasks import dispatch
    write_audit(db, "intel.sync_requested", user=p.user, ip=client_ip(request))
    db.commit()
    return {"job": dispatch("sync_feeds")}


@router.get("/intel/cves/{cve_id}")
def cve_lookup(cve_id: str, p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    from app.threat_intel.service import get_or_fetch_cve
    cve = get_or_fetch_cve(db, cve_id)
    if cve is None:
        raise HTTPException(404, "CVE not found locally (on-demand NVD lookup disabled or failed)")
    from app.ml_serving.predictor import ModelService
    pred = ModelService.get().predict(db, [cve.cve_id]).get(cve.cve_id)
    kev = db.get(KevEntry, cve.cve_id)
    epss = db.execute(select(EpssScore).where(EpssScore.cve_id == cve.cve_id).order_by(EpssScore.score_date.desc())).scalars().all()
    affected = db.execute(select(func.count()).select_from(Finding).where(
        Finding.tenant_id == p.tenant_id, Finding.cve_id == cve.cve_id, Finding.status.in_(OPEN_STATUSES))).scalar()
    return {"cve_id": cve.cve_id, "description": cve.description, "published": iso(cve.published), "source": cve.source,
            "cvss_score": cve.cvss_score, "cvss_vector": cve.cvss_vector, "cwe_ids": cve.cwe_ids,
            "kev": {"date_added": str(kev.date_added), "ransomware_use": kev.ransomware_use} if kev else None,
            "epss": [{"date": str(e.score_date), "epss": e.epss, "percentile": e.percentile} for e in epss],
            "prediction": {"p_final": pred.p_final, "p_ml": pred.p_ml, "p_epss_cal": pred.p_epss_cal, "source": pred.source,
                           "model_version": pred.model_version, "top_factors": pred.top_factors} if pred else None,
            "open_findings_in_org": affected}


@router.get("/intel/epss-movers")
def epss_movers(limit: int = Query(20, le=100), p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    """CVEs present in the organisation whose EPSS changed most between the two latest score dates."""
    dates = [d for (d,) in db.execute(select(EpssScore.score_date).distinct().order_by(EpssScore.score_date.desc()).limit(2))]
    if len(dates) < 2:
        return {"dates": [str(d) for d in dates], "items": []}
    ids = set(db.execute(select(Finding.cve_id).where(Finding.tenant_id == p.tenant_id, Finding.cve_id.is_not(None),
                                                      Finding.status.in_(OPEN_STATUSES))).scalars())
    cur = {r.cve_id: r.epss for r in db.execute(select(EpssScore).where(EpssScore.score_date == dates[0], EpssScore.cve_id.in_(ids))).scalars()}
    prev = {r.cve_id: r.epss for r in db.execute(select(EpssScore).where(EpssScore.score_date == dates[1], EpssScore.cve_id.in_(ids))).scalars()}
    items = sorted(({"cve_id": c, "epss": v, "previous": prev.get(c), "delta": round(v - prev.get(c, 0.0), 5)} for c, v in cur.items()),
                   key=lambda x: -abs(x["delta"]))
    return {"dates": [str(d) for d in dates], "items": items[:limit]}


# ----------------------------------------------------------------------------- ML
@router.get("/ml/model")
def ml_model(p: Principal = Depends(require("ml:read"))):
    from app.ml_serving.predictor import model_info
    info = model_info()
    md = info.get("metadata") or {}
    ci_path = get_settings().ivmp_model_dir.parent / "reports" / str(info.get("version")) / "confidence.json"
    confidence = json.loads(ci_path.read_text(encoding="utf-8")) if ci_path.is_file() else None
    from ivmp_ml.features import human_name
    shap_top = md.get("shap_global_top20") or {}
    return {k: v for k, v in info.items() if k != "metadata"} | {
        "shap_global": [{"feature": f, "label": human_name(f), "mean_abs_shap": v} for f, v in shap_top.items()],
        "confidence": confidence,
        "target": md.get("target"), "trained_at": md.get("created_utc"), "features": md.get("features"),
        "epss_in_features": md.get("epss_in_features"), "threshold_f1_validation": md.get("threshold_f1_validation"),
        "dataset": md.get("dataset"), "models": md.get("models"), "variants_test": md.get("variants_test"),
        "learned_blend_weight": md.get("learned_blend_weight"), "vendor_breakdown_test": md.get("vendor_breakdown_test"),
        "shap_global_top20": md.get("shap_global_top20"), "train_seconds": md.get("train_seconds"),
        "blend": {"w_ml": 0.7, "w_epss_calibrated": 0.3, "kev_observed": "P = 1.0"},
        "limitations": ["Target is a KEV-addition proxy for exploitation; KEV under-counts exploitation (ADR-001).",
                        "Few positives per period: PR-AUC estimates are noisy – see the bootstrap 95 % confidence intervals.",
                        "Vendor/selection bias: KEV over-represents large enterprise vendors."]}


@router.get("/ml/report", response_model=None)
def ml_report(p: Principal = Depends(require("ml:read"))):
    from app.ml_serving.predictor import ModelService
    svc = ModelService.get()
    path = get_settings().ivmp_model_dir.parent / "reports" / f"evaluation_{svc.version}.md"
    if not path.exists():
        raise HTTPException(404, "evaluation report not found for the active model")
    return {"version": svc.version, "markdown": path.read_text(encoding="utf-8")}


@router.get("/ml/plots/{name}")
def ml_plot(name: str, p: Principal = Depends(require("ml:read"))):
    from fastapi.responses import FileResponse

    from app.ml_serving.predictor import ModelService
    if name not in ("pr_curves.png", "calibration.png", "shap_global.png"):
        raise HTTPException(404, "unknown plot")
    path = get_settings().ivmp_model_dir.parent / "reports" / ModelService.get().version / name
    if not path.exists():
        raise HTTPException(404, "plot not found")
    return FileResponse(path, media_type="image/png")


@router.get("/ml/predictions")
def predictions(limit: int = Query(50, le=500), p: Principal = Depends(require("ml:read")), db: Session = Depends(get_db)):
    """Predictions for CVEs present in the organisation's open findings, highest probability first."""
    from app.ml_serving.predictor import ModelService
    svc = ModelService.get()
    ids = list(set(db.execute(select(Finding.cve_id).where(Finding.tenant_id == p.tenant_id, Finding.cve_id.is_not(None),
                                                           Finding.status.in_(OPEN_STATUSES))).scalars()))
    preds = svc.predict(db, ids)
    cves = {c.cve_id: c for c in db.execute(select(Cve).where(Cve.cve_id.in_(ids))).scalars()}
    rows = sorted(preds.values(), key=lambda x: -x.p_final)[:limit]
    return [{"cve_id": r.cve_id, "p_final": r.p_final, "p_ml": r.p_ml, "p_epss_cal": r.p_epss_cal, "epss_raw": r.epss_raw,
             "source": r.source, "model_version": r.model_version, "top_factors": r.top_factors[:3],
             "cvss_score": cves[r.cve_id].cvss_score if r.cve_id in cves else None} for r in rows]


@router.get("/ml/registry")
def registry(p: Principal = Depends(require("ml:read"))):
    path = get_settings().ivmp_model_dir / "registry.json"
    return json.loads(path.read_text()) if path.exists() else {"models": [], "active": None}


_ = MlPrediction  # (imported for type reference in docs)
