"""Database-side risk scoring: builds P/S/A/E/T/C for each finding, persists every component."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.ml_serving.predictor import ModelService
from app.models import Asset, Cve, Exploit, Finding, KevEntry, RiskScore, ScoreOverride, ScoringConfig
from app.models.findings import OPEN_STATUSES
from app.risk.scoring import (
    DEFAULT_SLA_DAYS, DEFAULT_WEIGHTS, RiskInputs, aggregate_risk, band_for, compute_risk, controls_component,
    criticality_component, exposure_component, non_cve_probability, severity_component, threat_component,
)


def active_config(db: Session, tenant_id: int) -> ScoringConfig:
    cfg = db.execute(select(ScoringConfig).where(ScoringConfig.tenant_id == tenant_id, ScoringConfig.is_active.is_(True))
                     .order_by(ScoringConfig.version.desc())).scalars().first()
    if cfg is None:
        cfg = ScoringConfig(tenant_id=tenant_id, version=1, weights=dict(DEFAULT_WEIGHTS), sla_days=dict(DEFAULT_SLA_DAYS),
                            is_active=True)
        db.add(cfg)
        db.flush()
    return cfg


def score_findings(db: Session, findings: list[Finding], tenant_id: int) -> int:
    if not findings:
        return 0
    cfg = active_config(db, tenant_id)
    cve_ids = sorted({f.cve_id for f in findings if f.cve_id})
    preds = ModelService.get().predict(db, cve_ids) if cve_ids else {}
    cves = {c.cve_id: c for c in db.execute(select(Cve).where(Cve.cve_id.in_(cve_ids))).scalars()} if cve_ids else {}
    kev = {k.cve_id: k for k in db.execute(select(KevEntry).where(KevEntry.cve_id.in_(cve_ids))).scalars()} if cve_ids else {}
    poc = set(db.execute(select(Exploit.cve_id).where(Exploit.cve_id.in_(cve_ids)).distinct()).scalars()) if cve_ids else set()
    overrides = {o.finding_id: o for o in db.execute(select(ScoreOverride).where(
        ScoreOverride.finding_id.in_([f.id for f in findings]), ScoreOverride.active.is_(True))).scalars()}
    db.execute(update(RiskScore).where(RiskScore.finding_id.in_([f.id for f in findings])).values(is_current=False))
    for f in findings:
        asset = f.asset
        cve = cves.get(f.cve_id) if f.cve_id else None
        k = kev.get(f.cve_id) if f.cve_id else None
        pred = preds.get(f.cve_id) if f.cve_id else None
        if pred is not None:
            p, p_source = pred.p_final, pred.source
        else:
            p, p_source = non_cve_probability(f.cwe_id, f.scanner_severity), "rule_table_non_cve"
        t, t_reason = threat_component(k is not None, bool(k and k.ransomware_use), f.cve_id in poc)
        controls = [c.control_type for c in asset.controls if c.verified]
        inp = RiskInputs(p=p, s=severity_component(cve.cvss_score if cve and cve.cvss_score is not None else f.scanner_score,
                                                     f.scanner_severity),
                         a=criticality_component(asset.criticality), e=exposure_component(asset.exposure), t=t,
                         c=controls_component(controls), in_kev=k is not None, exposure=asset.exposure,
                         p_source=p_source, threat_reason=t_reason)
        res = compute_risk(inp, cfg.weights)
        final, band, analyst = res.final_score, res.band, False
        ov = overrides.get(f.id)
        if ov is not None:
            final, band, analyst = ov.score, band_for(ov.score), True
        explanation = {
            "contributions": res.contributions, "threat_reason": t_reason, "controls": controls,
            "p": {"source": p_source, "p_ml": pred.p_ml if pred else None, "p_epss_cal": pred.p_epss_cal if pred else None,
                  "epss_raw": pred.epss_raw if pred else None, "model_version": pred.model_version if pred else None},
            "kev": {"date_added": str(k.date_added), "ransomware": k.ransomware_use, "due_date": str(k.due_date)} if k else None,
            "public_exploit": f.cve_id in poc, "asset": {"criticality": asset.criticality, "exposure": asset.exposure},
            "analyst_override": {"score": ov.score, "justification": ov.justification} if ov else None,
        }
        db.add(RiskScore(finding_id=f.id, p=round(inp.p, 6), s=inp.s, a=inp.a, e=inp.e, t=inp.t, c=inp.c, p_source=p_source,
                         weights=cfg.weights, weights_version=cfg.version, raw_score=res.raw_score, final_score=final,
                         band=band, override_rule=res.override_rule, analyst_override=analyst, explanation=explanation,
                         is_current=True))
        if f.risk_band != band or f.due_date is None:
            f.due_date = f.first_seen + timedelta(days=float(cfg.sla_days.get(band, DEFAULT_SLA_DAYS[band])))
        f.risk_score, f.risk_band = final, band
    db.flush()
    recompute_asset_risk(db, {f.asset_id for f in findings})
    return len(findings)


def recompute_asset_risk(db: Session, asset_ids: set[int]) -> None:
    for aid in asset_ids:
        scores = list(db.execute(select(Finding.risk_score).where(Finding.asset_id == aid,
                                                                  Finding.status.in_(OPEN_STATUSES))).scalars())
        asset = db.get(Asset, aid)
        if asset:
            asset.risk_score = aggregate_risk(scores)
    db.flush()


def rescore_tenant(db: Session, tenant_id: int, asset_id: int | None = None) -> int:
    q = select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(OPEN_STATUSES))
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    findings = list(db.execute(q).scalars())
    before = {f.id: f.risk_band for f in findings}
    total = 0
    for i in range(0, len(findings), 1000):
        total += score_findings(db, findings[i:i + 1000], tenant_id)
    escalated = [f for f in findings if f.risk_band == "Critical" and before.get(f.id) != "Critical"]
    if escalated:  # e.g. asset re-classified as internet-facing, or a CVE newly added to KEV by the nightly sync
        from app.integrations.notify import notify_escalated_criticals
        notify_escalated_criticals(db, tenant_id, escalated, reason="asset context changed" if asset_id else "re-scoring")
    return total


def org_risk(db: Session, tenant_id: int) -> float:
    scores = db.execute(select(Asset.risk_score).where(Asset.tenant_id == tenant_id, Asset.status != "decommissioned")).scalars()
    return aggregate_risk(list(scores))


def what_if(db: Session, tenant_id: int, remediation_ids: list[int]) -> dict:
    """Synopsis Module 6: 'if these fixes are applied, total risk drops by X%'."""
    from app.models import Remediation
    rems = list(db.execute(select(Remediation).where(Remediation.tenant_id == tenant_id,
                                                     Remediation.id.in_(remediation_ids))).scalars())
    removed = {f.id for r in rems for f in r.findings}
    rows = db.execute(select(Finding.id, Finding.asset_id, Finding.risk_score).where(
        Finding.tenant_id == tenant_id, Finding.status.in_(OPEN_STATUSES))).all()
    total_before = sum(r.risk_score for r in rows)
    total_after = sum(r.risk_score for r in rows if r.id not in removed)
    by_asset_before, by_asset_after = {}, {}
    for r in rows:
        by_asset_before.setdefault(r.asset_id, []).append(r.risk_score)
        if r.id not in removed:
            by_asset_after.setdefault(r.asset_id, []).append(r.risk_score)
    org_before = aggregate_risk([aggregate_risk(v) for v in by_asset_before.values()])
    org_after = aggregate_risk([aggregate_risk(v) for v in by_asset_after.values()])
    return {"remediations": len(rems), "findings_resolved": len(removed),
            "total_risk_before": round(total_before, 1), "total_risk_after": round(total_after, 1),
            "total_risk_reduction_pct": round(100 * (1 - total_after / total_before), 1) if total_before else 0.0,
            "asset_scores_before": {k: aggregate_risk(v) for k, v in by_asset_before.items()},
            "asset_scores_after": {k: aggregate_risk(by_asset_after.get(k, [])) for k in by_asset_before},
            "org_risk_before": org_before, "org_risk_after": org_after}


def band_counts(db: Session, tenant_id: int, scope=None) -> dict:
    q = select(Finding.risk_band, func.count()).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.tenant_id == tenant_id, Finding.status.in_(OPEN_STATUSES))
    if scope is not None:
        q = q.where(scope)
    counts = {b: 0 for b in ("Critical", "High", "Medium", "Low")}
    counts.update(dict(db.execute(q.group_by(Finding.risk_band)).all()))
    return counts


def now():
    return utcnow()
