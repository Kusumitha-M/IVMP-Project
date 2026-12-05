"""Isolation Forest anomaly detection on daily per-asset vulnerability activity (Stretch, synopsis 'unusual
patterns'). Features per asset-day: new findings, new High/Critical findings, re-opened findings, newly seen
services. Unsupervised; it needs history, so it reports 'insufficient_history' instead of guessing."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import AnomalyAlert, Asset, AssetService, Finding, FindingEvent

FEATURES = ("new_findings", "new_high_critical", "reopened", "new_services")
MIN_HISTORY_POINTS = 30
LOOKBACK_DAYS = 90


def daily_matrix(db: Session, tenant_id: int, days: int = LOOKBACK_DAYS) -> dict[tuple[int, object], dict]:
    since = utcnow() - timedelta(days=days)
    assets = [a for (a,) in db.execute(select(Asset.id).where(Asset.tenant_id == tenant_id))]
    m: dict[tuple[int, object], dict] = defaultdict(lambda: dict.fromkeys(FEATURES, 0))
    for f in db.execute(select(Finding.asset_id, Finding.first_seen, Finding.risk_band).where(
            Finding.tenant_id == tenant_id, Finding.first_seen >= since)):
        k = (f.asset_id, f.first_seen.date())
        m[k]["new_findings"] += 1
        m[k]["new_high_critical"] += int(f.risk_band in ("High", "Critical"))
    for e in db.execute(select(Finding.asset_id, FindingEvent.created_at).join(Finding, Finding.id == FindingEvent.finding_id)
                        .where(Finding.tenant_id == tenant_id, FindingEvent.to_status == "reopened",
                               FindingEvent.created_at >= since)):
        m[(e.asset_id, e.created_at.date())]["reopened"] += 1
    if assets:
        for s in db.execute(select(AssetService.asset_id, AssetService.first_seen).where(
                AssetService.asset_id.in_(assets), AssetService.first_seen >= since)):
            m[(s.asset_id, s.first_seen.date())]["new_services"] += 1
    # quiet days are informative too: add zero rows for every asset/day in the window
    today = utcnow().date()
    for a in assets:
        for d in range(days):
            m[(a, today - timedelta(days=d))]
    return m


def run_anomaly_detection(db: Session, tenant_id: int, contamination: float = 0.02) -> dict:
    m = daily_matrix(db, tenant_id)
    keys = list(m)
    active = [k for k in keys if any(m[k].values())]
    if len(keys) < MIN_HISTORY_POINTS or len(active) < 3:
        return {"status": "insufficient_history", "points": len(keys), "active_points": len(active)}
    X = np.array([[m[k][f] for f in FEATURES] for k in keys], dtype=float)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=7).fit(np.log1p(X))
    scores = model.decision_function(np.log1p(X))
    flags = model.predict(np.log1p(X))
    recent = utcnow().date() - timedelta(days=1)
    created = 0
    for k, s, flag in zip(keys, scores, flags):
        asset_id, day = k
        if flag != -1 or day < recent or not any(m[k].values()):
            continue
        from datetime import datetime, timezone
        day_dt = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        exists = db.execute(select(AnomalyAlert.id).where(AnomalyAlert.asset_id == asset_id, AnomalyAlert.day == day_dt)).first()
        if exists:
            continue
        feats = m[k]
        db.add(AnomalyAlert(tenant_id=tenant_id, asset_id=asset_id, day=day_dt, score=round(float(s), 4), features=feats,
                            message=("Unusual activity: " + ", ".join(f"{v} {f.replace('_', ' ')}" for f, v in feats.items() if v))[:500]))
        created += 1
    db.flush()
    return {"status": "ok", "points": len(keys), "alerts_created": created}
