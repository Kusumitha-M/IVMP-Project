"""Model serving: calibrated P(KEV <= 30 days) + SHAP explanation + ADR-002 blend + fallbacks.

Uses the *same* feature code as training (`ivmp_ml.features`) to avoid training/serving skew.
"""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from ivmp_ml import features
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Cve, EpssScore, Exploit, KevEntry, MlPrediction, ModelRegistry
from app.risk.scoring import blend_probability

log = logging.getLogger(__name__)
CACHE_TTL = timedelta(hours=24)
FALLBACK_VERSION = "fallback-epss-cvss"


class ModelService:
    _instance: "ModelService | None" = None
    _lock = threading.Lock()

    def __init__(self, model_dir: Path):
        self.model_dir = Path(model_dir)
        self.artifact: dict | None = None
        self.metadata: dict = {}
        self.version = FALLBACK_VERSION
        self.explainer = None
        self.load_error: str | None = None
        self.load()

    @classmethod
    def get(cls) -> "ModelService":
        with cls._lock:
            if cls._instance is None:
                cls._instance = ModelService(get_settings().ivmp_model_dir)
            return cls._instance

    @classmethod
    def reset(cls) -> None:
        with cls._lock:
            cls._instance = None

    # ------------------------------------------------------------------ loading
    def load(self) -> None:
        reg = self.model_dir / "registry.json"
        try:
            if not reg.exists():
                raise FileNotFoundError(f"no model registry at {reg}")
            registry = json.loads(reg.read_text())
            active = registry["active"]
            path = self.model_dir / active
            self.artifact = joblib.load(path / "model.joblib")
            self.metadata = json.loads((path / "metadata.json").read_text())
            self.version = active
            est = self.artifact["model"]
            est = est.steps[-1][1] if hasattr(est, "steps") else est
            import shap  # imported lazily: heavy
            self.explainer = shap.TreeExplainer(est)
            self.load_error = None
            log.info("loaded model %s", active)
        except Exception as exc:  # noqa: BLE001 - platform must keep scoring with the fallback (synopsis 6.4.6)
            self.artifact, self.explainer, self.version = None, None, FALLBACK_VERSION
            self.load_error = f"{type(exc).__name__}: {exc}"
            log.warning("model unavailable, using fallback: %s", self.load_error)

    @property
    def available(self) -> bool:
        return self.artifact is not None

    def register(self, db: Session) -> None:
        if not self.available:
            return
        db.query(ModelRegistry).update({ModelRegistry.is_active: False})
        row = db.get(ModelRegistry, self.version) or ModelRegistry(version=self.version, algorithm=self.artifact["algorithm"],
                                                                   path=str(self.model_dir / self.version))
        row.metrics = self.metadata.get("models", {}).get(self.artifact["algorithm"], {}).get("test", {})
        row.metadata_json = {k: self.metadata.get(k) for k in ("target", "dataset", "variants_test", "shap_global_top20",
                                                               "learned_blend_weight", "vendor_breakdown_test", "created_utc")}
        row.is_active = True
        db.merge(row)
        db.commit()

    # ------------------------------------------------------------------ features from DB
    def _frame(self, db: Session, cves: list[Cve], as_of: datetime) -> pd.DataFrame:
        ids = [c.cve_id for c in cves]
        df = pd.DataFrame([{
            "cve_id": c.cve_id, "published": c.published or as_of, "description": c.description or "",
            "cwe_ids": c.cwe_ids or [], "cpe_vendors": c.cpe_vendors or [], "cpe_products": c.cpe_products or [],
            "cvss_version": c.cvss_version, "cvss_score": c.cvss_score, "av": c.av, "ac": c.ac, "pr": c.pr, "ui": c.ui,
            "scope": c.scope, "c": c.c, "i": c.i, "a": c.a} for c in cves])
        static = features.static_features(df)
        static.index = ids
        exp = db.execute(select(Exploit.cve_id, func.min(Exploit.date_published), func.count())
                         .where(Exploit.cve_id.in_(ids)).group_by(Exploit.cve_id)).all()
        first = pd.Series({r[0]: pd.Timestamp(r[1]) if r[1] else pd.NaT for r in exp}, dtype="datetime64[ns]").reindex(ids)
        count = pd.Series({r[0]: r[2] for r in exp}, dtype="float64").reindex(ids)
        vkeys = pd.Series(features.cve_vendor_keys(df).values, index=ids)
        kev_vendor_counts: dict[str, int] = {}
        for vendor, n in db.execute(select(KevEntry.vendor, func.count()).where(KevEntry.date_added < as_of.date())
                                    .group_by(KevEntry.vendor)):
            k = features.vendor_key(vendor)
            kev_vendor_counts[k] = kev_vendor_counts.get(k, 0) + n
        vendor_prior = vkeys.map(kev_vendor_counts).fillna(0)
        dyn = features.dynamic_features(pd.Series(pd.to_datetime(df["published"], utc=True).values, index=ids),
                                        pd.Timestamp(as_of), first, count, vendor_prior)
        frame = pd.concat([static, dyn], axis=1)
        return frame[self.artifact["features"]].astype("float32")

    def _explain(self, X: pd.DataFrame) -> tuple[np.ndarray, float]:
        model = self.artifact["model"]
        Xt = pd.DataFrame(model[:-1].transform(X), columns=X.columns) if hasattr(model, "steps") else X
        sv = self.explainer.shap_values(Xt)
        if isinstance(sv, list):
            sv = sv[1]
        sv = np.asarray(sv)
        if sv.ndim == 3:
            sv = sv[:, :, 1]
        base = self.explainer.expected_value
        base = float(np.atleast_1d(base)[-1])
        return sv, base

    # ------------------------------------------------------------------ prediction
    def predict(self, db: Session, cve_ids: list[str], force: bool = False) -> dict[str, MlPrediction]:
        """Return (and cache) predictions for the given CVE ids."""
        ids = sorted({c.upper() for c in cve_ids if c})
        if not ids:
            return {}
        now = utcnow()
        cached = {p.cve_id: p for p in db.execute(select(MlPrediction).where(
            MlPrediction.cve_id.in_(ids), MlPrediction.model_version == self.version)).scalars()}
        todo = [i for i in ids if force or i not in cached or (now - cached[i].created_at) > CACHE_TTL]
        if todo:
            for chunk_start in range(0, len(todo), 500):
                self._compute(db, todo[chunk_start:chunk_start + 500], now)
            db.commit()
            cached = {p.cve_id: p for p in db.execute(select(MlPrediction).where(
                MlPrediction.cve_id.in_(ids), MlPrediction.model_version == self.version)).scalars()}
        return cached

    def _compute(self, db: Session, ids: list[str], now: datetime) -> None:
        cves = list(db.execute(select(Cve).where(Cve.cve_id.in_(ids))).scalars())
        kev = set(db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(ids))).scalars())
        latest_date = db.execute(select(func.max(EpssScore.score_date))).scalar()
        epss = {}
        if latest_date:
            epss = {r.cve_id: r.epss for r in db.execute(select(EpssScore).where(
                EpssScore.cve_id.in_(ids), EpssScore.score_date == latest_date)).scalars()}
        p_ml_map, factors_map, base = {}, {}, None
        if self.available and cves:
            X = self._frame(db, cves, now)
            raw = self.artifact["model"].predict_proba(X)[:, 1]
            p_ml = self.artifact["calibrator"].predict(raw)
            sv, base = self._explain(X)
            for row_i, cve in enumerate(cves):
                p_ml_map[cve.cve_id] = float(p_ml[row_i])
                order = np.argsort(-np.abs(sv[row_i]))[:8]
                factors_map[cve.cve_id] = [{"feature": X.columns[j], "label": features.human_name(X.columns[j]),
                                            "value": None if np.isnan(X.iloc[row_i, j]) else float(X.iloc[row_i, j]),
                                            "shap": round(float(sv[row_i, j]), 4)} for j in order]
        cve_by_id = {c.cve_id: c for c in cves}
        rows = []
        for cid in ids:
            e = epss.get(cid)
            p_ep = None
            if e is not None:
                p_ep = float(self.artifact["epss_calibrator"].predict([e])[0]) if self.available else None
            p_ml = p_ml_map.get(cid)
            if cid in kev:
                p_final, source = 1.0, "observed_kev"
            elif self.available:
                p_final, source = blend_probability(p_ml, p_ep)
                if p_final is None:
                    p_final, source = self._heuristic(cve_by_id.get(cid), db), "fallback_heuristic"
            elif e is not None:
                p_final, source = float(e), "fallback_epss_raw"
            else:
                p_final, source = self._heuristic(cve_by_id.get(cid), db), "fallback_heuristic"
            rows.append({"cve_id": cid, "model_version": self.version, "p_ml": p_ml, "p_epss_cal": p_ep, "epss_raw": e,
                         "p_final": float(p_final), "source": source, "top_factors": factors_map.get(cid, []),
                         "base_value": base, "created_at": now})
        stmt = pg_insert(MlPrediction).values(rows)
        db.execute(stmt.on_conflict_do_update(index_elements=["cve_id", "model_version"],
                                              set_={k: stmt.excluded[k] for k in rows[0] if k not in ("cve_id", "model_version")}))

    @staticmethod
    def _heuristic(cve: Cve | None, db: Session) -> float:
        """Documented last-resort fallback when neither model nor EPSS is available."""
        if cve is None:
            return 0.001
        has_exploit = db.execute(select(func.count()).select_from(Exploit).where(Exploit.cve_id == cve.cve_id)).scalar() > 0
        return round(0.002 * ((cve.cvss_score or 5.0) / 10.0) + (0.02 if has_exploit else 0.0), 5)


def model_info() -> dict:
    svc = ModelService.get()
    return {"version": svc.version, "available": svc.available, "load_error": svc.load_error,
            "algorithm": svc.artifact["algorithm"] if svc.available else None,
            "threshold": svc.artifact.get("threshold") if svc.available else None,
            "metadata": svc.metadata if svc.available else {}}


def utc(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt
