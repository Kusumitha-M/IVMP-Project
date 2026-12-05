"""Train, calibrate, evaluate, explain and version the KEV-30 exploit-prediction model.

Pipeline (synopsis 6.4.1 + ADR-001/002/005):
  1. time-based split (train / validation / test by snapshot date)
  2. Logistic Regression baseline, Random Forest, XGBoost, LightGBM (class-balanced sample weights)
  3. isotonic calibration on the validation period (weighted -> unbiased under negative subsampling)
  4. model selection on validation PR-AUC
  5. EPSS handling variants (raw, calibrated, 0.7/0.3 blend, learned blend, EPSS-as-feature)
  6. one-time evaluation on the held-out test period: PR-AUC, ROC-AUC, Brier, P/R/F1, top-N coverage
  7. SHAP global importance, model artefact + metadata + registry + markdown report

Usage: python -m ivmp_ml.train
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import lightgbm as lgb
import matplotlib
import numpy as np
import pandas as pd
import shap
import xgboost as xgb
from sklearn.calibration import calibration_curve
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, precision_recall_curve, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from . import config, features

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

log = logging.getLogger("ivmp_ml.train")
SEED = 7
BLEND_ML, BLEND_EPSS = 0.7, 0.3


# ----------------------------------------------------------------------------- metrics
def topn_coverage(y, score, w, fractions=(0.01, 0.05, 0.10, 0.20)) -> dict:
    """Share of (weighted) positives captured when the top X% of the (weighted) population is prioritised."""
    order = np.argsort(-score, kind="stable")
    y, w = np.asarray(y)[order], np.asarray(w)[order]
    cum_w = np.cumsum(w) / w.sum()
    pos_total = (w * y).sum()
    out = {}
    for f in fractions:
        k = np.searchsorted(cum_w, f, side="right")
        out[f"top_{int(f * 100)}pct"] = float((w[:k] * y[:k]).sum() / pos_total) if pos_total else float("nan")
    return out


def per_snapshot_coverage(df: pd.DataFrame, score: np.ndarray, fraction: float = 0.05) -> float:
    vals = []
    for _, idx in df.groupby("snapshot").indices.items():
        if df["label"].values[idx].sum() == 0:
            continue
        vals.append(topn_coverage(df["label"].values[idx], score[idx], df["weight"].values[idx], (fraction,))
                    [f"top_{int(fraction * 100)}pct"])
    return float(np.mean(vals)) if vals else float("nan")


def threshold_metrics(y, pred_bin, w) -> dict:
    tp = float((w * (pred_bin & (y == 1))).sum())
    fp = float((w * (pred_bin & (y == 0))).sum())
    fn = float((w * (~pred_bin & (y == 1))).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "flagged_share": float((w * pred_bin).sum() / w.sum())}


def best_f1_threshold(y, p, w) -> float:
    prec, rec, thr = precision_recall_curve(y, p, sample_weight=w)
    f1 = np.where(prec + rec > 0, 2 * prec * rec / np.maximum(prec + rec, 1e-12), 0)
    i = int(np.nanargmax(f1[:-1])) if len(thr) else 0
    return float(thr[i]) if len(thr) else 0.5


def evaluate(df: pd.DataFrame, p: np.ndarray, threshold: float | None, calibrated: bool = True) -> dict:
    y, w = df["label"].values, df["weight"].values
    mask = ~np.isnan(p)
    y_, p_, w_ = y[mask], p[mask], w[mask]
    m = {"pr_auc": float(average_precision_score(y_, p_, sample_weight=w_)),
         "roc_auc": float(roc_auc_score(y_, p_, sample_weight=w_)),
         "brier": float(brier_score_loss(y_, np.clip(p_, 0, 1), sample_weight=w_)) if calibrated else None,
         "coverage_rows": float(mask.mean()),
         **topn_coverage(y_, p_, w_),
         "per_snapshot_top_5pct": per_snapshot_coverage(df[mask].reset_index(drop=True), p_, 0.05)}
    if threshold is not None:
        m.update({f"at_threshold_{k}": v for k, v in threshold_metrics(y_, p_ >= threshold, w_).items()})
        m["threshold"] = threshold
    return m


# ----------------------------------------------------------------------------- models
def balanced_weights(y: np.ndarray, w: np.ndarray) -> np.ndarray:
    pos, neg = w[y == 1].sum(), w[y == 0].sum()
    return np.where(y == 1, w * (neg / pos), w)


def make_models() -> dict:
    return {
        "logreg": make_pipeline(SimpleImputer(strategy="median"), StandardScaler(),
                                LogisticRegression(max_iter=3000, C=0.5)),
        "random_forest": make_pipeline(SimpleImputer(strategy="constant", fill_value=-1),
                                       RandomForestClassifier(n_estimators=400, min_samples_leaf=25, max_features="sqrt",
                                                              n_jobs=-1, random_state=SEED)),
        "xgboost": xgb.XGBClassifier(n_estimators=800, learning_rate=0.03, max_depth=5, subsample=0.8,
                                     colsample_bytree=0.8, min_child_weight=5, reg_lambda=2.0, tree_method="hist",
                                     eval_metric="aucpr", early_stopping_rounds=60, random_state=SEED, n_jobs=-1),
        "lightgbm": lgb.LGBMClassifier(n_estimators=800, learning_rate=0.03, num_leaves=31, min_child_samples=30,
                                       subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=2.0,
                                       random_state=SEED, n_jobs=-1, verbose=-1),
    }


def fit_model(name, model, Xtr, ytr, wtr, Xva, yva, wva):
    sw = balanced_weights(ytr, wtr)
    if name == "xgboost":
        model.fit(Xtr, ytr, sample_weight=sw, eval_set=[(Xva, yva)], sample_weight_eval_set=[balanced_weights(yva, wva)],
                  verbose=False)
    elif name == "lightgbm":
        model.fit(Xtr, ytr, sample_weight=sw, eval_set=[(Xva, yva)], eval_sample_weight=[balanced_weights(yva, wva)],
                  eval_metric="average_precision", callbacks=[lgb.early_stopping(60, verbose=False)])
    else:
        step = model.steps[-1][0]
        model.fit(Xtr, ytr, **{f"{step}__sample_weight": sw})
    return model


def raw_scores(model, X) -> np.ndarray:
    return model.predict_proba(X)[:, 1]


def fit_isotonic(score, y, w) -> IsotonicRegression:
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    iso.fit(score, y, sample_weight=w)
    return iso


def tree_estimator(model):
    return model.steps[-1][1] if hasattr(model, "steps") else model


def transform_for_tree(model, X: pd.DataFrame):
    if hasattr(model, "steps"):
        return pd.DataFrame(model[:-1].transform(X), columns=X.columns, index=X.index)
    return X


# ----------------------------------------------------------------------------- main pipeline
def run(data_path: Path | None = None) -> dict:
    t0 = time.time()
    data_path = data_path or config.PROCESSED_DIR / "snapshots.parquet"
    df = pd.read_parquet(data_path)
    ds_meta = json.loads((config.PROCESSED_DIR / "snapshots_meta.json").read_text())
    feats = features.feature_columns()
    feats_a = feats + features.EPSS_FEATURES
    tr, va, te = (df[df.split == s].reset_index(drop=True) for s in ("train", "validation", "test"))
    log.info("rows train=%d val=%d test=%d | positives %d/%d/%d", len(tr), len(va), len(te),
             tr.label.sum(), va.label.sum(), te.label.sum())
    Xtr, Xva, Xte = tr[feats].astype("float32"), va[feats].astype("float32"), te[feats].astype("float32")
    ytr, yva, yte = tr.label.values, va.label.values, te.label.values
    wtr, wva = tr.weight.values, va.weight.values

    results, fitted, calibrators = {}, {}, {}
    for name, model in make_models().items():
        s = time.time()
        model = fit_model(name, model, Xtr, ytr, wtr, Xva, yva, wva)
        iso = fit_isotonic(raw_scores(model, Xva), yva, wva)
        p_va = iso.predict(raw_scores(model, Xva))
        thr = best_f1_threshold(yva, p_va, wva)
        results[name] = {"validation": evaluate(va, p_va, thr), "threshold": thr, "fit_seconds": round(time.time() - s, 1)}
        fitted[name], calibrators[name] = model, iso
        log.info("%s: val PR-AUC=%.4f ROC=%.4f (%.0fs)", name, results[name]["validation"]["pr_auc"],
                 results[name]["validation"]["roc_auc"], time.time() - s)

    candidates = [n for n in fitted if n != "logreg"]
    best = max(candidates, key=lambda n: results[n]["validation"]["pr_auc"])
    model, iso, thr = fitted[best], calibrators[best], results[best]["threshold"]
    log.info("selected model: %s", best)

    # test-set evaluation of every model (reported once)
    for name in fitted:
        p = calibrators[name].predict(raw_scores(fitted[name], Xte))
        results[name]["test"] = evaluate(te, p, results[name]["threshold"])

    # ---------------- EPSS variants (ADR-002)
    has_epss_tr = tr["epss"].notna().values
    epss_iso = fit_isotonic(tr["epss"].values[has_epss_tr], ytr[has_epss_tr], wtr[has_epss_tr])

    def p_epss_cal(frame):
        out = np.full(len(frame), np.nan)
        m = frame["epss"].notna().values
        out[m] = epss_iso.predict(frame["epss"].values[m])
        return out

    def blend(p_ml, p_ep, w_ml=BLEND_ML):
        return np.where(np.isnan(p_ep), p_ml, w_ml * p_ml + (1 - w_ml) * p_ep)

    p_ml_va, p_ml_te = iso.predict(raw_scores(model, Xva)), iso.predict(raw_scores(model, Xte))
    pe_va, pe_te = p_epss_cal(va), p_epss_cal(te)
    # learned blend weight (variant D) chosen on validation Brier
    grid = np.round(np.arange(0, 1.0001, 0.05), 2)
    briers = [brier_score_loss(yva, blend(p_ml_va, pe_va, g), sample_weight=wva) for g in grid]
    w_learned = float(grid[int(np.argmin(briers))])
    # variant A: same algorithm trained WITH EPSS features
    model_a = fit_model(best, make_models()[best], tr[feats_a].astype("float32"), ytr, wtr,
                        va[feats_a].astype("float32"), yva, wva)
    iso_a = fit_isotonic(raw_scores(model_a, va[feats_a].astype("float32")), yva, wva)
    p_a_te = iso_a.predict(raw_scores(model_a, te[feats_a].astype("float32")))
    # CVSS baseline: rule (>= 7) and calibrated score
    cv_tr, cv_va, cv_te = (f["cvss_score"].fillna(0).values for f in (tr, va, te))
    cv_iso = fit_isotonic(cv_va, yva, wva)
    rule = threshold_metrics(yte, cv_te >= 7.0, te.weight.values)

    variants = {
        "cvss_rule_ge_7": {**rule, "note": "binary policy: fix everything with CVSS >= 7"},
        "cvss_score_calibrated": evaluate(te, cv_iso.predict(cv_te), None),
        "epss_raw": evaluate(te, te["epss"].values, None, calibrated=True),
        "epss_calibrated": evaluate(te, pe_te, None),
        "ml_only": evaluate(te, p_ml_te, thr),
        "blend_0.7_0.3 (deployed P)": evaluate(te, blend(p_ml_te, pe_te), None),
        f"blend_learned_w={w_learned}": evaluate(te, blend(p_ml_te, pe_te, w_learned), None),
        "ml_with_epss_feature (variant A)": evaluate(te, p_a_te, None),
    }

    # ---------------- per-vendor-group breakdown (selection-bias visibility)
    top_vendors = tr[tr.label == 1].vendor_key.value_counts().head(15).index
    grp = te.vendor_key.isin(top_vendors).values
    vendor_breakdown = {}
    for gname, gmask in (("top15_kev_vendors", grp), ("other_vendors", ~grp)):
        sub = te[gmask].reset_index(drop=True)
        if sub.label.sum() > 0:
            vendor_breakdown[gname] = {"rows": int(gmask.sum()), "positives": int(sub.label.sum()),
                                       **{k: v for k, v in evaluate(sub, p_ml_te[gmask], None).items()
                                          if k in ("pr_auc", "roc_auc", "top_5pct", "top_10pct")}}

    # ---------------- SHAP global importance
    est = tree_estimator(model)
    sample = Xte.sample(min(4000, len(Xte)), random_state=SEED)
    explainer = shap.TreeExplainer(est)
    sv = explainer.shap_values(transform_for_tree(model, sample))
    if isinstance(sv, list):
        sv = sv[1]
    sv = np.asarray(sv)
    if sv.ndim == 3:
        sv = sv[:, :, 1]
    importance = pd.Series(np.abs(sv).mean(axis=0), index=feats).sort_values(ascending=False)

    # ---------------- save artefact, metadata, registry, report
    version = f"kev30-{best}-{datetime.now(timezone.utc):%Y%m%d%H%M}"
    out_dir = config.MODELS_DIR / version
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "calibrator": iso, "epss_calibrator": epss_iso, "features": feats,
                 "algorithm": best, "version": version, "threshold": thr, "blend": [BLEND_ML, BLEND_EPSS]},
                out_dir / "model.joblib", compress=3)
    metadata = {
        "version": version, "algorithm": best, "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": "P(CVE added to CISA KEV within 30 days of observation date) - proxy for exploitation (ADR-001)",
        "features": feats, "epss_in_features": False, "threshold_f1_validation": thr,
        "dataset": {k: ds_meta[k] for k in ("rows", "positives", "neg_rate", "horizon_days", "splits", "per_split",
                                            "sha256", "kev_catalog", "n_cves", "cve_published_range")},
        "models": results, "variants_test": variants, "learned_blend_weight": w_learned,
        "vendor_breakdown_test": vendor_breakdown,
        "shap_global_top20": {k: float(v) for k, v in importance.head(20).items()},
        "params": {k: str(v) for k, v in (est.get_params() if hasattr(est, "get_params") else {}).items()},
        "train_seconds": round(time.time() - t0, 1),
    }
    (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=1, default=str))
    registry_path = config.MODELS_DIR / "registry.json"
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else {"models": []}
    registry["models"].append({"version": version, "algorithm": best, "path": version,
                               "test_pr_auc": results[best]["test"]["pr_auc"]})
    registry["active"] = version
    registry_path.write_text(json.dumps(registry, indent=1))
    _plots(version, te, {n: calibrators[n].predict(raw_scores(fitted[n], Xte)) for n in fitted},
           blend(p_ml_te, pe_te), importance)
    write_report(metadata)
    log.info("saved %s in %.0fs", out_dir, time.time() - t0)
    return metadata


def weighted_reliability(y, p, w, n_bins: int = 10) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Reliability curve that honours the 1/sampling-rate weights: weighted-quantile bins on the prediction,
    observed = sum(w*y)/sum(w), predicted = sum(w*p)/sum(w) per bin. Returns (mean_pred, observed, bin_weight)."""
    order = np.argsort(p)
    p, y, w = np.asarray(p)[order], np.asarray(y)[order], np.asarray(w)[order]
    cw = np.cumsum(w) / w.sum()
    bins = np.minimum((cw * n_bins).astype(int), n_bins - 1)
    mp, ob, bw = [], [], []
    for b in range(n_bins):
        m = bins == b
        if m.any():
            mp.append((w[m] * p[m]).sum() / w[m].sum())
            ob.append((w[m] * y[m]).sum() / w[m].sum())
            bw.append(w[m].sum())
    return np.array(mp), np.array(ob), np.array(bw)


def reliability_plot(path, y, w, preds: dict) -> None:
    fig, ax = plt.subplots(figsize=(5, 4.5))
    lo = 1e-6
    for name, p in preds.items():
        mp, ob, _ = weighted_reliability(y, p, w)
        ax.plot(np.maximum(mp, lo), np.maximum(ob, lo), marker="o", ms=3, lw=1, label=name)
    ax.plot([lo, 1], [lo, 1], ls=":", c="grey", label="perfect calibration")
    ax.set(xscale="log", yscale="log", xlabel="Mean predicted probability (weighted)",
           ylabel="Observed KEV-30 rate (weighted)", title="Calibration (test period, population-weighted)")
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def _plots(version, te, preds: dict, p_blend, importance: pd.Series) -> None:
    rdir = config.REPORTS_DIR / version
    rdir.mkdir(parents=True, exist_ok=True)
    y, w = te.label.values, te.weight.values
    fig, ax = plt.subplots(figsize=(6, 4.5))
    for name, p in {**preds, "blend 0.7/0.3": p_blend}.items():
        pr, rc, _ = precision_recall_curve(y, p, sample_weight=w)
        ax.plot(rc, pr, label=f"{name} (AP={average_precision_score(y, p, sample_weight=w):.3f})", lw=1.2)
    base = (w * y).sum() / w.sum()
    ax.axhline(base, ls=":", c="grey", label=f"random ({base:.4f})")
    ax.set(xlabel="Recall", ylabel="Precision", title="Precision-recall (test period)", yscale="log")
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(rdir / "pr_curves.png", dpi=130)
    plt.close(fig)
    reliability_plot(rdir / "calibration.png", y, w, {n: preds[n] for n in ("logreg", "xgboost", "lightgbm", "random_forest") if n in preds})
    top = importance.head(15)[::-1]
    fig, ax = plt.subplots(figsize=(6, 4.5))
    ax.barh([features.human_name(i) for i in top.index], top.values, color="#3b5b92")
    ax.set(xlabel="mean |SHAP value| (log-odds)", title="Global feature importance (SHAP)")
    fig.tight_layout()
    fig.savefig(rdir / "shap_global.png", dpi=130)
    plt.close(fig)


def write_report(meta: dict) -> Path:
    v = meta["version"]
    def fmt(x):
        return "—" if x is None or (isinstance(x, float) and np.isnan(x)) else (f"{x:.4f}" if isinstance(x, float) else str(x))
    lines = [f"# ML Evaluation Report – {v}", "",
             f"Generated {meta['created_utc']} by `python -m ivmp_ml.train`. All numbers below are produced by the",
             "pipeline on real public data (NVD, CISA KEV, FIRST EPSS, Exploit-DB); nothing is hand-entered.", "",
             "## Target", meta["target"], "",
             "## Dataset", f"- CVEs: {meta['dataset']['n_cves']} (published {meta['dataset']['cve_published_range'][0][:10]} .. "
             f"{meta['dataset']['cve_published_range'][1][:10]})",
             f"- KEV catalogue: {meta['dataset']['kev_catalog']['catalog_version']} ({meta['dataset']['kev_catalog']['count']} entries)",
             f"- Snapshot rows: {meta['dataset']['rows']} (negatives subsampled at {meta['dataset']['neg_rate']}, weight 1/rate)",
             "", "| Split | Snapshot range | Rows | Positives | Weighted population |", "|---|---|---|---|---|"]
    for s, (a, b) in meta["dataset"]["splits"].items():
        ps = meta["dataset"]["per_split"].get(s, {})
        lines.append(f"| {s} | {a} .. {b if b < '2099' else 'latest'} | {ps.get('rows', 0):.0f} | {ps.get('positives', 0):.0f} | {ps.get('population', 0):.0f} |")
    lines += ["", "## Model comparison (isotonic-calibrated on validation)", "",
              "| Model | Val PR-AUC | Test PR-AUC | Test ROC-AUC | Test Brier | Test top-5% | Test top-10% | Test P/R/F1 @val-F1 threshold |",
              "|---|---|---|---|---|---|---|---|"]
    for name, r in meta["models"].items():
        t = r["test"]
        lines.append(f"| {name}{' **(selected)**' if name == meta['algorithm'] else ''} | {fmt(r['validation']['pr_auc'])} | "
                     f"{fmt(t['pr_auc'])} | {fmt(t['roc_auc'])} | {fmt(t['brier'])} | {fmt(t['top_5pct'])} | {fmt(t['top_10pct'])} | "
                     f"{fmt(t.get('at_threshold_precision'))} / {fmt(t.get('at_threshold_recall'))} / {fmt(t.get('at_threshold_f1'))} |")
    lines += ["", "## EPSS handling and baselines (test period, ADR-002)", "",
              "| Variant | PR-AUC | ROC-AUC | Brier | top-5% | top-10% | per-snapshot top-5% |", "|---|---|---|---|---|---|---|"]
    for name, r in meta["variants_test"].items():
        if "pr_auc" in r:
            lines.append(f"| {name} | {fmt(r['pr_auc'])} | {fmt(r['roc_auc'])} | {fmt(r['brier'])} | {fmt(r['top_5pct'])} | "
                         f"{fmt(r['top_10pct'])} | {fmt(r['per_snapshot_top_5pct'])} |")
    rule = meta["variants_test"]["cvss_rule_ge_7"]
    lines += ["", f"CVSS ≥ 7 policy on the test period: flags {rule['flagged_share']:.1%} of the population, precision "
              f"{rule['precision']:.4f}, recall {rule['recall']:.3f}, F1 {rule['f1']:.4f}.",
              f"Learned blend weight on validation (variant D): w_ml = {meta['learned_blend_weight']}.", "",
              "## Vendor-group breakdown (selection bias check)", "", "| Group | Rows | Positives | PR-AUC | ROC-AUC | top-5% |",
              "|---|---|---|---|---|---|"]
    for g, r in meta["vendor_breakdown_test"].items():
        lines.append(f"| {g} | {r['rows']} | {r['positives']} | {fmt(r['pr_auc'])} | {fmt(r['roc_auc'])} | {fmt(r['top_5pct'])} |")
    lines += ["", "## Global SHAP importance (top 20, mean |SHAP| in log-odds)", ""]
    for k, val in meta["shap_global_top20"].items():
        lines.append(f"- {features.human_name(k)} (`{k}`): {val:.4f}")
    lines += ["", f"Plots: `ml/reports/{v}/pr_curves.png`, `calibration.png`, `shap_global.png`.", "",
              "## Interpretation notes", "- Metrics are weighted by 1/sampling-rate so they estimate full-population values.",
              "- Precision is a lower bound: KEV under-counts exploitation (ADR-001).",
              "- Calibrated probabilities are small because new KEV additions are rare in any 30-day window.", ""]
    path = config.REPORTS_DIR / f"evaluation_{v}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    (config.REPORTS_DIR / "LATEST.md").write_text("\n".join(lines), encoding="utf-8")
    return path


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run()


if __name__ == "__main__":
    main()
