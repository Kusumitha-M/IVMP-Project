"""Bootstrap confidence intervals for the test-period metrics of a saved model (no retraining).

    python -m ivmp_ml.confidence [--version kev30-...] [--b 500] [--seed 7]

Cluster bootstrap by CVE: a CVE can appear in several monthly snapshots, so CVEs (not rows) are resampled with
replacement. Metrics keep the 1/sampling-rate weights, exactly as in `train.evaluate`. Before bootstrapping, the
point estimates are recomputed and compared with the metadata written at training time. A mismatch aborts, so the
intervals always belong to the published numbers.
Writes reports/<version>/confidence.json and a "Confidence intervals" section in the evaluation reports.
"""
from __future__ import annotations

import argparse
import json
import re

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from . import config
from .train import topn_coverage

METRICS = ("pr_auc", "roc_auc", "top_10pct")


def _metrics(y, p, w) -> dict:
    return {"pr_auc": float(average_precision_score(y, p, sample_weight=w)),
            "roc_auc": float(roc_auc_score(y, p, sample_weight=w)),
            "top_10pct": float(topn_coverage(y, p, w, fractions=(0.10,))["top_10pct"])}


def variants(version: str):
    art = joblib.load(config.MODELS_DIR / version / "model.joblib")
    df = pd.read_parquet(config.PROCESSED_DIR / "snapshots.parquet")
    te = df[df.split == "test"].reset_index(drop=True)
    p_ml = art["calibrator"].predict(art["model"].predict_proba(te[art["features"]].astype("float32"))[:, 1])
    has = te.epss.notna().values
    p_ep = np.full(len(te), np.nan)
    p_ep[has] = art["epss_calibrator"].predict(te.epss.values[has])
    p_blend = np.where(np.isnan(p_ep), p_ml, 0.7 * p_ml + 0.3 * np.nan_to_num(p_ep))
    raw = te.epss.values
    return te, {"ml_only": (p_ml, np.ones(len(te), bool)), "blend_0.7_0.3": (p_blend, np.ones(len(te), bool)),
                "epss_raw": (raw, has)}


def cluster_indices(codes: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    order = np.argsort(codes, kind="stable")
    counts = np.bincount(codes)
    starts = np.concatenate([[0], np.cumsum(counts)[:-1]])
    pick = rng.integers(0, len(counts), len(counts))
    n = counts[pick]
    offsets = np.repeat(starts[pick] - np.concatenate([[0], np.cumsum(n)[:-1]]), n)
    return order[np.arange(n.sum()) + offsets]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version")
    ap.add_argument("--b", type=int, default=500)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    version = a.version or json.loads((config.MODELS_DIR / "registry.json").read_text())["active"]
    meta = json.loads((config.MODELS_DIR / version / "metadata.json").read_text())
    te, vs = variants(version)
    y, w = te.label.values, te.weight.values
    codes = pd.factorize(te.cve_id)[0]

    point = {}
    for name, (p, m) in vs.items():
        point[name] = _metrics(y[m], p[m], w[m])
        ref = meta["variants_test"][{"blend_0.7_0.3": "blend_0.7_0.3 (deployed P)"}.get(name, name)]
        for k in METRICS:
            if abs(point[name][k] - ref[k]) > 1e-6:
                raise SystemExit(f"{name}.{k}: recomputed {point[name][k]:.6f} != published {ref[k]:.6f} – aborting")
    print("point estimates match published metadata")

    rng = np.random.default_rng(a.seed)
    samples = {n: {k: [] for k in METRICS} for n in vs}
    for i in range(a.b):
        idx = cluster_indices(codes, rng)
        for name, (p, m) in vs.items():
            j = idx[m[idx]]
            if y[j].sum() == 0:
                continue
            for k, v in _metrics(y[j], p[j], w[j]).items():
                samples[name][k].append(v)
        if (i + 1) % 100 == 0:
            print(f"  {i + 1}/{a.b}")
    out = {"version": version, "method": "cluster bootstrap by CVE, percentile 95% CI, weighted metrics",
           "resamples": a.b, "seed": a.seed, "test_rows": int(len(te)), "test_cves": int(codes.max() + 1),
           "test_positives": int(y.sum()), "variants": {}}
    for name in vs:
        out["variants"][name] = {k: {"point": point[name][k], "ci95": [float(np.percentile(samples[name][k], 2.5)),
                                                                        float(np.percentile(samples[name][k], 97.5))],
                                     "n": len(samples[name][k])} for k in METRICS}
    # paired difference: does the deployed blend beat ML-only / raw EPSS on PR-AUC in the same resamples?
    out["paired"] = {}
    for other in ("ml_only", "epss_raw"):
        d = np.array(samples["blend_0.7_0.3"]["pr_auc"][:min(len(samples["blend_0.7_0.3"]["pr_auc"]), len(samples[other]["pr_auc"]))]) \
            - np.array(samples[other]["pr_auc"][:min(len(samples["blend_0.7_0.3"]["pr_auc"]), len(samples[other]["pr_auc"]))])
        out["paired"][f"blend_minus_{other}_pr_auc"] = {"ci95": [float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))],
                                                         "share_positive": float((d > 0).mean())}
    rdir = config.REPORTS_DIR / version
    (rdir / "confidence.json").write_text(json.dumps(out, indent=1))

    lines = ["## Confidence intervals (test period)", "",
             f"{out['method']}; {a.b} resamples of {out['test_cves']} CVEs ({out['test_rows']} rows, "
             f"{out['test_positives']} positives). Generated by `python -m ivmp_ml.confidence`.", "",
             "| Variant | PR-AUC [95% CI] | ROC-AUC [95% CI] | top-10% coverage [95% CI] |", "|---|---|---|---|"]
    for name, v in out["variants"].items():
        cell = lambda k: f"{v[k]['point']:.4f} [{v[k]['ci95'][0]:.4f} – {v[k]['ci95'][1]:.4f}]"  # noqa: E731
        lines.append(f"| {name} | {cell('pr_auc')} | {cell('roc_auc')} | {cell('top_10pct')} |")
    lines.append("")
    for k, v in out["paired"].items():
        lines.append(f"- {k}: 95% CI [{v['ci95'][0]:.4f}, {v['ci95'][1]:.4f}], blend better in {100 * v['share_positive']:.1f}% of resamples")
    lines += ["", "With only 183 positive CVE-months in the test period, the PR-AUC intervals are wide. Compare variants "
              "using the paired differences, not by checking whether their separate intervals overlap.", ""]
    section = "\n".join(lines)
    for path in (config.REPORTS_DIR / "LATEST.md", config.REPORTS_DIR / f"evaluation_{version}.md"):
        if not path.exists():
            continue
        txt = path.read_text(encoding="utf-8")
        txt = re.sub(r"## Confidence intervals \(test period\).*?(?=\n## |\Z)", "", txt, flags=re.S).rstrip() + "\n"
        marker = "## Vendor-group breakdown"
        txt = txt.replace(marker, section + "\n" + marker, 1) if marker in txt else txt + "\n" + section
        path.write_text(txt, encoding="utf-8", newline="\n")
    print(section)


if __name__ == "__main__":
    main()
