"""Regenerate the population-weighted calibration plot for a saved model without retraining.

    python -m ivmp_ml.replot [--version kev30-...]
Only the selected model is stored, so the plot shows the selected model and the deployed blend.
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
import pandas as pd

from . import config
from .train import reliability_plot, weighted_reliability


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version")
    a = ap.parse_args()
    version = a.version or json.loads((config.MODELS_DIR / "registry.json").read_text())["active"]
    art = joblib.load(config.MODELS_DIR / version / "model.joblib")
    te = pd.read_parquet(config.PROCESSED_DIR / "snapshots.parquet")
    te = te[te.split == "test"].reset_index(drop=True)
    p_ml = art["calibrator"].predict(art["model"].predict_proba(te[art["features"]].astype("float32"))[:, 1])
    p_ep = np.where(te.epss.notna(), art["epss_calibrator"].predict(te.epss.fillna(0).values), np.nan)
    p_blend = np.where(np.isnan(p_ep), p_ml, 0.7 * p_ml + 0.3 * np.nan_to_num(p_ep))
    y, w = te.label.values, te.weight.values
    out = config.REPORTS_DIR / version / "calibration.png"
    reliability_plot(out, y, w, {f"{art['algorithm']} (calibrated)": p_ml, "deployed blend 0.7/0.3": p_blend})
    for name, p in (("model", p_ml), ("blend", p_blend)):
        mp, ob, bw = weighted_reliability(y, p, w)
        print(name, [f"{m:.2e}->{o:.2e}" for m, o in zip(mp, ob)])
    print("written", out)


if __name__ == "__main__":
    main()
