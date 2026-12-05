"""Monthly snapshot dataset for the KEV-within-30-days target (synopsis 6.4.1, ADR-001/003/005).

For every snapshot date t (first of month):
  population = CVEs published before t that are NOT yet in KEV at t
  label      = 1 if the CVE is added to KEV in [t, t + 30 days)
  features   = static CVE features + dynamic features computed with information available at t
  epss       = EPSS score from the file dated t (or the closest earlier day) - stored, not a model feature
Negatives are subsampled at rate r per snapshot; each negative row carries weight 1/r.

Usage:  python -m ivmp_ml.dataset [--neg-rate 0.04] [--seed 7]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
from datetime import date, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from . import config, features, sources
from .nvd import parse_cve, read_jsonl_gz

log = logging.getLogger("ivmp_ml.dataset")
HORIZON_DAYS = 30
SPLITS = {"train": ("2022-01-01", "2024-06-01"), "validation": ("2024-07-01", "2025-06-01"),
          "test": ("2025-07-01", "2099-01-01")}


def split_for(t: pd.Timestamp) -> str:
    for name, (a, b) in SPLITS.items():
        if pd.Timestamp(a) <= t <= pd.Timestamp(b):
            return name
    return "unused"


def load_cves(nvd_dir: Path) -> pd.DataFrame:
    rows = []
    for p in sorted(nvd_dir.glob("nvd_*.jsonl.gz")):
        for item in read_jsonl_gz(p):
            rec = parse_cve(item)
            if (rec["vuln_status"] or "").lower() == "rejected" or rec["published"] is None:
                continue
            rows.append({k: rec[k] for k in ("cve_id", "published", "vuln_status", "description", "cwe_ids",
                                             "cpe_vendors", "cpe_products", "cvss_version", "cvss_score", "av", "ac",
                                             "pr", "ui", "scope", "c", "i", "a")})
    df = pd.DataFrame(rows).drop_duplicates("cve_id", keep="last").reset_index(drop=True)
    df["published"] = pd.to_datetime(df["published"], utc=True)
    return df


def latest_file(kind: str) -> Path:
    files = sorted((config.RAW_DIR / kind).glob("*"))
    if not files:
        raise FileNotFoundError(f"no raw {kind} files; run python -m ivmp_ml.collect")
    return files[-1]


def epss_files() -> dict[date, Path]:
    out = {}
    for p in (config.RAW_DIR / "epss").glob("epss_*.csv.gz"):
        m = re.match(r"epss_(\d{4}-\d{2}-\d{2})\.csv\.gz$", p.name)
        if m:
            out[date.fromisoformat(m.group(1))] = p
    return out


def epss_at(t: date, files: dict[date, Path]) -> pd.DataFrame | None:
    for k in range(0, 7):  # same day or closest earlier day only (no leakage)
        d = t - timedelta(days=k)
        if d in files:
            df, _ = sources.parse_epss(files[d].read_bytes())
            return df.rename(columns={"percentile": "epss_percentile"})
    return None


def build(neg_rate: float = 0.04, seed: int = 7) -> Path:
    config.ensure_dirs()
    cves_path = config.PROCESSED_DIR / "cves.parquet"
    if cves_path.exists():
        cves = pd.read_parquet(cves_path)
    else:
        cves = load_cves(config.RAW_DIR / "nvd")
        cves.to_parquet(cves_path, index=False)
    log.info("loaded %d CVEs (published %s .. %s)", len(cves), cves.published.min(), cves.published.max())

    kev_raw = latest_file("kev").read_bytes()
    kev, kev_meta = sources.parse_kev(kev_raw)
    kev["date_added"] = pd.to_datetime(kev["date_added"], utc=True)
    kev["vendor_key"] = kev["vendor"].apply(features.vendor_key)
    catalog_date = pd.Timestamp(kev_meta["date_released"]).tz_convert("UTC").normalize()
    kev_added = kev.set_index("cve_id")["date_added"]

    edb = sources.parse_exploitdb(latest_file("exploitdb").read_bytes())
    edb["date_published"] = pd.to_datetime(edb["date_published"], utc=True)
    edb = edb.dropna(subset=["date_published"])

    static = features.static_features(cves)
    static.index = cves["cve_id"].values
    vendor_keys = pd.Series(features.cve_vendor_keys(cves).values, index=cves["cve_id"].values)
    published = pd.Series(cves["published"].values, index=cves["cve_id"].values)
    in_kev_date = kev_added.reindex(published.index)

    files = epss_files()
    rng = np.random.default_rng(seed)
    last_t = (catalog_date - pd.Timedelta(days=HORIZON_DAYS)).tz_localize(None)
    snapshots = [t for t in pd.date_range("2022-01-01", last_t, freq="MS")]
    parts = []
    for t in snapshots:
        tz_t = t.tz_localize("UTC")
        known = in_kev_date.notna() & (in_kev_date < tz_t)
        pop = published.index[(published < tz_t).values & ~known.values]
        added = in_kev_date.reindex(pop)
        label = ((added >= tz_t) & (added < tz_t + pd.Timedelta(days=HORIZON_DAYS))).fillna(False).astype("int8")
        keep = (label.values == 1) | (rng.random(len(pop)) < neg_rate)
        ids = pop[keep]
        lab = label.values[keep]
        weight = np.where(lab == 1, 1.0, 1.0 / neg_rate)
        # dynamic features with information available at t
        e = edb[edb["date_published"] <= tz_t]
        first_exp = e.groupby("cve_id")["date_published"].min().reindex(ids)
        exp_cnt = e.groupby("cve_id").size().reindex(ids)
        kev_before = kev[kev["date_added"] < tz_t].groupby("vendor_key").size()
        vk = vendor_keys.reindex(ids)
        vendor_prior = vk.map(kev_before).fillna(0)
        dyn = features.dynamic_features(published.reindex(ids), tz_t, first_exp, exp_cnt, vendor_prior)
        frame = pd.concat([static.reindex(ids), dyn], axis=1)
        frame.insert(0, "cve_id", ids)
        frame.insert(1, "snapshot", t)
        frame.insert(2, "split", split_for(t))
        frame.insert(3, "label", lab)
        frame.insert(4, "weight", weight)
        frame["vendor_key"] = vk.values
        ep = epss_at(t.date(), files)
        if ep is not None:
            frame = frame.merge(ep, on="cve_id", how="left")
        else:
            frame["epss"], frame["epss_percentile"] = np.nan, np.nan
        parts.append(frame.reset_index(drop=True))
        log.info("snapshot %s split=%s population=%d positives=%d rows=%d", t.date(), split_for(t), len(pop),
                 int(lab.sum()), len(ids))
    data = pd.concat(parts, ignore_index=True)
    out = config.PROCESSED_DIR / "snapshots.parquet"
    data.to_parquet(out, index=False)
    meta = {
        "rows": len(data), "positives": int(data.label.sum()), "neg_rate": neg_rate, "seed": seed,
        "horizon_days": HORIZON_DAYS, "snapshots": [str(s.date()) for s in snapshots],
        "kev_catalog": kev_meta, "n_cves": len(cves), "cve_published_range": [str(cves.published.min()), str(cves.published.max())],
        "splits": SPLITS, "per_split": data.groupby("split").agg(rows=("label", "size"), positives=("label", "sum"),
                                                                  population=("weight", "sum")).round(0).to_dict("index"),
        "sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
    }
    (config.PROCESSED_DIR / "snapshots_meta.json").write_text(json.dumps(meta, indent=1, default=str))
    log.info("dataset written: %s rows=%d positives=%d", out, len(data), data.label.sum())
    return out


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--neg-rate", type=float, default=0.04)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    build(a.neg_rate, a.seed)


if __name__ == "__main__":
    main()
