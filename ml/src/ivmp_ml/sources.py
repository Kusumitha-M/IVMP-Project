"""Parsers for public threat-intelligence feeds (KEV, EPSS, Exploit-DB, CWE, CAPEC).

Each `parse_*` function takes raw downloaded bytes/text and returns a pandas
DataFrame with a stable schema. Download helpers are kept separate so the
parsers can be unit-tested against stored fixtures.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import warnings
import zipfile
from datetime import date

import pandas as pd

from . import config
from .http import get

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


# ---------------------------------------------------------------- CISA KEV
def parse_kev(raw: bytes | str) -> tuple[pd.DataFrame, dict]:
    doc = json.loads(raw)
    rows = [{
        "cve_id": v["cveID"],
        "vendor": v.get("vendorProject"),
        "product": v.get("product"),
        "name": v.get("vulnerabilityName"),
        "date_added": pd.to_datetime(v.get("dateAdded")).date() if v.get("dateAdded") else None,
        "due_date": pd.to_datetime(v.get("dueDate")).date() if v.get("dueDate") else None,
        "ransomware_use": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
        "short_description": v.get("shortDescription"),
        "required_action": v.get("requiredAction"),
        "notes": v.get("notes"),
        "cwes": v.get("cwes") or [],
    } for v in doc.get("vulnerabilities", [])]
    meta = {"catalog_version": doc.get("catalogVersion"), "date_released": doc.get("dateReleased"),
            "count": doc.get("count")}
    return pd.DataFrame(rows), meta


def download_kev() -> bytes:
    return get(config.KEV_URL).content


# ---------------------------------------------------------------- FIRST EPSS
def parse_epss(raw_gz_or_csv: bytes) -> tuple[pd.DataFrame, dict]:
    data = raw_gz_or_csv
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    text = data.decode("utf-8")
    meta: dict = {}
    if text.startswith("#"):
        first, text = text.split("\n", 1)
        for kv in first.lstrip("#").split(","):
            if ":" in kv:
                k, v = kv.split(":", 1)
                meta[k.strip()] = v.strip()
    df = pd.read_csv(io.StringIO(text))
    df = df.rename(columns={"cve": "cve_id"})
    if "percentile" not in df.columns:
        df["percentile"] = df["epss"].rank(pct=True)
    df["epss"] = df["epss"].astype("float32")
    df["percentile"] = df["percentile"].astype("float32")
    return df[["cve_id", "epss", "percentile"]], meta


def download_epss(day: date | None = None) -> bytes:
    url = config.EPSS_CURRENT_URL if day is None else config.EPSS_DAILY_URL.format(date=day.isoformat())
    return get(url, timeout=120).content


# ---------------------------------------------------------------- Exploit-DB
def parse_exploitdb(raw: bytes | str) -> pd.DataFrame:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    rows = []
    for rec in csv.DictReader(io.StringIO(text)):
        codes = rec.get("codes") or ""
        for cve in set(CVE_RE.findall(codes)):
            rows.append({
                "cve_id": cve,
                "edb_id": int(rec["id"]),
                "date_published": pd.to_datetime(rec.get("date_published"), errors="coerce"),
                "type": rec.get("type"),
                "platform": rec.get("platform"),
                "verified": rec.get("verified") == "1",
                "is_metasploit": "metasploit" in (rec.get("author", "") + rec.get("tags", "")).lower(),
                "title": rec.get("description"),
            })
    df = pd.DataFrame(rows)
    if not df.empty:
        df["date_published"] = df["date_published"].dt.date
    return df


def download_exploitdb() -> bytes:
    return get(config.EXPLOITDB_URL, timeout=120).content


# ---------------------------------------------------------------- MITRE CWE / CAPEC
def _read_zip_csv(raw: bytes) -> pd.DataFrame:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        name = next(n for n in zf.namelist() if n.endswith(".csv"))
        with zf.open(name) as fh, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return pd.read_csv(fh, index_col=False, dtype=str, keep_default_na=False)


def parse_cwe(raw_zip: bytes) -> pd.DataFrame:
    """CWE research view -> cwe_id, name, abstraction, capec_ids."""
    df = _read_zip_csv(raw_zip)
    id_col = next(c for c in df.columns if c.strip().lstrip("﻿").startswith("CWE-ID"))
    out = pd.DataFrame({
        "cwe_id": "CWE-" + df[id_col].str.strip(),
        "name": df["Name"],
        "abstraction": df.get("Weakness Abstraction", ""),
        "capec_ids": df.get("Related Attack Patterns", "").apply(
            lambda s: sorted({f"CAPEC-{x}" for x in s.split("::") if x.strip().isdigit()})),
    })
    return out


_ATTACK_RE = re.compile(r"TAXONOMY NAME:ATTACK:ENTRY ID:([\d.]+):ENTRY NAME:([^:]+)")


def parse_capec(raw_zip: bytes) -> pd.DataFrame:
    """CAPEC -> capec_id, name, attack techniques [(T-id, name)]."""
    df = _read_zip_csv(raw_zip)
    id_col = next(c for c in df.columns if c.strip().lstrip("﻿").startswith("'ID") or c.strip().lstrip("﻿") == "ID")
    rows = []
    for _, r in df.iterrows():
        techniques = [(f"T{tid}", name.strip()) for tid, name in _ATTACK_RE.findall(r.get("Taxonomy Mappings", ""))]
        rows.append({"capec_id": f"CAPEC-{r[id_col].strip()}", "name": r["Name"], "attack_techniques": techniques})
    return pd.DataFrame(rows)


def download_cwe() -> bytes:
    return get(config.CWE_CSV_URL, timeout=120).content


def download_capec() -> bytes:
    return get(config.CAPEC_CSV_URL, timeout=120).content
