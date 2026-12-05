"""Filesystem locations used by the ML pipeline (overridable via environment)."""
from __future__ import annotations

import os
from pathlib import Path

ML_ROOT = Path(os.environ.get("IVMP_ML_ROOT", Path(__file__).resolve().parents[2]))
DATA_DIR = ML_ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
INTERIM_DIR = DATA_DIR / "interim"
PROCESSED_DIR = DATA_DIR / "processed"
MODELS_DIR = Path(os.environ.get("IVMP_MODEL_DIR", ML_ROOT / "models"))
REPORTS_DIR = ML_ROOT / "reports"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_DAILY_URL = "https://epss.cyentia.com/epss_scores-{date}.csv.gz"
EPSS_CURRENT_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
CWE_CSV_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
CAPEC_CSV_URL = "https://capec.mitre.org/data/csv/1000.csv.zip"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_URL = "https://api.osv.dev/v1"


def ensure_dirs() -> None:
    for d in (RAW_DIR, INTERIM_DIR, PROCESSED_DIR, MODELS_DIR, REPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
