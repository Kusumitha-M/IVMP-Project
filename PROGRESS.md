# IVMP – Implementation Progress

Legend: ✅ done and verified by tests · 🟡 in progress (code written, not yet fully verified) · ⬜ pending · ⛔ blocked

_Last updated: 2026-12-05 13:25 IST_

## ⛔ BLOCKER (needs the project owner)
**Drive C: is 100% full (0 MB free).** Docker Desktop stores its virtual disk at
`C:\Users\Manoj\AppData\Local\Docker\wsl\disk\docker_data.vhdx` (36 GB). Pulling the scanner/lab images
(ZAP, Juice Shop, DVWA, Trivy, Nmap, Redis, PostgreSQL) grew it until C: filled up, and the Docker engine
then stopped responding (HTTP 500). PostgreSQL, Trivy and all container work are blocked until space is freed.
Nothing has been deleted. Options (owner's choice):
1. **Recommended:** Docker Desktop → Settings → Resources → Advanced → *Disk image location* → move to `D:\DockerData`
   (D: has ~406 GB free). Restart Docker Desktop.
2. Free space on C: (e.g. `pip cache purge` frees ~2.8 GB of re-downloadable package cache; empty Recycle Bin;
   Windows Disk Clean-up).
3. After Docker is running again: remove the large ZAP image if space is tight (`docker rmi zaproxy/zap-stable`)
   and re-pull it only when the ZAP scan is run.

## Stage status
| Stage | Status | Evidence / notes |
|---|---|---|
| 1 Environment & structure | ✅ | Python 3.12.2 venv, Docker 28.4 + Compose 2.39, Node 20.17, Git. PostgreSQL 17 container healthy (port 5433), DBs `ivmp` + `ivmp_test` created. ADR-001..006 written. |
| 2 Backend core (FastAPI) | 🟡 | settings, DB session, security (bcrypt/JWT/TOTP/API keys), RBAC matrix, auth dependencies, rate limiter, hash-chained audit log written. API routes + main.py pending. |
| 3 Database | ✅ | 31 tables via Alembic migration `3c01c60bd17f` applied successfully to PostgreSQL. |
| 4 NVD integration | 🟡 | `ivmp_ml.nvd` client/parser (API 2.0, rate-limited, 120-day windows). Bulk download 2021-01-01→2026-12-05 running (17 window files so far). Backend on-demand lookup + incremental sync written. |
| 5 Scanner integration | 🟡 | Parsers written: Trivy, Nmap, ZAP (JSON+XML), OpenVAS, Nessus, generic CSV, CycloneDX, SPDX, auto-detection. Lab image `ivmp-lab-app:prod` (v1 outdated) built. Guarded scan scripts + allow-list done (refusal of non-lab target verified). Real scans blocked by disk. |
| 6 Threat intelligence | 🟡 | Real downloads verified: KEV 2026.12.04 (1,814), EPSS current (418,760) + 60 monthly files 2022-01→2026-12, Exploit-DB (33,906 CVE links), CWE (956), CAPEC (559; 177 with ATT&CK mappings). Backend sync service written; DB load pending (Docker). |
| 7 Dataset preparation | 🟡 | `ivmp_ml.features` + `ivmp_ml.dataset` (monthly snapshots, KEV-30 label, point-in-time features, weighted negative subsampling). Waiting for NVD download. |
| 8 ML models | 🟡 | `ivmp_ml.train` written (LR/RF/XGB/LGBM, isotonic calibration, EPSS variants, SHAP, report, registry). Not yet run. |
| 9 Risk engine | ✅ | `backend/app/risk/scoring.py`; 18 tests pass incl. synopsis worked example 95.0/19.9/70.3, both override rules, aggregation. |
| 10 Remediation | 🟡 | Version comparison for PyPI/npm/Go/Maven/Debian/Ubuntu/RPM/Alpine: 22 tests pass. Engine pending. |
| 11–15 | ⬜ | |

## Tests executed
| Date | Command | Result |
|---|---|---|
| 2026-12-05 | `pytest backend/tests/unit` | 40 passed |

## Next exact steps (resume here)
1. Owner frees C: / moves Docker disk image to D:, restarts Docker Desktop; `docker compose up -d db`.
2. `bash lab/scripts/run_trivy.sh ivmp-lab-app:prod lab/reports/trivy_lab_app_v1.json` (+ cyclonedx).
3. When NVD download finishes: `python -m ivmp_ml.dataset` then `python -m ivmp_ml.train`.
4. Write ingestion service, ML predictor, remediation engine, API routes, main.py; parser tests with real fixtures.
