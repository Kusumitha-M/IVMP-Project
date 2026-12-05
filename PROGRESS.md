# IVMP – Implementation Progress

Legend: ✅ done and verified by tests · 🟡 in progress (code written, not yet fully verified) · ⬜ pending · ⛔ blocked

_Last updated: 2026-12-05 14:40 IST_

## ⛔ BLOCKER (needs the project owner)
**Docker Desktop engine is not responding (HTTP 500 on every API call).** Root cause: drive C: filled up because
Docker's virtual disk lives at `C:\Users\Manoj\AppData\Local\Docker\wsl\disk\docker_data.vhdx` (36 GB).
C: now has ~8.8 GB free, but the engine did not recover; `docker desktop restart` timed out (processes did not stop).
I did **not** force-kill Docker or run `wsl --shutdown`, because that would stop any other WSL/Docker work on the machine.
Owner action (in order):
1. Quit Docker Desktop from the tray (or reboot Windows).
2. Docker Desktop → Settings → Resources → Advanced → *Disk image location* → `D:\DockerData` (D: has ~410 GB free) → Apply & restart.
3. Verify with `docker info`. Then: `docker compose up -d db` and `bash lab/scripts/build_lab_app.sh`.

Work that does NOT need Docker continues (backend on SQLite tests, ML, frontend). Blocked by Docker: PostgreSQL
runs of the test-suite, Nmap/ZAP lab scans, image-mode Trivy scans, docker-compose deployment verification.

## Stage status
| Stage | Status | Evidence / notes |
|---|---|---|
| 1 Environment & structure | ✅ | Python 3.12 venv, Node 20.17, Git; PostgreSQL 17 container was healthy before the Docker failure. ADR-001..006. |
| 2 Backend core (FastAPI) | ✅ | `backend/app/main.py`, 68 API paths, security headers, /metrics, bootstrap admin from env vars. 12 API integration tests pass. |
| 3 Database | ✅ (PG) / ✅ (SQLite tests) | Alembic migration `3c01c60bd17f` (31 tables) applied to PostgreSQL earlier; test-suite runs on SQLite via dialect-aware upserts + `UTCDateTime`. Re-run on PG pending Docker. |
| 4 NVD integration | ✅ | 19 NVD files 2021-01-01→2026-12-05 (272,503 non-rejected CVEs) downloaded; on-demand lookup + incremental sync code. |
| 5 Scanner integration | 🟡 | Parsers for Trivy/Nmap/ZAP/OpenVAS/Nessus/CSV/CycloneDX/SPDX. **Real** Trivy 0.77.0 fixtures (fs + rootfs + CycloneDX) for lab app v1 and v2partial, used in 8 pipeline tests. Nmap/ZAP real scans ⛔ Docker. |
| 6 Threat intelligence | ✅ | KEV (1,814), EPSS (418,760 + 60 monthly), Exploit-DB (33,906), CWE (956), CAPEC/ATT&CK (177 mappings) downloaded; KEV sync into DB tested. |
| 7 Dataset preparation | ✅ | 237,691 snapshot rows, 475 positives (train 185 / val 107 / test 183), weighted population 5.9 M. |
| 8 ML models | ✅ | LR/RF/XGB/LGBM trained, isotonic-calibrated; selected XGBoost `kev30-xgboost-202612050807`. Test: ROC-AUC 0.857, PR-AUC 0.0022 (ML only); deployed blend PR-AUC 0.0205, ROC 0.879, top-10 % coverage 0.689. Report `ml/reports/LATEST.md`. |
| 9 Risk engine | ✅ | Synopsis formula, overrides, SLA; persisted per finding with all components (`app/risk/service.py`). |
| 10 Remediation | ✅ | Version-aware engine, OSV verification (online), grouping, priority = risk reduction/effort, approval-gated script text, rescan → `verified`. |
| 11 Auth / RBAC / audit | ✅ | JWT + refresh, TOTP MFA, lockout, rate limit, 5 roles, developer asset scoping, scoped API keys, hash-chained audit (verified in tests). |
| 12 Dashboard (frontend) | ⬜ | Next: Vite + React + Tailwind + Recharts. |
| 13 Testing | 🟡 | 62 automated tests pass (see below). Frontend/E2E tests pending. |
| 14 Deployment | ⬜ | docker-compose (backend, worker, beat, redis, frontend, monitoring) – verification ⛔ Docker. |
| 15 Documentation | ⬜ | |

Phase 2 / Stretch implemented in code: Celery worker/beat (`app/workers`), notifications (in-app/email/Slack), Jira,
Isolation Forest anomaly detection, ATT&CK mapping in finding detail, SBOM import, risk acceptance (four-eyes + expiry),
CI gate endpoint, PDF/CSV reports, compliance mapping, what-if simulation, Prometheus metrics.
Not yet tested live: SMTP/Slack/Jira (need owner credentials – they report "not configured" without them), Celery (needs Redis/Docker).

## Key ML results (real data, test period 2025-07 → 2026-11)
| Variant | PR-AUC | ROC-AUC | top-10 % coverage |
|---|---|---|---|
| EPSS raw | 0.0003 | 0.674 | 0.383 |
| ML only (XGBoost, calibrated) | 0.0022 | 0.857 | 0.650 |
| **Deployed blend 0.7·ML + 0.3·EPSS_cal** | **0.0205** | **0.879** | **0.689** |
Base rate ≈ 6×10⁻⁵ per CVE-month, so PR-AUC values are small in absolute terms. EPSS coverage of the dataset is
99.9 %; its weak result here is real (EPSS tends to rise after exploitation is observed, i.e. after KEV addition).

## Tests executed
| Date | Command | Result |
|---|---|---|
| 2026-12-05 | `pytest backend/tests/unit` | 42 passed |
| 2026-12-05 | `pytest backend/tests` (SQLite, real Trivy fixtures, real KEV, real model) | 62 passed |

## Next exact steps (resume here)
1. Frontend (`frontend/`): login, overview, Fix-First, assets, finding detail (risk breakdown, SHAP, TI, ATT&CK),
   remediation approval, scans upload/history, SLA, reports, ML page, admin (users/API keys/audit), notifications.
2. Dockerfiles (backend, frontend/nginx), full `docker-compose.yml` (+ monitoring profile), GitHub Actions CI, gate CLI.
3. After Docker is fixed: run suite on PostgreSQL (`IVMP_TEST_DATABASE_URL`), real Nmap/ZAP lab scans + parser tests,
   load TI + NVD into PG, full E2E (15 steps) and fresh-environment compose test.
4. Docs: architecture/ER/DFD diagrams, install guide, user manual, final report, demo script.
