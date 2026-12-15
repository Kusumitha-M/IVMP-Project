# IVMP – Implementation Progress

Legend: ✅ done and verified by tests · 🟡 in progress (code written, not yet fully verified) · ⬜ pending · ⛔ blocked

_Last updated: 2026-12-15 (UI redesign: premium dashboard, Day/Night theme)_

## ⛔ BLOCKER (needs the project owner)
> **2026-12-15:** Docker now runs; the compose stack (db, redis, backend, worker, beat, frontend) is up and healthy
> (UI :8088, API 127.0.0.1:8010). The historical notes below are kept for reference.

**Docker Desktop engine is not responding (HTTP 500 on every API call).** Root cause: drive C: filled up because
Docker's virtual disk lives at `C:\Users\Manoj\AppData\Local\Docker\wsl\disk\docker_data.vhdx` (36 GB).
C: has ~8.6 GB free, but the engine still returns HTTP 500 (re-checked after the final documentation commit); `docker desktop restart` timed out (processes did not stop).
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
| 12 Dashboard (frontend) | ✅ | **Redesigned 2026-12-15** (Day/Night theme, grouped sidebar, KPI cards, charts A–H; see *UI redesign*). React 18 + Tailwind + Recharts, 21 pages (login, account (password + MFA self-service), overview, Fix-First, vulnerabilities, finding detail with risk breakdown/SHAP/TI/ATT&CK, assets, scans, remediation + what-if + approval, risk acceptance, SLA, threat intel, ML model, reports, notifications, admin: users/API keys/audit/risk config/anomalies/system). All data from the live API. 20 screenshots in `docs/screenshots/`. |
| 13 Testing | ✅ (SQLite) / ⛔ (PG) | pytest 68, Vitest 5, Playwright 2 (analyst + admin flows over every page, no console errors / 5xx), API E2E 15/15 steps on a **fresh** instance (`docs/evidence/e2e_phase{1,2}.json`). Report: `docs/testing/TEST_REPORT.md`. PostgreSQL run is in CI but not yet executed (no Docker locally, no GitHub remote). |
| 14 Deployment | 🟡 | Written and statically validated: `backend/Dockerfile`, `frontend/Dockerfile` + `nginx.conf`, `docker-compose.yml` (db, redis, backend, worker, beat, frontend; profiles `monitoring`, `mail`), `deploy/prometheus` (scrape + alert rules), Grafana provisioning + dashboard, `.github/workflows/ci.yml`, `scripts/ivmp_gate.py` (tested live: pass → 0, KEV/Critical → 1, bad key → 2). `docker compose config` passes for all profiles. **Image build and fresh-environment run ⛔ Docker.** |
| 15 Documentation | ✅ | `README.md`; `docs/INSTALL.md`; `docs/user-manual/USER_MANUAL.md`; `docs/DEMO.md` + `scripts/demo_reset.sh`; `docs/architecture/ARCHITECTURE.md` (system context, layers, deployment, DFD 0/1, sequence, state machines, risk computation, ER core/full) with 11 rendered diagrams in `docs/architecture/img/`; generated `data_dictionary.md`, `docs/api/openapi.json` + `ENDPOINTS.md`; `docs/testing/TEST_REPORT.md` + generated `backend_test_results.md`/JUnit; `ml/reports/LATEST.md` (with bootstrap CIs); `docs/report/FINAL_REPORT.md` + `FINAL_REPORT.pdf` (38 pages, figures and screenshots embedded). Docker-dependent sections are marked as not yet executed. |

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
| 2026-12-05 | `python backend/scripts/e2e_validation.py --phase 1` then `--phase 2 --rescan <v3 fs+rootfs>` (live API) | 15/15 steps pass; 44 findings verified fixed, 7 remediations verified, org risk 100 → 0, audit chain valid |
| 2026-12-05 | `npx vitest run` | 5 passed |
| 2026-12-05 | `npx playwright test` (Chromium, live API + Vite) | 2 passed, 18 screenshots |
| 2026-12-05 | `pytest backend/tests` (after deployment work) | 67 passed |
| 2026-12-05 | `ruff check` (E9,F) · `alembic upgrade head && alembic check` on SQLite · `docker compose config` | clean · no drift · valid |
| 2026-12-05 | `scripts/ivmp_gate.py` against live API | fs v1 → PASSED (0); rootfs v1 → FAILED, 2 KEV Criticals (1); invalid key → 2 |
| 2026-12-05 | `python -m ivmp_ml.confidence --b 500` | point estimates match metadata; blend > ML-only and > raw EPSS in 100 % of paired resamples |
| 2026-12-05 | `pytest backend/tests` (after escalation alerts + config validator) | 68 passed |
| 2026-12-05 | `npx playwright test` (incl. Account/MFA + notification deliveries) | 2 passed, 20 screenshots |
| 2026-12-05 | E2E 15/15 on a fresh instance (`scripts/demo_reset.sh`) | 1 asset, 44 findings → 44 verified fixed, 7 remediations verified, org risk 100 → 0, audit chain valid (26 entries); escalation alert in-app sent, e-mail/Slack recorded `skipped` |
| 2026-12-15 | `pytest tests` (from `backend/`, after dashboard trend/CVSS/top-assets/SHAP additions) · `ruff check backend ml` | 68 passed · clean |
| 2026-12-15 | `npx vitest run` (BandBadge updated; new theme persistence + nav model tests) · `npx vite build` | 11 passed · build OK |
| 2026-12-15 | `npx playwright test` (spec updated to the new navigation labels; Log4Shell reached via `status=all`) | 2 passed, no console errors |
| 2026-12-15 | Browser interaction script: theme toggle + refresh persistence, KPI → filtered list, Ctrl+K search, severity/CVSS filters, row panel, sidebar collapse + tooltips, all 17 sidebar links, mobile drawer | 38/38 checks pass |
| 2026-12-15 | Screenshots of every route: admin + analyst, Day + Night, 1440 / 820 / 390 px; horizontal-overflow probe; production image on :8088 under the strict CSP | no console/API errors, no overflow |

## UI redesign (2026-12-15)
Design system on CSS variables (`frontend/src/index.css`, `tailwind.config.js`) with Day and Night token sets; theme stored in
`localStorage.ivmp_theme`, applied before first paint by `public/theme-init.js` (separate file because of the CSP).
Severity colours validated with the dataviz palette validator (Night red/orange/yellow deliberately lighter than the
default band so they stay distinguishable on the dark surface; badges always carry the band name). New shell: grouped,
collapsible sidebar (permission-filtered, only implemented routes), breadcrumbs, global search (Ctrl+K), notifications,
theme switch, user menu with role. New pages: CVE Explorer, Remediation Workflow (board), Rescan & Verification.
Dashboard: 6 KPI cards (click → filtered list) and charts A–H, all from the API. Backend additions for this:
`/dashboard/overview` adds `trend[].org_risk/new/total/fixed_total`, `cvss` histogram, `top_assets_by_findings`,
`status_counts`; `/findings` accepts `cvss_min`/`cvss_max` and returns `cvss`; `/ml/model` adds `shap_global`.
**Honesty notes:** trends are reconstructed from each finding's first-seen and verified-fixed dates using today's
risk scores (stated under the KPI cards); there is no stored score history. The organisation/asset risk uses the
synopsis' aggregation 100·(1−∏(1−r/100)), which saturates at 100 for an asset with many Medium findings – the UI shows
it as computed. Test account `ui-test-analyst@ivmp.local` (role analyst) was created for the UI checks.

## Fixes made after visual review of the screenshots
SHAP labels collided with axis labels (now outside bar ends, round ticks incl. 0); histogram tick overlap; ATT&CK list
capped at 12 (+N more); `load-nvd` now records feed status; CVSS≥7 rule baseline shown with precision/recall;
**calibration plot was unweighted** (negatives are subsampled at 4 %, so observed rates were inflated ≈25×) – now
population-weighted, regenerated with `python -m ivmp_ml.replot` (no retraining; metrics unchanged).

## Next exact steps (resume here)
All 15 stages are implemented; Stage 14 runtime verification and some Stage 5/13 runs are blocked by Docker only.
1. **Owner:** fix Docker (blocker section above).
2. Then: `docker compose up -d --build` on a clean checkout (fresh-environment test), `docker compose run --rm backend cli load-ti`,
   rerun E2E against port 8088; `IVMP_TEST_DATABASE_URL=… pytest` on PostgreSQL; real Nmap/ZAP lab scans → parser
   fixtures/tests; image-mode Trivy; Celery worker/beat live check; Mailpit e-mail test (`--profile mail`).
   Update `docs/testing/TEST_REPORT.md` §7 and the final report with the results.
3. **Owner accounts needed:** Slack webhook, Jira Cloud token (code paths report "not configured" until set); a GitHub
   remote to run the CI workflow.

Local helpers (git-ignored): demo credentials `.tmp/demo/demo.env`, gate API key `.tmp/demo/gate_key.env`.
