# IVMP – Test report

Every result below comes from a real run on 2026-12-05. Machine-generated outputs are linked.

## 1. Summary

| Level | Tool | Cases | Result | Evidence |
|---|---|---|---|---|
| Unit | pytest | 46 | ✅ 46 passed | [backend_test_results.md](backend_test_results.md) |
| API integration | pytest + FastAPI TestClient | 13 | ✅ 13 passed | same |
| Ingestion pipeline (real Trivy reports) | pytest | 9 | ✅ 9 passed | same |
| Frontend components | Vitest + Testing Library | 5 | ✅ 5 passed | `frontend/src/__tests__/ui.test.jsx` |
| Browser end-to-end | Playwright (Chromium) | 2 scenarios | ✅ 2 passed | `frontend/e2e/ui.spec.js`, [screenshots](../screenshots/) |
| System end-to-end (15 steps, HTTP API) | `backend/scripts/e2e_validation.py` | 15 steps | ✅ 15/15 | [e2e_phase1.json](../evidence/e2e_phase1.json), [e2e_phase2.json](../evidence/e2e_phase2.json) |
| CI gate client | `scripts/ivmp_gate.py` against live API | 4 cases | ✅ | section 5 |
| ML evaluation | `ivmp_ml.train`, `ivmp_ml.confidence` | time-split test, 500 bootstrap resamples | reported | [ml/reports/LATEST.md](../../ml/reports/LATEST.md) |
| Static checks | ruff (E9, F) · `alembic check` · `docker compose config` | – | ✅ clean · no drift · valid | – |

**Environment:**
- Windows 11, Python 3.12.2, Node 20.17, SQLite;
- the real CISA KEV catalogue 2026.12.04 and the trained model `kev30-xgboost-202612050807`;
- no external calls during tests: NVD on-demand, OSV, SMTP, Slack and Jira are all disabled.

**Not yet executed:** runs that need a working Docker engine or external accounts are listed in section 7.

## 2. Test data

| Data | Source | Notes |
|---|---|---|
| Scanner reports | **real** Trivy 0.77.0 scans of `lab-app` v1, v2partial, v3 (fs + rootfs) and a CycloneDX SBOM | `backend/tests/fixtures/real/README.md` documents commands and checksums |
| Threat intelligence | real CISA KEV, EPSS, Exploit-DB, CWE, CAPEC files | downloaded with SHA-256 manifest (`ml/data/MANIFEST.md`) |
| ML dataset | real NVD / KEV / EPSS / Exploit-DB, 237,691 snapshots | no synthetic rows |
| Users / passwords | created per test from constants in the test code; E2E credentials only from environment variables | – |

Tests derive their expected values from the fixture files, for example which CVEs disappear between v1 and v2partial,
rather than hard-coding counts that would drift when the scanner database changes.

## 3. Backend test cases (68)

The complete list, with the purpose, result and duration of each case, is generated from the JUnit output in
[backend_test_results.md](backend_test_results.md). Overview:

| Module | What is verified |
|---|---|
| `unit/test_risk_scoring.py` (18) | synopsis worked examples (Vuln A 95.0 Critical, Vuln B 19.9 Low, Vuln C 70.3 High); EPSS blend; KEV + internet override → 85; isolated, no-threat cap → 64; clamping; band boundaries; component scales; asset aggregation incl. saturation; weight validation |
| `unit/test_versions.py` (22) | version ordering per ecosystem (PEP 440, SemVer, Maven, dpkg, RPM, apk), affected-range checks, fixed-version lists |
| `unit/test_nlp.py` (2) | remediation hints extracted from advisory text |
| `unit/test_config.py` (4) | production refuses placeholder secrets; secret-key length |
| `integration/test_api.py` (13) | login, bad password, lockout, refresh, TOTP MFA; RBAC matrix for 5 roles; developer asset scoping; **full workflow upload → classify → Critical → explain → manual "fixed" refused (409) → script 403 before approval → approve → rescan → verified**; score override and four-eyes risk acceptance; versioned risk configuration and validation; dashboard, SLA, reports, PDF, audit-chain verification; API-key upload and CI gate; admin user management; **escalation to Critical without a new scan → alert, e-mail/Slack recorded as skipped, no duplicate on rescore** |
| `integration/test_ingestion_pipeline.py` (9) | v1 import creates the asset, findings, scores and remediations; re-import is idempotent; Log4Shell observed in KEV gets P = 1; rescan verification scoped to the scanned ecosystems; regression reopens a fixed finding; remediation verified when all linked findings are fixed; SBOM components stored on the **same** asset as the Trivy fs scan; invalid uploads rejected |

## 4. Frontend tests

**Vitest (5):**
- the band badge shows the score and the band text, so information is never conveyed by colour alone;
- statuses render human-readable labels;
- pagination disables *Previous* on the first page;
- the query-string helper drops empty values;
- percentage formatting.

**Playwright (2 scenarios):**
- **Analyst:** signs in and opens every page in the menu.
  - Overview, Fix-First, a finding detail (Log4Shell, and one with a SHAP chart), asset detail, scans, remediation with what-if, remediation detail, SLA, threat intelligence, ML model, reports, risk acceptance, audit, risk configuration.
  - It asserts real API content on each page, and **no browser console errors and no HTTP 5xx responses** across the run.
- **Admin:** user and role management, system information, notifications with the external-delivery log, and self-service MFA setup (QR code shown).

Screenshots `01`–`20` in `docs/screenshots/` are produced by these runs. They were reviewed visually, and that review
found six presentation defects, all fixed before the final run:
- SHAP labels overlapping the axis;
- histogram tick collisions;
- an over-long ATT&CK list;
- a stale feed status after a bulk NVD load;
- a missing baseline row;
- an unweighted calibration plot.

## 5. System end-to-end validation (15 steps)

Run against a **fresh** instance, created with `scripts/demo_reset.sh`: new database, real threat intelligence and
NVD, current code. All 15 steps passed:

| # | Step | Result |
|---|---|---|
| 1 | Login (admin), create analyst | ✅ |
| 2 | Upload 3 real reports (Trivy fs, Trivy rootfs, CycloneDX) | ✅ all `completed` |
| 3 | Parse & normalise | ✅ 36 + 8 findings, 8 SBOM components |
| 4 | Assets & CVEs, classify asset | ✅ 1 asset, 44 open findings, 44 CVEs, 44 rescored |
| 5 | Threat-intel enrichment | ✅ CVE-2021-44228: KEV 2021-12-10, ransomware use, EPSS, exploits, ATT&CK |
| 6 | Calibrated ML prediction | ✅ 44 predictions (42 model, 2 observed KEV) |
| 7 | SHAP explanation | ✅ top factors per prediction |
| 8 | Risk components | ✅ Log4Shell 100 Critical, override `kev_internet_facing_forced_critical` |
| 9 | Fix-First ordering | ✅ sorted, with reasons |
| 10 | Remediation recommendations | ✅ 7 grouped upgrades (e.g. log4j-core 2.14.1 → 2.25.4, 8 CVEs) |
| 11 | Analyst approval | ✅ 7 approved; instructions released only after approval |
| 12 | Manual fix in lab | ✅ approved versions applied by hand (lab app v3), rescanned |
| 13 | Rescan verification | ✅ **44 verified fixed, 0 new, 7 remediations verified** |
| 14 | Dashboard update | ✅ open 44 → 0, org risk 100 → 0, Critical 2 → 0 |
| 15 | Reports & audit | ✅ executive PDF, CSV (44 rows), audit chain valid (26 entries) |

The same instance also produced the escalation alert *"2 finding(s) became Critical (asset context changed)"*, sent
in-app and recorded as `skipped` for e-mail (2 recipients) and Slack, which are not configured.

**CI gate client, live:**

| Input | Expected | Actual |
|---|---|---|
| Trivy fs v1 (Python packages, max Medium), default policy | pass | `RESULT: PASSED`, exit 0 |
| Trivy rootfs v1 (Log4j) | fail on KEV Critical | `FAILED (2 blocking finding(s))`, exit 1 |
| Trivy fs v1, `--fail-on-band Medium` | fail | `FAILED (36 blocking)` |
| Invalid API key | error | HTTP 401 reported, exit 2 |

## 6. ML evaluation

The ML evaluation is a held-out future period (2025-07 → 2026-11), with weighted metrics and cluster-bootstrap 95 % CIs.
The deployed probability scored:
- ROC-AUC 0.879 [0.852–0.906];
- top-10 % coverage 0.689 [0.626–0.751];
- PR-AUC 0.0205 [0.0023–0.0529].

The comparison baselines:
- raw EPSS: 0.674 / 0.383 / 0.0003;
- CVSS: ROC-AUC 0.721, top-10 % coverage 0.251.

The point estimates were recomputed from the saved model and match the training metadata exactly. Full tables are in
`ml/reports/LATEST.md`.

## 7. Open test items (blocked, not failed)

| Item | Blocker | Prepared |
|---|---|---|
| Backend suite on PostgreSQL | Docker engine on dev machine returns HTTP 500 | `IVMP_TEST_DATABASE_URL`; CI job `backend (postgres)` |
| Docker image build + fresh-environment `docker compose up` | same | Dockerfiles, compose, CI `images` job |
| Celery worker / beat live run | same (needs Redis) | compose services `worker`, `beat` |
| Real Nmap / ZAP lab scans → parser fixtures | same | `lab/scripts/run_nmap.sh`, `run_zap.sh` |
| GitHub Actions run | no Git remote configured | `.github/workflows/ci.yml` |
| Live e-mail / Slack / Jira delivery | owner credentials required (e-mail can use the Mailpit profile once Docker works) | settings in `.env.example` |
