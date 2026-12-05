# IVMP – Intelligent Vulnerability Management Platform

**Machine learning for threat analysis and automated remediation recommendations.**

IVMP does the following:
1. Imports results from vulnerability scanners (Trivy, Nmap, OWASP ZAP, OpenVAS, Nessus, CSV, CycloneDX/SPDX SBOMs).
2. Enriches them with threat intelligence (NVD, CISA KEV, FIRST EPSS, Exploit-DB, MITRE CWE/CAPEC/ATT&CK).
3. Predicts which CVEs are likely to be exploited, using a calibrated, explainable (SHAP) ML model.
4. Ranks every finding with a transparent risk formula that combines exploit likelihood with asset context.
5. Recommends version-checked fixes.

People approve and apply every fix. IVMP never runs commands on your systems. A rescan verifies the fix automatically.

![Overview](docs/screenshots/02_overview.png)

## Highlights

| | |
|---|---|
| **Risk formula (synopsis)** | `Risk = 100 · min(1, max(0, 0.30P + 0.15S + 0.20A + 0.15E + 0.20T − 0.15C))`, bands Critical ≥ 85 / High ≥ 65 / Medium ≥ 40 / Low, SLA 2/7/30/90 days, KEV + internet-facing → ≥ 85, versioned weights |
| **ML exploit likelihood** | target: *CISA KEV addition within 30 days* (ADR-001); XGBoost with isotonic calibration on 237,691 real CVE-month snapshots; EPSS blended after calibration (ADR-002); per-CVE SHAP explanations |
| **Measured results** (test period 2025-07 → 2026-11) | deployed P: ROC-AUC **0.879** [0.852–0.906], top-10 % coverage **0.689**, PR-AUC 0.0205 [0.0023–0.0529], versus raw EPSS ROC-AUC 0.674 / PR-AUC 0.0003. Base rate ≈ 6·10⁻⁵, see `ml/reports/LATEST.md` |
| **Closed loop** | approval-gated remediation → manual fix → rescan → findings `fixed` and remediation `verified` automatically, scoped per scanner and ecosystem |
| **Governance** | JWT + TOTP MFA, lockout, 5 roles, developer asset scoping, scoped API keys, hash-chained audit log, four-eyes risk acceptance, SLA tracking, ISO 27001 / NIST CSF mapping, PDF/CSV reports |
| **Integrations** | CI/CD security gate (`scripts/ivmp_gate.py`), e-mail / Slack / Jira (optional), Prometheus metrics + Grafana dashboard, Celery jobs |

## Quick start

```bash
cp .env.example .env            # replace every change-me value
docker compose up -d --build    # → http://localhost:8088
```

No Docker? Use the local SQLite setup in [docs/INSTALL.md](docs/INSTALL.md#4-option-b--local-without-docker-sqlite), then
follow the 15-step demo in [docs/DEMO.md](docs/DEMO.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | installation (Docker / local), configuration, troubleshooting |
| [docs/user-manual/USER_MANUAL.md](docs/user-manual/USER_MANUAL.md) | every page, per role |
| [docs/DEMO.md](docs/DEMO.md) | 15-step end-to-end demonstration |
| [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) | architecture, deployment, DFD level 0/1, sequence, state machines, ER, security design |
| [docs/architecture/data_dictionary.md](docs/architecture/data_dictionary.md) | all 31 tables and their columns |
| [docs/api/ENDPOINTS.md](docs/api/ENDPOINTS.md) · [openapi.json](docs/api/openapi.json) | REST API (68 paths); live docs at `/api/docs` |
| [ml/reports/LATEST.md](ml/reports/LATEST.md) | ML evaluation report (model comparison, baselines, confidence intervals, SHAP) |
| [docs/decisions/](docs/decisions/) | architecture decision records ADR-001 … ADR-006 |
| [docs/testing/TEST_REPORT.md](docs/testing/TEST_REPORT.md) | test strategy, test cases, results |
| [docs/report/FINAL_REPORT.md](docs/report/FINAL_REPORT.md) | project report |
| [PROGRESS.md](PROGRESS.md) | implementation status, open items |

## Repository layout

```
backend/        FastAPI app (app/), Alembic migrations, tests, E2E validation script
  app/ingestion     parsers + normalisation, asset resolution, rescan verification
  app/threat_intel  KEV, EPSS, Exploit-DB, CWE/CAPEC/ATT&CK, NVD
  app/ml_serving    model service (calibrated P, SHAP), Isolation Forest anomalies
  app/risk          risk formula, overrides, SLA, risk acceptance
  app/remediation   version-aware recommendations, OSV, grouping, what-if
  app/auth, core    JWT/MFA/RBAC/API keys, audit hash chain, settings
  app/integrations  notifications, Jira;   app/workers  Celery jobs
frontend/       React 18 + Tailwind + Recharts SPA, Vitest + Playwright tests, nginx image
ml/             data collection, dataset, training, evaluation (ivmp_ml), model + reports
lab/            isolated, authorised scan lab (rules, lab app v1→v3, scanner scripts)
deploy/         Prometheus, Grafana, PostgreSQL init
scripts/        CI gate client, doc/diagram/test-report generators, demo reset
docs/           documentation, diagrams, screenshots, evidence
```

## Tests

```bash
cd backend && pytest                    # 68 tests: unit + API + ingestion pipeline on real Trivy reports
cd frontend && npx vitest run           # component tests
cd frontend && npx playwright test      # browser E2E against a running instance
python backend/scripts/e2e_validation.py --phase 1|2     # 15-step API validation with JSON evidence
```

## Safety rules

- Secrets only in environment variables or `.env`. Never commit them. Production refuses placeholder values.
- IVMP **recommends**. A person approves each remediation and applies it. Nothing is executed automatically.
- Scan only systems you are authorised to test. The included lab is isolated (`lab/RULES.md`).
- All metrics in this repository come from real runs. Synthetic data, where any is used, is labelled as such.
