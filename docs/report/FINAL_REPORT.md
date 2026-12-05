# Intelligent Vulnerability Management Platform using Machine Learning for Threat Analysis and Automated Remediation Recommendations

**Final project report**  
Version 1.0 · December 2026

---

## Abstract

Organisations run many vulnerability scanners and receive thousands of findings, but only a small fraction of
vulnerabilities is ever exploited. Prioritising by CVSS severity alone flags most findings as urgent. In our test data,
a "fix everything with CVSS ≥ 7" policy marks 52 % of all CVE-months while only about 6 in 100,000 lead to a new
known-exploited listing within 30 days. Teams therefore spend effort on the wrong things.

This project designed, implemented and evaluated the **Intelligent Vulnerability Management Platform (IVMP)**. It:
- consolidates findings from eight scanner and SBOM formats;
- enriches them with public threat intelligence (NVD, CISA KEV, FIRST EPSS, Exploit-DB, MITRE CWE/CAPEC/ATT&CK);
- estimates each CVE's probability of exploitation with a calibrated, explainable machine-learning model;
- combines that probability with asset context in the risk formula defined in the project synopsis.

It then produces version-checked remediation recommendations. A person must approve each recommendation and apply it,
and a rescan verifies it automatically.

The exploitation model was trained on 237,691 real CVE-month snapshots (2022–2026). It predicts whether a CVE will be
added to the CISA KEV catalogue within 30 days. On a held-out future period, the deployed probability (calibrated
XGBoost blended with calibrated EPSS) reached:
- ROC-AUC 0.879 (95 % CI 0.852–0.906);
- 68.9 % of the next-30-day KEV additions found in the top 10 % of CVEs;
- versus 0.674 and 38.3 % for raw EPSS.

Its PR-AUC (0.0205, CI 0.0023–0.0529) is low in absolute terms because the event is very rare, but it is consistently
higher than all baselines (paired bootstrap: better in 100 % of resamples).

The platform is a FastAPI/PostgreSQL backend with a React dashboard, role-based access control, MFA, a hash-chained
audit log, Celery jobs, a CI/CD security gate, notifications, Jira integration and Prometheus/Grafana monitoring.
It was validated by:
- 68 automated backend tests;
- frontend component and browser tests;
- a scripted 15-step end-to-end scenario on real Trivy scans of a deliberately vulnerable lab application.

In that scenario, analyst-approved fixes were applied manually, and the rescan closed all 44 findings and verified all
7 remediations.

---

## Table of contents

1. Introduction
2. Problem statement and objectives
3. Background and related work
4. Requirements
5. System design
6. Implementation
7. Machine-learning exploit prediction
8. Risk scoring and remediation
9. Security and governance
10. Testing and validation
11. Deployment and operations
12. Results and discussion
13. Limitations
14. Future work
15. Conclusion
16. References
17. Appendices

---

## 1. Introduction

### 1.1 Background
A *vulnerability* is a weakness in software or configuration that an attacker could use. Public vulnerabilities receive
a **CVE** identifier. The **CVSS** base score (0–10) describes how severe a vulnerability would be if exploited. It does
not say how *likely* exploitation is, and it says nothing about the organisation's own systems. Two newer public sources address
likelihood:
- **FIRST EPSS** estimates the probability of exploitation activity in the next 30 days;
- **CISA's Known Exploited Vulnerabilities (KEV)** catalogue lists CVEs with confirmed exploitation in the wild.

### 1.2 Motivation
Vulnerability management in practice suffers from:
- **volume:** thousands of findings per scan cycle;
- **tool fragmentation:** each scanner has its own format and severity scale;
- **lack of context:** a CVE matters more on an internet-facing payment server than on an isolated test box;
- **opaque prioritisation:** scores without explanations are hard to trust;
- **slow, unverifiable remediation:** tickets are closed without proof that the fix worked.

### 1.3 What IVMP does
IVMP is the layer between scanners and the people who fix things. It:
1. normalises and de-duplicates findings from all scanners onto assets;
2. enriches each CVE with threat intelligence;
3. predicts exploitation likelihood with ML and explains each prediction (SHAP);
4. scores each finding (CVE × asset) with a transparent formula that adds criticality, exposure, threat intelligence and compensating controls;
5. recommends concrete fixes, groups them, and estimates their risk reduction;
6. lets analysts approve, then tracks the work and verifies the fix with the next scan;
7. reports on SLA compliance, trends and compliance evidence, with a full audit trail.

### 1.4 Report structure
Sections 2–4 define the problem and requirements. Sections 5–9 describe design and implementation, including the ML
component (Section 7). Sections 10–12 present testing and results. Sections 13–15 discuss limitations, future work and conclusions.

---

## 2. Problem statement and objectives

**Problem definition (synopsis):** build an integrated platform that consolidates vulnerability data, predicts
real-world exploit risk with machine learning, puts that risk in context for each asset, and produces explainable,
actionable remediation integrated with organisational workflows.

| Synopsis problem | Objective | Delivered by |
|---|---|---|
| Volume overload | aggregate and de-duplicate findings across scanners and rescans | fingerprint `asset · rule · package`, merge, reopen logic (§6.2) |
| Poor prioritisation | ML exploit prediction plus contextual risk | KEV-30 model (§7), risk engine (§8.1) |
| Tool fragmentation | one normalised finding schema, pluggable parsers | 8 parsers → `NormalizedFinding` (§6.2) |
| Lack of context | asset criticality, exposure, compensating controls | asset model, A/E/C components (§8.1) |
| Slow manual remediation | version-aware recommendations, grouping, what-if | remediation engine (§8.2) |
| Opaque scores | explainable predictions and a hand-checkable formula | SHAP per CVE, score breakdown UI (§7.6, §8.1) |
| Weak governance | RBAC, audit, SLA, approvals, reports | §9, reports module |

**Constraints adopted for the project:**
- no automatic remediation;
- human approval required;
- scanning only in an authorised, isolated lab;
- secrets only in environment variables;
- no fabricated metrics;
- synthetic data only where real data is unavailable, and labelled as such.

No synthetic data was needed: all scans, feeds and training data are real.

---

## 3. Background and related work

**Severity versus likelihood.**
- CVSS v3.1 [1] measures technical severity. Prioritising by CVSS is known to be inefficient, because most high-CVSS vulnerabilities are never exploited [2][3].
- CISA KEV (BOD 22-01) [4] gives authoritative evidence of exploitation, but only *after* it happens and with limited coverage.
- SSVC [5] proposes decision trees that combine exploitation status, exposure and mission impact. IVMP's override rules follow the same idea.

**Exploit prediction with ML.** These are the main lines of prior work:

| Work | Approach |
|---|---|
| Bozorgi et al. [6] | classify vulnerabilities from disclosure text and metadata |
| Sabottke et al. [7] | add social-media signals |
| EPSS (Jacobs et al. [2][3]) | gradient-boosted model over many sources, published daily for all CVEs |
| Suciu et al. [8] ("Expected Exploitability") | predict the development of functional exploits over time |

Common pitfalls reported in this literature:
- *temporal leakage*: using information from after the prediction date;
- *extreme class imbalance*;
- *label bias*: exploitation evidence over-represents some vendors.

IVMP's design addresses each one: time-based snapshots and splits, PR-AUC and coverage metrics, and a vendor-group analysis.

**Methods used:**
- Random forests [9], XGBoost [10] and LightGBM [11] for tabular classification, with logistic regression as the baseline;
- isotonic regression for probability calibration [12];
- SHAP values for local and global explanations [13];
- Isolation Forest for unsupervised anomaly detection [14];
- PR curves rather than ROC alone for imbalanced evaluation [15].

**Gap addressed.** Public scores (CVSS, EPSS) are per CVE. Commercial risk-based tools combine them with asset context
but are proprietary and opaque. IVMP combines an open, explainable, calibrated likelihood model with a published,
auditable risk formula and a verified remediation loop.

---

## 4. Requirements

### 4.1 Functional requirements (summary)

| ID | Requirement | Status |
|---|---|---|
| F1 | Import Trivy, Nmap, ZAP, OpenVAS, Nessus, CSV, CycloneDX, SPDX; auto-detect format | ✅ (Trivy + CycloneDX tested on real scans; others on parser tests) |
| F2 | Normalise, de-duplicate, link to assets; create unknown assets as *unclassified* | ✅ |
| F3 | Synchronise KEV, EPSS, Exploit-DB, CWE, CAPEC/ATT&CK, NVD; work offline from local copies | ✅ |
| F4 | Calibrated exploit probability with explanation for every CVE | ✅ |
| F5 | Synopsis risk formula, bands, SLA, overrides, asset aggregation, versioned weights | ✅ |
| F6 | Version-aware remediation recommendations, grouping, priority, what-if | ✅ |
| F7 | Human approval before any remediation instruction is released; status tracking | ✅ |
| F8 | Automatic fix verification by rescan | ✅ |
| F9 | Dashboard: overview, Fix-First, findings, assets, scans, remediation, SLA, intel, ML, reports, admin | ✅ (18 pages) |
| F10 | Users, roles, API keys, audit log, MFA | ✅ |
| F11 | Notifications (in-app, e-mail, Slack), Jira tickets, CI/CD gate | ✅ (e-mail/Slack/Jira run only when credentials are configured) |
| F12 | Reports: executive PDF, CSV exports, trend, compliance mapping | ✅ |
| F13 | Risk acceptance with justification, expiry and four-eyes approval | ✅ |
| F14 | Anomaly detection on asset activity (Isolation Forest) | ✅ (needs ≥ 30 days of history to produce alerts) |

### 4.2 Non-functional requirements

| Area | Requirement | How it is met |
|---|---|---|
| Security | OWASP-style controls, least privilege, no secrets in code | §9 |
| Explainability | every score reproducible by hand; ML explanations | score breakdown, SHAP |
| Correctness | no metric without a real run | metrics generated by the pipeline and re-verified (`ivmp_ml.confidence`) |
| Portability | Docker deployment; local mode without Docker | compose stack; SQLite mode |
| Maintainability | layered code, tests, CI, migrations, ADRs | §6, §10, `docs/decisions` |
| Observability | metrics, health, logs | `/metrics`, `/api/health`, Grafana dashboard |

---

## 5. System design

The architecture follows the eight layers of the synopsis. Full diagrams are in
`docs/architecture/ARCHITECTURE.md`, and rendered images are in `docs/architecture/img/`.

| Figure | File |
|---|---|
| Fig. 1 System context | `img/01_system_context.png` |
| Fig. 2 Layered architecture | `img/02_layered_architecture.png` |
| Fig. 3 Deployment | `img/03_deployment.png` |
| Fig. 4 DFD level 0 | `img/04_dfd_level0.png` |
| Fig. 5 DFD level 1 | `img/05_dfd_level1.png` |
| Fig. 6 Sequence: scan → approve → verify | `img/06_sequence_scan_to_verify.png` |
| Fig. 7–8 Finding / remediation state machines | `img/07_state_finding.png`, `img/08_state_remediation.png` |
| Fig. 9 Risk computation | `img/09_risk_computation.png` |
| Fig. 10–11 ER diagram (core / full) | `img/10_er_core.png`, `img/11_er_full.png` |

![Fig. 1 System context](../architecture/img/01_system_context.png)

*Fig. 1 – System context*

![Fig. 2 Layered architecture](../architecture/img/02_layered_architecture.png)

*Fig. 2 – Layered architecture (synopsis layers)*

![Fig. 4 DFD level 0](../architecture/img/04_dfd_level0.png)

*Fig. 4 – Data-flow diagram, level 0*

![Fig. 5 DFD level 1](../architecture/img/05_dfd_level1.png)

*Fig. 5 – Data-flow diagram, level 1*

![Fig. 6 Sequence](../architecture/img/06_sequence_scan_to_verify.png)

*Fig. 6 – Sequence: scan → prioritise → approve → verify*

**Key design decisions** (ADRs in `docs/decisions/`):
- **ADR-001: target = KEV addition within 30 days.** It is a public, dated and authoritative proxy for exploitation.
  It under-counts exploitation, so precision figures are lower bounds.
- **ADR-002: EPSS is blended after calibration, not used as a feature.** EPSS already contains exploitation signals,
  and using it as a feature would hide the model's own contribution. Variant A (EPSS as a feature) was evaluated and
  performed worse (PR-AUC 0.0044 vs 0.0205 for the blend).
- **ADR-003 / ADR-005:** incremental, reproducible dataset with **time-based splits**: train 2022-01 → 2024-06,
  validation 2024-07 → 2025-06, test 2025-07 → 2026-11.
- **Probability belongs to the CVE; risk belongs to the finding (CVE × asset).** The same CVE can be Critical on one
  asset and Low on another.
- **Shared feature code** (`ivmp_ml.features`) for training and serving, which avoids training/serving skew.
- **Data model:**
  - 31 tables: identity and audit; assets, services and components; scans and findings with observations and events;
    CVE and threat intel; ML predictions and model registry; risk scores, configurations and overrides; remediations;
    risk acceptances; notifications; anomaly alerts.
  - The full data dictionary is generated from the models (`docs/architecture/data_dictionary.md`).

**Fig. 10 – Core entity-relationship diagram** (generated from the SQLAlchemy models)

![Fig. 10 ER core](../architecture/img/10_er_core.png)

---

## 6. Implementation

### 6.1 Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic settings, Celery + Redis |
| Database | PostgreSQL 17 (production); SQLite (tests, local demo) via dialect-aware upserts |
| ML | scikit-learn, XGBoost, LightGBM, SHAP, pandas/pyarrow |
| Frontend | React 18, React Router, Tailwind CSS, Recharts, Vite; Vitest, Playwright |
| Security | bcrypt, PyJWT, pyotp (TOTP), defusedxml |
| Ops | Docker, docker compose, nginx, Prometheus, Grafana, GitHub Actions |
| Scanners (lab) | Trivy 0.77, Nmap, OWASP ZAP; parsers also for OpenVAS, Nessus, CSV, CycloneDX, SPDX |

**Size:**
- backend: 68 REST paths;
- frontend: 18 pages;
- database: 31 tables;
- tests: 68 backend tests, 5 component tests, 2 browser scenarios, 1 scripted 15-step E2E.

### 6.2 Ingestion and normalisation (`backend/app/ingestion`)
- **Upload pipeline:**
  - check the size limit and that the file isn't empty;
  - detect the format;
  - store the file under its SHA-256 hash;
  - parse it into `NormalizedFinding` records (asset, CVE/rule, package, installed and fixed version, ecosystem, location, severity, evidence).
- **Asset resolution:**
  - match by identifier, or by IP/hostname for hosts;
  - unknown assets are created as *unclassified* (criticality 3, internal), so they are scored conservatively and flagged for classification.
- **De-duplication:** fingerprint `asset | rule_id | package`, independent of version. A CVE that still affects an
  upgraded package therefore stays the same finding, rather than closing and reopening.
- **Reopen:** a `fixed` finding seen again becomes `reopened` (`reopen_count + 1`).
- **Verification by absence:** a later report from the *same scanner* on the *same asset* that covers the finding's
  *ecosystem* (for example, Trivy fs covers pip, Trivy rootfs covers Java JARs) and no longer contains the finding marks it `fixed`.
  - Scoping to the ecosystem prevents false closures when scans of different scope are mixed.
  - `fixed` cannot be set manually.
- After parsing:
  1. missing CVEs are enriched (local copy → optional NVD on demand → scanner metadata);
  2. findings are scored;
  3. remediations are regenerated;
  4. new Critical findings trigger notifications;
  5. an audit entry is written.

### 6.3 Threat intelligence (`backend/app/threat_intel`, `ml/src/ivmp_ml/sources.py`)
Local copies are refreshed daily by the Celery beat schedule, or loaded offline from downloaded files:

| Source | Records loaded |
|---|---|
| KEV | 1,814 |
| EPSS | 418,760 (current and previous file, for "EPSS movers") |
| Exploit-DB | 33,906 |
| CWE | 956 |
| CAPEC → ATT&CK | 272 CAPEC entries |
| NVD | 272,503 CVEs, 2021-01 → 2026-12 |

ATT&CK techniques are linked to findings through CWE → CAPEC. Every feed records its last success, version and record count.

### 6.4 Remediation engine (`backend/app/remediation`)
See §8.2.

### 6.5 Workflow and integrations
- **Remediation state machine:** `proposed → approved → in_progress → resolved`. A remediation becomes `verified`
  automatically, and a rejection needs a reason (Fig. 8).
- **Risk acceptance:** a justification of at least 20 characters, 1–365 days, approval by a different person, and automatic expiry.
- **Notifications:** sent for new Critical findings at import and for findings that *become* Critical through
  re-scoring (asset reclassification, a new KEV entry, a weight change), plus daily SLA digests.
  - Channels: in-app; e-mail and Slack when configured, otherwise recorded as `skipped`.
  - Each notification is de-duplicated.
- **Jira Cloud:** a ticket for an approved remediation. The REST v3 payload is built from the remediation.
- **CI/CD gate:**
  - `POST /api/v1/gate/check` fails when a pipeline scan contains findings at or above a chosen band, or KEV CVEs;
  - the client `scripts/ivmp_gate.py` uses only the standard library;
  - exit codes are 0 / 1 / 2.
- **Anomaly detection:** an Isolation Forest over each asset's daily activity (new findings, new High/Critical,
  reopened, new services). It reports `insufficient_history` instead of guessing when there are fewer than 30 points.

### 6.6 Presentation (`frontend/`)
The 18 pages are:
- Login, My account (password, TOTP MFA with QR), Overview;
- Fix-First, Vulnerabilities, Finding detail (score breakdown, P sources, SHAP, threat intelligence, ATT&CK, remediation, history);
- Assets and Asset detail (classification, controls, services/SBOM);
- Scans (upload, history);
- Remediation (list, what-if, detail with approval and gated instructions);
- Risk acceptance, SLA, Threat intelligence, ML model (comparison, baselines, confidence intervals, plots, predictions);
- Reports, Notifications (in-app plus delivery log);
- Administration (users, API keys, audit and chain verification, risk configuration, anomalies, system).

Design rules:
- one ordinal red scale for bands, and the band is always labelled with text as well;
- a diverging blue/red scale only for SHAP signs;
- a table view behind every chart;
- navigation filtered by permission.

Screenshots are in `docs/screenshots/` (Appendix C).

---

## 7. Machine-learning exploit prediction

### 7.1 Target and data
- **Target (ADR-001):** for a CVE observed on the first day of a month, will it be added to CISA KEV within the next 30 days?
- **Population:**
  - all non-rejected NVD CVEs published 2021-01-01 → 2026-12-04, i.e. 272,503 CVEs;
  - monthly snapshots from 2022-01 onwards;
  - CVEs already in KEV are excluded from the snapshot, because once listed, P = 1 by rule.
- **Negative subsampling:** negatives are subsampled at 4 % and weighted 1/0.04, so all metrics estimate full-population values.
- **Result:** 237,691 snapshot rows, 475 positives. Weighted population: 5.9 million CVE-months.

| Split | Period | Rows | Positives | Weighted population |
|---|---|---|---|---|
| train | 2022-01 → 2024-06 | 62,133 | 185 | 1,548,885 |
| validation | 2024-07 → 2025-06 | 54,340 | 107 | 1,355,932 |
| test | 2025-07 → 2026-11 | 121,218 | 183 | 3,026,058 |

**Leakage prevention:**
- features use only information available on the snapshot date: NVD fields as published, an exploit counted only if published before the date, and the EPSS file of that day or an earlier one;
- vendor KEV history is counted only before the date;
- splits are strictly chronological.

All downloads are recorded with their SHA-256 in `ml/data/MANIFEST.md`.

### 7.2 Features (80)
- CVSS base score and vector components (attack vector, complexity, privileges, user interaction, C/I/A impact);
- CVE age (log days);
- CWE indicators (top weaknesses plus "other");
- product category (OS, server, browser, …);
- number of affected products;
- vendor's prior KEV count (log);
- public exploit present and time since it was published;
- description length;
- keyword indicators from the description (remote unauthenticated, code execution, DoS, …).

EPSS is **not** a model feature in the deployed variant (ADR-002).

### 7.3 Models and calibration
- **Algorithms:** logistic regression (baseline), random forest, XGBoost and LightGBM, trained with class-balanced weights.
- **Calibration:** each model was calibrated with isotonic regression on the validation period.
- **Selection rule** (applied automatically by the pipeline, using validation data only): the highest validation PR-AUC among the tree ensembles, with logistic regression
  kept as the interpretable baseline. **XGBoost** was selected (validation PR-AUC 0.0040 vs 0.0031 for the random
  forest): version `kev30-xgboost-202612050807`.
  - On PR-AUC alone, the logistic baseline actually scored higher (validation 0.0115, test 0.0064).
  - XGBoost ranked better in the region that matters for triage: top-5 % coverage 0.536 vs 0.459, top-10 % 0.650 vs 0.579, and slightly higher ROC-AUC.
  - Both are reported. The deployed blend outperforms either one.
- **Deployed probability:**
  - P = 0.7·P_ml + 0.3·P_epss, where P_epss is EPSS calibrated by isotonic regression on the training period;
  - P = 1.0 when the CVE is already in KEV;
  - fallbacks when the model or EPSS is missing are labelled with their source.

### 7.4 Results (test period, all values produced by the pipeline)

| Model (calibrated) | Val PR-AUC | Test PR-AUC | Test ROC-AUC | Top-5 % cov. | Top-10 % cov. | P / R / F1 at val-F1 threshold |
|---|---|---|---|---|---|---|
| logistic regression | 0.0115 | 0.0064 | 0.853 | 0.459 | 0.579 | 0.010 / 0.011 / 0.010 |
| random forest | 0.0031 | 0.0021 | 0.874 | 0.574 | 0.656 | 0.016 / 0.060 / 0.025 |
| **XGBoost (selected)** | 0.0040 | 0.0022 | 0.857 | 0.536 | 0.650 | 0.016 / 0.055 / 0.024 |
| LightGBM | 0.0019 | 0.0012 | 0.868 | 0.552 | 0.645 | 0.005 / 0.066 / 0.009 |

| Variant (test) | PR-AUC [95 % CI] | ROC-AUC [95 % CI] | Top-10 % coverage [95 % CI] | Brier |
|---|---|---|---|---|
| CVSS score (calibrated) | 0.0002 | 0.721 | 0.251 | 6.05e-5 |
| EPSS raw | 0.0003 [0.0002–0.0006] | 0.674 [0.634–0.721] | 0.383 [0.316–0.459] | 6.97e-3 |
| EPSS calibrated | 0.0003 | 0.673 | 0.383 | 6.07e-5 |
| ML only (XGBoost) | 0.0022 [0.0011–0.0055] | 0.857 [0.826–0.886] | 0.650 [0.581–0.722] | 6.04e-5 |
| **Deployed blend 0.7/0.3** | **0.0205 [0.0023–0.0529]** | **0.879 [0.852–0.906]** | **0.689 [0.626–0.751]** | 6.04e-5 |
| Learned blend (w = 0.85) | 0.0207 | 0.882 | 0.683 | 6.04e-5 |
| EPSS as feature (variant A) | 0.0044 | 0.866 | 0.672 | 6.83e-5 |

How the intervals were computed:
- a cluster bootstrap by CVE: 500 resamples of 92,374 CVEs containing 183 positives;
- the blend minus ML-only PR-AUC difference has a 95 % CI of [0.0006, 0.0486];
- the blend minus raw EPSS difference has a 95 % CI of [0.0020, 0.0525];
- the blend was better in 100 % of paired resamples for both comparisons.

The CVSS ≥ 7 policy flags 52.2 % of CVE-months, with precision 0.0001 and recall 0.863.

**Interpretation.**
1. **Ranking:**
   - the model finds about two thirds of next-month KEV additions in the top 10 % of CVEs;
   - EPSS finds 38 % and CVSS 25 % there;
   - "fix all CVSS ≥ 7" gets 86 % recall, but only by flagging half of everything.
2. **Absolute precision:**
   - the base rate is about 6·10⁻⁵, so even a good ranking gives low PR-AUC;
   - the blend's PR-AUC is driven by a few very confidently ranked positives, hence its wide interval;
   - the paired comparison shows the improvement is consistent.
3. **EPSS's weaker showing here is a real result, not missing data:** EPSS covers 99.9 % of rows. A likely reason is
   that EPSS reacts to observed exploitation activity, which often occurs at about the same time as a KEV listing
   rather than before it.
4. **Calibration:**
   - the population-weighted reliability curve follows the diagonal at the low probabilities where almost all CVEs lie (Fig. 12);
   - a first version of this plot ignored the sampling weights and was corrected during review (see the report's Revisions section).

![Fig. 12 Calibration](../../ml/reports/kev30-xgboost-202612050807/calibration.png)
![Fig. 13 PR curves](../../ml/reports/kev30-xgboost-202612050807/pr_curves.png)
![Fig. 14 SHAP](../../ml/reports/kev30-xgboost-202612050807/shap_global.png)

*Fig. 12 – Calibration (population-weighted) · Fig. 13 – Precision-recall curves · Fig. 14 – Global SHAP importance*

### 7.5 Bias check
Vendor-group breakdown on the test period:

| Group | PR-AUC | ROC-AUC |
|---|---|---|
| Top-15 KEV vendors | 0.0017 | 0.832 |
| Other vendors | 0.0029 | 0.862 |

The model does not simply learn "big vendor → exploited".

### 7.6 Explainability
- **Global SHAP importance** (mean |SHAP|, log-odds):
  1. CVE age 0.871;
  2. integrity impact 0.341;
  3. CVSS score 0.332;
  4. vendor KEV history 0.219;
  5. operating-system category 0.185;
  6. number of affected products 0.159.
- **Per CVE:** the top factors are stored with each prediction and shown on the finding page. Example from the demo:
  for urllib3 CVE-2023-43804, CVE age −1.83 and vendor history −0.21 lower the likelihood, while integrity impact +0.16 raises it.

### 7.7 Serving
- The model service loads the active model from the registry.
- Predictions are made per CVE and cached per model version, together with their SHAP factors.
- Each prediction records its *source*: model_blend, model_only, fallback_epss, observed_kev, rule_table_non_cve.
- Non-CVE findings (e.g. ZAP alerts) receive a rule-table probability by CWE/severity, labelled as such.

---

## 8. Risk scoring and remediation

### 8.1 Risk engine (`backend/app/risk`)
**Risk = 100 · min(1, max(0, w1·P + w2·S + w3·A + w4·E + w5·T − w6·C))**, with default weights
w1 = 0.30, w2 = 0.15, w3 = 0.20, w4 = 0.15, w5 = 0.20, w6 = 0.15.

| Component | Definition |
|---|---|
| P | calibrated exploit likelihood (§7.3) |
| S | CVSS base / 10, or scanner severity if no CVSS |
| A | asset criticality / 5 |
| E | exposure: internet 1.0, DMZ 0.8, internal 0.5, isolated 0.2 |
| T | KEV 1.0, ransomware 0.8, public PoC 0.6, otherwise 0 |
| C | verified controls: virtual patch 0.4, WAF 0.3, segmentation 0.2, EDR 0.1, capped at 1 |

**Bands:** Critical ≥ 85, High ≥ 65, Medium ≥ 40, Low. **SLA:** 2 / 7 / 30 / 90 days.

**Override rules:**
- KEV **and** internet-facing → at least 85;
- T = 0 **and** isolated → at most 64.

**Asset risk:** 1 − Π(1 − rᵢ/100).

Weights and SLA are versioned. They are validated (w1..w5 must sum to 1), audited, and every change triggers a rescore.

![Fig. 9 Risk computation](../architecture/img/09_risk_computation.png)

*Fig. 9 – Risk computation*

**Worked examples.** These are unit-tested golden values from the synopsis:
- **Vuln A**, an internet-facing critical asset, KEV-listed:
  - P = 0.844, S = 0.98, A = 1, E = 1, T = 1, C = 0;
  - 0.253 + 0.147 + 0.20 + 0.15 + 0.20 = 0.950 → **95.0 Critical**.
- **Vuln B**, the same CVSS 9.8 on an isolated, segmented, low-criticality asset:
  - P = 0.041, S = 0.98, A = 0.2, E = 0.2, T = 0, C = 0.2;
  - 0.012 + 0.147 + 0.04 + 0.03 − 0.03 = 0.199 → **19.9 Low**.

Identical CVSS gives opposite priorities once likelihood and context are included.

From the live demo: urllib3 CVE-2023-43804 on the internet-facing lab app has P = 0.0001, S = 0.81, A = 1, E = 1,
T = 0, C = 0. That gives 0.00003 + 0.1215 + 0.20 + 0.15 = 0.4715 → **47.2 Medium**. The score breakdown on the
finding page shows this exact computation.

### 8.2 Remediation engine (`backend/app/remediation`)
- **Version-aware:**
  - the installed version is compared with the fixed versions reported by the scanner and by OSV.dev affected ranges;
  - versions are compared with each ecosystem's own rules: PEP 440, SemVer, Maven, dpkg, RPM, apk;
  - the target is the lowest version that fixes *all* of the package's findings on that asset;
  - if that version still falls inside a known affected range, it is raised to the next fixed version;
  - confidence is labelled `verified` (OSV-confirmed), `partial`, or `scanner_only` (OSV not consulted or no OSV data).
- **Action types:**
  - upgrade;
  - configuration change, when the scanner provides a solution or one can be extracted from the advisory text;
  - compensating control (e.g. restrict exposure, WAF rule, segmentation) when no fixed version exists.
- **Grouping:** one recommendation per package and target. For example, *Upgrade urllib3 1.23 → 2.8.0 (resolves 12 CVEs on 1 asset)*.
- **Priority:** expected risk reduction ÷ effort.
- **What-if:** "if these fixes are applied, open risk drops by X %".
- **Safety:**
  - instruction text (e.g. `pip install "urllib3==2.8.0"`) is released only after approval (HTTP 403 before);
  - IVMP never executes it;
  - `verified` is set only by a rescan.

---

## 9. Security and governance

| Control | Implementation |
|---|---|
| Secrets | environment / `.env` only; placeholders refused in production; bootstrap admin from environment |
| Authentication | bcrypt; JWT access 30 min + refresh 7 days; TOTP MFA (self-service with QR); lockout after 5 failures for 15 min; login rate limits; timing-equalised failure path |
| Authorisation | 5 roles × permission matrix; developers restricted to owned/team assets; scoped, hashed API keys |
| Audit | every security-relevant action in a SHA-256 hash chain; verification endpoint and CLI |
| Input handling | upload limits, format validation, defusedxml, CSV formula-injection guard, Pydantic validation |
| Web | CSP, frame denial, nosniff, no-referrer, no-store; nginx overwrites `X-Forwarded-For` |
| Remediation safety | approval gate, no execution, verification only by rescan |
| Ethics | scans only against allow-listed lab targets on an isolated Docker network (`lab/RULES.md`, `lab/scripts/_guard.sh`) |

Compliance mapping (Reports page):
- ISO/IEC 27001:2022 A.8.8, A.8.15, A.5.15/A.8.2;
- NIST CSF 2.0 ID.RA-01, ID.RA-04/05, and related controls.

---

## 10. Testing and validation

### 10.1 Strategy

| Level | Tooling | Scope |
|---|---|---|
| Unit | pytest | risk formula (synopsis golden values, overrides, bands, aggregation, weight validation), version comparison per ecosystem, NLP rules, settings guard |
| Integration | pytest + FastAPI TestClient | auth (lockout, refresh, MFA), RBAC matrix, developer scoping, full upload → score → approve → rescan → verify, overrides, four-eyes acceptance, risk configuration versioning, reports, audit chain, API-key gate, escalation notifications |
| Pipeline | pytest on real Trivy reports | v1 import, rescans v2partial and v3, reopen, ecosystem-scoped verification, SBOM on same asset |
| Frontend | Vitest + Testing Library | UI components and formatting |
| Browser E2E | Playwright (Chromium) | analyst walks every page; admin user management, notifications, MFA setup; asserts no console errors and no 5xx |
| System E2E | `backend/scripts/e2e_validation.py` | the 15-step scenario over HTTP against a running instance, with JSON evidence |
| ML | `ivmp_ml.train`, `ivmp_ml.confidence` | time-split evaluation, baselines, bootstrap CIs, re-verification of published metrics |

### 10.2 Results

| Suite | Result |
|---|---|
| Backend (pytest, SQLite) | **68 passed**, 0 failed. Per-test listing in `docs/testing/backend_test_results.md` |
| Frontend components (Vitest) | 5 passed |
| Browser E2E (Playwright) | 2 scenarios passed; 20 screenshots |
| Lint (ruff, correctness rules) | clean |
| Migration check | `alembic upgrade head` + `alembic check`: no drift |
| CI gate client | pass → exit 0; KEV Criticals → exit 1; invalid key → exit 2 |
| **15-step E2E** | **15/15 PASS** (`docs/evidence/e2e_phase1.json`, `e2e_phase2.json`) |

**15-step scenario evidence** (real Trivy 0.77.0 scans of the lab app):

| # | Step | Evidence |
|---|---|---|
| 1 | Login | admin authenticated; analyst created |
| 2 | Upload real scanner reports | 3 reports (Trivy fs, Trivy rootfs, CycloneDX) completed |
| 3 | Parse and normalise | 36 + 8 findings, 8 SBOM components |
| 4 | Assets and CVEs; classify asset | 44 open findings, 44 unique CVEs, 44 rescored after classification |
| 5 | Threat-intel enrichment | CVE-2021-44228 in KEV (added 2021-12-10, ransomware use), EPSS, exploits, ATT&CK |
| 6 | Calibrated ML prediction | 44 predictions: 42 model-scored, 2 observed in KEV |
| 7 | SHAP explanation | top factors stored per prediction |
| 8 | Risk score with components | Log4Shell P = S = A = E = T = 1, C = 0 → 100, Critical, override recorded |
| 9 | Prioritised Fix-First | sorted by risk, with reasons |
| 10 | Remediation recommendations | 7 grouped upgrades, e.g. log4j-core 2.14.1 → 2.25.4 (8 CVEs) |
| 11 | Analyst approval | 7 approved; instructions released only after approval |
| 12 | Manual fix in lab | approved versions applied by hand (lab app v3) and rescanned with Trivy |
| 13 | Rescan verifies fixes | **44 findings verified fixed, 0 new; 7 remediations verified** |
| 14 | Dashboard updates | open 44 → 0; org risk 100 → 0; Critical 2 → 0 |
| 15 | Reports and audit | executive PDF and CSV generated; audit chain valid |

A partial fix was also tested (pipeline tests): rescanning with the `v2partial` reports closes only the findings that
really disappeared. Packages pinned in 2025 still carry newer CVEs, which stay open under the same fingerprint.

---

## 11. Deployment and operations

- **docker compose** runs: PostgreSQL 17, Redis 7, the backend (migrations run at start), a Celery worker, Celery beat
  (feeds 02:00, rescore 03:00, SLA/acceptances/anomalies 06:00), and the frontend (unprivileged nginx).
- **Optional profiles:**
  - `monitoring`: Prometheus with alert rules, and Grafana with a provisioned dashboard;
  - `mail`: Mailpit for local e-mail testing.
- **Network exposure:** only the UI port is exposed on all interfaces.
- **CI:** a GitHub Actions workflow runs lint, the backend tests on SQLite **and** PostgreSQL, `alembic check`,
  frontend tests and build, and image builds with a model-load smoke test.
- **Operations:** health endpoint, Prometheus metrics (requests, latency, open findings by band, scans by status,
  model availability), audit verification CLI, backups via `pg_dump`.

Status at the time of writing:
- Local (SQLite) deployment is fully validated.
- The compose stack passed static validation, but it was not run end-to-end because the development machine's Docker
  engine failed (its disk image filled drive C:).
- The CI workflow has not been run, because the repository has no remote yet.

Section 13 lists these open items.

---

## 12. Results and discussion

**Objectives met.** Each synopsis problem is addressed by a working, tested component (§2). The complete loop has been
demonstrated end to end on real scans and real threat intelligence: from raw scanner output, through an explained and
prioritised decision, to human approval and verified closure.

**Value of ML and context.**
- On a future test period, the deployed likelihood ranks next-month KEV additions far better than CVSS or raw EPSS:
  - top-10 % coverage 0.689, versus 0.251 for CVSS and 0.383 for EPSS;
  - ROC-AUC 0.879, versus 0.721 and 0.674.
- Context then turns a per-CVE likelihood into a per-asset priority: the same CVSS 9.8 vulnerability scores 95 on
  an exposed critical server and 19.9 on an isolated, segmented test system.
- In the demo, 2 of 44 findings were Critical: Log4Shell and a related Log4j CVE, both KEV-listed on an internet-facing
  asset. The other 42 were Medium. That's the focus a CVSS-only view would not give. By contrast, 19 of the 44 findings have an NVD CVSS score ≥ 7.

**Honest assessment.**
- Absolute precision is low because the event is rare.
- The PR-AUC estimate has a wide interval.
- KEV is an incomplete proxy for exploitation.

The model should therefore be used for **ranking and triage support**. It supports, but does not replace, analyst
judgement. The platform enforces this by design: the score is explained, can be overridden with justification, and
every remediation needs approval.

---

## 13. Limitations

1. **Label proxy:** KEV under-counts exploitation and is biased towards enterprise products used by US federal
   agencies, so precision figures are lower bounds (ADR-001).
2. **Few positives:** 183 positive CVE-months in the test period give wide PR-AUC intervals.
3. **Organisation-wide risk saturates:** with the synopsis aggregation formula, one Critical finding keeps
   organisation risk near 100 until it is fixed. Per-asset and per-band views are more informative for progress.
4. **Validation environment:** end-to-end validation used SQLite and the inline task backend. Not yet executed:
   - the PostgreSQL test run;
   - the Celery/Redis worker;
   - the compose deployment.

   All three are implemented and configured, and they are blocked only by the Docker engine failure on the
   development machine.
5. **Scanner coverage in live tests:**
   - real scans exist for Trivy (filesystem and rootfs) and CycloneDX;
   - Nmap/ZAP/OpenVAS/Nessus parsers are covered by format tests, but real lab scans with them are still pending (they need Docker).
6. **External integrations:** e-mail (Mailpit profile), Slack and Jira code paths are implemented and record a
   "not configured / skipped" status. Live delivery requires the owner's credentials.
7. **Anomaly detection** needs at least 30 days of activity history to produce results, so a short demo shows "insufficient history".

---

## 14. Future work

- Run the deferred validations once Docker is available: the PostgreSQL suite, the compose deployment, Celery, and Nmap/ZAP lab scans with parser fixtures.
- Add exploitation labels beyond KEV, such as vendor advisories and threat reports, and test survival-style targets ("time to exploitation").
- Enrich features with exploit-code maturity and social/advisory text embeddings, evaluated against the same time-split protocol.
- Retrain and recalibrate on a schedule, with drift monitoring and automatic comparison against the active model before promotion.
- Add more remediation sources (vendor advisories, GitHub Security Advisories) and IaC/configuration fixes.
- Support multiple tenants with SSO (OIDC/SAML), and OpenSearch for full-text search over evidence at large scale.

---

## 15. Conclusion

IVMP shows that an open, explainable approach to vulnerability prioritisation is practical:
- calibrated ML exploit prediction, trained and evaluated without temporal leakage on real public data;
- combined with an auditable risk formula and asset context;
- embedded in a workflow where people approve and every fix is verified.

The model improves substantially on CVSS and EPSS rankings for the defined target. The platform turns those rankings
into verified risk reduction while keeping humans in control and every decision traceable.

---

## 16. References

1. FIRST. *Common Vulnerability Scoring System v3.1: Specification Document*. Forum of Incident Response and Security Teams, 2019.
2. J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman. "Exploit Prediction Scoring System (EPSS)." *Digital Threats: Research and Practice* 2(3), 2021.
3. J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, A. Sarabi. "Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights." arXiv:2302.14172, 2023.
4. CISA. *Binding Operational Directive 22-01: Reducing the Significant Risk of Known Exploited Vulnerabilities*, 2021; *Known Exploited Vulnerabilities Catalog*.
5. J. Spring, E. Hatleback, A. Householder, A. Manion, D. Shick. *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization (SSVC)*. CMU SEI, 2019/2020.
6. M. Bozorgi, L. K. Saul, S. Savage, G. M. Voelker. "Beyond Heuristics: Learning to Classify Vulnerabilities and Predict Exploits." *KDD*, 2010.
7. C. Sabottke, O. Suciu, T. Dumitraș. "Vulnerability Disclosure in the Age of Social Media: Exploiting Twitter for Predicting Real-World Exploits." *USENIX Security*, 2015.
8. O. Suciu, C. Nelson, Z. Lyu, T. Bao, T. Dumitraș. "Expected Exploitability: Predicting the Development of Functional Vulnerability Exploits." *USENIX Security*, 2022.
9. L. Breiman. "Random Forests." *Machine Learning* 45, 2001.
10. T. Chen, C. Guestrin. "XGBoost: A Scalable Tree Boosting System." *KDD*, 2016.
11. G. Ke et al. "LightGBM: A Highly Efficient Gradient Boosting Decision Tree." *NeurIPS*, 2017.
12. B. Zadrozny, C. Elkan. "Transforming Classifier Scores into Accurate Multiclass Probability Estimates." *KDD*, 2002.
13. S. M. Lundberg, S.-I. Lee. "A Unified Approach to Interpreting Model Predictions." *NeurIPS*, 2017.
14. F. T. Liu, K. M. Ting, Z.-H. Zhou. "Isolation Forest." *IEEE ICDM*, 2008.
15. T. Saito, M. Rehmsmeier. "The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets." *PLOS ONE* 10(3), 2015.
16. NIST. *National Vulnerability Database* and *CVE API 2.0*; MITRE *CWE*, *CAPEC*, *ATT&CK*; Offensive Security *Exploit-DB*; Google *OSV*.

---

## 17. Appendices

- **A.** Architecture, diagrams and data dictionary: `docs/architecture/`.
- **B.** REST API reference: `docs/api/ENDPOINTS.md`, `docs/api/openapi.json`.
- **C.** Screenshots: `docs/screenshots/01_login.png` … `20_account_mfa_setup.png`. A selection follows.

![Overview](../screenshots/02_overview.png)

*C.1 Overview dashboard*

![Finding detail](../screenshots/05_finding_detail_shap.png)

*C.2 Finding detail: score breakdown, ML prediction with SHAP, threat intelligence*

![Remediation detail](../screenshots/09_remediation_detail.png)

*C.3 Remediation detail (approval-gated instructions)*

![ML model](../screenshots/12_ml_model.png)

*C.4 ML model page*
- **D.** ML evaluation report: `ml/reports/LATEST.md`; plots and `confidence.json` in `ml/reports/kev30-xgboost-202612050807/`.
- **E.** Test results: `docs/testing/TEST_REPORT.md`, `docs/testing/backend_test_results.md`; E2E evidence `docs/evidence/`.
- **F.** Installation guide `docs/INSTALL.md`, user manual `docs/user-manual/USER_MANUAL.md`, demo guide `docs/DEMO.md`.
- **G.** Architecture decision records: `docs/decisions/ADR-001 … ADR-006`.
