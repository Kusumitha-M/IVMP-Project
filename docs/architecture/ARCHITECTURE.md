# IVMP – Architecture

This document describes the platform as implemented. The diagrams use Mermaid, so they render on GitHub and in VS Code.
PNG renderings are in [`img/`](img/), and the ER diagrams are generated from the code by `scripts/gen_docs_artifacts.py`.

## 1. System context

```mermaid
flowchart LR
  analyst([Security analyst]) -->|browser| IVMP
  dev([Developer / asset owner]) -->|browser| IVMP
  mgmt([Executive / auditor]) -->|browser, PDF/CSV| IVMP
  ci([CI/CD pipeline]) -->|API key: scans:upload, gate:check| IVMP
  scanners[[Trivy · Nmap · OWASP ZAP · OpenVAS · Nessus · CycloneDX/SPDX SBOM · CSV]] -->|report files| IVMP
  IVMP[(IVMP platform)]
  IVMP -->|scheduled pull| feeds[[NVD · CISA KEV · FIRST EPSS · Exploit-DB · MITRE CWE/CAPEC/ATT&CK]]
  IVMP -->|fixed-version lookup| osv[[OSV.dev]]
  IVMP -.->|optional| notif[[SMTP · Slack · Jira Cloud]]
  lab[/Isolated lab network: ivmp-lab-app v1→v3, Juice Shop, DVWA/] -.->|scanned only by operators| scanners
```

Scanners run **outside** IVMP against the authorised lab only (`lab/RULES.md`). IVMP never runs scans or remediation
commands. It imports reports and produces recommendations that a person must approve.

## 2. Layered architecture (synopsis layers → code)

Every layer reads and writes the storage layer. The diagram shows the processing order, and the table maps each layer to its code.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 640}}}%%
flowchart TB
  L7["<b>7 · Presentation</b><br/>React 18 + Tailwind + Recharts SPA (17 pages) · OpenAPI /api/docs"]
  SEC["<b>Security (cross-cutting)</b><br/>JWT + refresh · TOTP MFA · RBAC, 5 roles · scoped API keys · hash-chained audit log"]
  L1["<b>1 · Data collection</b><br/>upload UI/API · CI gate client · SBOM import · Celery beat feed sync"]
  L2["<b>2 · Ingestion & normalisation</b><br/>8 parsers → NormalizedFinding · asset resolution · fingerprint de-dup · reopen · rescan verification"]
  L3["<b>3 · Threat intelligence</b><br/>local KEV · EPSS · Exploit-DB · CWE/CAPEC → ATT&CK · NVD"]
  L4["<b>4 · Machine learning</b><br/>KEV-30 XGBoost + isotonic calibration · SHAP · EPSS blend · Isolation Forest"]
  L5["<b>5 · Risk & recommendation</b><br/>synopsis formula · overrides · bands · SLA · asset aggregation · version-aware remediation · OSV · what-if"]
  L6["<b>6 · Workflow & integration</b><br/>human approval · status tracking · risk acceptance · notifications · Jira · CI gate"]
  L8[("<b>8 · Storage</b><br/>PostgreSQL (31 tables) · Redis queue · scan files · model artefacts")]
  L7 --> SEC --> L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L8
```

| Synopsis layer | Implementation | Key files |
|---|---|---|
| 1 Data collection | file upload (UI/API), CI gate client, SBOM import, scheduled feed sync | `api/v1/routes/scans.py`, `scripts/ivmp_gate.py`, `workers/` |
| 2 Ingestion & normalisation | auto-detected parsers → `NormalizedFinding`; fingerprint `asset|rule|package`; merge duplicates; reopen; verification by absence | `ingestion/parsers/*.py`, `ingestion/service.py` |
| 3 Threat intelligence | KEV, EPSS (current + previous → movers), Exploit-DB, CWE→CAPEC→ATT&CK, NVD bulk + on-demand | `threat_intel/service.py`, `ml/src/ivmp_ml/sources.py`, `nvd.py` |
| 4 Machine learning | same feature code for training and serving; calibrated P(KEV ≤ 30 d); SHAP top factors; EPSS blended after calibration (ADR-002); Isolation Forest | `ml/src/ivmp_ml/*`, `ml_serving/` |
| 5 Risk & recommendation | `100·clamp(w1P+w2S+w3A+w4E+w5T−w6C)`; KEV+internet ≥ 85; T=0+isolated ≤ 64; asset `1−Π(1−r/100)`; versioned weights | `risk/`, `remediation/` |
| 6 Workflow & integration | human approval gate, status machine, SLA, risk acceptance with expiry, in-app/e-mail/Slack, Jira, CI gate | `api/v1/routes/remediation.py`, `risk/acceptance.py`, `integrations/` |
| 7 Presentation | 17 pages, role-filtered navigation, every chart with a table view | `frontend/src/` |
| 8 Storage | PostgreSQL (prod) / SQLite (tests, demo) via dialect-aware upserts; Redis; file store | `db/`, `alembic/` |

## 3. Deployment (docker compose)

```mermaid
flowchart LR
  browser([Browser]) -->|:8088| fe[frontend<br/>nginx-unprivileged<br/>SPA + /api proxy]
  ci([CI job]) -->|127.0.0.1:8000| be
  fe -->|/api| be[backend<br/>uvicorn · FastAPI<br/>runs migrations]
  be --> db[(db · postgres:17)]
  be --> redis[(redis:7)]
  worker[worker · celery] --> redis
  worker --> db
  beat[beat · celery schedule<br/>02:00 feeds · 03:00 rescore · 06:00 SLA/anomaly] --> redis
  be --- vol[(scanstore volume)]
  worker --- vol
  subgraph monitoring [profile: monitoring]
    prom[Prometheus :9090] -->|/metrics| be
    graf[Grafana :3000] --> prom
  end
  subgraph mail [profile: mail]
    mailpit[Mailpit :8025]
  end
  be -.->|SMTP| mailpit
```

Only the web UI listens on all interfaces. The API, PostgreSQL, Prometheus, Grafana and Mailpit are bound to `127.0.0.1`,
and Redis is reachable only inside the compose network. All secrets come from `.env`.

## 4. Data-flow diagrams

### DFD level 0

```mermaid
flowchart LR
  S[Scanner reports] -->|findings| P0((0 · IVMP))
  F[Threat-intel feeds] -->|KEV, EPSS, exploits, CVE data| P0
  U[Users] -->|asset context, approvals, decisions| P0
  P0 -->|prioritised findings, risk, explanations| U
  P0 -->|remediation recommendations, reports| U
  P0 -->|pass / fail| C[CI pipeline]
  C -->|scan report| P0
  P0 -->|tickets, alerts| N[Jira / e-mail / Slack]
```

### DFD level 1

```mermaid
flowchart TB
  S[Scanner report] --> P1((1 · Ingest &<br/>normalise))
  P1 -->|raw file| D1[(D1 scan files)]
  P1 -->|assets, findings, observations| D2[(D2 assets & findings)]
  F[External feeds] --> P2((2 · Sync threat<br/>intelligence))
  P2 --> D3[(D3 CVE / KEV / EPSS / exploits / ATT&CK)]
  D3 --> P3((3 · Predict exploit<br/>likelihood))
  M[(D4 model artefacts)] --> P3
  P3 -->|P, SHAP factors| D5[(D5 ML predictions)]
  D2 --> P4((4 · Score risk))
  D3 --> P4
  D5 --> P4
  W[(D6 risk config v1..n)] --> P4
  P4 -->|score, band, SLA due| D2
  D2 --> P5((5 · Recommend<br/>remediation))
  O[OSV.dev] --> P5
  P5 --> D7[(D7 remediations)]
  U[Analyst] -->|approve / reject| P6((6 · Workflow))
  D7 --> P6
  P6 --> D7
  P6 -->|audit entry| D8[(D8 audit chain)]
  R[Rescan report] --> P1
  P1 -->|absent from same scanner scope → fixed| D2
  D2 -->|all linked findings fixed → verified| D7
  D2 --> P7((7 · Report &<br/>dashboard))
  D7 --> P7
  P7 --> U
```

## 5. Key sequence: scan → prioritise → approve → verify

```mermaid
sequenceDiagram
  autonumber
  actor A as Analyst
  participant UI as Web UI
  participant API as FastAPI
  participant ING as Ingestion
  participant ML as Model service
  participant RISK as Risk engine
  participant REM as Remediation
  participant DB as PostgreSQL
  A->>UI: upload trivy_rootfs_v1.json
  UI->>API: POST /api/v1/scans (multipart)
  API->>ING: store_upload (size, format, sha256) + process_scan
  ING->>DB: resolve asset · upsert findings by fingerprint
  ING->>ML: predict(CVE ids) → P, SHAP (cached per model version)
  ING->>RISK: score_findings (P,S,A,E,T,C → score, band, override, SLA)
  ING->>REM: generate_for_tenant (fixed versions, grouping, priority)
  ING->>DB: commit + audit + notify new Criticals
  A->>UI: Fix-First → finding detail → remediation
  UI->>API: POST /remediations/{id}/approve
  API->>DB: status=approved, audit entry (hash-chained)
  Note over A: fix applied MANUALLY in the lab, image rebuilt, rescanned
  A->>UI: upload trivy_rootfs_v3.json
  ING->>DB: open findings missing from the same scanner scope → fixed
  ING->>DB: remediation with all findings fixed → verified
```

## 6. State machines

### Finding

```mermaid
stateDiagram-v2
  [*] --> new: first seen by a scan
  new --> open
  new --> in_progress
  open --> in_progress
  in_progress --> open
  new --> false_positive
  open --> false_positive
  in_progress --> false_positive
  reopened --> false_positive
  false_positive --> open
  new --> fixed: rescan (automatic only)
  open --> fixed: rescan
  in_progress --> fixed: rescan
  reopened --> fixed: rescan
  fixed --> reopened: seen again by a later scan
  reopened --> in_progress
  reopened --> open
  open --> accepted_risk: acceptance approved (four-eyes)
  accepted_risk --> open: acceptance expires
```

`fixed` can only be set by a rescan, and requests to set it manually return HTTP 409. Accepting risk requires a justification of at least 20 characters
and an expiry of 1–365 days. Someone other than the requester must approve it.

### Remediation

```mermaid
stateDiagram-v2
  [*] --> proposed: generated by engine
  proposed --> approved: analyst/admin approval
  proposed --> rejected: with reason
  approved --> in_progress
  approved --> resolved
  approved --> proposed: approval revoked (approvers only)
  in_progress --> resolved
  in_progress --> approved
  resolved --> in_progress
  approved --> verified: all linked findings fixed by rescan
  in_progress --> verified
  resolved --> verified
```

The script/command text is returned only after approval (HTTP 403 before that). IVMP never runs it.

## 7. Risk computation

```mermaid
flowchart LR
  CVE[CVE] --> Pml["P_ml = isotonic(XGBoost)"]
  CVE --> Pep["P_epss = isotonic(EPSS)"]
  Pml --> P{{in KEV?}}
  Pep --> P
  P -->|yes| P1[P = 1.0]
  P -->|no| PB[P = 0.7·P_ml + 0.3·P_epss]
  S[S = CVSS base / 10, or scanner severity if no CVSS] --> R
  A["A = criticality / 5  (1–5)"] --> R
  E[E = exposure: internet 1.0 · dmz 0.8 · internal 0.5 · isolated 0.2] --> R
  T[T = highest of: KEV 1.0 · ransomware 0.8 · public PoC 0.6 · none 0] --> R
  C[C = Σ verified controls, max 1: virtual patch .4 · WAF .3 · segmentation .2 · EDR .1] --> R
  P1 --> R
  PB --> R
  R["raw = .30P + .15S + .20A + .15E + .20T − .15C"] --> O{{overrides}}
  O -->|KEV ∧ internet| min85[score ≥ 85]
  O -->|T=0 ∧ isolated| max64[score ≤ 64]
  O --> B[band: Critical ≥85 · High ≥65 · Medium ≥40 · Low → SLA 2/7/30/90 days]
```

Weights are versioned in `risk_configs` and edited by admins (validated: w1..w5 must sum to 1). Every edit triggers a
rescore and an audit entry.

## 8. Entity-relationship model

The core tables are shown below. The full ER diagram of all 31 tables is in [er_full.mmd](er_full.mmd), and every
column is listed in the [data dictionary](data_dictionary.md).

```mermaid
erDiagram
  tenants {
    int id PK
    varchar name
    timestamptz created_at
  }
  users {
    int id PK
    int tenant_id FK
    varchar email
    varchar full_name
    varchar hashed_password
    varchar role
    varchar team
    bool is_active
    varchar mfa_secret
    bool mfa_enabled
    int failed_logins
    timestamptz locked_until
    timestamptz last_login
    timestamptz created_at
  }
  audit_log {
    int id PK
    int tenant_id FK
    int user_id FK
    varchar user_email
    varchar action
    varchar entity_type
    varchar entity_id
    json details
    varchar ip_address
    timestamptz created_at
    varchar prev_hash
    varchar hash
  }
  assets {
    int id PK
    int tenant_id FK
    varchar name
    varchar identifier
    varchar asset_type
    varchar hostname
    varchar ip_address
    varchar os
    varchar environment
    varchar business_unit
    int owner_id FK
    varchar owner_team
    int criticality
    varchar exposure
    varchar data_classification
    varchar status
    json tags
    text notes
    double risk_score
    timestamptz first_seen
    timestamptz last_seen
  }
  scan_imports {
    int id PK
    int tenant_id FK
    varchar scanner
    varchar filename
    varchar file_sha256
    varchar stored_path
    varchar status
    text error
    json stats
    int uploaded_by FK
    varchar source
    timestamptz created_at
    timestamptz completed_at
  }
  findings {
    int id PK
    int tenant_id FK
    int asset_id FK
    varchar fingerprint
    varchar cve_id
    varchar cwe_id
    varchar title
    text description
    varchar scanner
    varchar scanner_severity
    float scanner_score
    varchar package_name
    varchar installed_version
    varchar fixed_version_scanner
    varchar ecosystem
    varchar purl
    varchar target
    int port
    varchar protocol
    json evidence
    text solution
    varchar status
    float risk_score
    varchar risk_band
    timestamptz due_date
    timestamptz first_seen
    timestamptz last_seen
    timestamptz fixed_at
    int reopen_count
    int last_scan_id FK
  }
  finding_observations {
    int id PK
    int finding_id FK
    int scan_id FK
    timestamptz seen_at
  }
  risk_scores {
    int id PK
    int finding_id FK
    float p
    float s
    float a
    float e
    float t
    float c
    varchar p_source
    json weights
    int weights_version
    float raw_score
    float final_score
    varchar band
    varchar override_rule
    bool analyst_override
    json explanation
    bool is_current
    timestamptz computed_at
  }
  risk_acceptances {
    int id PK
    int tenant_id FK
    int finding_id FK
    int requested_by FK
    text justification
    varchar status
    int approver_id FK
    text decision_note
    timestamptz expires_at
    timestamptz created_at
    timestamptz decided_at
  }
  cves {
    varchar cve_id PK
    text description
    timestamptz published
    timestamptz last_modified
    varchar vuln_status
    varchar cvss_version
    float cvss_score
    varchar cvss_vector
    varchar cvss_source_type
    varchar av
    varchar ac
    varchar pr
    varchar ui
    varchar scope
    varchar c
    varchar i
    varchar a
    json cwe_ids
    json cpe_vendors
    json cpe_products
    json cpe_ranges
    int reference_count
    json reference_urls
    varchar source
    timestamptz fetched_at
  }
  kev_entries {
    varchar cve_id PK
    varchar vendor
    varchar product
    varchar name
    date date_added
    date due_date
    bool ransomware_use
    text short_description
    text required_action
  }
  epss_scores {
    varchar cve_id PK
    date score_date PK
    float epss
    float percentile
  }
  ml_predictions {
    int id PK
    varchar cve_id
    varchar model_version
    float p_ml
    float p_epss_cal
    float epss_raw
    float p_final
    varchar source
    json top_factors
    float base_value
    timestamptz created_at
  }
  remediation_findings {
    int remediation_id PK
    int finding_id PK
  }
  remediations {
    int id PK
    int tenant_id FK
    varchar group_key
    varchar action_type
    varchar title
    varchar package_name
    varchar ecosystem
    varchar target_version
    text command
    text rollback
    text verification
    json details
    json sources
    varchar confidence
    float risk_reduction
    float effort
    float priority
    varchar status
    int approved_by FK
    timestamptz approved_at
    varchar assignee_team
    varchar ticket_key
    varchar ticket_url
    text status_note
    text script
    timestamptz created_at
    timestamptz updated_at
  }
  tenants ||--o{ users : "tenant_id"
  tenants |o--o{ audit_log : "tenant_id"
  users |o--o{ audit_log : "user_id"
  tenants ||--o{ assets : "tenant_id"
  users |o--o{ assets : "owner_id"
  users |o--o{ scan_imports : "uploaded_by"
  tenants ||--o{ scan_imports : "tenant_id"
  assets ||--o{ findings : "asset_id"
  scan_imports |o--o{ findings : "last_scan_id"
  tenants ||--o{ findings : "tenant_id"
  findings ||--o{ finding_observations : "finding_id"
  scan_imports ||--o{ finding_observations : "scan_id"
  findings ||--o{ risk_scores : "finding_id"
  users |o--o{ risk_acceptances : "approver_id"
  findings ||--o{ risk_acceptances : "finding_id"
  tenants ||--o{ risk_acceptances : "tenant_id"
  users ||--o{ risk_acceptances : "requested_by"
  findings ||--o{ remediation_findings : "finding_id"
  remediations ||--o{ remediation_findings : "remediation_id"
  tenants ||--o{ remediations : "tenant_id"
  users |o--o{ remediations : "approved_by"
```

## 9. Security design

| Concern | Control |
|---|---|
| Secrets | environment only (`.env`, never committed); production refuses `change-me` placeholders; bootstrap admin from env |
| Authentication | bcrypt; JWT access (30 min) + refresh (7 d); optional TOTP MFA; lockout after 5 failures for 15 min; timing-equalised login |
| Authorisation | 5 roles (admin, analyst, developer, auditor, executive) × permission matrix; developers see only their own/team assets; scoped API keys (hash stored, plaintext shown once) |
| Integrity / accountability | append-only audit log with SHA-256 hash chain (`GET /api/v1/audit/verify`) |
| Input handling | upload size limit, format detection, `defusedxml` for XML, CSV export formula-injection guard |
| Web | CSP, X-Frame-Options DENY, nosniff, no-referrer, no-store; nginx overwrites X-Forwarded-For |
| Remediation safety | recommendations only; script text gated behind approval; `verified` only by rescan; no command execution |
| Scanning ethics | lab allow-list (`lab/targets.txt`) enforced by `lab/scripts/_guard.sh`; isolated Docker network |
