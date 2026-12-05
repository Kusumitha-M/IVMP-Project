# Data dictionary

_Generated from the SQLAlchemy models by `scripts/gen_docs_artifacts.py`._

## `tenants`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| name | varchar | no |  |  |
| created_at | timestamptz | no |  |  |

Unique: (name)

## `users`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| email | varchar | no |  |  |
| full_name | varchar | no |  |  |
| hashed_password | varchar | no |  |  |
| role | varchar | no |  |  |
| team | varchar | yes |  |  |
| is_active | bool | no |  |  |
| mfa_secret | varchar | yes |  |  |
| mfa_enabled | bool | no |  |  |
| failed_logins | int | no |  |  |
| locked_until | timestamptz | yes |  |  |
| last_login | timestamptz | yes |  |  |
| created_at | timestamptz | no |  |  |

## `api_keys`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| name | varchar | no |  |  |
| prefix | varchar | no |  |  |
| key_hash | varchar | no |  |  |
| scopes | json | no |  |  |
| created_by | int | yes | FK | users.id |
| created_at | timestamptz | no |  |  |
| last_used | timestamptz | yes |  |  |
| revoked | bool | no |  |  |

Unique: (key_hash)

## `audit_log`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | yes | FK | tenants.id |
| user_id | int | yes | FK | users.id |
| user_email | varchar | yes |  |  |
| action | varchar | no |  |  |
| entity_type | varchar | yes |  |  |
| entity_id | varchar | yes |  |  |
| details | json | no |  |  |
| ip_address | varchar | yes |  |  |
| created_at | timestamptz | no |  |  |
| prev_hash | varchar | no |  |  |
| hash | varchar | no |  |  |

## `notifications`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| channel | varchar | no |  |  |
| recipient | varchar | yes |  |  |
| event | varchar | no |  |  |
| subject | varchar | no |  |  |
| body | text | no |  |  |
| status | varchar | no |  |  |
| error | text | yes |  |  |
| dedup_key | varchar | yes |  |  |
| is_read | bool | no |  |  |
| created_at | timestamptz | no |  |  |
| sent_at | timestamptz | yes |  |  |

## `assets`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| name | varchar | no |  |  |
| identifier | varchar | no |  |  |
| asset_type | varchar | no |  |  |
| hostname | varchar | yes |  |  |
| ip_address | varchar | yes |  |  |
| os | varchar | yes |  |  |
| environment | varchar | no |  |  |
| business_unit | varchar | yes |  |  |
| owner_id | int | yes | FK | users.id |
| owner_team | varchar | yes |  |  |
| criticality | int | no |  |  |
| exposure | varchar | no |  |  |
| data_classification | varchar | yes |  |  |
| status | varchar | no |  |  |
| tags | json | no |  |  |
| notes | text | yes |  |  |
| risk_score | double | no |  |  |
| first_seen | timestamptz | no |  |  |
| last_seen | timestamptz | no |  |  |

Unique: (tenant_id, identifier)

## `asset_controls`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| asset_id | int | no | FK | assets.id |
| control_type | varchar | no |  |  |
| verified | bool | no |  |  |
| notes | varchar | yes |  |  |

Unique: (asset_id, control_type)

## `asset_services`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| asset_id | int | no | FK | assets.id |
| port | int | no |  |  |
| protocol | varchar | no |  |  |
| state | varchar | no |  |  |
| service | varchar | yes |  |  |
| product | varchar | yes |  |  |
| version | varchar | yes |  |  |
| first_seen | timestamptz | no |  |  |
| last_seen | timestamptz | no |  |  |

Unique: (asset_id, port, protocol)

## `sbom_documents`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| asset_id | int | no | FK | assets.id |
| format | varchar | no |  |  |
| spec_version | varchar | yes |  |  |
| component_count | int | no |  |  |
| created_at | timestamptz | no |  |  |

## `sbom_components`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| sbom_id | int | no | FK | sbom_documents.id |
| name | varchar | no |  |  |
| version | varchar | yes |  |  |
| ecosystem | varchar | yes |  |  |
| purl | varchar | yes |  |  |

## `scan_imports`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| scanner | varchar | no |  |  |
| filename | varchar | no |  |  |
| file_sha256 | varchar | no |  |  |
| stored_path | varchar | no |  |  |
| status | varchar | no |  |  |
| error | text | yes |  |  |
| stats | json | no |  |  |
| uploaded_by | int | yes | FK | users.id |
| source | varchar | no |  |  |
| created_at | timestamptz | no |  |  |
| completed_at | timestamptz | yes |  |  |

## `findings`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| asset_id | int | no | FK | assets.id |
| fingerprint | varchar | no |  |  |
| cve_id | varchar | yes |  |  |
| cwe_id | varchar | yes |  |  |
| title | varchar | no |  |  |
| description | text | yes |  |  |
| scanner | varchar | no |  |  |
| scanner_severity | varchar | yes |  |  |
| scanner_score | float | yes |  |  |
| package_name | varchar | yes |  |  |
| installed_version | varchar | yes |  |  |
| fixed_version_scanner | varchar | yes |  |  |
| ecosystem | varchar | yes |  |  |
| purl | varchar | yes |  |  |
| target | varchar | yes |  |  |
| port | int | yes |  |  |
| protocol | varchar | yes |  |  |
| evidence | json | no |  |  |
| solution | text | yes |  |  |
| status | varchar | no |  |  |
| risk_score | float | no |  |  |
| risk_band | varchar | no |  |  |
| due_date | timestamptz | yes |  |  |
| first_seen | timestamptz | no |  |  |
| last_seen | timestamptz | no |  |  |
| fixed_at | timestamptz | yes |  |  |
| reopen_count | int | no |  |  |
| last_scan_id | int | yes | FK | scan_imports.id |

Unique: (tenant_id, fingerprint)

## `finding_observations`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| finding_id | int | no | FK | findings.id |
| scan_id | int | no | FK | scan_imports.id |
| seen_at | timestamptz | no |  |  |

## `finding_events`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| finding_id | int | no | FK | findings.id |
| from_status | varchar | yes |  |  |
| to_status | varchar | no |  |  |
| reason | varchar | yes |  |  |
| user_id | int | yes | FK | users.id |
| created_at | timestamptz | no |  |  |

## `risk_scores`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| finding_id | int | no | FK | findings.id |
| p | float | no |  |  |
| s | float | no |  |  |
| a | float | no |  |  |
| e | float | no |  |  |
| t | float | no |  |  |
| c | float | no |  |  |
| p_source | varchar | no |  |  |
| weights | json | no |  |  |
| weights_version | int | no |  |  |
| raw_score | float | no |  |  |
| final_score | float | no |  |  |
| band | varchar | no |  |  |
| override_rule | varchar | yes |  |  |
| analyst_override | bool | no |  |  |
| explanation | json | no |  |  |
| is_current | bool | no |  |  |
| computed_at | timestamptz | no |  |  |

## `score_overrides`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| finding_id | int | no | FK | findings.id |
| user_id | int | no | FK | users.id |
| score | float | no |  |  |
| justification | text | no |  |  |
| feedback | varchar | yes |  |  |
| active | bool | no |  |  |
| created_at | timestamptz | no |  |  |

## `risk_acceptances`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| finding_id | int | no | FK | findings.id |
| requested_by | int | no | FK | users.id |
| justification | text | no |  |  |
| status | varchar | no |  |  |
| approver_id | int | yes | FK | users.id |
| decision_note | text | yes |  |  |
| expires_at | timestamptz | no |  |  |
| created_at | timestamptz | no |  |  |
| decided_at | timestamptz | yes |  |  |

## `scoring_configs`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| version | int | no |  |  |
| weights | json | no |  |  |
| sla_days | json | no |  |  |
| is_active | bool | no |  |  |
| created_by | int | yes | FK | users.id |
| created_at | timestamptz | no |  |  |

## `anomaly_alerts`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| asset_id | int | no | FK | assets.id |
| day | timestamptz | no |  |  |
| score | float | no |  |  |
| features | json | no |  |  |
| message | varchar | no |  |  |
| acknowledged | bool | no |  |  |
| created_at | timestamptz | no |  |  |

## `cves`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| cve_id | varchar | no | PK |  |
| description | text | no |  |  |
| published | timestamptz | yes |  |  |
| last_modified | timestamptz | yes |  |  |
| vuln_status | varchar | yes |  |  |
| cvss_version | varchar | yes |  |  |
| cvss_score | float | yes |  |  |
| cvss_vector | varchar | yes |  |  |
| cvss_source_type | varchar | yes |  |  |
| av | varchar | yes |  |  |
| ac | varchar | yes |  |  |
| pr | varchar | yes |  |  |
| ui | varchar | yes |  |  |
| scope | varchar | yes |  |  |
| c | varchar | yes |  |  |
| i | varchar | yes |  |  |
| a | varchar | yes |  |  |
| cwe_ids | json | no |  |  |
| cpe_vendors | json | no |  |  |
| cpe_products | json | no |  |  |
| cpe_ranges | json | no |  |  |
| reference_count | int | no |  |  |
| reference_urls | json | no |  |  |
| source | varchar | no |  |  |
| fetched_at | timestamptz | no |  |  |

## `kev_entries`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| cve_id | varchar | no | PK |  |
| vendor | varchar | yes |  |  |
| product | varchar | yes |  |  |
| name | varchar | yes |  |  |
| date_added | date | no |  |  |
| due_date | date | yes |  |  |
| ransomware_use | bool | no |  |  |
| short_description | text | yes |  |  |
| required_action | text | yes |  |  |

## `epss_scores`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| cve_id | varchar | no | PK |  |
| score_date | date | no | PK |  |
| epss | float | no |  |  |
| percentile | float | no |  |  |

## `exploits`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| cve_id | varchar | no |  |  |
| source | varchar | no |  |  |
| source_id | varchar | no |  |  |
| title | varchar | yes |  |  |
| date_published | date | yes |  |  |
| exploit_type | varchar | yes |  |  |
| verified | bool | no |  |  |
| is_metasploit | bool | no |  |  |

Unique: (source, source_id, cve_id)

## `cwe_entries`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| cwe_id | varchar | no | PK |  |
| name | varchar | no |  |  |
| capec_ids | json | no |  |  |

## `capec_attack_map`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| capec_id | varchar | no |  |  |
| capec_name | varchar | yes |  |  |
| technique_id | varchar | no |  |  |
| technique_name | varchar | no |  |  |

## `feed_status`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| feed | varchar | no | PK |  |
| last_attempt | timestamptz | yes |  |  |
| last_success | timestamptz | yes |  |  |
| records | int | no |  |  |
| version | varchar | yes |  |  |
| last_error | text | yes |  |  |

## `osv_cache`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| key | varchar | no | PK |  |
| payload | json | no |  |  |
| fetched_at | timestamptz | no |  |  |

## `ml_predictions`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| cve_id | varchar | no |  |  |
| model_version | varchar | no |  |  |
| p_ml | float | yes |  |  |
| p_epss_cal | float | yes |  |  |
| epss_raw | float | yes |  |  |
| p_final | float | no |  |  |
| source | varchar | no |  |  |
| top_factors | json | no |  |  |
| base_value | float | yes |  |  |
| created_at | timestamptz | no |  |  |

Unique: (cve_id, model_version)

## `model_registry`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| version | varchar | no | PK |  |
| algorithm | varchar | no |  |  |
| created_at | timestamptz | no |  |  |
| metrics | json | no |  |  |
| metadata_json | json | no |  |  |
| path | varchar | no |  |  |
| is_active | bool | no |  |  |

## `remediation_findings`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| remediation_id | int | no | PK | remediations.id |
| finding_id | int | no | PK | findings.id |

## `remediations`

| Column | Type | Null | Key | References |
|---|---|---|---|---|
| id | int | no | PK |  |
| tenant_id | int | no | FK | tenants.id |
| group_key | varchar | no |  |  |
| action_type | varchar | no |  |  |
| title | varchar | no |  |  |
| package_name | varchar | yes |  |  |
| ecosystem | varchar | yes |  |  |
| target_version | varchar | yes |  |  |
| command | text | yes |  |  |
| rollback | text | yes |  |  |
| verification | text | yes |  |  |
| details | json | no |  |  |
| sources | json | no |  |  |
| confidence | varchar | no |  |  |
| risk_reduction | float | no |  |  |
| effort | float | no |  |  |
| priority | float | no |  |  |
| status | varchar | no |  |  |
| approved_by | int | yes | FK | users.id |
| approved_at | timestamptz | yes |  |  |
| assignee_team | varchar | yes |  |  |
| ticket_key | varchar | yes |  |  |
| ticket_url | varchar | yes |  |  |
| status_note | text | yes |  |  |
| script | text | yes |  |  |
| created_at | timestamptz | no |  |  |
| updated_at | timestamptz | no |  |  |
