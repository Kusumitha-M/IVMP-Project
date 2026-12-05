# REST API endpoints

_Generated from the FastAPI app (76 operations). Interactive docs: `/api/docs`. Machine-readable: [openapi.json](openapi.json)._

Authentication: `Authorization: Bearer <access token>` (from `POST /api/v1/auth/login`) or `X-API-Key` for API keys (scopes `scans:upload`, `scans:read`, `findings:read`, `gate:check`).

## admin

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/anomalies` | Anomalies | anomaly:read |
| POST | `/api/v1/anomalies/run` | Run Anomalies | anomaly:run |
| POST | `/api/v1/anomalies/{alert_id}/ack` | Ack | anomaly:run |
| GET | `/api/v1/audit` | Audit | audit:read |
| GET | `/api/v1/audit/export.csv` | Audit Export | audit:read |
| GET | `/api/v1/audit/verify` | Audit Verify | audit:read |
| POST | `/api/v1/gate/check` | Gate | gate:check |
| GET | `/api/v1/notifications` | Notifications | notifications:read |
| GET | `/api/v1/notifications/deliveries` | Deliveries | config:read |
| POST | `/api/v1/notifications/read` | Mark Read | notifications:read |
| GET | `/api/v1/system/info` | System Info | config:read |

## assets

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/assets` | List Assets | assets:read |
| POST | `/api/v1/assets` | Create Asset | assets:write |
| DELETE | `/api/v1/assets/{asset_id}` | Decommission | assets:write |
| GET | `/api/v1/assets/{asset_id}` | Get Asset | assets:read |
| PATCH | `/api/v1/assets/{asset_id}` | Update Asset | assets:write |
| PUT | `/api/v1/assets/{asset_id}/controls` | Set Controls | assets:write |

## auth

| Method | Path | Summary | Permission |
|---|---|---|---|
| POST | `/api/v1/auth/login` | Login | public |
| GET | `/api/v1/auth/me` | Me | authenticated |
| POST | `/api/v1/auth/mfa/disable` | Mfa Disable | authenticated |
| POST | `/api/v1/auth/mfa/enable` | Mfa Enable | authenticated |
| POST | `/api/v1/auth/mfa/setup` | Mfa Setup | authenticated |
| POST | `/api/v1/auth/password` | Change Password | authenticated |
| POST | `/api/v1/auth/refresh` | Refresh | authenticated |

## dashboard

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/dashboard/overview` | Overview | dashboard:read |
| GET | `/api/v1/intel/cves/{cve_id}` | Cve Lookup | intel:read |
| GET | `/api/v1/intel/epss-movers` | Epss Movers | intel:read |
| GET | `/api/v1/intel/feeds` | Feeds | intel:read |
| POST | `/api/v1/intel/sync` | Sync | intel:sync |
| GET | `/api/v1/ml/model` | Ml Model | ml:read |
| GET | `/api/v1/ml/plots/{name}` | Ml Plot | ml:read |
| GET | `/api/v1/ml/predictions` | Predictions | ml:read |
| GET | `/api/v1/ml/registry` | Registry | ml:read |
| GET | `/api/v1/ml/report` | Ml Report | ml:read |
| GET | `/api/v1/sla` | Sla | sla:read |

## findings

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/findings` | List Findings | findings:read |
| GET | `/api/v1/findings/export.csv` | Export Csv | findings:read |
| GET | `/api/v1/findings/fix-first` | Fix First | findings:read |
| GET | `/api/v1/findings/stats/summary` | Stats | findings:read |
| GET | `/api/v1/findings/{finding_id}` | Finding Detail | findings:read |
| POST | `/api/v1/findings/{finding_id}/accept-risk` | Request Acceptance | risk_acceptance:request |
| DELETE | `/api/v1/findings/{finding_id}/override` | Clear Override | findings:override |
| POST | `/api/v1/findings/{finding_id}/override` | Override Score | findings:override |
| POST | `/api/v1/findings/{finding_id}/status` | Change Status | findings:write |

## remediation

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/remediations` | List Remediations | remediation:read |
| POST | `/api/v1/remediations/regenerate` | Regenerate | remediation:approve |
| GET | `/api/v1/remediations/stats/summary` | Summary | remediation:read |
| POST | `/api/v1/remediations/what-if` | What If | remediation:read |
| GET | `/api/v1/remediations/{rem_id}` | Get Remediation | remediation:read |
| POST | `/api/v1/remediations/{rem_id}/approve` | Approve | remediation:approve |
| POST | `/api/v1/remediations/{rem_id}/reject` | Reject | remediation:approve |
| GET | `/api/v1/remediations/{rem_id}/script` | Script | remediation:read |
| POST | `/api/v1/remediations/{rem_id}/status` | Set Status | remediation:update |
| POST | `/api/v1/remediations/{rem_id}/ticket` | Create Ticket | remediation:approve |

## reports

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/reports/executive.pdf` | Executive Pdf | reports:read |
| GET | `/api/v1/reports/remediation.csv` | Remediation Csv | reports:read |
| GET | `/api/v1/reports/summary` | Summary | reports:read |
| GET | `/api/v1/reports/trend` | Trend | reports:read |

## risk

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/risk-acceptances` | List Acceptances | findings:read |
| POST | `/api/v1/risk-acceptances/{acc_id}/decision` | Decide | remediation:approve |
| GET | `/api/v1/risk/config` | Get Config | dashboard:read |
| PUT | `/api/v1/risk/config` | Set Config | config:write |
| POST | `/api/v1/risk/rescore` | Rescore | findings:override |

## scans

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/scans` | List Scans | scans:read |
| POST | `/api/v1/scans` | Upload | scans:upload |
| GET | `/api/v1/scans/formats` | Formats | scans:read |
| GET | `/api/v1/scans/{scan_id}` | Get Scan | scans:read |
| POST | `/api/v1/scans/{scan_id}/reprocess` | Reprocess | scans:upload |

## system

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/health` | Health | public |

## users

| Method | Path | Summary | Permission |
|---|---|---|---|
| GET | `/api/v1/api-keys` | List Keys | users:write |
| POST | `/api/v1/api-keys` | Create Key | users:write |
| DELETE | `/api/v1/api-keys/{key_id}` | Revoke Key | users:write |
| GET | `/api/v1/roles` | Roles | users:read |
| GET | `/api/v1/users` | List Users | users:read |
| POST | `/api/v1/users` | Create User | users:write |
| PATCH | `/api/v1/users/{user_id}` | Update User | users:write |
