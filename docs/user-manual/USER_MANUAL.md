# IVMP – User manual

IVMP collects the results of your vulnerability scanners and works out which findings matter most, from:
- how likely the vulnerability is to be exploited (machine learning plus threat intelligence);
- how important and how exposed the affected asset is.

It then recommends a fix. People decide and apply every fix. IVMP never changes a system by itself.

Screenshots are from the bundled demo, which uses real Trivy scans of the lab application `lab-app`.

---

## 1. Roles

| Role | Typical user | Can |
|---|---|---|
| **Admin** | platform owner | everything, including users, API keys, risk weights and audit export |
| **Analyst** | security analyst | import scans, classify assets, triage findings, override scores, approve or reject remediations, decide risk acceptances (not their own), run anomaly detection, read the audit log |
| **Developer** | asset owner / engineer | see **only assets they or their team own**, upload scans, update remediation progress, request risk acceptance |
| **Auditor** | internal audit / GRC | read-only access to findings, assets, remediation, reports, audit log, users and configuration |
| **Executive** | management | overview, SLA, reports and the ML model page |

The left-hand menu only shows the pages your role can open.

## 2. Signing in

![Login](../screenshots/01_login.png)

1. Enter your e-mail address and password. If MFA is enabled, you're then asked for the 6-digit code from your authenticator app.
2. Five wrong passwords lock the account for 15 minutes. An admin can unlock it under Administration → Users.
3. To change your password or set up MFA, use the account options in the top bar.
   - Setting up MFA shows a QR code. Confirm it with a first code.
4. Sessions renew automatically while you work. *Sign out* ends the session in this browser.

## 3. Key ideas in 60 seconds

| Term | Meaning in IVMP |
|---|---|
| **Finding** | one vulnerability (CVE or scanner rule) on one asset, e.g. *CVE-2021-44228 in log4j-core on lab-app* |
| **Risk score 0–100** | `100 × clamp(0.30·P + 0.15·S + 0.20·A + 0.15·E + 0.20·T − 0.15·C)` |
| **P** | exploit likelihood: calibrated ML prediction blended with calibrated EPSS (P = 1 if the CVE is in CISA KEV) |
| **S / A / E** | CVSS severity / asset criticality / network exposure |
| **T / C** | threat-intelligence boost (KEV, ransomware, public exploit) / verified compensating controls |
| **Band & SLA** | Critical ≥ 85 (fix in 2 days) · High ≥ 65 (7) · Medium ≥ 40 (30) · Low (90) |
| **Override rules** | known-exploited (KEV) **and** internet-facing → at least 85. No threat intel **and** isolated → at most 64. |

Every number on a finding page can be recomputed by hand from the components shown.

---

## 4. Overview

![Overview](../screenshots/02_overview.png)

- **Tiles:** organisation risk, open findings, Critical count, KEV-listed findings, overdue (SLA), assets, unclassified assets.
- **Open findings by risk band** and **Risk score distribution:** use *Show table* under any chart for exact values.
- **Open findings – last 30 days:** a trend line.
- **Fix first:** the ten highest-risk open findings.
- **Remediation pipeline:** how many fixes are proposed, approved, in progress, resolved, verified or rejected.
- **Threat-intelligence feeds & model:** when each feed was last loaded and which ML model is active.
  A feed marked *stale* needs a refresh (Threat intelligence page, or ask an admin).

*Organisation risk* combines all assets as `1 − Π(1 − asset risk/100)`. It stays at 100 while any asset has a
Critical finding, and it falls only when those findings are fixed.

## 5. Fix First

![Fix First](../screenshots/03_fix_first.png)

The prioritised work list: open findings sorted by risk score. Each row explains **why** it ranks there. Examples:
- "Listed in CISA KEV";
- "Override rule: kev_internet_facing_forced_critical";
- "High asset criticality (+20.0)".

Click a row to open the finding.

## 6. Vulnerabilities (findings list)

- Filter by status, band, scanner, *KEV only*, *Overdue*, or search text (CVE, title, package, asset). The asset page links here pre-filtered to that asset. Click a column header to sort.
- **Export CSV** downloads the current filter. Cells are protected against spreadsheet formula injection.
- **Statuses:**
  - `new` → `open` → `in_progress`;
  - `false_positive`, which needs a reason;
  - `accepted_risk`, through a risk acceptance;
  - `fixed`, which is **set only by a rescan**. You cannot mark a finding fixed by hand.
  - `reopened`, when a fixed finding appears again in a later scan.

## 7. Finding detail

![Finding detail](../screenshots/04_finding_detail_log4shell.png)

| Panel | What it shows |
|---|---|
| **Risk** | score, band, status, SLA due date, first/last seen |
| **Score breakdown** | the formula with this finding's numbers, and a bar per component (points contributed) |
| **Exploit likelihood (P)** | P used in the score and its source (model blend, model only, EPSS fallback, observed in KEV), calibrated model probability, calibrated and raw EPSS |
| **Why (SHAP)** | the features that raised (red) or lowered (blue) the model's prediction for this CVE, in log-odds |
| **Threat intelligence** | CISA KEV entry (date added, ransomware use, required action), EPSS history, public exploits, CWE, MITRE ATT&CK techniques (via CWE → CAPEC; the first 12 are shown, *+N more* expands) |
| **Remediation** | the recommended fix covering this finding and its approval status |
| **Details** | asset context, package, installed and fixed versions, location, scanner, NVD CVSS vector, description |
| **History** | every status change and every scan that observed the finding |

![SHAP explanation](../screenshots/05_finding_detail_shap.png)

Actions in the header (your role must allow them):
- **Change status:** with a reason.
- **Override score:** an analyst sets a score with a justification. The original stays visible, and *Clear override* restores it.
- **Accept risk…:** see section 12.

## 8. Assets

![Asset detail](../screenshots/06_asset_detail.png)

Assets are created automatically by scan imports (status *unclassified*: criticality 3, exposure *internal*). They
can also be added by hand. **Classify new assets first**, because criticality and exposure drive A and E:

| Field | Values |
|---|---|
| Criticality | 1 (low) … 5 (business-critical) |
| Exposure | internet · dmz · internal · isolated |
| Environment, owner team, owner | used for reporting and developer scoping |
| Verified controls | WAF, segmentation, EDR, virtual patch. These lower the score through C. |

Saving rescores all of the asset's findings immediately. The asset page also shows:
- its aggregated risk;
- open findings by band;
- detected services and components (SBOM).

## 9. Scans

![Scans](../screenshots/07_scans.png)

1. Click **Upload** and choose a report. The format is detected automatically.
   - Supported formats: Trivy JSON, Nmap XML, OWASP ZAP JSON, OpenVAS XML, Nessus, CSV, CycloneDX and SPDX SBOM.
2. Processing does the following:
   - parses and normalises the findings;
   - matches or creates the asset;
   - removes duplicates;
   - enriches each finding with threat intelligence;
   - predicts exploit likelihood and scores the risk;
   - generates remediations;
   - notifies about new Critical findings.
3. The history shows each import with its statistics:
   - new, merged duplicates and reopened findings;
   - findings **verified fixed**.

**Rescans close findings automatically.** IVMP marks an open finding `fixed` when a later report meets all three conditions:
- it comes from the *same scanner*;
- it covers the *same asset*;
- it covers the finding's *ecosystem*: a Python-package scan never closes a Java finding, for example.

The finding no longer appears in that report. Run scans only against systems you are authorised to test.

## 10. Remediation

![Remediation list and what-if](../screenshots/08_remediation_whatif.png)

IVMP groups findings by fix. Example: *Upgrade urllib3 1.23 → 2.8.0 (resolves 12 CVEs on 1 asset)*. Each
recommendation shows:
- the action type (upgrade, configuration, restrict exposure, compensating control);
- the target version, checked against the installed version and the advisories;
- a confidence level: `verified` (confirmed against OSV.dev affected ranges), `partial` (some CVEs have no released fix), or `scanner_only` (taken from the scanner, not independently confirmed);
- a priority = expected risk reduction ÷ effort.

**What-if:** select remediations to see how much open risk they would remove before you approve anything.

![Remediation detail](../screenshots/09_remediation_detail.png)

The workflow, with **every step done by a person**:

1. **Approve** (analyst/admin), with an optional note, or **Reject**, with a reason.
2. After approval, the **command / instructions** text becomes visible. IVMP never executes it. Apply the change in
   your normal change process, for example in the lab: edit the requirements, rebuild the image.
3. Track progress: `in_progress` → `resolved`. Developers can update this for their own assets.
4. Upload the rescan. When every linked finding is fixed, the remediation becomes **verified** automatically.
5. Optional: **Create Jira ticket**. This needs the Jira settings; otherwise the button reports that Jira isn't configured.

## 11. SLA monitoring

![SLA](../screenshots/10_sla.png)

This page shows open findings per band against their due dates (2 / 7 / 30 / 90 days from first seen), the overdue
list, and how much time is left. When a finding is due soon or overdue, the daily job sends notifications.

## 12. Risk acceptance

![Risk acceptance](../screenshots/14_risk_acceptance.png)

When a finding can't be fixed yet:
1. On the finding, choose **Accept risk…**.
2. Write a justification of at least 20 characters and choose a duration of 1–365 days.
3. **A different person** (analyst/admin) approves or rejects the request. This is the four-eyes rule: you cannot approve your own request.
4. Once approved, the finding becomes `accepted_risk` and leaves the open counts. When the acceptance expires it
   returns to `open` automatically.

## 13. Threat intelligence

![Threat intelligence](../screenshots/11_intel.png)

- Feed status and record counts for KEV, EPSS, Exploit-DB, CWE, CAPEC and NVD; analysts can trigger a sync.
- **CVE lookup:** everything IVMP knows about a CVE.
- **EPSS movers:** CVEs in your environment whose EPSS changed most since the previous file.

## 14. ML model

![ML model](../screenshots/12_ml_model.png)

This page describes the model that produces P:
- its target: *will this CVE be added to CISA KEV within 30 days?*;
- the dataset;
- the comparison of four algorithms;
- the EPSS and CVSS baselines;
- bootstrap 95 % confidence intervals;
- precision-recall, calibration and global SHAP plots;
- the predictions for CVEs in your environment.

How to read it:
- Probabilities are small because new KEV additions are rare. **Rank** matters more than the absolute value.
- The model only *ranks*. The final decision combines it with asset context and human judgement.
- The listed limitations, such as KEV under-counting exploitation and vendor bias, are part of the result. Read them.

## 15. Reports

![Reports](../screenshots/13_reports.png)

- **Executive PDF:** risk posture, bands, top risks, SLA, remediation progress.
- **Remediation CSV:** for change planning.
- **Findings CSV:** from the Vulnerabilities page.
- **Trend:** open findings and fixes over time.
- **Compliance mapping:** which IVMP evidence supports ISO/IEC 27001:2022 (A.8.8, A.8.15, A.5.15/A.8.2) and NIST CSF 2.0 controls.

## 16. Notifications

The bell in the top bar counts unread in-app notifications, for example new Critical findings and SLA warnings.
If an admin has configured them, the same alerts are also sent by e-mail or Slack. The *Deliveries* tab shows the
status of each one: sent, failed, or skipped because it isn't configured.

## 17. Administration (admin; auditors read-only)

![Users](../screenshots/17_admin_users.png)

| Tab | Purpose |
|---|---|
| **Users** | create users, assign roles and teams, deactivate, unlock |
| **API keys** | keys for automation, with scopes `scans:upload`, `scans:read`, `findings:read`, `gate:check`. The key is shown **once**; only its hash is stored. Revoke keys you no longer use. |
| **Audit log** | every security-relevant action. *Verify chain* checks the SHA-256 hash chain (any edited or deleted entry is detected). Export to CSV. |
| **Risk configuration** | weights w1–w6 and SLA days. Saving creates a new version (w1–w5 must sum to 1) and rescores all findings. |
| **Anomalies** | Isolation Forest over each asset's daily activity (new findings, new High/Critical, reopened, new services). It needs ≥ 30 days of history; acknowledge reviewed alerts. |
| **System** | environment, database, task backend, model, and which integrations are configured |

![Audit](../screenshots/15_audit.png) ![Risk configuration](../screenshots/16_risk_config.png)

## 18. CI/CD security gate

Pipelines can stop a build that adds serious vulnerabilities:

```bash
export IVMP_URL=https://ivmp.example.internal  IVMP_API_KEY=…      # key with scans:upload + gate:check
trivy fs --format json -o trivy.json .
python scripts/ivmp_gate.py trivy.json --fail-on-band High        # exit 0 pass · 1 fail · 2 error
```

The gate fails when the scan's open findings reach the chosen band or include a CISA KEV CVE. Use `--no-fail-on-kev` to
turn off the KEV rule. The output lists the blocking findings.

## 19. Good practice

- Classify every new asset (criticality, exposure, owner) right after its first scan.
- Work from **Fix First**, and read the *why* and the SHAP panel before you approve.
- Approve one remediation group at a time, apply it through change management, and rescan to verify it.
- Override scores or accept risk only with a clear, auditable justification.
- Scan only authorised systems.
