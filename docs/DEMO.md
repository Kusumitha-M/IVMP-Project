# IVMP – Demonstration guide (15-step end-to-end flow)

This demo shows the whole loop on **real data**, in about 15 minutes:

> scan → normalise → enrich → predict → explain → score → prioritise → recommend → **human approval** →
> manual fix in the lab → rescan → automatic verification → dashboard and reports update

The scanner reports are real Trivy 0.77.0 scans of the deliberately outdated lab application, `lab-app`:

| Version | Content | Report files (`backend/tests/fixtures/real/`) |
|---|---|---|
| v1 | Flask 1.0, Jinja2 2.10, urllib3 1.23, PyYAML 5.3, requests 2.19.1, Werkzeug 0.15.3, **log4j-core 2.14.1 (Log4Shell)** | `trivy_fs_lab-app_v1.json`, `trivy_rootfs_lab-app_v1.json`, `cyclonedx_lab-app_v1.json` |
| v2partial | pins chosen in 2025; newer CVEs still affect them | `…_v2partial.json` |
| v3 | the analyst-approved IVMP recommendations applied by hand | `…_v3.json` (0 vulnerabilities) |

The lab app itself lives in `lab/app` (`v1/`, `v2/`, `v3/` requirement sets). With Docker you can rebuild and rescan
it yourself (`lab/scripts/build_lab_app.sh`, `run_trivy.sh`). Without Docker, use the bundled reports.

---

## 0. Preparation (once, ≈ 10 min)

1. Install IVMP (`docs/INSTALL.md`). Download the threat-intel files into `ml/data/raw` with
   `python -m ivmp_ml.collect feeds`. For NVD, see INSTALL §5.
2. Put the demo passwords in your environment. Never in the repository:
   ```bash
   export IVMP_BOOTSTRAP_ADMIN_PASSWORD='…'     # admin
   export IVMP_E2E_ANALYST_PASSWORD='…'         # analyst created in step 1
   ```
3. Create a **fresh** demo instance:
   - new SQLite database;
   - threat intelligence;
   - NVD;
   - API on port 8000.
   ```bash
   bash scripts/demo_reset.sh 8000
   ```
4. In a second terminal, start the UI and open http://localhost:5173:
   ```bash
   cd frontend && npm run dev
   ```

Two ways to present: **A. click through the UI** (below), or **B. run the scripted validation**, which performs the
same 15 steps through the API and writes JSON evidence (section B).

---

## A. Click-through script

| # | Do this | Point out |
|---|---|---|
| 1 | Sign in as **admin**. Administration → Users → create `analyst@ivmp.local` (role *Analyst*). Sign out and sign in as the analyst. | RBAC: the analyst's menu has no user management. Login lockout, MFA (My account). |
| 2 | **Scans → Upload** `trivy_fs_lab-app_v1.json`, `trivy_rootfs_lab-app_v1.json`, `cyclonedx_lab-app_v1.json` | Format auto-detected (Trivy, CycloneDX). Each import is stored with its SHA-256. |
| 3 | Look at the scan history statistics | 36 + 8 findings parsed and normalised. The SBOM adds 8 components to the **same** asset. |
| 4 | **Assets** → `lab-app` (status *unclassified*) → edit: criticality **5**, exposure **internet**, environment lab, owner team platform | One asset, 44 open findings / 44 CVEs. Saving rescores immediately. A **notification** reports that findings became Critical. |
| 5 | **Fix First** → open **CVE-2021-44228** | Threat intel: in CISA KEV since 2021-12-10, ransomware use, EPSS, public exploits, CWE → ATT&CK techniques. |
| 6 | Same page, *Exploit likelihood (P)* panel | P = 1.0 because the CVE is observed in KEV. Open a non-KEV finding (e.g. urllib3 CVE-2023-43804) to show `0.7 × calibrated model + 0.3 × calibrated EPSS`. |
| 7 | *Why (SHAP)* chart on that finding | Per-CVE explanation: red raises the likelihood, blue lowers it. *Show table* gives the exact values. |
| 8 | *Score breakdown* | Hand-checkable formula with this finding's numbers. Override rule `kev_internet_facing_forced_critical`. |
| 9 | **Fix First** list | Ranked by risk, with the reasons per row (KEV, override, exploit likelihood, asset criticality). |
| 10 | **Remediation** | Grouped, version-checked fixes, e.g. *Upgrade log4j-core 2.14.1 → 2.25.4 (resolves 8 CVEs)*, *urllib3 1.23 → 2.8.0 (12 CVEs)*. Select a few → **What-if**. |
| 11 | Open the log4j remediation → **Approve** (note: "lab change approved") → the command text appears | Human in the loop. Before approval, the script endpoint returns 403. IVMP never executes anything. Approve the other upgrade groups too. |
| 12 | *(outside IVMP)* Apply the approved versions in the lab: `lab/app/v3/requirements.txt` + log4j 2.25.4 → `bash lab/scripts/build_lab_app.sh v3` → rescan | The fix is manual, in the isolated lab only (`lab/RULES.md`). Without Docker, the v3 reports are that rescan. |
| 13 | **Scans → Upload** `trivy_fs_lab-app_v3.json` and `trivy_rootfs_lab-app_v3.json` | Findings absent from the same scanner's rescan → **fixed**. Remediations with all findings fixed → **verified**. |
| 14 | **Overview** | Open findings and bands drop to 0. Organisation risk 100 → 0. Remediation pipeline shows *verified*. |
| 15 | **Reports** → Executive PDF; Vulnerabilities → Export CSV; Administration → Audit log → **Verify chain** | Every action above is in the hash-chained audit log, and the chain verifies. |

Optional extras:
- **CI gate:**
  ```bash
  python scripts/ivmp_gate.py backend/tests/fixtures/real/trivy_rootfs_lab-app_v1.json
  ```
  This fails, exit 1, with the 2 KEV Criticals. It needs an API key with `scans:upload` and `gate:check`.
- **Risk acceptance:** request it as the analyst, then approve it as the admin (four-eyes).
- **ML model page:** baselines, confidence intervals, calibration.
- **Partial fix:** upload the `v2partial` reports instead of v3. Only the findings that really disappeared close; the
  rest stay open, because newer CVEs affect the 2025 pins.

---

## B. Scripted validation (same 15 steps, JSON evidence)

With the instance from step 0 running:

```bash
export IVMP_URL=http://127.0.0.1:8000
python backend/scripts/e2e_validation.py --phase 1          # steps 1–11, writes docs/evidence/e2e_phase1.json
#   (prints the approved target versions; apply them in the lab, rebuild, rescan)
python backend/scripts/e2e_validation.py --phase 2 \
  --rescan backend/tests/fixtures/real/trivy_fs_lab-app_v3.json backend/tests/fixtures/real/trivy_rootfs_lab-app_v3.json
#   steps 12–15, writes e2e_phase2.json, executive_report.pdf, findings_export.csv, approved_targets.json
```

Each step prints `[PASS]`/`[FAIL]` with its evidence. The recorded results of the last run are in
[`docs/evidence/`](evidence/) and summarised in the final report.

Browser walkthrough (generates the screenshots in `docs/screenshots/`):

```bash
cd frontend
PLAYWRIGHT_BROWSERS_PATH=<browsers dir> npx playwright test     # needs the UI on :5173 and the same env passwords
```

## Resetting

Run `bash scripts/demo_reset.sh 8000` again. It asks before deleting the previous demo data directory
(`YES=1` skips the question).
