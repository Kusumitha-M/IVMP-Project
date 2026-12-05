# ADR-001: ML target is "KEV inclusion within 30 days" (a proxy for exploitation)

**Status:** Accepted (2026-12-05)

## Context
The synopsis (section 6.4.1) asks the model to predict exploitation in the wild within 30 days.
Actual exploitation is never fully observable. The only public, dated ground truth is the CISA
Known Exploited Vulnerabilities (KEV) catalogue.

## Decision
- The model predicts **P(CVE is added to CISA KEV within 30 days of the observation date t)**.
- The training population at each snapshot date t contains CVEs that were **published before t and
  not yet in KEV at t**. CVEs already in KEV are handled by the risk engine (T = 1.0, P = 1.0, override).
- In code, UI and report the output is labelled "P(KEV ≤ 30d)", explained as a proxy for exploitation.

## Known limitations (must appear in the report)
1. Under-counting: KEV requires a CVE ID, reliable evidence of exploitation and remediation guidance.
   Exploited-but-unlisted CVEs appear as negatives (positive-unlabelled data).
2. Selection bias towards products used by US federal agencies (BOD 22-01).
3. Timing lag: `dateAdded` is after first exploitation, sometimes long after.
4. The November 2021 launch bulk-load (dateAdded 2021-11-03) carries no timing information; snapshots start in 2022.
5. Extreme rarity of positives per 30-day window.
6. NVD returns *current* CVSS/CWE values, not historical ones (minor leakage, documented).

## Consequences
Measured precision is a lower bound; recall is "recall relative to KEV". The evaluation report includes
a per-vendor-group breakdown to make the selection bias visible.
