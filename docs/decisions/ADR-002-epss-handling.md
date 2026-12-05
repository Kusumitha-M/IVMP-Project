# ADR-002: EPSS is not an ML feature; it enters P once, calibrated, via the synopsis 0.7/0.3 blend

**Status:** Accepted (2026-12-05)

## Problem
The synopsis uses EPSS both as a model feature and in `P = 0.7 x ML + 0.3 x EPSS`.
1. Double counting: an ML output that already uses EPSS would receive EPSS a second time.
2. Different targets: EPSS estimates exploitation *activity* in 30 days; our model estimates *KEV inclusion*
   in 30 days (a much rarer event). Averaging probabilities of different events is not meaningful.
3. Already-KEV CVEs are outside the model's training population.

## Decision
```
if CVE in KEV at scoring time:   P = 1.0                      (observed, not predicted)
else:
    P_ml       = calibrated output of a model trained WITHOUT EPSS features
    P_epss_cal = isotonic calibration of EPSS onto the KEV-30 target (fitted on training snapshots)
    P          = 0.7 * P_ml + 0.3 * P_epss_cal                 (synopsis weights unchanged)
fallbacks: no model -> P = P_epss_cal (or raw EPSS if no calibrator); no EPSS -> P = P_ml;
           neither -> documented CVSS/exploit heuristic; non-CVE finding -> CWE/severity rule table
```

## Validation
All of these are evaluated on the same held-out test period and reported: CVSS>=7 rule, raw EPSS,
calibrated EPSS, P_ml, the 0.7/0.3 blend, ML *with* EPSS as a feature (variant A) and a blend weight
learned on validation (variant D). Metrics: PR-AUC, ROC-AUC, Brier, calibration, top-N coverage.

## Consequences
Calibrated P is small for most CVEs because the event is rare, so P mostly matters for "hot" CVEs.
The synopsis's own sensitivity analysis (6.5.5) quantifies this. Public PoC is both an ML feature and
T = 0.6; this is intentional (T is an explicit business-policy boost) and is documented.
