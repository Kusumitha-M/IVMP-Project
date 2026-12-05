# ML Evaluation Report – kev30-xgboost-202612050807

Generated 2026-12-05T08:07:37+00:00 by `python -m ivmp_ml.train`. All numbers below are produced by the
pipeline on real public data (NVD, CISA KEV, FIRST EPSS, Exploit-DB); nothing is hand-entered.

## Target
P(CVE added to CISA KEV within 30 days of observation date) - proxy for exploitation (ADR-001)

## Dataset
- CVEs: 272503 (published 2021-01-01 .. 2026-12-04)
- KEV catalogue: 2026.12.04 (1814 entries)
- Snapshot rows: 237691 (negatives subsampled at 0.04, weight 1/rate)

| Split | Snapshot range | Rows | Positives | Weighted population |
|---|---|---|---|---|
| train | 2022-01-01 .. 2024-06-01 | 62133 | 185 | 1548885 |
| validation | 2024-07-01 .. 2025-06-01 | 54340 | 107 | 1355932 |
| test | 2025-07-01 .. latest | 121218 | 183 | 3026058 |

## Model comparison (isotonic-calibrated on validation)

| Model | Val PR-AUC | Test PR-AUC | Test ROC-AUC | Test Brier | Test top-5% | Test top-10% | Test P/R/F1 @val-F1 threshold |
|---|---|---|---|---|---|---|---|
| logreg | 0.0115 | 0.0064 | 0.8528 | 0.0001 | 0.4590 | 0.5792 | 0.0099 / 0.0109 / 0.0104 |
| random_forest | 0.0031 | 0.0021 | 0.8736 | 0.0001 | 0.5738 | 0.6557 | 0.0155 / 0.0601 / 0.0246 |
| xgboost **(selected)** | 0.0040 | 0.0022 | 0.8570 | 0.0001 | 0.5355 | 0.6503 | 0.0157 / 0.0546 / 0.0244 |
| lightgbm | 0.0019 | 0.0012 | 0.8681 | 0.0001 | 0.5519 | 0.6448 | 0.0046 / 0.0656 / 0.0086 |

## EPSS handling and baselines (test period, ADR-002)

| Variant | PR-AUC | ROC-AUC | Brier | top-5% | top-10% | per-snapshot top-5% |
|---|---|---|---|---|---|---|
| cvss_score_calibrated | 0.0002 | 0.7207 | 0.0001 | 0.1530 | 0.2514 | 0.0982 |
| epss_raw | 0.0003 | 0.6742 | 0.0070 | 0.3169 | 0.3825 | 0.3472 |
| epss_calibrated | 0.0003 | 0.6725 | 0.0001 | 0.3060 | 0.3825 | 0.3042 |
| ml_only | 0.0022 | 0.8570 | 0.0001 | 0.5355 | 0.6503 | 0.4973 |
| blend_0.7_0.3 (deployed P) | 0.0205 | 0.8790 | 0.0001 | 0.5902 | 0.6885 | 0.5976 |
| blend_learned_w=0.85 | 0.0207 | 0.8824 | 0.0001 | 0.5902 | 0.6831 | 0.6042 |
| ml_with_epss_feature (variant A) | 0.0044 | 0.8656 | 0.0001 | 0.5519 | 0.6721 | 0.5683 |

CVSS ≥ 7 policy on the test period: flags 52.2% of the population, precision 0.0001, recall 0.863, F1 0.0002.
Learned blend weight on validation (variant D): w_ml = 0.85.

## Vendor-group breakdown (selection bias check)

| Group | Rows | Positives | PR-AUC | ROC-AUC | top-5% |
|---|---|---|---|---|---|
| top15_kev_vendors | 21693 | 62 | 0.0017 | 0.8323 | 0.4677 |
| other_vendors | 99525 | 121 | 0.0029 | 0.8623 | 0.5537 |

## Global SHAP importance (top 20, mean |SHAP| in log-odds)

- Age of the CVE (`age_days_log`): 0.8710
- Integrity impact (`impact_i`): 0.3413
- CVSS base score (`cvss_score`): 0.3321
- Vendor's exploitation history (KEV) (`vendor_kev_prior_log`): 0.2190
- Operating system (`cat_os`): 0.1848
- Number of affected products (`n_products`): 0.1591
- User interaction required (`ui_required`): 0.1529
- Description length (`desc_len_log`): 0.1399
- Confidentiality impact (`impact_c`): 0.1206
- Unauthenticated / remote attacker (`txt_unauth`): 0.1197
- Other weakness type (`cwe_other`): 0.0890
- Time since first public exploit (`days_since_exploit_log`): 0.0807
- Denial of service (`txt_dos`): 0.0719
- Weakness CWE-89 (`cwe_89`): 0.0670
- Privileges required (`pr_level`): 0.0417
- Weakness CWE-416 (`cwe_416`): 0.0298
- Enterprise server software (`cat_server`): 0.0270
- Network attack vector (`av_N`): 0.0243
- Weakness CWE-863 (`cwe_863`): 0.0238
- Local attack vector (`av_L`): 0.0234

Plots: `ml/reports/kev30-xgboost-202612050807/pr_curves.png`, `calibration.png`, `shap_global.png`.

## Interpretation notes
- Metrics are weighted by 1/sampling-rate so they estimate full-population values.
- Precision is a lower bound: KEV under-counts exploitation (ADR-001).
- Calibrated probabilities are small because new KEV additions are rare in any 30-day window.
