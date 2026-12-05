# ADR-005: Time-based splits adjusted to data availability

KEV dates are meaningful from 2022 (after the Nov-2021 bulk load) and EPSS history starts 2021-04-14.
Monthly snapshot dates t (first of each month):
- Train: 2022-01 .. 2024-06
- Validation (calibration, threshold, blend weight, model selection): 2024-07 .. 2025-06
- Test (reported once): 2025-07 .. last month with a complete 30-day label window

Negatives are randomly subsampled per snapshot (rate stored with the data) and every negative row
carries weight 1/rate, so calibration and all evaluation metrics are unbiased estimates on the full population.
