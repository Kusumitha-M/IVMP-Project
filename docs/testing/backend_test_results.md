# Backend test results

_Generated 2026-12-05 09:54 UTC by `scripts/gen_test_report.py` from the JUnit output of a real run (database: SQLite, Python 3.12.2, Windows)._

**Summary:** 68 passed, 0 failed, 0 errors, 0 skipped – pytest: `68 passed in 59.22s`

| # | Module | Test case | Purpose | Result | Time (s) |
|---|---|---|---|---|---|
| 1 | integration.test_api | `test_login_me_and_bad_password` | login me and bad password | ✅ pass | 7.46 |
| 2 | integration.test_api | `test_account_lockout` | account lockout | ✅ pass | 2.65 |
| 3 | integration.test_api | `test_refresh_token` | refresh token | ✅ pass | 1.68 |
| 4 | integration.test_api | `test_mfa_flow` | mfa flow | ✅ pass | 2.13 |
| 5 | integration.test_api | `test_rbac_matrix` | rbac matrix | ✅ pass | 2.74 |
| 6 | integration.test_api | `test_developer_sees_only_owned_assets` | developer sees only owned assets | ✅ pass | 4.07 |
| 7 | integration.test_api | `test_full_workflow_upload_score_remediate_verify` | full workflow upload score remediate verify | ✅ pass | 3.88 |
| 8 | integration.test_api | `test_override_and_acceptance_four_eyes` | override and acceptance four eyes | ✅ pass | 4.14 |
| 9 | integration.test_api | `test_risk_config_versioning_and_validation` | risk config versioning and validation | ✅ pass | 3.43 |
| 10 | integration.test_api | `test_dashboard_sla_reports_audit` | dashboard sla reports audit | ✅ pass | 4.09 |
| 11 | integration.test_api | `test_api_key_upload_and_ci_gate` | api key upload and ci gate | ✅ pass | 3.52 |
| 12 | integration.test_api | `test_admin_user_management` | admin user management | ✅ pass | 1.97 |
| 13 | integration.test_api | `test_escalation_to_critical_notifies_and_records_skipped_channels` | A finding that becomes Critical through re-classification (no new scan) triggers an alert. | ✅ pass | 3.92 |
| 14 | integration.test_ingestion_pipeline | `test_v1_import_creates_asset_findings_scores_and_remediations` | v1 import creates asset findings scores and remediations | ✅ pass | 1.78 |
| 15 | integration.test_ingestion_pipeline | `test_reimport_is_idempotent` | reimport is idempotent | ✅ pass | 1.88 |
| 16 | integration.test_ingestion_pipeline | `test_log4shell_observed_in_kev_gets_p_1` | log4shell observed in kev gets p 1 | ✅ pass | 2.28 |
| 17 | integration.test_ingestion_pipeline | `test_rescan_verification_loop_is_scoped_to_scanned_ecosystems` | rescan verification loop is scoped to scanned ecosystems | ✅ pass | 2.40 |
| 18 | integration.test_ingestion_pipeline | `test_regression_reopens_fixed_finding` | regression reopens fixed finding | ✅ pass | 2.08 |
| 19 | integration.test_ingestion_pipeline | `test_remediation_verified_when_all_linked_findings_fixed` | remediation verified when all linked findings fixed | ✅ pass | 1.75 |
| 20 | integration.test_ingestion_pipeline | `test_sbom_import_stores_components` | sbom import stores components | ✅ pass | 0.04 |
| 21 | integration.test_ingestion_pipeline | `test_sbom_attaches_to_same_asset_as_trivy_fs_scan` | sbom attaches to same asset as trivy fs scan | ✅ pass | 0.25 |
| 22 | integration.test_ingestion_pipeline | `test_bad_upload_rejected` | bad upload rejected | ✅ pass | 0.02 |
| 23 | unit.test_config | `test_production_rejects_placeholder_secret_key` | production rejects placeholder secret key | ✅ pass | 0.00 |
| 24 | unit.test_config | `test_production_rejects_placeholder_admin_and_db_password` | production rejects placeholder admin and db password | ✅ pass | 0.00 |
| 25 | unit.test_config | `test_development_allows_placeholders_and_production_accepts_real_values` | development allows placeholders and production accepts real values | ✅ pass | 0.00 |
| 26 | unit.test_config | `test_secret_key_minimum_length` | secret key minimum length | ✅ pass | 0.00 |
| 27 | unit.test_nlp | `test_extract_fixed_version_patterns` | extract fixed version patterns | ✅ pass | 0.00 |
| 28 | unit.test_nlp | `test_analyse_structured_record` | analyse structured record | ✅ pass | 0.00 |
| 29 | unit.test_risk_scoring | `test_blend_matches_synopsis_examples` | blend matches synopsis examples | ✅ pass | 0.00 |
| 30 | unit.test_risk_scoring | `test_worked_example_vuln_a_critical` | worked example vuln a critical | ✅ pass | 0.00 |
| 31 | unit.test_risk_scoring | `test_worked_example_vuln_b_low` | worked example vuln b low | ✅ pass | 0.00 |
| 32 | unit.test_risk_scoring | `test_worked_example_vuln_c_high` | worked example vuln c high | ✅ pass | 0.00 |
| 33 | unit.test_risk_scoring | `test_kev_internet_override_forces_critical` | kev internet override forces critical | ✅ pass | 0.00 |
| 34 | unit.test_risk_scoring | `test_isolated_no_exploit_capped_at_medium` | isolated no exploit capped at medium | ✅ pass | 0.00 |
| 35 | unit.test_risk_scoring | `test_score_is_clamped_to_0_100` | score is clamped to 0 100 | ✅ pass | 0.00 |
| 36 | unit.test_risk_scoring | `test_band_boundaries[100-Critical]` | band boundaries | ✅ pass | 0.00 |
| 37 | unit.test_risk_scoring | `test_band_boundaries[85-Critical]` | band boundaries | ✅ pass | 0.00 |
| 38 | unit.test_risk_scoring | `test_band_boundaries[84.9-High]` | band boundaries | ✅ pass | 0.00 |
| 39 | unit.test_risk_scoring | `test_band_boundaries[65-High]` | band boundaries | ✅ pass | 0.00 |
| 40 | unit.test_risk_scoring | `test_band_boundaries[64.9-Medium]` | band boundaries | ✅ pass | 0.00 |
| 41 | unit.test_risk_scoring | `test_band_boundaries[40-Medium]` | band boundaries | ✅ pass | 0.00 |
| 42 | unit.test_risk_scoring | `test_band_boundaries[39.9-Low]` | band boundaries | ✅ pass | 0.00 |
| 43 | unit.test_risk_scoring | `test_band_boundaries[0-Low]` | band boundaries | ✅ pass | 0.00 |
| 44 | unit.test_risk_scoring | `test_component_scales` | component scales | ✅ pass | 0.00 |
| 45 | unit.test_risk_scoring | `test_asset_aggregation` | asset aggregation | ✅ pass | 0.00 |
| 46 | unit.test_risk_scoring | `test_weight_validation` | weight validation | ✅ pass | 0.00 |
| 47 | unit.test_versions | `test_compare[1.10-1.9-pypi-1]` | compare | ✅ pass | 0.00 |
| 48 | unit.test_versions | `test_compare[2.0.0rc1-2.0.0-pypi--1]` | compare | ✅ pass | 0.00 |
| 49 | unit.test_versions | `test_compare[1.0.post1-1.0-pypi-1]` | compare | ✅ pass | 0.00 |
| 50 | unit.test_versions | `test_compare[4.17.21-4.17.4-npm-1]` | compare | ✅ pass | 0.00 |
| 51 | unit.test_versions | `test_compare[1.0.0-alpha-1.0.0-npm--1]` | compare | ✅ pass | 0.00 |
| 52 | unit.test_versions | `test_compare[1.0.0-alpha.1-1.0.0-alpha.beta-npm--1]` | compare | ✅ pass | 0.00 |
| 53 | unit.test_versions | `test_compare[v1.20.3-v1.9.9-go-1]` | compare | ✅ pass | 0.00 |
| 54 | unit.test_versions | `test_compare[2.17.1-2.15.0-maven-1]` | compare | ✅ pass | 0.00 |
| 55 | unit.test_versions | `test_compare[2.0-beta9-2.0-maven--1]` | compare | ✅ pass | 0.00 |
| 56 | unit.test_versions | `test_compare[2.0-rc1-2.0-beta9-maven-1]` | compare | ✅ pass | 0.00 |
| 57 | unit.test_versions | `test_compare[1.0-SNAPSHOT-1.0-maven--1]` | compare | ✅ pass | 0.00 |
| 58 | unit.test_versions | `test_compare[1:1.0-2.0-debian-1]` | compare | ✅ pass | 0.00 |
| 59 | unit.test_versions | `test_compare[3.0.2-0ubuntu1.15-3.0.2-0ubuntu1.9-ubuntu-1]` | compare | ✅ pass | 0.00 |
| 60 | unit.test_versions | `test_compare[1.0~rc1-1.0-debian--1]` | compare | ✅ pass | 0.00 |
| 61 | unit.test_versions | `test_compare[2.36.1-8+deb11u1-2.36.1-8-debian-1]` | compare | ✅ pass | 0.00 |
| 62 | unit.test_versions | `test_compare[1.2.3-4.el8-1.2.3-10.el8-rhel--1]` | compare | ✅ pass | 0.00 |
| 63 | unit.test_versions | `test_compare[1:1.0-1-2.0-1-rpm-1]` | compare | ✅ pass | 0.00 |
| 64 | unit.test_versions | `test_compare[1.1.1t-r0-1.1.1s-r3-alpine-1]` | compare | ✅ pass | 0.00 |
| 65 | unit.test_versions | `test_compare[3.0.14-r0-3.0.14-r1-alpine--1]` | compare | ✅ pass | 0.00 |
| 66 | unit.test_versions | `test_in_range_osv_semantics` | in range osv semantics | ✅ pass | 0.00 |
| 67 | unit.test_versions | `test_sort_and_parse_fixed` | sort and parse fixed | ✅ pass | 0.00 |
| 68 | unit.test_versions | `test_normalise_ecosystem` | normalise ecosystem | ✅ pass | 0.01 |
