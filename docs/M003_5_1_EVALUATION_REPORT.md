# TRACEGUARD M003.5.1 — Evaluation & Audit Summary Report (`H-03`, `H-04`, `H-05`, `H-06`, `H-07`)

**Provider:** `DeterministicOnlyProvider`  
**TraceBench Version:** `v1.5` (immutable; **89** total records, **85** evaluated, **4** excluded remote spec-only)  
**New M003.5.1 Audit Manifests:** `level_c_audit_report_v1_5_1.json`, `level_d_v2_audit_report_v1_5_1.json`, `sdk_registry_audit_v1_5_1.json`, `leakage_audit_v1_5_1.json`, `m003_5_1_readiness_report.json`

---

## 1. M003.5.1 Remediation Verification Metrics

| Audit Domain | Artifact (`data/manifests/`) | Observed Numerator / Denominator | Status |
|---|---|---|---|
| **Level-C Artifact Authenticity (`H-01`, `H-03`)** | `level_c_audit_report_v1_5_1.json` | **4 / 4** GitHub issues `AUTHENTICATED` (HTTP 200 + raw SHA-256 + excerpt match) | Clean |
| **Level-C Confirmed Breakage (`H-02`, `H-03`)** | `level_c_audit_report_v1_5_1.json` | **0 / 4** verified (`3` downgraded uncertain due to spec lag / missing post-removal commit; `1` rejected HTTP 403 permission failure) | Conservative (`0`) |
| **Level-D Migration Regression (`H-04`)** | `level_d_v2_audit_report_v1_5_1.json` | **6 / 10** confirmed Stripe migrations (`0` downgraded, `1` rejected non-ancestor, `3` uncertain controls) | Preserved |
| **SDK Registry Verification (`H-06`)** | `sdk_registry_audit_v1_5_1.json` | **1,227 / 1,227** entries verified (`148` `VERIFIED_DIRECT` + `1,079` `VERIFIED_GENERATED`; `11 / 11` source files SHA-1/SHA-256 verified; `0` failed entries; `1,069 / 1,227` carry `sdk_version="HEAD"` label pinned by 40-hex commit SHA) | Clean |
| **Leakage Audit (`H-07`)** | `leakage_audit_v1_5_1.json` | **20 / 20** dimensions (`PASS`, `STRICT_INDEPENDENT`, `0` violations) | Reconciled |
| **Held-Out Empirical Coverage (`H-05`)** | `m003_5_1_readiness_report.json` | **0 / 24** verified Level-C and **0 / 24** verified Level-D inside `test_quarantined` | **`NO-GO / FROZEN`** |

---

## 2. Preserved `v1.5` Evaluation Baseline

Historical `v1.5` evaluation artifacts remain untouched on disk (`semantic_impact_eval_report_v1_5.json`, `semantic_impact_eval_report_v1_5_dev.json`, `semantic_impact_eval_report_v1_5_test.json`):
- `total_input_records`: `89` (`eligible_evaluated_records = 85`: `83` consumer-paired + `2` local spec-only; `4` excluded remote Twilio spec-only records in `dev_val`).
- `level_c_evaluation_metrics`: `verified_level_c_rate = 0 / 4 (0.0)`, `level_c_precision = 0 / 0 (UNDEFINED_ZERO_DENOMINATOR)`.
- `level_d_evaluation_metrics`: `confirmed_migration_rate = 6 / 10 (0.6)`, `partial_or_non_migration_rejection_rate = 4 / 10 (0.4)` — with **all 6 confirmed cases inside `dev_train`** (see `M003_5_1_HELD_OUT_READINESS.md`).
- `sdk_mapping_metrics`: `verified_sdk_mapping_ratio = 1,227 / 1,227 (1.0)`.
