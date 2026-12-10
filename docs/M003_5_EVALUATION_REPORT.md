# TraceBench v1.5 Evaluation Report (DeterministicOnlyProvider)

Generated reproducibly offline via `uv run python scripts/run_m003_5_eval.py`. Full artifacts:
- `data/manifests/semantic_impact_eval_report_v1_5.json` (`all`, `n = 85` evaluated, `4` remote spec-only excluded)
- `data/manifests/semantic_impact_eval_report_v1_5_dev.json` (`dev`, `n = 61` evaluated, `4` remote spec-only excluded)
- `data/manifests/semantic_impact_eval_report_v1_5_test.json` (`test_quarantined`, `n = 24` evaluated, `0` excluded)

## 1. Core Aggregate Metrics with Exact Denominators & 95% Wilson CIs

| Metric | All (`n=85`) | Dev (`n=61`) | Test Quarantined (`n=24`) |
|---|---|---|---|
| `breaking_precision` | `58/59 = 0.9831` `[0.9100, 0.9970]` | `41/42 = 0.9762` `[0.8768, 0.9958]` | `17/17 = 1.0` `[0.8157, 1.0]` *(inconc)* |
| `breaking_recall` | `58/60 = 0.9667` `[0.8864, 0.9908]` | `41/43 = 0.9535` `[0.8454, 0.9872]` | `17/17 = 1.0` `[0.8157, 1.0]` *(inconc)* |
| `breaking_f1` | `116/119 = 0.9748` `[0.9285, 0.9914]` | `82/85 = 0.9647` `[0.9013, 0.9879]` | `34/34 = 1.0` `[0.8985, 1.0]` |
| `consumer_impact_precision` | `44/44 = 1.0` `[0.9197, 1.0]` | `31/31 = 1.0` `[0.8897, 1.0]` | `13/13 = 1.0` `[0.7719, 1.0]` *(inconc)* |
| `consumer_impact_recall` | `44/68 = 0.6471` `[0.5284, 0.7500]` | `31/52 = 0.5962` `[0.4607, 0.7184]` | `13/16 = 0.8125` `[0.5699, 0.9341]` *(inconc)* |
| `abstention_accuracy` | `79/83 = 0.9518` `[0.8825, 0.9811]` | `57/59 = 0.9661` `[0.8846, 0.9907]` | `22/24 = 0.9167` `[0.7415, 0.9768]` *(inconc)* |
| `evidence_precision` | `411/411 = 1.0` `[0.9907, 1.0]` | `306/306 = 1.0` `[0.9876, 1.0]` | `105/105 = 1.0` `[0.9647, 1.0]` |
| `evidence_recall` | `150/153 = 0.9804` `[0.9439, 0.9933]` | `115/118 = 0.9746` `[0.9279, 0.9913]` | `35/35 = 1.0` `[0.9011, 1.0]` |
| `json_validity` | `85/85 = 1.0` `[0.9568, 1.0]` | `61/61 = 1.0` `[0.9408, 1.0]` | `24/24 = 1.0` `[0.8620, 1.0]` *(inconc)* |

## 2. Workstream-Specific M003.5 Metrics (`semantic_impact_eval_report_v1_5.json`)

| Category | Metric | Value | 95% Wilson CI | Status |
|---|---|---|---|---|
| **Level-D Migrations** | `confirmed_migration_rate` | `6/10 = 0.6000` | `[0.3127, 0.8318]` | `DEFINED` *(inconc)* |
| **Level-D Migrations** | `partial_or_non_migration_rejection_rate` | `4/10 = 0.4000` | `[0.1682, 0.6873]` | `DEFINED` *(inconc)* |
| **Level-D Migrations** | `expected_confirmed_recall` | `6/6 = 1.0` | `[0.6097, 1.0]` | `DEFINED` *(inconc)* |
| **Level-D Migrations** | `expected_confirmed_precision` | `6/6 = 1.0` | `[0.6097, 1.0]` | `DEFINED` *(inconc)* |
| **Level-C Breakages** | `verified_level_c_rate` | `0/4 = 0.0` | `[0.0, 0.4899]` | `DEFINED` *(inconc)* |
| **Level-C Breakages** | `downgraded_spec_lag_or_incomplete_rate` | `4/4 = 1.0` | `[0.5101, 1.0]` | `DEFINED` *(inconc)* |
| **Level-C Breakages** | `level_c_precision` | `0/0 = None` | `N/A` | `UNDEFINED_ZERO_DENOMINATOR` |
| **SDK Mapping** | `verified_sdk_mapping_ratio` | `1227/1227 = 1.0` | `[0.9969, 1.0]` | `DEFINED` |
| **SDK Mapping** | `ambiguous_sdk_exclusion_rate` | `0/1227 = 0.0` | `[0.0, 0.0031]` | `DEFINED` |

## 3. Cohort & Language Breakdown (`all`, `n = 85`)

| Cohort (`n`) | `breaking_precision` | `breaking_recall` | `consumer_impact_precision` | `consumer_impact_recall` | `abstention_accuracy` |
|---|---|---|---|---|---|
| `synthetic_authored` (`n=21`) | `15/16 = 0.9375` | `15/17 = 0.8824` | `11/11 = 1.0` | `11/18 = 0.6111` | `20/21 = 0.9524` |
| `synthetic_controlled_oracle` (`n=15`) | `11/11 = 1.0` | `11/11 = 1.0` | `9/9 = 1.0` | `9/13 = 0.6923` | `15/15 = 1.0` |
| `real_source_static` (`n=30`) | `23/23 = 1.0` | `23/23 = 1.0` | `17/17 = 1.0` | `17/26 = 0.6538` | `29/30 = 0.9667` |
| `real_source_observed_migration` (`n=6`) | `6/6 = 1.0` | `6/6 = 1.0` | `6/6 = 1.0` | `6/6 = 1.0` | `6/6 = 1.0` |
| `uncertain_and_unverified` (`n=11`) | `3/3 = 1.0` | `3/3 = 1.0` | `1/1 = 1.0` | `1/5 = 0.2000` | `9/11 = 0.8182` |
| `spec_only` (`n=2`) | `0/0 = None` | `0/0 = None` | `0/0 = None` | `0/0 = None` | `0/0 = None` |

| Language | `consumer_impact_precision` | `consumer_impact_recall` | `abstention_accuracy` |
|---|---|---|---|
| `javascript` | `9/9 = 1.0` | `9/12 = 0.7500` | `15/15 = 1.0` |
| `python` | `15/15 = 1.0` | `15/27 = 0.5556` | `28/31 = 0.9032` |
| `typescript` | `20/20 = 1.0` | `20/29 = 0.6897` | `36/37 = 0.9730` |

## 4. Eligibility & Exclusion Reconciliation (`evaluation_eligibility_v1_5.json`)

- Total `TraceBench v1.5` records: `89` (`37` `dev_train`, `28` `dev_val`, `24` `test_quarantined`).
- Evaluated locally: `85` (`83` consumer-paired + `2` local spec-only `dev_val` controls).
- Excluded: `4` remote upstream spec-only Twilio records (`remote_upstream_spec_only_no_local_fixture_or_consumer`).
- Zero duplicate IDs; identical eligibility rules across `dev` and `test_quarantined`.
