# TRACEGUARD — M003.7.1 Consumer-Impact Metric Contract (R2)

**Artifacts:** [eval_report_v1_6_1_remediated.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6_1_remediated.json), [eval_report_v1_6_1_test_quarantined.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6_1_test_quarantined.json)  
**Implementation:** [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py), [independent_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/independent_eval.py)

---

## 1. Metric Contract Defect Fixed

In M003.6 ([eval_v1_6.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_v1_6.py)), `pred_consumer_impact` required:
- `confidence_status == CONFIRMED_REFERENCE`, **and**
- `change_category == ChangeCategory.BREAKING`, **and**
- `semantic_confidence != SemanticConfidenceLevel.NO_IMPACT`.

However, the ground-truth positive check tested only `expected_consumer_impact == CONFIRMED_REFERENCE`, which included **17 non-breaking or uncertain records** in `all` (`2` in `test_quarantined`: `ora_15_removed_required_param_uncertain_js` and `real_11_github_grants_deprecated_py`) where a deterministic engine correctly refuses to emit a `BREAKING` consumer impact.

---

## 2. Three Separated Consumer-Impact Contracts

R2 preserves historical `v1.6` outputs untouched and separates consumer analysis into three non-conflated metrics computed strictly over consumer-paired records (`92` in `all`, `32` in `test_quarantined`):

1. **Breaking-Only Consumer Impact (`breaking_only_consumer_impact` — Primary):**
   - Expected positive: `expected_breaking == True AND expected_consumer_impact == CONFIRMED_REFERENCE`.
   - Predicted positive: `CONFIRMED_REFERENCE AND ChangeCategory.BREAKING AND semantic_confidence != NO_IMPACT`.
2. **All-Change Operation-Reference Linkage (`all_change_operation_reference`):**
   - Expected positive: `expected_consumer_impact == CONFIRMED_REFERENCE` (breaking + non-breaking + uncertain specs).
   - Predicted positive: `CONFIRMED_REFERENCE` on target operation(s) regardless of breakingness.
3. **Legacy Confounded Metric (`legacy_v1_6_confounded_consumer_impact`):**
   - Retained solely for reproducibility parity with historical `eval_report_v1_6*.json`.

### Top-Level Metric Re-Computation Summary

| Slice | Metric Contract | TP | FP | FN | TN | Precision (Wilson 95% CI) | Recall (Wilson 95% CI) | F1 |
|---|---|---|---|---|---|---|---|---|
| **All** (`N=92` paired) | Breaking-Only Impact | 47 | 0 | 10 | 35 | `47/47 = 1.0000` (`0.9244–1.0000`) | `47/57 = 0.8246` (`0.7063–0.9018`) | `0.9038` |
| **All** (`N=92` paired) | All-Change Op-Reference | 69 | 0 | 5 | 18 | `69/69 = 1.0000` (`0.9473–1.0000`) | `69/74 = 0.9324` (`0.8514–0.9708`) | `0.9650` |
| **All** (`N=92` paired) | Legacy `v1.6` Confounded | 47 | 0 | 27 | 18 | `47/47 = 1.0000` (`0.9244–1.0000`) | `47/74 = 0.6351` (`0.5213–0.7356`) | `0.7769` |
| **Test** (`N=32` paired) | Breaking-Only Impact | 16 | 0 | 3 | 13 | `16/16 = 1.0000` (`0.8064–1.0000`, `N<30`) | `16/19 = 0.8421` (`0.6243–0.9448`, `N<30`) | `0.9143` |
| **Test** (`N=32` paired) | All-Change Op-Reference | 18 | 0 | 3 | 11 | `18/18 = 1.0000` (`0.8241–1.0000`, `N<30`) | `18/21 = 0.8571` (`0.6536–0.9502`, `N<30`) | `0.9231` |
| **Test** (`N=32` paired) | Legacy `v1.6` Confounded | 16 | 0 | 5 | 11 | `16/16 = 1.0000` (`0.8064–1.0000`, `N<30`) | `16/21 = 0.7619` (`0.5491–0.8937`, `N<30`) | `0.8649` |

- **Semantic control sensitivity (`v14_case_05_req_body_supplied_safe_py`):** This fixture has `expected_breaking=True` on the contract and `expected_consumer_impact=CONFIRMED_REFERENCE`, yet the consumer safely supplies the required property (`NO_IMPACT`). Excluding it as a secondary sensitivity check yields breaking-only impact recall `47/56 = 0.8393` (`all`).

---

## 3. Exact Miss Decomposition (All 92 Paired Records)

- **17 non-breaking/uncertain `CONFIRMED_REFERENCE` records excluded from breaking-only denominator:** `case_02`, `ora_08`, `ora_10`, `ora_11`, `ora_15` (`test`), `real_11` (`test`), `v14_case_03`, `v14_case_09`, `m032_twilio_..._4ba1aa`, `m032_resend_*` (all 6), and `m032_figma_files_*` (2). On **all 17**, the engine confirmed operation linkage (`predicted_operation_reference_confirmed = True`), proving zero operation-linking errors on non-breaking diffs.
- **5 true unlinked operation-reference misses (`all_change_operation_reference` FN):** `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a`, `m036_mig_openai_creador_js`, `m035_iss_slack_cli_channels_py`, `m036_mig_slack_machine_py`, `m036_mig_slack_botkit_ts`.
- **5 breaking-only misses where operation reference WAS confirmed (`pred_ref=True`, `pred_brk_impact=False`):** `case_05_type_change_ts`, `case_13_false_negative_optional_prop_py`, `m032_figma_variables_rest_v1_heygen_com_hyperfra_72f34b`, `v14_case_04_nested_destructure_breaking_js`, `v14_case_05_req_body_supplied_safe_py` (intended safe control).

---

## 4. Breakdowns by Provider, Ecosystem, and Stratum

### By Ecosystem Language (`all` / `test_quarantined`)

| Language | All `n` | All Brk-Only Recall | All Op-Ref Recall | Test `n` | Test Brk-Only Recall | Test Op-Ref Recall |
|---|---|---|---|---|---|---|
| `typescript` | 40 | `22/25 = 0.8800` | `31/32 = 0.9688` | 16 | `11/12 = 0.9167` | `11/12 = 0.9167` |
| `python` | 35 | `16/21 = 0.7619` | `26/29 = 0.8966` | 9 | `3/5 = 0.6000` | `4/6 = 0.6667` |
| `javascript` | 17 | `9/11 = 0.8182` | `12/13 = 0.9231` | 7 | `2/2 = 1.0000` | `3/3 = 1.0000` |
| `none` (spec-only) | 2 (excl. 4 Twilio remote) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | 0 | `0/0` | `0/0` |

### By Stratum (`all` / `test_quarantined`)

| Stratum | All `n` | All Brk-Only Recall | All Op-Ref Recall | All Legacy Recall | Test `n` | Test Brk-Only Recall |
|---|---|---|---|---|---|---|
| `real_source_derived_static` | 27 | `11/16 = 0.6875` | `19/23 = 0.8261` | `11/23 = 0.4783` | 12 | `7/9 = 0.7778` |
| `real_source_observed_migration` | 7 | `7/7 = 1.0000` | `7/7 = 1.0000` | `7/7 = 1.0000` | 1 | `1/1 = 1.0000` |
| `authored_pattern_real_spec` | 11 | `8/8 = 1.0000` | `8/8 = 1.0000` | `8/8 = 1.0000` | 3 | `2/2 = 1.0000` |
| `synthetic_controlled_oracle` | 15 | `9/9 = 1.0000` | `13/13 = 1.0000` | `9/13 = 0.6923` | 4 | `2/2 = 1.0000` |
| `synthetic_authored` | 21 | `11/15 = 0.7333` | `18/18 = 1.0000` | `11/18 = 0.6111` | 4 | `3/3 = 1.0000` |
| `uncertain_and_unverified` | 11 | `1/2 = 0.5000` | `4/5 = 0.8000` | `1/5 = 0.2000` | 8 | `1/2 = 0.5000` |
| `spec_only` | 2 | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | 0 | `0/0` |

### By Provider (`all`)

| Provider | `n` (`paired`) | Brk-Only Precision | Brk-Only Recall | Op-Ref Recall | Legacy Recall |
|---|---|---|---|---|---|
| `cloudflare` | 3 (3) | `2/2 (1.0000)` | `2/2 (1.0000)` | `2/2 (1.0000)` | `2/2 (1.0000)` |
| `discord` | 3 (3) | `3/3 (1.0000)` | `3/3 (1.0000)` | `3/3 (1.0000)` | `3/3 (1.0000)` |
| `figma` | 6 (6) | `2/2 (1.0000)` | `2/3 (0.6667)` | `5/5 (1.0000)` | `2/5 (0.4000)` |
| `github` | 10 (10) | `4/4 (1.0000)` | `4/4 (1.0000)` | `5/5 (1.0000)` | `4/5 (0.8000)` |
| `openai` | 1 (1) | `0/0 (UNDEFINED)` | `0/1 (0.0000)` | `0/1 (0.0000)` | `0/1 (0.0000)` |
| `resend` | 6 (6) | `0/0 (UNDEFINED)` | `0/0 (UNDEFINED)` | `6/6 (1.0000)` | `0/6 (0.0000)` |
| `slack` | 8 (8) | `2/2 (1.0000)` | `2/5 (0.4000)` | `2/5 (0.4000)` | `2/5 (0.4000)` |
| `stripe` | 10 (10) | `8/8 (1.0000)` | `8/9 (0.8889)` | `8/9 (0.8889)` | `8/9 (0.8889)` |
| `twilio` | 9 (9) | `6/6 (1.0000)` | `6/6 (1.0000)` | `7/7 (1.0000)` | `6/7 (0.8571)` |
| `traceguard_fixtures` | 13 (11) | `6/6 (1.0000)` | `6/8 (0.7500)` | `9/9 (1.0000)` | `6/9 (0.6667)` |
| `traceguard_oracles` | 15 (15) | `9/9 (1.0000)` | `9/9 (1.0000)` | `13/13 (1.0000)` | `9/13 (0.6923)` |
| `traceguard_v1_4_fixtures` | 10 (10) | `5/5 (1.0000)` | `5/7 (0.7143)` | `9/9 (1.0000)` | `5/9 (0.5556)` |
