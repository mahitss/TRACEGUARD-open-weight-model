# M003.4 Comprehensive Verification & Evaluation Report

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Branch:** `feat/m003-4-semantic-compatibility-engine`  
**Verified Base (`main` & PR #9 merge commit):** `db1a20849d5441aa4fccd74a7232f45d16594638`  
**Post-Merge M003.3 CI Run Verified Prior to Implementation:** Run `48379968902` (`completed`, `success`, all 14 steps)  
**Inference Mode:** `DeterministicOnlyProvider` (`₹0` spend) | **Training Status:** `NO-GO / FROZEN`

---

## 1. Local Quality Gate Execution Summary

All commands executed locally after the final code edit on `feat/m003-4-semantic-compatibility-engine`:

| Gate Command | Result | Scope & Notes |
|---|---|---|
| `uv run ruff check .` | **PASS (`exit 0`)** | `All checks passed!` across full repository |
| `uv run mypy apps packages scripts` | **PASS (`exit 0`)** | `Success: no issues found in 56 source files` |
| `uv run pytest -v` | **PASS (`exit 0`)** | **`130 passed`** (`1` upstream FastAPI `httpx` deprecation warning) in `193.80s` (`0:03:13`) |
| `uv run python scripts/run_m003_4_eval.py` | **PASS (`exit 0`)** | Builds `v1.4` manifests/JSONLs, verifies `13`-dimension leakage (`PASS`), writes `all`/`dev`/`test` reports |
| Static regex secret scan (`535` files) | **PASS** | `0` real secrets or private keys; only `3` intentional test fixtures matched |

### Verification Breakdown Across Milestone Gates
- **M003.2.1 Level-D migration integrity tests (`test_m003_2_1_ground_truth_integrity.py`):** `3 passed`
- **M003.2.1.1 historical audit parity tests (`test_m003_2_1_1_historical_audit_parity.py`):** `14 passed`
- **M003.3 operation identity & method mismatch tests (`test_m003_3_operation_level_evaluation.py`):** `8 passed` (including `test_v1_3_reproducibility_matches_committed_manifests`)
- **M003.4 semantic compatibility & adversarial tests (`test_m003_4_semantic_compatibility.py`):** `39 passed` (covering checks `1`–`65`, `H-09` resource bounds/secrets, and `H-10` legacy API & SQLite compatibility)
- **Existing unit & integration suites (`tests/integration/test_api_and_eval.py`, `test_consumer_analyzer.py`, `test_contracts.py`, `test_dataset_and_leakage.py`, `test_diff_engine.py`, `test_eval_harness.py`, `test_evidence.py`, `test_execution_oracle.py`, `test_m003_2_real_consumer_mining.py`, `test_security.py`):** all remaining tests passed (`66 passed` -> total `130 passed`)

---

## 2. Historical Artifact Immutability Verification

Exact SHA-256 checksums recorded in `data/manifests/semantic_impact_eval_report_v1_4.json::source_manifest_hashes` and confirmed unmodified in `git status`:

| Historical Artifact | Verified SHA-256 |
|---|---|
| `data/manifests/baseline_eval_report.json` (`v1.0`) | `f0f45c6e2c83a4de33621b2ad7519cba958345e3ee707e21189561c663ae92b1` |
| `data/manifests/baseline_eval_report_v1_1.json` | `4e825961b9e8805f588a240e5cf289c2e938dadc7d532f707b0ad581b7f59e30` |
| `data/manifests/baseline_eval_report_v1_2.json` | `ef0d7f9ab7ddc7ee363246ca9aeed09b7d16e5e184bcb1866a059c433bd531b7` |
| `data/manifests/baseline_eval_report_v1_2_1.json` | `28d875a45e7527bba89420799ddc2d8894b4596daf264446504681dbb5027b77` |
| `data/manifests/operation_level_eval_report_v1_3.json` | `df909f7a6430c6ed8f5107603a648845dbcf766be5ec93c7f05d654c0e9301fa` |
| `data/manifests/tracebench_v1_3_manifest.json` | `b138265de73c811f02fbe8f09b00ed5c851344564e2ed78497cefa06d51e0c56` |
| `data/tracebench/tracebench_dev_v1_3.jsonl` | `9165afd817dc9c44b4b9e8581e7a44af6607c097537c5f180d5568ca95bd59a1` |
| `data/tracebench/tracebench_test_quarantined_v1_3.jsonl` | `37a35ac57d4b7952f4240344ff3c45aa144b1830f9f1990e454b50659099db9a` |

---

## 3. TraceBench `v1.4` Quantitative Evaluation Metrics (`all`, `dev`, `test`)

### 3.1 Aggregate & Split Comparison (`all`: `72` evaluated / `4` remote spec-only skipped; `dev`: `55` / `4` skipped; `test`: `17` / `0` skipped)

| Metric | `all` (`n=72`) | Wilson 95% CI (`all`) | `dev` (`n=55`) | `test_quarantined` (`n=17`) |
|---|---|---|---|---|
| **Structural breaking precision** | `50/51` (`0.9804`) | `[0.8970, 0.9965]` | `35/36` (`0.9722`) | `15/15` (`1.0000`, inconcl.) |
| **Structural breaking recall** | `50/52` (`0.9615`) | `[0.8702, 0.9894]` | `35/37` (`0.9459`) | `15/15` (`1.0000`, inconcl.) |
| **Structural breaking F1** | `100/103` (`0.9709`) | `[0.9178, 0.9900]` | `70/73` (`0.9589`) | `30/30` (`1.0000`) |
| **Operation consumer impact precision** | `59/59` (`1.0000`) | `[0.9389, 1.0000]` | `45/45` (`1.0000`) | `14/14` (`1.0000`, inconcl.) |
| **Operation consumer impact recall** | `59/60` (`0.9833`) | `[0.9114, 0.9971]` | `45/46` (`0.9783`) | `14/14` (`1.0000`, inconcl.) |
| **Operation semantic breaking precision** | `42/42` (`1.0000`) | `[0.9162, 1.0000]` | `30/30` (`1.0000`) | `12/12` (`1.0000`, inconcl.) |
| **Operation semantic breaking recall** | `42/43` (`0.9767`) | `[0.8794, 0.9959]` | `30/31` (`0.9677`) | `12/12` (`1.0000`, inconcl.) |
| **Request resolution precision** | `59/59` (`1.0000`) | `[0.9389, 1.0000]` | `45/45` (`1.0000`) | `14/14` (`1.0000`, inconcl.) |
| **Request resolution recall** | `59/60` (`0.9833`) | `[0.9114, 0.9971]` | `45/46` (`0.9783`) | `14/14` (`1.0000`, inconcl.) |
| **Dynamic resolution abstention accuracy** | `2/4` (`0.5000`, inconcl.) | `[0.1500, 0.8500]` | `2/4` (`0.5000`, inconcl.) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) |
| **Response usage precision** | `7/7` (`1.0000`, inconcl.) | `[0.6457, 1.0000]` | `7/7` (`1.0000`, inconcl.) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) |
| **Response usage recall** | `7/7` (`1.0000`, inconcl.) | `[0.6457, 1.0000]` | `7/7` (`1.0000`, inconcl.) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) |
| **Schema compatibility precision** | `70/70` (`1.0000`) | `[0.9480, 1.0000]` | `53/53` (`1.0000`) | `17/17` (`1.0000`, inconcl.) |
| **Schema compatibility recall** | `70/70` (`1.0000`) | `[0.9480, 1.0000]` | `53/53` (`1.0000`) | `17/17` (`1.0000`, inconcl.) |
| **Request param compat precision** | `9/9` (`1.0000`, inconcl.) | `[0.7008, 1.0000]` | `7/7` (`1.0000`, inconcl.) | `2/2` (`1.0000`, inconcl.) |
| **Request param compat recall** | `9/17` (`0.5294`, inconcl.) | `[0.3096, 0.7384]` | `7/11` (`0.6364`, inconcl.) | `2/6` (`0.3333`, inconcl.) |
| **Evidence graph unique precision** | `328/328` (`1.0000`) | `[0.9884, 1.0000]` | `258/258` (`1.0000`) | `70/70` (`1.0000`) |
| **Evidence pointer recall** | `133/137` (`0.9708`) | `[0.9273, 0.9886]` | `102/106` (`0.9623`) | `31/31` (`1.0000`) |
| **Evidence coverage (unique+ptr)** | `461/465` (`0.9914`) | `[0.9781, 0.9966]` | `360/364` (`0.9890`) | `101/101` (`1.0000`) |
| **Abstention accuracy** | `69/72` (`0.9583`) | `[0.8845, 0.9857]` | `52/55` (`0.9455`) | `17/17` (`1.0000`, inconcl.) |
| **JSON validity** | `72/72` (`1.0000`) | `[0.9493, 1.0000]` | `55/55` (`1.0000`) | `17/17` (`1.0000`, inconcl.) |
| **Unsupported construct rate** | `0/72` (`0.0000`) | `[0.0000, 0.0507]` | `0/55` (`0.0000`) | `0/17` (`0.0000`, inconcl.) |
| **False-positive rate** | `0/70` (`0.0000`) | `[0.0000, 0.0520]` | `0/53` (`0.0000`) | `0/17` (`0.0000`, inconcl.) |
| **False-negative rate** | `1/60` (`0.0167`) | `[0.0029, 0.0886]` | `1/46` (`0.0217`) | `0/14` (`0.0000`, inconcl.) |

### 3.2 Per-Cohort Breakdown (`cohort_breakdown` in `semantic_impact_eval_report_v1_4.json`)

| Cohort | Total | Breaking Prec / Rec | Consumer Impact Prec / Rec | Abstention Acc | Evidence Prec / Recall |
|---|---|---|---|---|---|
| `synthetic_authored` | `21` | `15/16` (`0.9375`) / `15/17` (`0.8824`) | `18/18` (`1.0000`) / `18/18` (`1.0000`) | `20/21` (`0.9524`) | `91/91` (`1.0000`) / `38/41` (`0.9268`) |
| `synthetic_controlled_oracle` | `15` | `11/11` (`1.0000`) / `11/11` (`1.0000`) | `13/13` (`1.0000`) / `13/13` (`1.0000`) | `15/15` (`1.0000`) | `39/39` (`1.0000`) / `28/28` (`1.0000`) |
| `real_source_static` | `30` | `23/23` (`1.0000`) / `23/23` (`1.0000`) | `25/25` (`1.0000`) / `25/26` (`0.9615`) | `29/30` (`0.9667`) | `14508/14508` (`1.0000`) / `58/58` (`1.0000`) |
| `real_source_observed_breakage` | `0` | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) |
| `real_source_observed_migration` | `0` | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) |
| `uncertain_and_unverified` | `4` | `1/1` (`1.0000`) / `1/1` (`1.0000`) | `3/3` (`1.0000`) / `3/3` (`1.0000`) | `3/4` (`0.7500`) | `181/181` (`1.0000`) / `7/8` (`0.8750`) |
| `spec_only` | `2` | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` (`UNDEFINED_ZERO_DENOMINATOR`) | `2/2` (`1.0000`) | `4/4` (`1.0000`) / `2/2` (`1.0000`) |

### 3.3 `v1.3` vs `v1.4` Common-Record Baseline Comparison (`62` shared eligible records)

- `v1_3_common_op_breaking_recall`: `34/36` (`0.9444`, CI `[0.8186, 0.9846]`)
- `v1_4_common_op_breaking_recall`: `35/36` (`0.9722`, CI `[0.8583, 0.9951]`)
- **Improvements from new semantic analysis (`1`):** `case_13_false_negative_optional_prop_py`
- **Retained dynamic false negatives for safety (`1`):** `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a`
- **Changes from `v1.4` expansion (`10`):** `v14_case_01` through `v14_case_10`
- **Regressions on common records:** **`0`** (`[]`)

### 3.4 Execution Oracle & Migration Metrics (`n=72`)

- **Execution oracle (synthetic controlled fixtures only):** `oracle_transcript_verified_rate = 15/15`, `oracle_stage1_pass_rate = 15/15`, `oracle_decisive_agreement_rate = 13/13`, `oracle_migrated_fix_pass_rate = 9/9`
- **Migration evaluation:** `verified_real_source_migration_rate = 0/1 (0.0)`, `real_source_migration_precision = 0/0 (UNDEFINED_ZERO_DENOMINATOR)`, `real_source_migration_recall = 0/0 (UNDEFINED_ZERO_DENOMINATOR)`, `unverified_migration_candidate_rate = 11/11 (1.0)`, `migration_abstention_rate = 1/1 (1.0)`, `operation_pair_evaluation_coverage = 0/11 (0.0)`
- **Evidence graph integrity (`evidence_graph_audit_v1_4.json`):** `raw_citations_verified = 14,823/14,823`, `unique_citations_verified = 328/328`, `duplicate_citations_deduped = 14,495`, `orphan_nodes_total = 0`, `findings_without_sufficient_evidence_total = 1` (`fnd-0002-chg-0002-f57333a2fd66`)
