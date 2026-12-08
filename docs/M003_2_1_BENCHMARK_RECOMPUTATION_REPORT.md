# TRACEGUARD — M003.2.1 Benchmark Recomputation Report (`H-05`)

**Document ID:** TG-M003.2.1-04  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Accounting & Historical Preservation (`[Verified fact]`)

Derived `v1.2.1` artifacts were built cleanly via [run_m003_2_1_remediation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_2_1_remediation.py) without touching historical `v1.0`, `v1.1`, or `v1.2` source/report files:

| Reporting Field (Section 7) | Observed `v1.2.1` Value |
|---|---:|
| Original `v1.2` Record Count | **`66`** (`26 dev_train`, `24 dev_val`, `16 test_quarantined`) |
| Migration Candidates / Records Audited | **`11`** (`1` corpus record + `10` candidate-log entries) |
| Confirmed Migrations After Remediation | **`0`** (`-1` vs. original `v1.2`) |
| Downgraded Corpus Records | **`1`** (`m032_mig_stripe_wplevy_dottiedeeds_js`: `CONFIRMED_MIGRATION`/`HIGH` -> `UNCERTAIN`/`LOW`, `expected_abstain: False -> True`) |
| Rejected Migration Candidates | **`10`** (mining exclusions documented cleanly in audit) |
| Uncertain Corpus Cohort Size (`uncertain_and_unverified`) | **`6`** (`+1` vs. `5` in `v1.2`; total `UNCERTAIN` status among `22` real mined = **`3`**) |
| Real Observed Breakage (`real_source_observed_breakage`) | **`0`** |
| Real Possible Migrations (`real_source_possible_migration`) | **`0`** |
| Evaluated vs. Excluded Denominator Partition (`all`) | **`62` evaluated + `4` remote Twilio spec-only skipped = `66`** (`dev`: `46` + `4`; `test`: `16` + `0`) |

---

## 2. Original `v1.2` vs. Remediated `v1.2.1` Metrics (`[Verified fact]`)

Notice zero metrics were artificially improved; remediating `m032_mig_stripe_wplevy_dottiedeeds_js` to `UNCERTAIN` (`expected_abstain = True`) honestly **lowered** aggregate `abstention_accuracy` from `0.9839` (`61/62`) to **`0.9677` (`60/62`)** because deterministic static analysis did not abstain on the `<dynamic>` `fetch` wrapper helper:

| Split & Metric | Original `v1.2` (`baseline_eval_report_v1_2*.json`) | Remediated `v1.2.1` (`baseline_eval_report_v1_2_1*.json`) | Exact Delta |
|---|---|---|---|
| **All (`N=62`):** `breaking_f1` | `0.9778` (`88/90`, CI `[0.9226, 0.9939]`) | `0.9778` (`88/90`, CI `[0.9226, 0.9939]`) | `0.0000` |
| **All:** `consumer_impact_precision` | `1.0000` (`47/47`, CI `[0.9244, 1.0000]`) | `1.0000` (`47/47`, CI `[0.9244, 1.0000]`) | `0.0000` |
| **All:** `consumer_impact_recall` | `0.9216` (`47/51`, CI `[0.8150, 0.9691]`) | `0.9216` (`47/51`, CI `[0.8150, 0.9691]`) | `0.0000` |
| **All:** `abstention_accuracy` | `0.9839` (`61/62`, CI `[0.9141, 0.9971]`) | **`0.9677`** (`60/62`, CI `[0.8898, 0.9911]`) | **`-0.0162`** (`-1` TP) |
| **All:** `evidence_recall` | `0.9655` (`112/116`, CI `[0.9147, 0.9865]`) | `0.9655` (`112/116`, CI `[0.9147, 0.9865]`) | `0.0000` |
| **Dev (`N=46`):** `abstention_accuracy` | `0.9783` (`45/46`, CI `[0.8866, 0.9962]`) | **`0.9565`** (`44/46`, CI `[0.8547, 0.9880]`) | **`-0.0218`** |
| **Quarantined Test (`N=16`):** `consumer_impact_recall` | `0.7692` (`10/13`, CI `[0.4974, 0.9182]`, `inconclusive: true`) | `0.7692` (`10/13`, CI `[0.4974, 0.9182]`, **`inconclusive: true`**) | `0.0000` |
| **Quarantined Test:** `abstention_accuracy` | `1.0000` (`16/16`, `inconclusive: true`) | `1.0000` (`16/16`, **`inconclusive: true`**) | `0.0000` |

---

## 3. Separated Cohort Breakdown & Confidence Distribution (`v1.2.1 All N = 62`) (`[Verified fact]`)

| Cohort ([baseline_eval_report_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2_1.json)) | `N` | `bf1` | `imp_p` | `imp_r` | `abst` | `ev_r` | `inconclusive` |
|---|---:|---|---|---|---|---|---|
| `synthetic_authored` | `13` | `16/18` | `9/9` | `9/9` | `13/13` | `23/23` | `True` (`N < 30`) |
| `synthetic_execution_oracle` | `15` | `22/22` | `13/13` | `13/13` | `15/15` | `28/28` | `True` (`N < 30`) |
| `real_source_static` | `28` | `44/44` | `21/21` | `21/25` | `27/28` | `50/53` | `True` (`N < 30`) |
| `real_source_observed_breakage` | `0` | `0/0` | `0/0` | `0/0` | `0/0` | `0/0` | `True` (`N = 0`) |
| `real_source_observed_migration` | **`0`** | `0/0` | `0/0` | `0/0` | `0/0` | `0/0` | `True` (`N = 0`) |
| `real_source_possible_migration` | **`0`** | `0/0` | `0/0` | `0/0` | `0/0` | `0/0` | `True` (`N = 0`) |
| `uncertain_and_unverified` | **`6`** | `6/6` | `4/4` | `4/4` | **`5/6`** | `11/12` | `True` (`N < 30`) |

- **Confidence Distribution Across All 66 `v1.2.1` Records ([dataset_quality_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_2_1.json)):** `HIGH: 7` (down from `8`), `MEDIUM: 14`, `LOW: 1` (up from `0`), `UNSPECIFIED: 44` (`v1.0`/`v1.1`/remote specs).
- **Changed Record:** `m032_mig_stripe_wplevy_dottiedeeds_js` (`CONFIRMED_MIGRATION` / `HIGH` / `A_B_D_MIGRATION` / `expected_abstain=False` -> `UNCERTAIN` / `LOW` / `A_ONLY` / `expected_abstain=True`).
