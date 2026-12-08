# TRACEGUARD — M003.1.1 Benchmark Denominator & Eligibility Audit

**Milestone:** M003.1.1 (`H-04`)  
**Machine-Readable Sources:**  
- [evaluation_eligibility_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/evaluation_eligibility_v1_1.json)  
- [dataset_quality_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_1.json)  
- [baseline_eval_report_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_1.json) (`all`)  
- [baseline_eval_dev_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_dev_v1_1.json) (`dev`)  
- [baseline_eval_test_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_test_v1_1.json) (`test`)  
- Historical Preserved M002 v1.0 Baseline: [baseline_eval_report.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report.json) (`total_records: 13`, `breaking_f1: 0.8889`, untouched)

---

## 1. Root Cause of Previous M003.1 Confusion (`[Verified fact]`)

On starting `main` (`edcf4d3`), `dataset_quality_v1_1.json` reported `44` total records including `6` `spec_only_records`, while `baseline_eval_report_v1_1.json` reported `40` evaluated records (`skipped_unpaired_records = 4`), because:
- **`2` local synthetic spec-only fixtures** ([case_09_description_only](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/tracebench_cases/case_09_description_only/metadata.json) and [case_10_exact_noop](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/tracebench_cases/case_10_exact_noop/metadata.json), both `dev_train`) have local `v1.json`/`v2.json` files on disk, so `eval_harness` evaluated them for structural rules and abstention (`40` total).
- **`4` remote upstream spec-only Twilio pairs** (`tb-oss-twilio_accounts_v1-2.10.0-to-2.12.0`, `tb-oss-twilio_lookups_v2-2.10.0-to-2.12.0` in `dev_train`; `tb-oss-twilio_events_v1-2.10.0-to-2.12.0` in `dev_val`; `tb-oss-twilio_monitor_v1-2.10.0-to-2.12.0` in `test_quarantined`) have remote GitHub URIs only (no local fixture directories) and were excluded (`44 - 4 = 40`).
- Meanwhile `pipeline.py` placed all `6` spec-only IDs into `excluded_or_skipped_records` without flagging which `2` were actually evaluated by `eval_harness`.

---

## 2. Exact Partition Reconciliation (`[Verified fact]`)

Every split obeys the strict mathematical partition `eligible_evaluated_records + excluded_records_count == total_input_records` and zero overlap between `evaluated_record_ids` and `excluded_record_ids`:

| Split Scope | Total Input (`N`) | Eligible Evaluated | Paired Consumer Evaluated | Local Spec-Only Evaluated | Excluded Records (Remote Spec-Only) | Total Spec-Only in Input |
|---|---:|---:|---:|---:|---:|---:|
| **`all`** (`dev` + `test`) | **44** | **40** | **38** | **2** (`case_09`, `case_10`) | **4** (`tb-oss-*`) | **6** (`2` local + `4` remote) |
| **`dev`** (`dev_train=24`, `dev_val=8`) | **32** | **29** | **27** | **2** (`case_09`, `case_10`) | **3** (`accounts_v1`, `lookups_v2`, `events_v1`) | **5** (`2` local + `3` remote) |
| **`test`** (`test_quarantined`) | **12** | **11** | **11** | **0** | **1** (`monitor_v1`) | **1** (`0` local + `1` remote) |

- **`[Verified fact]` Duplicate `record_id` Protection:** Both `build_tracebench_corpus()` in [pipeline.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline.py) and `evaluate_deterministic_pipeline()` in [eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py) now fail closed with `LeakageDetectedError` if any duplicate `record_id` is supplied.
- **`[Verified fact]` Uniform Dev/Test Rule:** `same_eligibility_rule_across_dev_and_test = true` across every generated `EvaluationEligibilityReport`.
- **`[Verified fact]` Zero Excluded Leakage:** Excluded records (`tb-oss-twilio_*`) are appended solely to `excluded_records` / `excluded_record_ids` and contribute zero counts to metrics or `case_diagnostics`.

---

## 3. Complete Metric Numerator, Denominator & Paired-Only Reconciliation (`[Verified fact]`)

All values below are directly read from generated v1.1 evaluation manifests (rounded to 4 decimals by `metric_count()`):

| Metric Name | `all` (`N_eval=40`) Num / Den = Val | `dev` (`N_eval=29`) Num / Den = Val | `test` (`N_eval=11`) Num / Den = Val | Eligibility Scope & Inconclusiveness Note |
|---|---:|---:|---:|---|
| `breaking_precision` | `30 / 31 = 0.9677` (`inc=False`) | `21 / 22 = 0.9545` (`inc=True`) | `9 / 9 = 1.0000` (`inc=True`) | Local on-disk fixtures (paired + local spec-only) |
| `breaking_recall` | `30 / 31 = 0.9677` (`inc=False`) | `21 / 22 = 0.9545` (`inc=True`) | `9 / 9 = 1.0000` (`inc=True`) | Local on-disk fixtures (paired + local spec-only) |
| `breaking_f1` | `60 / 62 = 0.9677` (`inc=False`) | `42 / 44 = 0.9545` (`inc=False`) | `18 / 18 = 1.0000` (`inc=True`) | Harmonic pseudo-count (`2*TP / (2*TP+FP+FN)`); `test` `inc=True` (`N<30`) |
| `consumer_impact_precision` | `31 / 31 = 1.0000` (`inc=False`) | `23 / 23 = 1.0000` (`inc=True`) | `8 / 8 = 1.0000` (`inc=True`) | Identical in `paired_only_static_consumer_metrics` (spec-only cases have 0 impact claims) |
| `consumer_impact_recall` | `31 / 31 = 1.0000` (`inc=False`) | `23 / 23 = 1.0000` (`inc=True`) | `8 / 8 = 1.0000` (`inc=True`) | Identical in `paired_only_static_consumer_metrics` |
| `abstention_accuracy` (all local eval) | `40 / 40 = 1.0000` (`inc=False`) | `29 / 29 = 1.0000` (`inc=True`) | `11 / 11 = 1.0000` (`inc=True`) | Includes `case_09` & `case_10` (`2` true-negative non-abstain spec-only controls) |
| `abstention_accuracy` (**paired-only**) | `38 / 38 = 1.0000` (`[0.9082, 1.0]`, `inc=False`) | `27 / 27 = 1.0000` (`[0.8754, 1.0]`, `inc=True`) | `11 / 11 = 1.0000` (`[0.7412, 1.0]`, `inc=True`) | Computed explicitly in `eligibility.paired_only_static_consumer_metrics` excluding `case_09` & `case_10` |
| `evidence_precision` | `1788 / 1788 = 1.0000` (`inc=False`) | `1746 / 1746 = 1.0000` (`inc=False`) | `42 / 42 = 1.0000` (`inc=False`) | Citation-level denominator across all verified citations (`N >= 30`) |
| `evidence_recall` | `73 / 73 = 1.0000` (`inc=False`) | `54 / 54 = 1.0000` (`inc=False`) | `19 / 19 = 1.0000` (`inc=True`) | Normalized required pointer count |
| `json_validity` | `40 / 40 = 1.0000` (`inc=False`) | `29 / 29 = 1.0000` (`inc=True`) | `11 / 11 = 1.0000` (`inc=True`) | Case-level serialization validity |
| `oracle_transcript_verified_rate` | `15 / 15 = 1.0000` (`inc=True`) | `11 / 11 = 1.0000` (`inc=True`) | `4 / 4 = 1.0000` (`inc=True`) | **Synthetic mock oracles ONLY** (`0` real-source oracle cases) |
| `oracle_stage1_pass_rate` | `15 / 15 = 1.0000` (`inc=True`) | `11 / 11 = 1.0000` (`inc=True`) | `4 / 4 = 1.0000` (`inc=True`) | **Synthetic mock oracles ONLY** |
| `oracle_decisive_agreement_rate` | `13 / 13 = 1.0000` (`inc=True`) | `10 / 10 = 1.0000` (`inc=True`) | `3 / 3 = 1.0000` (`inc=True`) | Excludes `2` `INCONCLUSIVE` synthetic oracles (`ora_10` in dev, `ora_15` in test) |
| `oracle_migrated_fix_pass_rate` | `9 / 9 = 1.0000` (`inc=True`) | `7 / 7 = 1.0000` (`inc=True`) | `2 / 2 = 1.0000` (`inc=True`) | Breaking synthetic mock cases with migrated entrypoint (`ora_01`–`ora_07`, `ora_12`, `ora_13`) |

---

## 4. Known Limitations & Unresolved Risks

- **`[Known limitation]`** Evaluating `test_quarantined` has `N = 11` (`inconclusive: true` across case-level structural, consumer-impact, abstention, evidence-recall, and oracle metrics because `N < 30`).
- **`[Known limitation]`** Inclusion of `case_09` and `case_10` raises `all` `abstention_accuracy` denominator from `38` to `40` and `dev` from `27` to `29`. Reporting both `static_consumer_metric_counts` (`N=40`/`29`) and `paired_only_static_consumer_metrics` (`N=38`/`27`) eliminates silent conflation without changing M003.1 historical metrics.
- **`[Unresolved risk]`** The `4` remote `tb-oss-twilio_*` records cannot enter static consumer evaluation until paired with verified local specs and consumer fixtures in M003.2+.
