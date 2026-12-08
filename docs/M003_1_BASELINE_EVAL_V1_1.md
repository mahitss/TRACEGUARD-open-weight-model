# TRACEGUARD M003.1 — Versioned Baseline Evaluation (`v1.0` Preserved vs `v1.1`)

**Document ID:** TG-M003.1-06  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08  
**Artifacts:** [baseline_eval_report.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report.json) (`v1.0` preserved) | [baseline_eval_report_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_1.json) | [baseline_eval_dev_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_dev_v1_1.json) | [baseline_eval_test_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_test_v1_1.json)

---

## 1. Historical `v1.0` Preservation vs `v1.1` Metrics (Exact Counts + 95% Wilson CIs)

`scripts/run_baseline_eval.py` writes v1.1 reports to separate versioned files while leaving M002's `baseline_eval_report.json` (`v1.0`) byte-for-byte untouched. Sub-metrics with denominator `< 30` remain explicitly marked **`inconclusive: true`**.

| Metric Category | Metric | M002 `v1.0` Historical (`N=13`) | M003.1 `v1.1` All (`N=40`, 4 excluded) | M003.1 `v1.1` Dev (`N=29`, 3 excluded) | M003.1 `v1.1` Test Quarantined (`N=11`, 1 excluded) |
|---|---|---:|---:|---:|---:|
| **Structural Rules** | `breaking_precision` | `8/9 = 0.8889` | `30/31 = 0.9677` (`CI [0.8381, 0.9943]`, `N=31`) | `21/22 = 0.9545` (`CI [0.7820, 0.9919]`, inconclusive) | `9/9 = 1.0000` (`CI [0.7008, 1.0000]`, inconclusive) |
| **Structural Rules** | `breaking_recall` | `8/9 = 0.8889` | `30/31 = 0.9677` (`CI [0.8381, 0.9943]`, `N=31`) | `21/22 = 0.9545` (`CI [0.7820, 0.9919]`, inconclusive) | `9/9 = 1.0000` (`CI [0.7008, 1.0000]`, inconclusive) |
| **Structural Rules** | `breaking_f1` | `16/18 = 0.8889` | `60/62 = 0.9677` (`CI [0.8898, 0.9911]`, `N=62`) | `42/44 = 0.9545` (`CI [0.8486, 0.9874]`, `N=44`) | `18/18 = 1.0000` (`CI [0.8241, 1.0000]`, inconclusive) |
| **Static Consumer** | `consumer_impact_precision` | `9/9 = 1.0000` | `31/31 = 1.0000` (`CI [0.8897, 1.0000]`, `N=31`) | `23/23 = 1.0000` (`CI [0.8569, 1.0000]`, inconclusive) | `8/8 = 1.0000` (`CI [0.6756, 1.0000]`, inconclusive) |
| **Static Consumer** | `consumer_impact_recall` | `9/9 = 1.0000` | `31/31 = 1.0000` (`CI [0.8897, 1.0000]`, `N=31`) | `23/23 = 1.0000` (`CI [0.8569, 1.0000]`, inconclusive) | `8/8 = 1.0000` (`CI [0.6756, 1.0000]`, inconclusive) |
| **Static Consumer** | `abstention_accuracy` | `12/13 = 0.9231` | **`40/40 = 1.0000`** (`CI [0.9124, 1.0000]`, `N=40`) | `29/29 = 1.0000` (`CI [0.8830, 1.0000]`, inconclusive) | `11/11 = 1.0000` (`CI [0.7412, 1.0000]`, inconclusive) |
| **Evidence / Output** | `evidence_precision` | `54/54 = 1.0000` | `1788/1788 = 1.0000` (`CI [0.9979, 1.0000]`) | `1746/1746 = 1.0000` (`CI [0.9978, 1.0000]`) | `42/42 = 1.0000` (`CI [0.9162, 1.0000]`) |
| **Evidence / Output** | `evidence_recall` | `23/23 = 1.0000` | `73/73 = 1.0000` (`CI [0.9500, 1.0000]`) | `54/54 = 1.0000` (`CI [0.9336, 1.0000]`) | `19/19 = 1.0000` (`CI [0.8318, 1.0000]`, inconclusive) |
| **Evidence / Output** | `json_validity` | `13/13 = 1.0000` | `40/40 = 1.0000` (`CI [0.9124, 1.0000]`) | `29/29 = 1.0000` (`CI [0.8830, 1.0000]`, inconclusive) | `11/11 = 1.0000` (`CI [0.7412, 1.0000]`, inconclusive) |

---

## 2. Execution-Oracle Verification Metrics (Kept Separate from Deterministic/Model Scores)

Reported exclusively over the `15` fixtures carrying verified archived transcripts under `data/oracles/*.oracle.json`:

| Oracle Verification Metric | All (`N=15`) | Dev (`N=11`) | Test Quarantined (`N=4`) | Statistical Flag (`N < 30`) |
|---|---:|---:|---:|---|
| **`oracle_transcript_verified_rate`** (SHA-256 integrity) | `15/15 = 1.0000` (`CI [0.7961, 1.0000]`) | `11/11 = 1.0000` | `4/4 = 1.0000` | `inconclusive: true` |
| **`oracle_stage1_pass_rate`** (`old contract + old consumer -> PASS`) | `15/15 = 1.0000` (`CI [0.7961, 1.0000]`) | `11/11 = 1.0000` | `4/4 = 1.0000` | `inconclusive: true` |
| **`oracle_decisive_agreement_rate`** (`v2 FAIL/PASS` matches contract truth on non-uncertain cases) | `13/13 = 1.0000` (`CI [0.7719, 1.0000]`) | `10/10 = 1.0000` | `3/3 = 1.0000` | `inconclusive: true` |
| **`oracle_migrated_fix_pass_rate`** (`new contract + migrated consumer -> PASS`) | `9/9 = 1.0000` (`CI [0.7008, 1.0000]`) | `7/7 = 1.0000` | `2/2 = 1.0000` | `inconclusive: true` |

---

## 3. Pretrained Open-Weight Model Status & Remaining Structural False Negatives

- **Pretrained Model Status**: `UNAVAILABLE_IN_ZERO_COST_CPU_ENV (deterministic_only)` — zero model inference or fine-tuning executed in M003.1 (`pretrained_model_metrics = null`).
- **Remaining Structural Limitation Explained**: Notice `breaking_precision = 30/31` and `breaking_recall = 30/31` remain `< 1.0` cleanly because deterministic `oasdiff` emits `INFO` (non-breaking) when an optional response property is removed, whereas `case_13_false_negative_optional_prop_py` proves consumer runtime breakage because the client unconditionally indexes `data["carrier_code"]`, and `case_12` reflects constraint narrowing vs consumer uncertainty. This exact gap remains the authentic target for M003 consumer-aware reasoning adaptation once SFT volume prerequisites are met.
- **Excluded Records Logged Explicitly (`skipped_unpaired_records = 4`)**: `tb-oss-twilio_accounts_v1-2.10.0-to-2.12.0`, `tb-oss-twilio_events_v1-2.10.0-to-2.12.0`, `tb-oss-twilio_lookups_v2-2.10.0-to-2.12.0`, `tb-oss-twilio_monitor_v1-2.10.0-to-2.12.0` (`reason: "spec_only_no_consumer_pairing"`).
