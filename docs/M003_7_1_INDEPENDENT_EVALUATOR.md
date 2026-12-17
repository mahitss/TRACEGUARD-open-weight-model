# TRACEGUARD — M003.7.1 Independent Minimal Evaluator Report (R5)

**Implementation:** [independent_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/independent_eval.py)  
**Artifact:** [independent_eval_v1_6_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/independent_eval_v1_6_1.json) (`sha256`: `624c8408e4a60a8eb696ed5e1643088969e179b012828fbf00487a05ba318682`)

---

## 1. Design Isolation & Verification Properties

`packages/dataset/independent_eval.py` satisfies independent verification criteria without sharing evaluation logic from `TRACEGUARD`:

1. **Zero harness imports:** Contains **zero** imports from `packages.dataset.eval_v1_6`, `packages.dataset.eval_v1_5`, `packages.dataset.eval_harness`, `packages.dataset.semantic_eval`, or `packages.dataset.audit_v1_6` (verified continuously via `ast.parse` in [test_m003_7_1_audit_remediation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_audit_remediation.py)).
2. **Independent raw input parsing & label cross-check:** Loads raw JSONL ground-truth rows (`tracebench_dev_v1_6.jsonl` and `tracebench_test_quarantined_v1_6.jsonl`), rejects duplicate `record_id` keys, and runs `verify_predictions_against_labels()` to fail closed (`LABEL_PREDICTION_MISMATCH`) if any ground-truth copy in predictions diverges from the frozen JSONL files.
3. **Explicit class definitions & zero-denominator policy:** Every metric entry emits `numerator`, `denominator`, `value`, `ci_low`, `ci_high`, `inconclusive` (`denominator < 30`), `status`, `positive_class`, and `negative_class`. Whenever `denominator == 0`, `value`, `ci_low`, and `ci_high` stay `null` with `status = "UNDEFINED_ZERO_DENOMINATOR"` (never fabricating `1.0`).
4. **Confusion matrices from scratch:** Explicitly computes `(tp, fp, fn, tn)` across structural breaking, breaking-only consumer impact, all-change operation reference, legacy `v1.6` confounded consumer impact, abstention, micro evidence, and macro per-case evidence.

---

## 2. Recomputed Independent Metrics & Reference `v1.6` Parity

Comparison of `independent_eval.py` against all four historical `eval_report_v1_6*.json` files yields **100% parity (`0` unexpected disagreements)**:

| Split | Evaluated (`Spec-Only Excl.`) | Struct P (`TP/PredPos`) | Struct R (`TP/Pos`) | Brk-Only Impact R | Op-Ref Linkage R | Evidence Micro P | Evidence Micro R | Macro Case Recall | Unexpected Diffs vs `v1.6` |
|---|---|---|---|---|---|---|---|---|---|
| `all` | 94 (4) | `66/68 = 0.9706` | `66/68 = 0.9706` | `47/57 = 0.8246` | `69/74 = 0.9324` | `548/548 = 1.0000` | `162/169 = 0.9586` | `0.9602` | `0` |
| `dev_train` | 37 (0) | `25/26 = 0.9615` | `25/27 = 0.9259` | `23/26 = 0.8846` | `32/33 = 0.9697` | `215/215 = 1.0000` | `70/72 = 0.9722` | `0.9730` | `0` |
| `dev_val` | 25 (4) | `17/17 = 1.0000` | `17/17 = 1.0000` | `8/12 = 0.6667` | `19/20 = 0.9500` | `109/109 = 1.0000` | `46/48 = 0.9583` | `0.9600` | `0` |
| `test_quarantined` | 32 (0) | `24/25 = 0.9600` | `24/24 = 1.0000` | `16/19 = 0.8421` | `18/21 = 0.8571` | `224/224 = 1.0000` | `46/49 = 0.9388` | `0.9423` | `0` |

### Documented Metric Discrepancy Explanation

The sole systematic divergence between `breaking_only_consumer_impact.recall` and `eval_report_v1_6*.json` `consumer_impact_recall` (`47/57 = 0.8246` vs. `47/74 = 0.6351` on `all`; `16/19 = 0.8421` vs. `16/21 = 0.7619` on `test_quarantined`) is completely accounted for by `eval_v1_6.py` placing non-breaking/uncertain `CONFIRMED_REFERENCE` records into the denominator of a `BREAKING`-gated prediction (`legacy_v1_6_confounded_consumer_impact` reproduces `47/74` and `16/21` identically).

---

## 3. Manual Synthetic Verification & Adversarial Disagreement Testing

In [test_m003_7_1_audit_remediation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_audit_remediation.py), `independent_eval.py` is additionally validated against:
- A hand-computed 5-record dataset distinguishing breaking-only (`1/2 = 0.5000`), all-change operation-reference (`2/3`), legacy confounded (`1/3`), and micro (`5/6 = 0.8333`) vs. macro (`0.7500`) evidence precision.
- Empty prediction sets (`evaluated_records == 0`, `UNDEFINED_ZERO_DENOMINATOR`, and explicit `ValueError` against non-empty JSONL labels).
- Altered reference evaluator counts (`breaking_precision.numerator` reduced by 1 -> `parity_verified = False`, `unexpected_disagreements_count = 1`).
