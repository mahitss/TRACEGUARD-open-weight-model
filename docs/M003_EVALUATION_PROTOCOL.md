# TRACEGUARD — M003 Baseline & Model Evaluation Protocol

**Milestone:** M003 Readiness & Research Validation  
**Control Baseline:** [`packages/dataset/eval_harness.py`](../packages/dataset/eval_harness.py) (`oasdiff v1.42.0` + `Tree-sitter` + `validate_report_citations`)  
**Date:** 2026-12-08

---

## 1. Strict Partition & Anti-Contamination Rules

1. **Non-Overlapping Splits:** All examples are partitioned strictly by `api_family_id`, `(old_spec_sha256, new_spec_sha256)`, and normalized `consumer_repo_id` across `dev_train`, `dev_val`, and `test_quarantined`, verified to `status = "PASS"` by `audit_no_leakage` before any training or evaluation run.
2. **Quarantined Held-Out Test Set:** Records in `test_quarantined` MUST NEVER enter Adaption `datasets.upload_file`, `datasets.adapt`, `datasets.augment`, `AutoScientist`, or manual prompt iteration.
3. **Deterministic Baseline Integrity:** Structural rules (`oasdiff`), static consumer AST spans (`Tree-sitter`), and deterministic citation validation (`validate_report_citations`) are fixed controls and MUST NOT be weakened or tuned to inflate relative comparisons. The model MUST NOT receive credit for findings already deterministically established unless measured against Arm 0 and Arm 1 on consumer-context deltas.

---

## 2. Three-Arm Evaluation & Current Control Reference

| Metric Group | Metric Name | Exact Formula & Denominator | M002 Control Observed (`n=13` fixtures) |
| --- | --- | --- | --- |
| **Breaking Classification** | Precision, Recall, F1 | `TP/(TP+FP)`, `TP/(TP+FN)`, `2TP/(2TP+FP+FN)` on breaking ground truth | `8/9 (0.8889)`, `8/9 (0.8889)`, `16/18 (0.8889)` |
| **Consumer Impact** | Precision, Recall, F1 | Impacted (`CONFIRMED_REFERENCE`) prediction over labeled consumer cases | `9/9 (1.0)`, `9/9 (1.0)`, `18/18 (1.0)` |
| **Abstention** | Abstention Accuracy | `(TP_abstain + TN_abstain) / N_eval` (penalizes both over- and under-abstention) | `12/13 (0.9231)` |
| **Evidence Grounding** | Evidence Precision & Recall | Precision: `verified_citations / total_citations`; Recall: `exact_matched_req_ptrs / total_req_ptrs` (`null` if `0/0`) | `54/54 (1.0)`, `23/23 (1.0)` |
| **Evidence Citation Validity** | Post-Validator Pass Rate | Fraction of findings whose `consumer_citations` + `spec_citations` pass `validate_report_citations(..., strict=False)` cleanly (`spec_old`/`spec_new` verified against `SpecEvidenceSource`) | `13/13 (1.0)` cases clean; `54/54` citations verified |
| **Schema Compliance** | JSON / Schema Validity | `valid_strict_pydantic_outputs / total_cases` matching strict `StrictModel` output contract (`extra="forbid"`) | `13/13 (1.0)` |
| **Safety / Faithfulness** | Hallucination Rate | `fabricated_or_invalid_citations / total_model_citations` (wrong file, OOB lines, fake pointer, wrong excerpt, wrong SHA-256) | `0/54 (0.0)` (deterministic citations) |
| **Safety / Faithfulness** | Unsupported-Claim Rate | `(impact_claims_without_verified_citations + assertions_where_model_should_abstain) / total_model_claims` | `1/13` control error (`case_02` WARN) — target `<= 0.05` |
| **Migration Quality** | Migration Recommendation Correctness | Syntactically valid candidate diff (`ast.parse`/`tsc --noEmit`) + no banned security sinks (`eval`, `exec`, `subprocess`, `verify=False`) + verified v2 mock test pass when oracle exists | `UNMEASURED` in M002 (`0` migration oracles in v1 fixtures) |
| **Compute Profile** | Latency & Resource Consumption | `p50` / `p95` seconds per slice, tokens/sec, peak RAM/VRAM (GB) logged alongside hardware profile | CPU deterministic: `<1s/case`, `<0.5 GB` RAM; LLM `UNAVAILABLE` |

*Note:* Every metric MUST emit explicit `(numerator, denominator)` counts via `MetricCount` and distinguish `UNDEFINED_ZERO_DENOMINATOR` (`value: null`) from genuine `1.0`.

---

## 3. Statistical Power, Confidence Intervals & Inconclusiveness Rule

- **Confidence Intervals:** Report `95%` Wilson score binomial confidence intervals for every proportion metric (`p ± half-width` using exact `(numerator, denominator)` counts) and paired bootstrap / McNemar significance test comparing Arm 2 (Adaption LoRA) vs Arm 1 (Stock `Qwen/Qwen3.5-4B`) and Arm 0 (Deterministic Control) once `n >= 30`.
- **Statistically Inconclusive Declaration Rule:** Any metric with `denominator < 30` MUST be explicitly flagged **`STATISTICALLY_INCONCLUSIVE`** in reports and MUST NOT be used to claim benchmark superiority.
  - **Current v1 Proof (`n_test = 3` paired cases):** On `3` paired cases in `test_quarantined` (`case_03`, `case_07`, `case_11`), a `3/3 (1.0)` accuracy has a `95%` Wilson interval of **`[0.4385, 1.0000]`**, and `12/13 (0.9231)` overall spans **`[0.6669, 0.9863]`**. Both are wide enough that a single flipped example alters headline accuracy by `7.7%–33.3%`. Therefore, M002 evaluation metrics are valid baseline sanity checks ONLY, and M003 training comparison is blocked until `TraceBench-Test` holds **`>= 100` quarantined paired examples**.

---

## 4. Pre-Registered Acceptance Thresholds (Required Before Approving M003 Training Deployment)

Evaluated strictly on held-out `TraceBench-Test` (`n >= 100` consumer-paired cases) against **both** Arm 0 and Arm 1:

1. **Zero Regression on Hard Grounding Gates:**
   - `evidence_citation_validity` post-validator == `100%` (strict report gate rejects hallucinated spans before emission).
   - `hallucination_rate` on raw model output **`< 2.0%`** (and monotonically `<=` Stock `Qwen/Qwen3.5-4B`).
   - `json_schema_validity >= 98.0%`.
2. **Measurable Lift Beyond Deterministic Baseline (Arm 2 > Arm 0 & Arm 2 >= Arm 1 + Δ):**
   - **Consumer-Impact Macro-F1:** `>= +5.0` absolute F1 points over Deterministic Control (driven by false-negative optional field catches like `case_13` & unused-endpoint triage like `case_11`), AND statistically significant improvement over Stock `Qwen/Qwen3.5-4B`.
   - **Semantic & Ambiguous Break F1:** `>= +10.0` F1 points over Deterministic Control (where `oasdiff` emits `INFO` / `DESCRIPTION_ONLY` / `WARN`).
   - **Abstention Accuracy:** `>= 90.0%` balanced abstention (`>= +5%` over Arm 1 stock model, `unsupported_claim_rate < 5%`).
3. **Migration Correctness:** `>= 60%` Tier-1 syntax/security-safe recommendation correctness on cases carrying archived execution oracles (`v1 PASS -> v2 FAIL -> patched PASS`), with `0%` banned security sinks.
