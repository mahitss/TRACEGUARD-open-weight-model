# TRACEGUARD — Baseline Evaluation Report (M002)

**Evaluator:** `packages/dataset/eval_harness.py` (`evaluate_deterministic_pipeline`)  
**CLI Runner:** `scripts/run_baseline_eval.py`  
**Artifact Output:** `data/manifests/baseline_eval_report.json`

---

## 1. Evaluation Scope & Methodology

The M002 baseline evaluation cleanly separates four signals so no component claims credit for another's behavior:

1. **Structural Rules Baseline:** Pinned `oasdiff v1.42.0` (`Breaking` classification when `ChangeCategory.BREAKING` is present).
2. **Static Consumer Impact & Abstention:** Tree-sitter AST analyzer + deterministic endpoint/payload matching (`CONFIRMED_REFERENCE`, `POSSIBLE_REFERENCE`, `NO_REFERENCE_FOUND`, `ANALYSIS_UNSUPPORTED`).
3. **Evidence Grounding:** Deterministic citation validation against real extracted source lines and JSON schema round-trip serialization.
4. **Pretrained / Adaption Model Layer:** Checked via `InferenceProvider.check_health()` without triggering training or paid API calls.

Evaluated on the `13` `human_reviewed_execution_verified` fixture cases (`tests/fixtures/tracebench_cases/case_01` through `case_13`), representing the labeled ground-truth subset prior to M003 consumer-SDK alignment on upstream specs.

---

## 2. Observed Metrics (`2026-12-07T18:30:56Z`)

Evaluated across `13` `human_reviewed_execution_verified` local fixture cases; `4` `rule_generated` upstream Twilio spec pairs (`twilio_accounts_v1`, `twilio_lookups_v2`, `twilio_events_v1`, `twilio_monitor_v1`) without local consumer pairings were explicitly tracked in `skipped_unpaired_records: 4` and excluded from accuracy denominators.

| Layer | Metric | Numerator / Denominator | Observed Value | Status |
| --- | --- | --- | --- | --- |
| **Structural Rules (`oasdiff v1.42.0`)** | `breaking_precision` | `8 / 9` | `0.8889` | `DEFINED` |
| **Structural Rules (`oasdiff v1.42.0`)** | `breaking_recall` | `8 / 9` | `0.8889` | `DEFINED` |
| **Structural Rules (`oasdiff v1.42.0`)** | `breaking_f1` | `16 / 18` | `0.8889` | `DEFINED` |
| **Static Consumer Analyzer** | `consumer_impact_precision` | `9 / 9` | `1.0` | `DEFINED` |
| **Static Consumer Analyzer** | `consumer_impact_recall` | `9 / 9` | `1.0` | `DEFINED` |
| **Static Consumer Analyzer** | `abstention_accuracy` | `12 / 13` | `0.9231` | `DEFINED` |
| **Evidence Engine** | `evidence_precision` | `54 / 54` | `1.0` | `DEFINED` |
| **Evidence Engine** | `evidence_recall` | `23 / 23` | `1.0` | `DEFINED` |
| **Evidence Engine** | `json_validity` | `13 / 13` | `1.0` | `DEFINED` |
| **Pretrained Model (`Qwen3.5-4B`)** | Status | `—` | `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` (`deterministic_only`; zero credits spent) | `UNAVAILABLE` |

### Evidence Metric Integrity Rules (Post-M002 Hardening)

- **Exact Normalized Pointer Contract:** `match_evidence_pointers` normalizes HTTP method verbs/trailing paths (`GET /v1/users`), workspace POSIX paths (`src/payments.py`), and JSONPath/JSON Pointer strings (`$.paths...`, `$`) and requires exact equality (`req in found_set`). Partial-string containment matching was removed.
- **Explicit Zero-Denominator Semantics:** `metric_count(numerator, denominator)` emits `value: null` (`None`) and `status: "UNDEFINED_ZERO_DENOMINATOR"` whenever `denominator == 0` (e.g., empty citation sets or empty required-pointer sets) instead of reporting `1.0`.
- **Per-Case Diagnostics:** `EvalMetricsReport.case_diagnostics` emits per-record predictions, citation counts, matched/missing pointers, and JSON serialization validity across all `13` evaluated cases.

---

## 3. Diagnostic Findings (Empirical Motivation for M003)

Inspecting per-case discrepancies directly validates TRACEGUARD's core architectural hypothesis:

1. **False Negative in Structural Rules (`case_13_false_negative_optional_prop_py`):** `oasdiff v1.42.0` reports `response-optional-property-removed` as `level=1` (`NON_BREAKING`), causing structural rules to miss a breaking consumer dependency (`b_fn = 1`). Static Tree-sitter consumer analysis catches `data["legacy_discount"]` with `CONFIRMED_REFERENCE`.
2. **Structural False Positive (`case_11_false_positive_unused_endpoint`):** Structurally breaking (`api-path-removed-without-deprecation`), while Tree-sitter correctly determines `NO_REFERENCE_FOUND` in the consumer repo.
3. **Abstention Under Dynamic Routing (`case_12_ambiguous_dynamic_abstention`):** `request-property-max-length-decreased` triggers a structural breaking flag (`b_fp = 1`), whereas static consumer analysis abstains cleanly with `POSSIBLE_REFERENCE` (`expected_abstain = true`).
4. **Rule-Level `UNCERTAIN` vs Concrete Consumer Match (`case_02_removed_required_param_py`):** `oasdiff v1.42.0` emits `request-parameter-removed` at `level=2` (`WARN` -> `UNCERTAIN`), whereas the consumer call uses the endpoint statically, creating the single `abstention_accuracy` mismatch (`12 / 13 = 0.9231`) — precisely the semantic ambiguity class where M003 model reasoning will add signal.

---

## 4. Honest Model Blocker Statement

No pretrained `Qwen/Qwen3.5-4B` checkpoint was evaluated locally in M002 because the current development machine (Windows 11, Ryzen 5 7000 series, 16 GB RAM, integrated Radeon graphics) has no dedicated GPU or free external GPU endpoint configured, and M002 prohibits spending Adaption credits or paid hosting. `OpenAICompatibleEndpointProvider` in `packages/inference/providers.py` provides the ready integration seam once a free `llama.cpp` server, free GPU Colab/Kaggle endpoint, or M003 Adaption evaluation job is approved.
