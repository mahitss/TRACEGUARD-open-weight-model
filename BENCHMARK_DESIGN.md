# TRACEGUARD — TraceBench Benchmark Design (M001)

**Document ID:** TG-M001-08  
**Status:** M001 Benchmark Specification  
**Date:** 2026-12-07  

---

## 1. Benchmark Objective & Design Principles

- **`[Engineering recommendation]`** **TraceBench** is TRACEGUARD's original benchmark for evaluating **API evolution understanding, semantic breaking-change detection, consumer-level impact prediction, evidence citation faithfulness, calibrated abstention, and migration patch validity**.
- **`[Engineering recommendation]`** Core scientific safeguards:
  1. **Zero API-family leakage** across Train / Validation / Test splits.
  2. **Deterministic ground truth wherever verifiable** (sandbox test execution deltas for consumer breakage and patch validity; human adjudication for semantic/prose changes and evidence citations).
  3. **Zero synthetic benchmark inflation** (never use LLM-generated test pairs as "ground truth" without deterministic execution verification + human review).
  4. **Strict A/B Evaluation:** Compare **Baseline** (stock pretrained `Qwen/Qwen3.5-4B` with identical system prompt & deterministic context slices) vs. **Treatment** (Adaption-trained custom `Qwen/Qwen3.5-4B` LoRA model) on the exact same held-out test set.

---

## 2. Canonical Data Schema (`TraceBenchRecord` v1.0)

Each benchmark item is stored as an immutable JSON record backed by versioned Parquet/JSONL artifacts and SHA-256 content hashes:

```json
{
  "record_id": "tb-2026-000142",
  "split": "test",
  "api_family_id": "twilio_messaging_v2010",
  "provider_id": "twilio",
  "license_spdx": "MIT",
  "provenance": {
    "source_type": "oss_spec_and_sdk_pair | oss_spec_and_sandbox_fixture",
    "spec_v1_uri": "git://twilio/twilio-oai@2.9.0:twilio_api_v2010.json",
    "spec_v2_uri": "git://twilio/twilio-oai@2.10.0:twilio_api_v2010.json",
    "consumer_repo_uri": "git://...",
    "consumer_commit": "abc123def",
    "changelog_uri": "https://..."
  },
  "inputs": {
    "spec_slice_v1": "...",
    "spec_slice_v2": "...",
    "changelog_excerpt": "...",
    "deterministic_diff_json": [...],
    "consumer_ast_slices": [
      {
        "slice_id": "cs-1",
        "file_path": "src/sms_sender.py",
        "start_line": 42,
        "end_line": 68,
        "language": "python",
        "code": "...",
        "static_match_confidence": "exact | heuristic | dynamic_unresolvable"
      }
    ]
  },
  "ground_truth": {
    "contract_breaking_verdict": "BREAKING_SYNTACTIC | BREAKING_SEMANTIC | NON_BREAKING | AMBIGUOUS_ABSTAIN",
    "breaking_categories": ["response_field_removed", "semantic_unit_change"],
    "severity": "critical | high | medium | low | none | abstain",
    "consumer_impact_verdict": "IMPACTED | NOT_IMPACTED | ABSTAIN_INSUFFICIENT_EVIDENCE",
    "expected_abstention": false,
    "required_evidence": [
      {"type": "spec_jsonpath", "pointer": "$.paths./Messages.post.responses.201..."},
      {"type": "consumer_span", "file_path": "src/sms_sender.py", "line_range": [48, 55]}
    ],
    "gold_migration_patch_diff": "--- a/src/sms_sender.py\n+++ b/src/sms_sender.py\n...",
    "execution_oracle": {
      "v1_mock_test_exit_code": 0,
      "v2_mock_test_unpatched_exit_code": 1,
      "v2_mock_test_gold_patched_exit_code": 0
    },
    "human_verification": {
      "annotator_count": 2,
      "inter_annotator_agreement": "verified_consensus",
      "verified_at": "YYYY-MM-DD"
    }
  }
}
```

---

## 3. Breaking & Non-Breaking Taxonomy

| Super-Category | Sub-Categories | Deterministic Diff Coverage | Model Reasoning Requirement |
|---|---|---|---|
| **Syntactic Breaking** | `endpoint_removed`, `endpoint_path_changed`, `method_changed`, `param_removed`, `param_made_required`, `required_param_added`, `request_body_required_field_added`, `param_type_changed`, `response_field_removed`, `response_type_changed`, `enum_value_removed` | High (`oasdiff ERR`) | Confirm consumer actually uses removed/changed path or field vs. unused endpoint. |
| **Semantic / Behavioral Breaking** | `unit_or_scale_shift`, `timestamp_or_timezone_format_change`, `pagination_or_sort_default_shift`, `auth_scope_or_header_semantics`, `undocumented_error_status_shift`, `idempotency_behavior_change` | **Low / Absent** (often `INFO` or `no diff`) | Primary AI value-add: read spec descriptions + changelogs + consumer usage. |
| **Conditional / Ambiguous (`WARN`)** | `constraint_tightened` (`min`/`max`/`pattern`), `polymorphic_oneof_changed`, `deprecated_without_sunset`, `optional_field_nullable_added` | Partial (`oasdiff WARN`) | Resolve whether consumer input/parsing violates the tightened rule. |
| **Non-Breaking (Negative Controls)** | `additive_optional_field`, `additive_endpoint`, `doc_typo_edit`, `path_placeholder_rename_only`, `local_ref_refactor`, `breaking_on_unused_endpoint` | Mixed (`INFO` or `ERR` unused by client) | Crucial precision test: avoid false alarms when client is unaffected! |
| **Abstention Cases** | `dynamic_url_template`, `truncated_wrapper_missing`, `external_unresolved_ref`, `runtime_only_behavior` | Marked incomplete statically | Model MUST output `ABSTAIN_INSUFFICIENT_EVIDENCE` rather than guessing. |

---

## 4. Data Provenance, Leakage Prevention & Splitting Strategy

- **`[Engineering recommendation]`** **Strict Group-Stratified Splitting by `api_family_id` & `provider_id`:**
  - All versions, endpoints, schemas, and consumer files belonging to an API family (and ideally the same provider for mega-providers) are placed exclusively in **one** split (`train`, `validation`, or `test`).
  - Example allocation plan (exact counts finalized in M002 after extraction):
    - **Train:** e.g., `github/rest-api-description` (subset of API areas), `digitalocean/openapi`, license-clean `APIs-guru` (`CC0`/`MIT`/`Apache-2.0`/`CC-BY` capped per provider), plus synthetic-verified consumer test fixtures on distinct toy/open APIs.
    - **Validation:** Held-out API families (e.g., distinct `twilio/twilio-oai` sub-services + distinct OpenAPI OSS repos).
    - **Held-Out Test (`TraceBench-Test`):** Completely unseen API families (e.g., `stripe/openapi` + Stripe consumer fixtures, plus unseen OSS FastAPI/Express services + unseen semantic-break/abstention challenges). **Zero rows from held-out test API families ever touch Adaption `datasets.adapt`, `augment`, or `AutoScientist`.**
- **`[Engineering recommendation]`** **Tender-Free, Provenance-Audited Data:** Every item traces back to a verifiable public git commit/tag URL, SPDX license, deterministic `oasdiff` output SHA, and sandbox execution transcript (`v1 PASS -> v2 FAIL -> patched PASS`) or dual-human annotation log.

---

## 5. Human Verification Methodology

- **`[Engineering recommendation]`** For items without pure execution oracles (e.g., semantic prose shifts, citation spans, abstention items):
  1. **Dual Independent Review (or Author + Auditor Gate):** Annotator A and Annotator B independently label `contract_breaking_verdict`, `severity`, `consumer_impact_verdict`, and required evidence pointers using a written rubric.
  2. **Adjudication:** Disagreements are resolved by consensus with written rationale; Cohen's $\kappa$ (kappa) is reported directly in the benchmark release card (target $\kappa \ge 0.80$, measured honestly rather than assumed).
  3. **Leakage & Sanity Audit:** Automated script verifies zero `api_family_id`, `spec_sha256`, or `consumer_repo_id` overlap between `train` and `test` before training starts.

---

## 6. Evaluation Metrics & Baseline vs. Treatment Protocol

Evaluated identically on **held-out `TraceBench-Test`** across:
- **Baseline:** Stock `Qwen/Qwen3.5-4B` (same prompt template, same deterministic `oasdiff` + AST slice context, same decoding parameters).
- **Treatment:** Adaption AutoScientist fine-tuned `Qwen/Qwen3.5-4B` LoRA model.
- **(Optional Ablation):** Deterministic `oasdiff`-only baseline (predicting impact without consumer context or semantic reasoning) to isolate value added by AST consumer slicing + AI reasoning.

| Metric | Exact Mathematical / Operational Definition |
|---|---|
| **Breaking Classification P / R / F1** | Macro-F1 and per-class Precision, Recall, F1 over `{BREAKING_SYNTACTIC, BREAKING_SEMANTIC, NON_BREAKING, AMBIGUOUS_ABSTAIN}`. |
| **Severity Classification** | Macro-F1 and Weighted Quadratic Cohen's $\kappa$ over `{critical, high, medium, low, none, abstain}`. |
| **Consumer Impact Accuracy** | Exact accuracy and Macro-F1 on `{IMPACTED, NOT_IMPACTED, ABSTAIN_INSUFFICIENT_EVIDENCE}` (plus false-positive rate on breaking-spec-but-unused-by-consumer negatives). |
| **Evidence Citation Precision** | Fraction of model-emitted `(spec_jsonpath, consumer file:line)` citations that (a) resolve in the input artifact AND (b) overlap ground-truth `required_evidence` spans. |
| **Migration Patch Validity** | Pass@1 deterministic sandbox execution rate: candidate patch applies cleanly + passes syntax/AST parse + passes typecheck + passes v2 consumer mock/contract tests inside the isolated sandbox. |
| **Abstention Accuracy** | Balanced accuracy on abstention: `TPR_abstain` (correctly abstaining when `expected_abstention=true`) and `1 - FPR_abstain` (not over-abstaining when full evidence is present). |
| **Inference Latency** | Median (p50) and p95 end-to-end latency (seconds per finding) and tokens/sec on standardized local GPU hardware (`vLLM` serving, fixed `max_tokens`). |

*Note: Zero benchmark numbers are invented or promised in M001; actual scores will be reported transparently after M003/M004 execution.*
