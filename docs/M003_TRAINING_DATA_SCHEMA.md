# TRACEGUARD — M003 Training Dataset Schema & Data Governance Specification

**Milestone:** M003 Readiness & Research Validation  
**Status:** Schema Specification Only (**No training dataset created or submitted to Adaption yet**)  
**Date:** 2026-12-08

---

## 1. Canonical Intermediate Dataset Record (`TraceGuardTrainingExample` v1)

Before serializing to Adaption SFT format, every curated example MUST validate against this strict intermediate Pydantic v2 contract:

| Field | Type | Description & Constraints |
| --- | --- | --- |
| `example_id` | `str` | Deterministic SHA-256 content-derived ID |
| `api_family_id` | `str` | Primary split-grouping key (`stripe_rest`, `github_rest`, `twilio_messaging_v2010`, etc.) |
| `split` | `Literal["dev_train", "dev_val"]` | Strictly isolated from `test_quarantined` families |
| `old_contract_slice` | `str` | Normalized JSON/YAML excerpt of affected old operation + local resolved `$ref` schemas only (external `$ref` forbidden) |
| `new_contract_slice` | `str` | Normalized JSON/YAML excerpt of affected new operation + local resolved `$ref` schemas + release note snippet (secret-redacted) |
| `normalized_structural_changes` | `list[dict]` | Exact `ContractChange` records from pinned `oasdiff v1.42.0` (`rule_id`, `category`, `endpoint`, `json_path`, `message`) |
| `consumer_code_evidence` | `list[dict]` | Secret-redacted Tree-sitter AST snippets (`file_path`, `start_line`, `end_line`, `excerpt`, `content_sha256`, `status`) |
| `relevant_source_locations` | `list[str]` | Allowed verified citation anchors (`file_path:Lstart-Lend` and JSON pointers) |
| `consumer_context` | `dict` | Language (`python`/`typescript`/`javascript`), client library, accessed endpoints/params/body/response fields, unsupported-file flags |
| `ground_truth_impact_label` | `dict` | `{contract_breaking_verdict, change_category, consumer_impact_verdict, severity}` derived via deterministic oracle or dual review |
| `evidence_requirements` | `list[str]` | Normalized pointers required to justify the verdict cleanly |
| `expected_abstention_behavior` | `dict` | `{should_abstain: bool, abstention_reason_code: "DYNAMIC_URL" \| "UNSUPPORTED_LANGUAGE" \| "UNRESOLVED_EXTERNAL_REF" \| "AMBIGUOUS_SERVER_RULE" \| "NONE"}` |
| `migration_recommendation` | `dict` | `{action_summary, target_file, unified_diff_or_guidance, syntax_validated: bool, execution_oracle_status}` |
| `label_provenance` | `Literal[...]` | Must distinguish `"execution_oracle_verified"`, `"human_reviewed_spec_and_ast"`, `"synthetic_sandbox_verified"`, or `"rule_generated_structural_only"` |
| `source_license_and_provenance` | `dict` | `{spec_repo_slug, spec_commits, spec_spdx, consumer_repo_slug, consumer_commit, consumer_spdx, redistributable: true}` |

---

## 2. Serialization to Adaption SFT (`processing_mode="raw"`)

To protect exact JSON pointers and source tokens while avoiding unnecessary adaptation fees:

- Upload validated records via **`client.datasets.upload_file(..., processing_mode="raw")`** in UTF-8 JSONL with columns:
  1. `prompt`: Fenced `<untrusted_spec_diff>`, `<untrusted_consumer_ast>`, and immutable deterministic `<oasdiff_facts>` block paired with a consistent strict JSON output schema instruction.
  2. `completion`: Validated JSON matching TRACEGUARD's structured report contract (citing ONLY real `relevant_source_locations`, emitting `ABSTAIN` when `should_abstain=true`, and including verified migration guidance).
  3. `reasoning_trace` (for `train_with_reasoning=true` on `Qwen/Qwen3.5-4B`): Concise factual step-by-step trace tying deterministic diff delta -> consumer call site -> field access -> verdict/abstention -> migration edit.
- Disable `prompt_rephrase=False` on any paid `datasets.adapt` call on changelog/prose subsets so code identifiers and JSON pointers are never altered.

---

## 3. Governance, Quality & Synthetic-Data Controls

1. **Deduplication:** Hash normalized `(old_spec_sha256, new_spec_sha256, consumer_repo_sha256, endpoint, normalized_ast_excerpt, category)` and drop duplicates before splitting.
2. **Normalization & Bounding:** Up-convert Swagger 2.0 -> OAS 3.0.3, canonicalize keys, normalize path templates positionally, cap sliced prompts cleanly under `8,192` tokens (`<= 131,072` SFT ceiling).
3. **API-Family Partitioning & Leakage Gate:** Enforce `dev_train` (`~85%` of non-test families) vs `dev_val` (`~15%`) strictly by `api_family_id`, running `audit_no_leakage` across `(dev_train, dev_val, test_quarantined)` before exporting JSONL.
4. **Quality & Security Checks:**
   - Reject unallowlisted licenses (only `MIT`, `Apache-2.0`, `CC0-1.0`, `BSD-2-Clause`, `BSD-3-Clause`, `CC-BY-*` allowed).
   - Run `scan_and_redact_secrets` over all prompt/completion/trace text; assert zero secret matches remain.
   - Run deterministic `validate_report_citations(..., strict=True)` over every target `completion` JSON so `0%` of training labels teach fabricated citations.
   - Verify no `eval`/`exec`/`subprocess`/`verify=False` sinks appear in migration examples.
5. **Synthetic-Data Policy:**
   - NEVER use LLM-generated (`Invent`/`similar_rows`) completions as held-out evaluation ground truth or unlabeled SFT facts.
   - Any controlled minimal client fixtures written to test specific contract patterns MUST carry `label_provenance = "synthetic_sandbox_verified"` and a reproducible `v1 PASS -> v2 FAIL -> patched PASS` test transcript, capped at `<= 25%` of total training data alongside real OSS pairs.
   - General-capability replay rows (`augmentation_general_rows`, if used) MUST be tagged separately in the data card.
6. **Mandatory Hugging Face Data Card:** Publish exact source list with SPDX licenses, record counts per `label_provenance`, partition counts (`dev_train`/`dev_val`/`test_quarantined`), `audit_no_leakage` SHA-256 report, secret-scan sign-off, and known exclusions.
