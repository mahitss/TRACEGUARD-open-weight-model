# M003.4 TraceBench v1.4 Benchmark & Evaluation Protocol (`H-07`)

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Dataset Version:** `v1.4` (derived from immutable `v1.3`)  
**Generator & Harness:** `packages/dataset/pipeline.py`, `packages/dataset/semantic_eval.py`, `scripts/run_m003_4_eval.py`  
**Budget:** `₹0` | **Provider:** `DeterministicOnlyProvider` | **Training:** `NO-GO / FROZEN`

---

## 1. Benchmark Architecture and Historical Immutability

TraceBench `v1.4` preserves all prior benchmark versions (`v1.0`, `v1.1`, `v1.2`, `v1.2.1`, and `v1.3`) verbatim. No historical manifest, JSONL partition, baseline evaluation output, or prior ground-truth verdict was mutated to accommodate `v1.4`.

### Required `v1.4` Artifacts

| Artifact | Purpose |
|---|---|
| `data/tracebench/tracebench_dev_v1_4.jsonl` | Deduplicated `dev_train` + `dev_val` corpus (`59` records) |
| `data/tracebench/tracebench_test_quarantined_v1_4.jsonl` | Held-out `test_quarantined` corpus (`17` records) |
| `data/manifests/tracebench_v1_4_manifest.json` | Canonical dataset inventory & SHA-256 history hashes |
| `data/manifests/dataset_quality_v1_4.json` | Provenance, cohort, language, evolution category, & migration counts |
| `data/manifests/evaluation_eligibility_v1_4.json` | Per-record inclusion/exclusion audit & metric eligibility |
| `data/manifests/request_resolution_audit_v1_4.json` | `H-01`/`H-04` request resolution & parameter compat per-record trace |
| `data/manifests/response_usage_audit_v1_4.json` | `H-02` consumed vs non-consumed response property audit |
| `data/manifests/schema_compatibility_audit_v1_4.json` | `H-03` schema compat assessments (`structurally_breaking` vs `consumer_breaking`) |
| `data/manifests/evidence_graph_audit_v1_4.json` | `H-05` deduplicated graph node/edge integrity & orphan audit |
| `data/manifests/semantic_impact_eval_report_v1_4.json` | Aggregate `all` (`n=72`, skipped=`4`) evaluation report |
| `data/manifests/semantic_impact_eval_report_v1_4_dev.json` | Dev-only evaluation (`n=55`, skipped=`4`) |
| `data/manifests/semantic_impact_eval_report_v1_4_test.json` | Quarantined test-only evaluation (`n=17`, skipped=`0`) |
| `data/manifests/leakage_audit_v1_4.json` | 13-dimension pairwise & synthetic/real leakage audit (`PASS`) |

---

## 2. Dataset Composition (`total_records = 76`)

- **Carried over from `v1.3`:** `66` records
- **New authored `v1.4` semantic fixtures (`tests/fixtures/tracebench_cases_v1_4/`):** `10` records (`9` dev + `1` quarantined test)
- **New real repositories mined in M003.4:** `0` (`0` external repos added)
- **Splits:** `dev_train = 31`, `dev_val = 28`, `test_quarantined = 17`
- **Languages:** `python = 27`, `typescript = 31`, `javascript = 12`, `none (spec-only) = 6`

### Strict Provenance & Cohort Separation

Metrics never merge provenance strata silently. Every evaluated record belongs to exactly one mutually exclusive cohort (`COHORT_NAMES` in `packages/dataset/semantic_eval.py`):

| Cohort | Total Eligible Records | Description |
|---|---|---|
| `synthetic_authored` | `21` | Authored synthetic consumer + spec fixtures (`11` from v1.0 + `10` new `v14_case_*`), static-only |
| `synthetic_controlled_oracle` | `15` | Controlled local mock-server fixtures (`ora_01`–`ora_15`) with SHA-256 verified transcripts |
| `real_source_static` | `30` | Real-source-derived consumer + spec static cases (no runtime breakage observation) |
| `real_source_observed_breakage` | `0` | Real-world observed runtime/build breakage (`0` records in v1.4) |
| `real_source_observed_migration` | `0` | Verified real-world Level-D migration transitions (`0` confirmed in v1.4) |
| `uncertain_and_unverified` | `4` | Records labeled `UNCERTAIN` or downgraded/unverified (`wplevy/dottiedeeds`, `b3nnyl/figgo`, `axorax/tkforge`, `real_11`) |
| `spec_only` | `2` | Local spec-only negative controls (`case_09_description_only`, `case_10_exact_noop`) |

*(Note: `4` additional Twilio upstream spec-only records missing local OpenAPI specs — `tb-oss-twilio_{accounts_v1,lookups_v2,events_v1,monitor_v1}-2.10.0-to-2.12.0` — are excluded equally across dev/all runs, leaving `eligible_evaluated_records = 72`, `paired_consumer_evaluated_records = 70`, `local_spec_only_evaluated_records = 2`, `excluded_records_count = 4`.)*

---

## 3. 13-Dimension Leakage Audit (`audit_no_leakage_v1_4`)

`packages/dataset/leakage.py::audit_no_leakage_v1_4` checks all 3 split pairs (`dev_train vs dev_val`, `dev_train vs test_quarantined`, `dev_val vs test_quarantined`) and enforces separation across:
1. `api_family_overlap`
2. `spec_repo_overlap`
3. `consumer_repo_overlap`
4. `consumer_fork_family_overlap`
5. `migration_commit_overlap`
6. `source_file_hash_overlap`
7. `near_duplicate_snippet_overlap`
8. `shared_source_commit_overlap`
9. `spec_hash_overlap` & `spec_pair_overlap`
10. `template_overlap`
11. `migration_mapping_id_overlap`
12. `migration_operation_pair_overlap`
13. `spec_operation_change_overlap`

Plus synthetic-vs-real contamination checks (`synthetic_vs_real_overlap` and `synthetic_to_real_violations`).  
Result on `v1.4`: **`PASS`** (zero violations across all 13 dimensions).

---

## 4. Metric Definitions, Wilson 95% CIs, and Zero-Denominator Handling

Every metric uses `metric_count(numerator, denominator)` (`packages/dataset/eval_harness.py`):
- Computes exact integer numerator and denominator, rounded 4-decimal `value`, and **Wilson score 95% confidence intervals (`[ci_low, ci_high]`)**.
- Flags `inconclusive = True` whenever denominator `< 30` or status is undefined.
- If `denominator == 0`: emits `value = None`, `ci_low = None`, `ci_high = None`, `inconclusive = True`, `status = "UNDEFINED_ZERO_DENOMINATOR"`. Empty denominators never degrade to `0.0` or `1.0`.

---

## 5. Exact Reproducible Commands

```bash
uv run ruff check .
uv run mypy apps packages scripts
uv run pytest -v
uv run python scripts/run_m003_4_eval.py
```
