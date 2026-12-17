# TRACEGUARD — M003.7.1.1.2 Remediation Report
## Fail-Closed Reconciliation & Verification Gate Integrity

- **Milestone:** M003.7.1.1.2 (`v1.6.1.1.2`)
- **Repository:** `mahitss/TRACEGUARD-open-weight-model`
- **Branch:** `research/m003-7-1-1-2-fail-closed-gates`
- **Verified Base (`origin/main`):** `afaa291aff3be285e641f1d765d215a23369b87a` (PR #17 merge commit; PR #16 merged `d0e4c67877e1c7db4fd2f6df4191533ff51d12cc`)
- **Model Training Gate:** `NO-GO / FROZEN` (**M003.8 BLOCKED**)
- **Inference Mode:** `DeterministicOnlyProvider`
- **Budget Spent:** ₹0

---

## 1. Root Defects Resolved

### S1 — Path-Only Reconciliation Could Previously Pass
In `packages/dataset/freeze.py`, caller-supplied `git_tracked_paths` correctly set `git_index_content_verified=False`, but `reconciliation_passed` was derived solely from `len(reasons) == 0` without treating unverified Git-index content as a failure reason.

**Remediation implemented:**
- Added `verification_status: Literal["PASS", "FAIL", "NOT_VERIFIED", "INCONCLUSIVE"] = "FAIL"`, `path_inventory_verified: bool = False`, `working_tree_content_verified: bool = False`, and `manifest_content_verified: bool = False` to `GitIndexReconciliationReport` in `packages/domain/models.py`.
- Updated `reconcile_git_index_and_freeze_manifest()` in `packages/dataset/freeze.py` to:
  - Always append `"GIT_INDEX_CONTENT_NOT_VERIFIED"` to `failure_reasons` when `git_tracked_paths` is supplied (path-only mode).
  - Require `path_inventory_verified`, `git_index_content_verified`, `working_tree_content_verified`, `manifest_content_verified`, `len(staged_in_scope) == 0`, and `len(reasons) == 0` before setting `reconciliation_passed=True` and `verification_status="PASS"`.
  - Distinguish `"NOT_VERIFIED"` (only `GIT_INDEX_CONTENT_NOT_VERIFIED` or disabled Git verification) from `"FAIL"` (any content/inventory/conflict/missing-object/staged disagreement).
  - Raise `LeakageDetectedError` in path-only mode whenever `fail_on_disagreement=True`.
  - Use `"-c", "diff.renames=false"` on `git diff-index --cached` to prevent rename heuristics from masking staged changes, and exclude conflicting/unreadable entries from verified blob counts.

### S2 — Pipeline Entrypoints & CLIs Were Not Fail-Closed Against Disabled or Uncommitted State
**Remediation implemented:**
- Hardened `_run_hardening_pipeline()`, `run_m003_7_1_1_2_hardening()`, `run_m003_7_1_1_1_hardening()`, `run_m003_7_1_1_hardening()`, `reconcile_v1_6_1_1_2_only()`, and `reconcile_v1_6_1_1_1_only()` in `packages/dataset/remediation_v1_6_1.py` with `require_git_index_verification=True` and `fail_on_reconciliation_failure=True` defaults.
- Added two-phase preparation via `prepare_v1_6_1_1_2_freeze_inputs()` (and `--prepare` on `scripts/run_m003_7_1_1_2_hardening.py`), returning `verification_status="NOT_VERIFIED"` and exiting with status code `2` without publishing `git_manifest_reconciliation_v1_6_1_1_2.json` or `m003_7_1_1_2_remediation_summary.json`.
- When pre-existing sealed `v1.6.1.1.2` inputs are already on disk during a normal verification run, Step 7 recomputes S1 and S2 in memory and rejects any divergence (`_strip_ephemeral_timestamps`) before checking manifest completeness and Git-index reconciliation.
- Newly written candidate files (`cluster_uncertainty`, `independent_eval`, `complete_freeze_manifest`, `completeness_audit`) are tracked and rolled back via `_cleanup_staged_paths()` if any gate fails; writes use `atomic_write_text()` after `assert_non_historical_write_target()`.
- Disabled Git verification (`--skip-git-verification` / `require_git_index_verification=False`) produces `verification_status="NOT_VERIFIED"` (never `"PASS"`), writes no `"PASS"` summary/certificate, and exits `1` on CLI.
- All three CLIs (`scripts/run_m003_7_1_1_2_hardening.py`, `scripts/run_m003_7_1_1_1_hardening.py`, `scripts/run_m003_7_1_1_hardening.py`) exit `0` only when `verification_status == "PASS"`, `reconciliation_passed is True`, and `completeness_passed is True`.
- **Unavoidable partial artifact behavior documented:** When `--prepare` runs intentionally prior to committing sealed freeze inputs, the 4 input artifacts (`cluster_uncertainty_v1_6_1_1_2.json`, `independent_eval_v1_6_1_1_2.json`, `tracebench_v1_6_1_1_2_complete_freeze_manifest.json`, `manifest_completeness_audit_v1_6_1_1_2.json`) remain on disk while exiting `2` (`NOT_VERIFIED`) so the user can inspect and commit them before running the default verification gate; neither `git_manifest_reconciliation_v1_6_1_1_2.json` nor `m003_7_1_1_2_remediation_summary.json` is written during `--prepare` or on any failure.

### S3 — Chronological Execution-Sequence & Preserved Snapshot Consistency
**Remediation implemented:**
- Enforced 11 chronological execution steps recorded in `execution_sequence`:
  1. `1_load_frozen_labels_and_predictions`
  2. `2_validate_prediction_structure_and_row_schemas`
  3. `3_verify_label_identity_completeness_and_parity`
  4. `4_verify_preserved_historical_snapshots`
  5. `5_generate_s1_cluster_statistics`
  6. `6_generate_s2_independent_evaluation`
  7. `7_stage_or_verify_versioned_data_and_freeze_manifest`
  8. `8_audit_current_version_manifest_completeness`
  9. `9_perform_current_version_git_index_reconciliation`
  10. `10_verify_immutable_historical_artifacts`
  11. `11_publish_verified_summary_and_certificates`
- Separated historical preserved snapshot checks (Step 4) from current-version `v1.6.1.1.2` Git-index reconciliation (Step 9), which executes strictly after `freeze_path` is established/verified.
- Added `V1_6_1_1_1_IMMUTABLE_FILES` (`6` files) to `ALL_PRESERVED_PRE_M003_7_1_1_2_FILES` (`89` preserved files total: `68` `v1.0`–`v1.6` + `9` `v1.6.1` + `6` `v1.6.1.1` + `6` `v1.6.1.1.1`), protected against overwrites via `assert_non_historical_write_target()`.

---

## 2. Two-Phase Seal & Live Gate Results (`v1.6.1.1.2`)

1. Code/script commit: `15a76b0306577603ace1f6fd94b8cc573b3598be`
2. Prepare run (`uv run python scripts/run_m003_7_1_1_2_hardening.py --prepare`): exited `2`, `verification_status="NOT_VERIFIED"`, `completeness_passed=true`, Steps 1–10 only.
3. Sealed inputs & audit commit: `bd545445a8a12fedd346177bc06f6f0a7894ff12`
4. Test suite commit: `3157bb23b4803c60dfcb5a7ecadcb20b0d5c1517`
5. Verification gate (`uv run python scripts/run_m003_7_1_1_2_hardening.py`): exited `0`:
   - `verification_status`: `"PASS"`
   - `git_index_verification_status`: `"PASS"`
   - `completeness_passed`: `true` (`expected_files`: `752`)
   - `s2_parity_verified`: `true` (`labels_validated`: `98`, `predictions_validated`: `98`)
   - `statistical_inference_status`: `"INCONCLUSIVE_ON_SMALL_HELD_OUT_CLUSTERS"`
   - `git_index_content_verified`: `true`, `path_inventory_verified`: `true`, `working_tree_content_verified`: `true`, `manifest_content_verified`: `true`
   - `git_index_blobs_hashed_count`: `752`, `working_tree_files_hashed_count`: `752`, `manifest_artifacts_count`: `752`
   - `failure_reasons`: `[]`
   - `preserved_pre_m003_7_1_1_2_files_verified`: `89` (non-code `v1.6.1`, `v1.6.1.1`, `v1.6.1.1.1` mismatches: `[]`; code deltas vs `v1.6.1.1.1`: 5 edited source/script files + new `scripts/run_m003_7_1_1_2_hardening.py`)

### Versioned `v1.6.1.1.2` Artifact Digests (SHA-256)

| Artifact | SHA-256 |
|---|---|
| `data/manifests/cluster_uncertainty_v1_6_1_1_2.json` | `3bcde55851b7191b31128bfedbfce808a8855ed41a47213e93a421a8a6914f46` |
| `data/manifests/independent_eval_v1_6_1_1_2.json` | `6bc597f129e2212693b083ab6c6ecb008439ad708c7f985ed112404c4671f4e5` |
| `data/manifests/tracebench_v1_6_1_1_2_complete_freeze_manifest.json` | `17a6ac766c5da3fbe25bf69aecfa4f193ad377ac82572ed3e4b6c069c6de2665` |
| `data/manifests/manifest_completeness_audit_v1_6_1_1_2.json` | `f2edd120acfbf2adb18238f8954d0dd6a28b884df0f267f6b31c30967d6f4e25` |
| `data/manifests/git_manifest_reconciliation_v1_6_1_1_2.json` | `d3fd0fcaebe033a1ad51681d9acfd2c348e611e2870e5edc63bc0ef552a8cf9d` |
| `data/manifests/m003_7_1_1_2_remediation_summary.json` | `4e5be6b1299b0d568762c12bcf4df7fafb79d0170f5fad66b8a1af51c84f4b32` |

### Category Coverage Verified Across Git Index, Filesystem, and Manifest

| Category | Git Tracked | Filesystem | Manifest |
|---|---:|---:|---:|
| `analyzer_and_evaluator_code` | 64 | 64 | 64 |
| `dataset_construction_and_eval_scripts` | 20 | 20 | 20 |
| `runtime_and_dependency_locks` | 4 | 4 | 4 |
| `benchmark_fixtures` | 137 | 137 | 137 |
| `raw_api_specifications` | 190 | 190 | 190 |
| `real_consumer_evidence` | 191 | 191 | 191 |
| `sdk_operation_mappings` | 25 | 25 | 25 |
| `labels_and_predictions` | 121 | 121 | 121 |
| **Total in Declared Scopes** | **752** | **752** | **752** |

---

## 3. Limitations & Governance Notes

1. `SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES` (the current freeze manifest, completeness audit, reconciliation certificate, and remediation summary) are necessarily excluded from the frozen manifest they describe to avoid SHA-256 self-reference cycles.
2. `git_tracked_outside_declared_scopes` (`docs/`, `tests/`, root docs) are intentionally excluded from the `752`-file benchmark freeze scope so test and documentation commits do not invalidate frozen benchmark hashes; however, staged uncommitted changes even outside declared scopes are still reported in `staged_not_committed_outside_declared_scopes`.
3. `M003.8` remains **BLOCKED** and model training remains **NO-GO / FROZEN**. All analysis uses `DeterministicOnlyProvider` with ₹0 expenditure.
