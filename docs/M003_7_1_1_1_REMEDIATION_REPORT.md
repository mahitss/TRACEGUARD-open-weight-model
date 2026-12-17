# TRACEGUARD — M003.7.1.1.1 End-to-End Validation Boundary & Git Index Content Integrity Report

**Milestone:** M003.7.1.1.1 — End-to-End Validation Boundary & Git Index Content Integrity  
**Repository:** `mahitss/TRACEGUARD-open-weight-model`  
**Pull Request:** `#17` (`research/m003-7-1-1-statistical-integrity` → `main`)  
**Parent PR (Stacked Base):** `#16` (`research/m003-7-1-audit-remediation`, head `d0e4c67877e1c7db4fd2f6df4191533ff51d12cc`, status `OPEN`; PR #17 contains PR #16 commits relative to `origin/main` `1efb15bd7820ba0f7d4125abbe646c871a1cae23`)  
**Training Gate:** `NO-GO / FROZEN` (**M003.8 BLOCKED**)  
**Inference Mode:** `DeterministicOnlyProvider` (`₹0` spend)

---

## 1. Remediations Implemented

### S1 — Single Strict Validation Boundary & Execution Order
- Moved label loading, top-level prediction artifact validation, row schema validation, completeness checks, ground-truth parity, and `v1.6` held-out freeze verification to **Steps 1–3**, strictly **before** any S1 cluster bootstrap (`Step 4`) or S2 evaluation (`Step 5`) executes in `_run_hardening_pipeline()`, `run_m003_7_1_1_hardening()`, and `run_m003_7_1_1_1_hardening()` ([remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py), reusing `validate_and_verify_predictions()` in [independent_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/independent_eval.py)).
- Hardened direct S1 entrypoints (`audit_cluster_contamination()`, `build_cluster_uncertainty_v1_6_1_1()`, `build_cluster_aware_eval_v1_6_1()`, `build_remediated_metric_reports_v1_6_1()`) to validate every prediction row via `validate_prediction_row()` / `validate_predictions_artifact()` and reject duplicate IDs before computing any cluster metric. Removed all permissive `bool(...)`, `int(m.get(..., 0))`, and `m.get("has_local_spec_pair", True)` coercions while validating genuinely optional cluster string metadata without numeric/boolean coercion.

### S1 — Bootstrap Parameter & Observation Validation
- Hardened `compute_cluster_bootstrap_uncertainty()` ([remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py)) to reject invalid `confidence_level` (`<= 0`, `>= 1`, `NaN`, `inf`, `bool`, non-numeric), `n_resamples` (`< 100`, `bool`, non-`int`), `min_clusters_for_inference` (`<= 0`, `bool`, non-`int`), `seed` (`bool`, non-`int`), and invalid cluster `(score, hit_count, denom)` observations **even when `C = 0` or `C = 1`**.
- Explicitly documented inside bootstrap output `limitations` that cluster bootstrap relies on selected clusters behaving as reasonably independent sampling units and that `C >= 30` is a governance heuristic, not proof of statistical validity.

### S3 — Actual Git-Index Blob Content Verification
- Upgraded `reconcile_git_index_and_freeze_manifest()` ([freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py), `GitIndexReconciliationReport` in [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)) to inspect `git ls-files --stage -z` and read actual stage-0 blob contents from Git's object store via `git cat-file --batch`, independently hashing working-tree files and comparing against manifest entries.
- Separately reports:
  - Git-index path inventory (`git_index_path_inventory`)
  - Git-index blob content verification (`git_index_blob_content_verification`)
  - Working-tree content verification (`working_tree_content_verification`)
  - Manifest content verification (`manifest_content_verification`)
  - Untracked in-scope inventory, out-of-scope tracked inventory, excluded self-referential certificates, merge-conflict stages (`1`/`2`/`3` / non-unique stage `0`), staged-but-not-committed changes (`git diff-index --cached`), and unstaged working-tree modifications.

---

## 2. Preserved Historical & Prior Remediation Artifacts (`83` Files Verified Immutable)

All `68` historical `v1.0`–`v1.6` files (`HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES`), all `9` `v1.6.1` files (`V1_6_1_IMMUTABLE_FILES`), and all `6` `v1.6.1.1` outputs (`V1_6_1_1_IMMUTABLE_FILES`) remain byte-identical on disk and protected from overwrite by `assert_non_historical_write_target()`.

---

## 3. Separately Versioned M003.7.1.1.1 Outputs (`v1.6.1.1.1`)

| Artifact | Purpose | SHA-256 |
|---|---|---|
| [cluster_uncertainty_v1_6_1_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/cluster_uncertainty_v1_6_1_1_1.json) | Validated-first S1 cluster percentile bootstrap results | `0c762b7c8717e2a7481529b8e3b12a39a99cfa85b453be5ec720cc7d2bb3c029` |
| [independent_eval_v1_6_1_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/independent_eval_v1_6_1_1_1.json) | Strict zero-coercion S2 standalone 4-split parity audit | `d9e5a2e402aa81458e09f62ec3e755a6fbd7cdee1f1291fd2392b2f6f1bbd5ec` |
| [m003_7_1_1_1_remediation_summary.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/m003_7_1_1_1_remediation_summary.json) | Execution-order trace, preserved digests (`83`), and S1–S3 summary | `896f206034af058f57dd589c666225da17811d271055eff41a8b40c427e38a7f` |
| [tracebench_v1_6_1_1_1_complete_freeze_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_6_1_1_1_complete_freeze_manifest.json) | Sealed `746`-artifact complete freeze manifest across 8 scopes | `26c06d92e3b2c90d5af15850a566a1762bc1dd26eff489ce61b42d6818c70630` |
| [manifest_completeness_audit_v1_6_1_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/manifest_completeness_audit_v1_6_1_1_1.json) | Completeness certificate (`746/746` hashed, `68` historical pins) | `a7da8ba4342e659a3d895deb02ca69092c4c92f551996d01e69dc9a3efb08e90` |
| [git_manifest_reconciliation_v1_6_1_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/git_manifest_reconciliation_v1_6_1_1_1.json) | Git-index blob vs working-tree vs manifest reconciliation (`746` blobs verified, `0` mismatches) | Self-referential S3 certificate (excluded from freeze manifest) |

*(All `3` self-referential `v1.6.1.1.1` freeze/completeness/reconciliation certificates are intentionally excluded from hashing themselves under `SELF_REFERENTIAL_V1_6_1_1_1_CERTIFICATES`.)*
