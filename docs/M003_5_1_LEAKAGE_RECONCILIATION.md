# TRACEGUARD M003.5.1 — 20-Dimension Leakage Reconciliation (`H-07`)

**Audit Manifest:** `data/manifests/leakage_audit_v1_5_1.json`  
**Audit Version:** `v1.5.1_twenty_dimension_reconciled` (`status = "PASS"`, `quarantine_independence_status = "STRICT_INDEPENDENT"`)  
**Historical Manifest Preserved:** `data/manifests/leakage_audit_v1_5.json` untouched (`sha256: d5488a395c5ce06ce8ff0733704ea7ab983ff09d27e3f27fc0360e388b2d641c`).

---

## 1. Reconciliation Fix

In `packages/dataset/leakage.py`, `audit_no_leakage_v1_5()` enforced **20** dimensions (`13` inherited from `v1.4` plus `7` Workstream F empirical dimensions) and emitted `"audit_version": "v1.5_twenty_dimension"`, while its docstring still stated `"18-dimension"`.

M003.5.1 resolves this cleanly:
1. Updated the `audit_no_leakage_v1_5()` docstring to state `"20"` Workstream F leakage & empirical evidence independence dimensions.
2. Exported the canonical tuple `V1_5_LEAKAGE_DIMENSIONS` (`len == 20`) from `packages/dataset/leakage.py`.
3. Exported `run_leakage_audit_v1_5_1()` in `packages/dataset/audit_v1_5_1.py` verifying that `dimensions_enforced == list(V1_5_LEAKAGE_DIMENSIONS)` before emitting `data/manifests/leakage_audit_v1_5_1.json`.

---

## 2. Canonical 20 Enforced Dimensions

| # | Dimension | Origin Layer | Scope |
|---|---|---|---|
| 1 | `api_family_overlap` | v1.0-v1.4 | All pairwise checks across `dev_train`, `dev_val`, `test_quarantined` |
| 2 | `spec_repo_overlap` | v1.0-v1.4 | All 3 partition pairs (`dev_train` vs `dev_val`, `dev_train` vs `test`, `dev_val` vs `test`) |
| 3 | `consumer_repo_overlap` | v1.0-v1.4 | Normalized consumer repository identity isolation |
| 4 | `consumer_fork_family_overlap` | v1.2-v1.4 | Fork & mirror normalized identity isolation |
| 5 | `migration_commit_overlap` | v1.2-v1.4 | Pinned migration commit SHA isolation |
| 6 | `source_file_hash_overlap` | v1.2-v1.4 | File SHA-256 isolation |
| 7 | `near_duplicate_snippet_overlap` | v1.2-v1.4 | Fingerprinted snippet similarity isolation |
| 8 | `shared_source_commit_overlap` | v1.2-v1.4 | Consumer/spec commit hash isolation |
| 9 | `synthetic_vs_real_provenance` | v1.2.1-v1.4 | Synthetic fixtures never mixed into real provenance |
| 10 | `migration_mapping_id_overlap` | v1.2.1-v1.4 | Explicit mapping ID isolation across splits |
| 11 | `migration_operation_pair_overlap` | v1.2.1-v1.4 | Old->new migration operation pairs isolated across splits |
| 12 | `spec_operation_change_overlap` | v1.3-v1.4 | `(spec_repo, operation_key)` change isolation |
| 13 | `synthetic_to_real_provenance_integrity` | v1.2.1-v1.4 | Origin integrity checks |
| 14 | `provider_overlap` | v1.5 Workstream F | Real provider identity isolated across splits |
| 15 | `source_content_hash_overlap` | v1.5 Workstream F | Before/after SHA-256 and Git blob SHA-1 hash isolation |
| 16 | `commit_ancestry_overlap` | v1.5 Workstream F | Consumer, migration, and spec commits isolated across splits |
| 17 | `operation_identity_overlap` | v1.5 Workstream F | `(spec_repo, operation_identity.canonical_key)` isolated across splits |
| 18 | `sdk_mapping_overlap` | v1.5 Workstream F | Referenced `sdk_mapping_ids` isolated across splits |
| 19 | `evidence_artifact_overlap` | v1.5 Workstream F | Level-C failure artifact SHA-256 / URL isolation |
| 20 | `synthetic_level_c_or_d_isolation` | v1.5 Workstream F | Blocks synthetic records from holding `CONFIRMED_BREAKING` or `CONFIRMED_MIGRATION` |

All 20 dimensions passed with `pairwise_overlap == 0` and `synthetic_c_or_d_violations == []` on the 89-record `v1.5` dataset (`dev_train=37`, `dev_val=28`, `test_quarantined=24`).
