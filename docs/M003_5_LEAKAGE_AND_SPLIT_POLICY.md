# M003.5 20-Dimension Leakage Audit & Split Isolation Policy

Implemented in `packages/dataset/leakage.py` (`audit_no_leakage_v1_5`) and recorded in `data/manifests/leakage_audit_v1_5.json`.

## 1. Enforced Separation Dimensions

`audit_no_leakage_v1_5` builds on the 13 dimensions from `audit_no_leakage_v1_4` across every pair of `("dev_train", "dev_val", "test_quarantined")` and adds **7 empirical provenance & isolation dimensions** (`20` total):

1. `family_overlap` (API family isolation across splits)
2. `spec_pair_overlap` (old/new spec SHA-256 pair isolation)
3. `spec_individual_hash_overlap` (individual old/new spec SHA-256 isolation)
4. `consumer_repo_overlap` (canonical normalized downstream repository isolation)
5. `api_spec_repo_overlap` (upstream API spec repo isolation)
6. `near_duplicate_fingerprint_overlap`
7. `consumer_fork_root_overlap`
8. `consumer_excerpt_hash_overlap`
9. `consumer_source_file_overlap`
10. `consumer_commit_overlap`
11. `migration_commit_overlap`
12. `migration_parent_overlap`
13. `synthetic_real_origin_mixing`
14. `provider_overlap` *(New in M003.5)*: Ensures real OSS records from the same API provider (e.g., `stripe` vs `github` vs `slack`) do not straddle `dev_train`/`dev_val` and `test_quarantined`.
15. `source_content_hash_overlap` *(New in M003.5)*: Enforces zero overlap across consumer file SHA-256s, excerpts, and Git blob SHA-1s across splits.
16. `commit_ancestry_overlap` *(New in M003.5)*: Enforces zero shared consumer/migration/spec commit SHAs across splits.
17. `operation_identity_overlap` *(New in M003.5)*: Prevents the same `spec_repo:METHOD /normalized_path` target operation from appearing across splits.
18. `sdk_mapping_overlap` *(New in M003.5)*: Prevents shared verified `sdk_mapping_ids` across splits.
19. `evidence_artifact_overlap` *(New in M003.5)*: Prevents shared Level-C failure artifact SHA-256s or URLs across splits.
20. `synthetic_level_c_or_d_isolation` *(New in M003.5)*: Hard fails if any `is_synthetic=True` record holds `CONFIRMED_BREAKING`, `CONFIRMED_MIGRATION`, or `VERIFIED_LEVEL_C`.

## 2. Partition Strategy in v1.5

- **Stripe provider (`stripe`)**: Restricted exclusively to `dev_train` (including all `6` confirmed Stripe migrations + `nemoguardian` partial control). Zero Stripe records appear in `dev_val` or `test_quarantined`.
- **GitHub REST (`github`) & Slack Web (`slack`)**: Isolated exclusively inside `test_quarantined` (with distinct `api_family_id` values and disjoint target operations / consumer repos).
- **Result (`data/manifests/leakage_audit_v1_5.json`)**: `"status": "PASS"`, `"audit_version": "v1.5_twenty_dimension"`, `"quarantine_independence_status": "STRICT_INDEPENDENT"`, zero pairwise violations.
