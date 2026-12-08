# TRACEGUARD — M003.2.1 Migration Evidence Remediation (`H-01`)

**Document ID:** TG-M003.2.1-01  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation  
**Branch:** `fix/m003-2-1-ground-truth-integrity` (branched from merged M003.2 `main` `82d6a796826ce73f7ad2729d20c287c729151af9`)  
**Budget:** ₹0 (`Training FROZEN — NO-GO`)

---

## 1. Original Defect Analyzed (`H-01`) (`[Verified fact]`)

Independent review of M003.2 (PR #6, merged into `main` at `82d6a796826ce73f7ad2729d20c287c729151af9`) flagged `m032_mig_stripe_wplevy_dottiedeeds_js` (`WPLEVY/dottiedeeds`):

1. Historical `v1.2` labeled it **`CONFIRMED_MIGRATION`** with **`HIGH`** confidence (`A_B_D_MIGRATION`), while its own `level_d_observed_migration` field stated: `matched_refs before=0 -> after=0`.
2. In [miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py), historical `verify_migration_commit_evidence()` returned `before_matched or before_refs` whenever commit SHA, parent commit, touched file path, and changed SHA-256 digests held — failing to verify an actual before-and-after AST operation transition.
3. Furthermore, `collect_and_verify_candidate()` allowed wrapper substring matching (`"usage_records" in raw_text`), upgraded any truthy `level_d_text` straight to `CONFIRMED_MIGRATION`, omitted an explicit `MigrationMapping`, and persisted excerpt `lines 34-65` (`stripe()` helper wrapper definition) rather than the migration call sites (`lines 239-253` of the full file).

---

## 2. Structural Remediation Implemented (`[Verified fact]`)

### 2.1 Explicit Typed Mapping & Strict Level-D Schema ([models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py))
- Added `MigrationMapping` capturing `mapping_id`, `old_api_family`, `new_api_family`, `old_operation_method`, `old_operation_path`, `new_operation_method`, `new_operation_path`, `evidence_source`, and `verification_status` (`VALIDATED`, `UNVERIFIED`, `REJECTED`, `CONTRADICTORY`), failing closed on identical old/new operations or missing fields.
- Extended `GroundTruthEvidence` with `old_operation_method`, `old_operation_path`, `new_operation_method`, `new_operation_path`, `before_file_sha256`, `after_file_sha256`, `before_reference_line_start/end`, `after_reference_line_start/end`, `before_reference_excerpt`, `after_reference_excerpt`, `migration_mapping_id`, `migration_verification_status`, and `analysis_complete`.
- Enforced fail-closed `A_B_D_MIGRATION` validation: requires distinct old/replacement operations, 64-hex `before_file_sha256 != after_file_sha256`, explicit start/end line ranges, non-empty before/after excerpts, non-empty `migration_mapping_id`, and `migration_verification_status == "VERIFIED_STRICT_TRANSITION"`.

### 2.2 Ten-Condition Verifier & Central Classification ([miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py))
- Upgraded `verify_migration_commit_evidence()` -> returns structured `MigrationVerificationResult` verifying:
  1. Valid 40-hex commit & distinct 40-hex parent SHA (`git_integrity_ok`).
  2. Nominated file path modified in commit `files` with distinct before/after 64-hex SHA-256 hashes and zero secrets/PII.
  3. Explicit `MigrationMapping` (`EXPLICIT_MIGRATION_MAPPINGS` or caller-provided, **never inferred from commit messages or token similarity**).
  4. Both old and replacement `(method, path)` operations present in pinned `old_spec_dict` and `new_spec_dict` (`_spec_has_operation`).
  5. Concrete Tree-sitter AST call match (`_ref_matches_operation`) for the old operation at `parent_sha` AND for the replacement operation at `migration_commit`, blocking wildcard segment substitution (`{p}` cannot satisfy a static literal segment like `legacy_usage`) and enforcing exact HTTP method match.
  6. Clean transition (`len(old_still_in_after) == 0`).
- Removed arbitrary caller `ground_truth_override` trust and introduced pure `derive_real_consumer_ground_truth()` deriving `GroundTruthStatus` & `ConfidenceLevel` strictly from verified evidence.
