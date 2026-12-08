# TRACEGUARD — M003.2.1 Ground-Truth Validation Report (`H-03` / `H-04`)

**Document ID:** TG-M003.2.1-03  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Enforced Ground-Truth Invariants (`[Verified fact]`)

Every Pydantic construction path and collection pipeline path enforcing `RealConsumerBenchmarkRecord`, `GroundTruthEvidence`, `MigrationMapping`, and `TraceBenchRecord` in [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py) and [miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py) now validates:

1. **`CONFIRMED_MIGRATION` (Level D):** Requires 40-hex `migration_commit`, distinct 40-hex `before_migration_commit`, commit-pinned `migration_evidence_url`, explicit `VALIDATED` `MigrationMapping` with non-identical old/new operations matching `ground_truth_evidence` (`mapping_id`, methods, paths), matching `before_file_sha256 == consumer_file_sha256`, distinct 64-hex `after_file_sha256`, explicit start/end line ranges, non-empty before/after excerpts, `evidence_level_achieved == "A_B_D_MIGRATION"`, `migration_verification_status == "VERIFIED_STRICT_TRANSITION"`, and `ConfidenceLevel.HIGH`.
2. **`CONFIRMED_BREAKING` (Level C):** Requires non-empty `level_c_observed_breakage` AND `evidence_level_achieved == "A_B_C_BREAKAGE"`. Level-D migration artifacts are strictly blocked from satisfying `CONFIRMED_BREAKING` (`H-03` separation).
3. **`POSSIBLE_BREAKING` (Static A+B Only):** Requires both Level A & Level B text, `analysis_complete=True`, cannot have `ReferenceStatus.ANALYSIS_UNSUPPORTED`, and cannot claim `ConfidenceLevel.HIGH`.
4. **`CONFIRMED_NON_BREAKING`:** Blocked whenever `expected_abstain=True`, `analysis_complete=False`, `expected_consumer_impact` is `ANALYSIS_UNSUPPORTED` or `POSSIBLE_REFERENCE`, or `(expected_breaking=True and expected_consumer_impact != NO_REFERENCE_FOUND)` — failing closed when analysis is incomplete (`H-04`).
5. **`UNCERTAIN` / `UNVERIFIED`:** Forbidden from carrying `ConfidenceLevel.HIGH`.
6. **Zero Caller Status Trust:** Removed `CandidateTarget.ground_truth_override`; caller-passed `MigrationMapping(..., verification_status="VALIDATED")` is re-verified against live AST + spec pairs and overwritten to `"UNVERIFIED"` whenever AST checks fail.

---

## 2. Adversarial Scenarios Covered in Automated Tests (`[Verified fact]`)

Verified in [test_m003_2_1_ground_truth_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_1_ground_truth_integrity.py):

| Adversarial Test Case | Observed Outcome |
|---|---|
| Fake commit message & generic wrapper (`f'/v1/{p}'`) | Rejected by `_ref_matches_operation` (`{p}` cannot satisfy static `legacy_usage`); downgraded to `UNCERTAIN` / `LOW` |
| Unchanged `before_file_sha256 == after_file_sha256` | Rejected (`GroundTruthEvidence` `ValueError` + `REJECTED_INVALID_MIGRATION`) |
| Absent old reference in parent commit | `verify_migration_commit_evidence` -> `verified_migration=False` (`old_operation_verified=False`) |
| Absent replacement reference in migration commit | `verify_migration_commit_evidence` -> `verified_migration=False` (`new_operation_verified=False`), derived `POSSIBLE_BREAKING` |
| Wrong HTTP method on replacement (`GET` vs `POST`) | Rejected (`new_operation_verified=False`, `verified_migration=False`) |
| Wrong replacement endpoint path | Rejected (`verified_migration=False`) |
| File absent from commit `files` list | Rejected (`git_integrity_ok=False`, `REJECTED_INVALID_MIGRATION`) |
| Self-referential / invalid `before_migration_commit` | Rejected (`ValueError`) |
| Mismatched `before_file_sha256` vs `consumer_file_sha256` | Rejected (`ValueError`) |
| Empty before/after reference excerpt | Rejected (`ValueError`) |
| Inverted line range (`end < start`) | Rejected (`ValueError`) |
| Contradictory mapping (identical ops or mapping mismatch vs evidence) | Rejected (`ValueError`) |
| Client-supplied `verification_status="VALIDATED"` on wrapper code | Ignored/overwritten to `UNVERIFIED`; downgraded to `UNCERTAIN` |
| `CONFIRMED_MIGRATION` with `A_PLUS_B_STATIC` only | Rejected (`ValueError`) |
| `CONFIRMED_BREAKING` with `A_B_D_MIGRATION` (Level C/D conflation) | Rejected (`ValueError`) |
| `CONFIRMED_NON_BREAKING` with `analysis_complete=False` | Rejected (`ValueError`) |
| Historical `v1.2` `m032_mig_stripe_wplevy_dottiedeeds_js` raw JSON | Fails closed (`ValidationError: A_B_D_MIGRATION`); downgraded safely in `v1.2.1` |
