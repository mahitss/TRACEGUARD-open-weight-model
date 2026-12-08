# TRACEGUARD — M003.3 Migration Evaluation Protocol (`H-05`, `H-07`)

**Strict Rule:** Structural breaking change detection (`BREAKING` diff), newly added operations (`ADDED`), static operation calls, and **Level-D verified migrations (`CONFIRMED_MIGRATION`)** remain strictly disjoint concepts.

---

## 1. Required Level-D Migration Representation & Verification Parity

A valid Level-D migration must continue to satisfy the **M003.2.1.1 H-08** verification gate ([miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py#L581-L910) and [migration_audit.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/migration_audit.py)):
- Explicit `MigrationMapping` with canonical `old_operation_method`/`path` and `new_operation_method`/`path` (never inferred automatically from removed+added ops).
- Distinct pinned 40-hex pre- and post-migration commit SHAs and verified distinct 64-hex SHA-256 source digests.
- Verified pre-migration AST reference + contract operation (`_spec_has_operation`), verified post-migration replacement AST reference + contract operation, **verified removal** of the old operation in post-migration AST (`old_op_refs_after_migration == 0`), and verified 1-indexed line coordinates.
- Stored `verification_status == "VALIDATED"` is ignored unless recomputed proof passes all checks.

---

## 2. M003.3 Migration Metrics (`v1.3`, Empty-Denominator Safe)

Measured in [operation_level_eval_report_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/operation_level_eval_report_v1_3.json):

| Metric | `all` (`N=62`) | `dev` (`N=46`) | `test` (`N=16`) | Status / Meaning |
| --- | ---: | ---: | ---: | --- |
| `verified_real_source_migration_rate` | `0/1 = 0.0` | `0/1 = 0.0` | `0/0 (None)` | **`0` confirmed real migrations** (`UNDEFINED_ZERO_DENOMINATOR` on `test`) |
| `real_source_migration_precision` | `0/0 (None)` | `0/0 (None)` | `0/0 (None)` | `UNDEFINED_ZERO_DENOMINATOR` — zero false `1.0` substitution |
| `real_source_migration_recall` | `0/0 (None)` | `0/0 (None)` | `0/0 (None)` | `UNDEFINED_ZERO_DENOMINATOR` — cannot score positive recall with 0 confirmed pairs |
| `verified_synthetic_migration_rate` | `0/0 (None)` | `0/0 (None)` | `0/0 (None)` | `UNDEFINED_ZERO_DENOMINATOR` (0 `CONFIRMED_MIGRATION` records; `synthetic_oracle_migrated_fix_pass_rate = 9/9` reported separately) |
| `unverified_migration_candidate_rate` | `11/11 = 1.0` | `11/11 = 1.0` | `11/11 = 1.0` | `WPLEVY/dottiedeeds` downgraded + 10 excluded mining candidates |
| `migration_abstention_rate` | `1/1 = 1.0` | `1/1 = 1.0` | `0/0 (None)` | Full abstention (`UNCERTAIN`) on unverified real claim |
| `operation_pair_evaluation_coverage` | `0/11 = 0.0` | `0/11 = 0.0` | `0/11 = 0.0` | Zero verified operation-pair migrations across all 11 audited candidates |
