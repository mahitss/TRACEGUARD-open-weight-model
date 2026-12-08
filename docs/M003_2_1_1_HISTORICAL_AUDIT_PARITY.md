# TRACEGUARD — M003.2.1.1 Historical Migration Audit Parity (H-08)

**Milestone:** M003.2.1.1 (`H-08`)  
**Branch:** `fix/m003-2-1-1-historical-audit-parity`  
**Base `main` SHA:** `82d6a796826ce73f7ad2729d20c287c729151af9`  
**Parent PR State:** PR `#7` (`02d7eb2479946f384d3b68301dfd82e114e3c28b`) left untouched & unmerged  

---

## 1. Root Cause Summary

Independent review of PR `#7` (`M003.2.1`) identified **Finding H-08**: while the primary forward migration verifier (`verify_migration_commit_evidence()` in [packages/dataset/miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py#L581-L910)) enforced strict operation-level transition checks, the historical auditor (`audit_historical_real_record_migration()` and `run_migration_evidence_audit()` in [packages/dataset/migration_audit.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/migration_audit.py)) allowed weaker checks and overlapping audit accounting:

| Gap | Pre-H-08 Behavior | Post-H-08 Behavior | Implementation Reference |
| --- | --- | --- | --- |
| **H-08.1 Old op verification** | Used generic `match_consumer_ref_to_spec_endpoint()` on `ast_matched_endpoint` | Requires `MigrationMapping` + `_spec_has_operation(old_spec_dict, old_method, old_path)` + `_ref_matches_operation()` on both full pre-migration file and stored excerpt | `packages/dataset/migration_audit.py` |
| **H-08.2 New op verification** | Checked `_ref_matches_operation()` only when `new_spec_dict` was non-empty without `_spec_has_operation` check | Enforces `_spec_has_operation(new_spec_dict, new_method, new_path)`, requires non-None `after_bytes` and `after_sha != before_sha`, and matches `_ref_matches_operation()` on `after_refs` | `packages/dataset/migration_audit.py` |
| **H-08.3 Old op removal** | Did not check whether old operation remained in post-migration source | Scans `after_refs` with `_ref_matches_operation(old_method, old_path, old_spec_dict)` and requires `len(old_still_in_after) == 0` | `packages/dataset/migration_audit.py` |
| **H-08.4 Recompute validation** | Checked `mapping_obj.verification_status == "VALIDATED"` directly | Ignores stored `"VALIDATED"` unless independent AST, contract, hash, removal, and coordinate checks all pass; recomputes `MigrationMapping` & `GroundTruthEvidence` cleanly | `packages/dataset/migration_audit.py` |
| **H-08.5 Line/coordinate checks** | Missing coordinate checks, SHA-256 mismatch check, or line-range validation | Validates `consumer_file_sha256 == computed_before_sha`, checks `excerpt_start_line`/`end_line` slice equality against pre-migration lines, verifies `full_file_1_indexed == excerpt_1_indexed + excerpt_start_line - 1`, and rejects inverted/out-of-bounds/mismatched `ground_truth_evidence` line ranges | `packages/dataset/migration_audit.py` |
| **H-08.6 Safe downgrade** | Checked `before_matched and excerpt_matched and not failure_reasons` (unreachable `POSSIBLE_BREAKING`) | Assigns `POSSIBLE_BREAKING` (`MEDIUM`, `A_PLUS_B_STATIC`, never `"VALIDATED"` mapping, zero Level-C fabrication) iff old op AST + old contract + breaking contract diff + valid pre-migration coordinates & SHA hold with zero contradictions; otherwise assigns `UNCERTAIN` (`LOW`, `A_ONLY`, `expected_abstain=True`) | `packages/dataset/migration_audit.py` |
| **H-08.8 Reconciliation & resilience** | Counted `uncertain_count` from `final_ground_truth_status`, double-counting `WPLEVY` (`0+1+10+1=12 != 11`) and crashed on malformed JSON lines | Partitions mutually exclusively by `verification_outcome` so `confirmed + downgraded + rejected + uncertain == total_migration_candidates_audited`, tracks `final_ground_truth_status_counts` separately on `MigrationEvidenceAuditReport`, and logs corrupted JSONL lines explicitly as `REJECTED` | `packages/dataset/migration_audit.py`, `packages/domain/models.py` |

---

## 2. Verification Parity Guarantee

Both `verify_migration_commit_evidence()` (`miner.py`) and `audit_historical_real_record_migration()` (`migration_audit.py`) now share the exact same primitive contract and AST matchers (`_spec_has_operation`, `_ref_matches_operation`, `extract_references_from_source`, `sha256_hex`, `has_secrets_or_pii`). No historical record can pass the auditor that would fail the primary migration verifier.
