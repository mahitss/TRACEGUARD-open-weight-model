# TRACEGUARD — M003.2.1.1 Migration Audit Results (`v1.2.1`)

**Artifact Path:** [data/manifests/migration_evidence_audit_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/migration_evidence_audit_v1_2_1.json)  
**Source Inputs Audited (Immutable):**
- [data/tracebench/real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) (22 real OSS consumer records scanned; line-by-line JSON & schema checks)
- [data/manifests/real_consumer_candidates_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/real_consumer_candidates_v1_2.jsonl) (all candidate records scanned for migration claims)
- [data/tracebench/tracebench_dev_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_dev_v1_2.jsonl) and [data/tracebench/tracebench_test_quarantined_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_test_quarantined_v1_2.jsonl) (`66` total split records verified)

---

## 1. Mutually Exclusive Outcome Reconciliation (H-08.8)

Every discovered migration record or candidate receives **one unique `record_id`** and **one mutually exclusive `verification_outcome`** in `{"CONFIRMED_MIGRATION", "DOWNGRADED", "REJECTED", "UNCERTAIN"}`:

| Audit Bucket (`verification_outcome`) | Count | Final `GroundTruthStatus` Distribution |
| --- | ---: | --- |
| `CONFIRMED_MIGRATION` | **0** | `{}` |
| `DOWNGRADED` | **1** | `{"UNCERTAIN": 1}` |
| `REJECTED` | **10** | `{"UNVERIFIED": 10}` (9 `REJECTED_*` + 1 `QUARANTINED_LEAKAGE_RISK` candidates) |
| `UNCERTAIN` | **0** | `{}` |
| **Total Audited (`total_migration_candidates_audited`)** | **11** | `0 + 1 + 10 + 0 == 11` (**Exact Partition**) |

Separate final-status accounting on `MigrationEvidenceAuditReport`:
- `possible_migrations_count`: `0`
- `final_ground_truth_status_counts`: `{"UNCERTAIN": 1, "UNVERIFIED": 10}`

---

## 2. Historical Migration Record Outcome (`m032_mig_stripe_wplevy_dottiedeeds_js`)

- **Repository / File:** `WPLEVY/dottiedeeds` (`stripe-worker.js`, `bd673c2365c1` -> `c69299f6be61`)
- **Pinned Full-File SHA-256 Hashes (cached & verified):**
  - Pre-migration: `72d4558b8dbd5a6d3d99b3406cbb1bb912c1fbd43645cf8ad4e80697c22b1c50`
  - Post-migration: `d61bb622ae84f571e0e42c9bdcd46adbd02eda952fa904b9b02ce814921c332f`
- **Historical `v1.2` Claim:** `CONFIRMED_MIGRATION` (`HIGH`), `A_B_D_MIGRATION`
- **H-08 Audit Reasons:**
  1. Missing explicit `MigrationMapping`
  2. Pre-migration AST matched `0` concrete operation references in `stripe-worker.js` (`matched_refs_full_file=0`, `matched_refs_stored_excerpt=0`, `extracted_endpoints=[]`)
  3. Missing `before_reference_line_start/end` and `after_reference_line_start/end` on an `A_B_D_MIGRATION` claim
  4. Contradictory historical evidence (`level_b` claimed verified reference while `level_d` recorded `matched_refs before=0 -> after=0`)
- **Remediated `v1.2.1` Status:** `verification_outcome = "DOWNGRADED"`, `ground_truth_status = UNCERTAIN` (`LOW`), `expected_abstain = True`, `evidence_level_achieved = "A_ONLY"`, `migration_mapping = None`.
