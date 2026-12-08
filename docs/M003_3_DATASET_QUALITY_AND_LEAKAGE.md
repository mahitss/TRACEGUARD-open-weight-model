# TRACEGUARD — M003.3 Dataset Quality and Extended Leakage Audit (`H-06`, `H-08`)

**Artifacts:**  
- [dataset_quality_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_3.json)  
- [leakage_audit_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_3.json)  
- [tracebench_v1_3_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_3_manifest.json)

---

## 1. TraceBench `v1.3` Corpus Composition (Strict Cohort Separation)

| Cohort / Statistic | Count (`v1.3`) | Notes |
| --- | ---: | --- |
| Total records (`dev_train` / `dev_val` / `test_quarantined`) | **66** (`26` / `24` / `16`) | Identical split assignments as `v1.2.1` |
| `synthetic_authored_static_records` | **13** | Controlled unit/adversarial fixtures |
| `synthetic_execution_oracle_records` | **15** | Synthetic local mock execution transcripts only |
| `real_source_derived_static_records` | **34** | Real OpenAPI specs paired with static consumer sources |
| `real_source_spec_only_records` | **4** | Remote spec-only excluded cleanly from quantitative denominators |
| `real_source_observed_breakage_records` | **0** | Zero real Level-C runtime breakage labels |
| `real_source_observed_migration_records` | **0** | Zero confirmed Level-D real migrations preserved |
| `real_source_possible_migration_records` | **0** | Zero candidate migrations (`WPLEVY` remains `UNCERTAIN`) |
| `real_source_possible_breaking_records` | **11** | `-1` vs `v1.2.1` (`tinbase` moved to `CONFIRMED_NON_BREAKING`) |
| `real_source_uncertain_or_unverified_records` | **3** | `WPLEVY` + 2 uncertain Figma cases |
| `CONFIRMED_NON_BREAKING` real-source records | **8** | `6` Resend + `1` Figma unused + **`1` Twilio `tinbase` (`POST`)** |

*Warning:* Real OSS strata remain below `N = 30` (`N = 28` evaluated static real-source cases across `all`, `N = 8` in `test`); small-sample Wilson confidence intervals apply cleanly.

---

## 2. 12-Dimension Split & Operation-Pair Leakage Audit (`audit_no_leakage_v1_3`)

`audit_no_leakage_v1_3()` enforces all **9** existing `v1.2` dimensions plus **3 new operation-level & mapping dimensions** across `dev_train_vs_dev_val`, `dev_train_vs_test_quarantined`, and `dev_val_vs_test_quarantined`, failing the build with `LeakageDetectedError` on any violation:
1. `api_family_overlap` (`[]`)
2. `spec_repo_overlap` (`[]`)
3. `consumer_repo_overlap` (`[]`)
4. `consumer_fork_family_overlap` (`[]`)
5. `migration_commit_overlap` (`[]`)
6. `source_file_hash_overlap` (`[]`)
7. `near_duplicate_snippet_overlap` (`[]`)
8. `shared_source_commit_overlap` (`[]`)
9. `synthetic_vs_real_provenance` (`[]`)
10. **`migration_mapping_id_overlap`** (`[]`)
11. **`migration_operation_pair_overlap`** (`[]`)
12. **`spec_operation_change_overlap`** (`[]`)

**Result (`leakage_audit_v1_3.json`):** `status: "PASS"`, `audit_version: "v1.3_twelve_dimension"`, zero overlaps across all pairs.
