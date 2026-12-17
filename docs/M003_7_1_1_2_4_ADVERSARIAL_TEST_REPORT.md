# TRACEGUARD — M003.7.1.1.2.4 Adversarial Test Report

**Test Module:** [test_m003_7_1_1_2_4_cross_platform_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_1_2_4_cross_platform_integrity.py)  
**Test Outcome on `08976e1`:** `7` test functions passing inside the `96 passed` M003.7.1* suite and `291 passed` full repository suite (`0` failures, `0` skipped assertions).

---

## Phase D 15-Scenario Coverage Matrix

| # | Required Adversarial Scenario | Test Function | Verified Assertion |
|---:|---|---|---|
| 1 | Linux LF checkout (`core.autocrlf=false`, `core.eol=lf`) | `test_1_to_4_cross_platform_checkouts_pass_diag_and_verify` | Full diagnostic & `--diagnostic-only` CLI pass (`exit 0`) against CRLF-sealed manifest (`certificates_published=False`). |
| 2 | Windows CRLF checkout (LF index blobs vs CRLF WT) | `test_1_to_4_cross_platform_checkouts_pass_diag_and_verify` | `verify` passes (`certificates_published=True`) with `git_index_vs_working_tree_raw_eol_diffs_count >= 1`. |
| 3 | `core.autocrlf=true` clone | `test_1_to_4_cross_platform_checkouts_pass_diag_and_verify` | Cloned text files get `\r\n`, binary fixture retains `\x00` verbatim, verify passes. |
| 4 | `core.autocrlf=false` clone | `test_1_to_4_cross_platform_checkouts_pass_diag_and_verify` | Verify passes (`PASS`) cleanly under `core.autocrlf=false`. |
| 5 | `.gitattributes` overrides (`data/** -text`) | `test_5_and_6_gitattributes_and_mixed_line_endings` | Data JSONLs retain LF under `autocrlf=true`; CRLF corruption inside `data/` fails closed with `unexpected_binary_transformations`. |
| 6 | Mixed line endings | `test_5_and_6_gitattributes_and_mixed_line_endings` | Mixed CRLF/LF on `canonical_lf_text` passes if canonical LF matches; fails closed on `exact_bytes`. |
| 7 | Missing final newline | `test_7_missing_final_newline_fails_canonical_verification` | Stripping trailing newline fails reconciliation (`canonical_content_differences`, `working_tree_vs_manifest_hash_mismatches`). |
| 8 | Binary file corruption | `test_8_binary_classification_and_corruption_detection` | Binary `.dat` with `\x00` outside `data/` gets `exact_bytes`; `\r\n`→`\n` triggers `unexpected_binary_transformations`; bit flip triggers hash mismatch. |
| 9 | Git index vs working-tree disagreement | `test_9_to_13_git_index_and_working_tree_tampering` | Unstaged edit triggers `FAIL` (`git_index_vs_working_tree_content_mismatches`, `unstaged_modifications_in_declared_scopes`). |
| 10 | Git blob vs manifest disagreement | `test_9_to_13_git_index_and_working_tree_tampering` | Committed code change without manifest re-seal triggers `FAIL` (`git_index_vs_manifest_hash_mismatches`). |
| 11 | Symlink index entries (`120000`) & working-tree symlinks | `test_9_to_13_git_index_and_working_tree_tampering` | Mode `120000` populates `non_regular_git_index_entries` (`FAIL`); `_discover_working_tree_symlinks` populates `non_regular_working_tree_entries` (`FAIL`). *(Note: working-tree symlink test uses `monkeypatch` on `Path.is_symlink` due to unprivileged Windows `WinError 1314`.)* |
| 12 | Unmerged index stages (merge conflict) | `test_9_to_13_git_index_and_working_tree_tampering` | Real two-branch `git merge` conflict sets `verification_status="FAIL"` and populates `merge_conflict_paths`. |
| 13 | Missing Git objects | `test_9_to_13_git_index_and_working_tree_tampering` | Dead object SHA in index populates `missing_git_objects` and fails closed. |
| 14 | Rollback after mid-publication Step 11 failure | `test_14_and_15_rollback_mid_publication_and_historical_protection` | Injected crash between cert 1 and cert 2 restores custom cert 1 bytes verbatim, leaves cert 2 absent, and cleans `.tmp` files. |
| 15 | Historical modification attempts & parity refusal | `test_14_and_15_rollback_mid_publication_and_historical_protection` + `test_live_v1_6_1_1_2_4_and_101_preserved_artifacts` | Writing any of `101` preserved files (`95` + `6` `v1.6.1.1.2.1`) or `../` traversal raises `HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN`; tampered `raw_hash_cross_eol_diffs` referencing `data/` fails parity cleanly. |
