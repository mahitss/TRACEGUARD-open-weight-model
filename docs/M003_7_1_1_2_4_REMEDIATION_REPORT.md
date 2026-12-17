# TRACEGUARD — M003.7.1.1.2.4 Remediation Report
## Cross-Platform Reproducibility, Windows Integrity Remediation & Final Evidence Consolidation

- **Repository:** `mahitss/TRACEGUARD-open-weight-model`
- **Branch:** `fix/m003-7-1-1-2-4-cross-platform-reproducibility`
- **Verified Base SHA (PR #19 Head, Preserved Unchanged):** `eea5a6d35c50eaaa512abbf453a5dde1c510282c`
- **Verified `origin/main` SHA:** `c5912b987088e19b5df7f6691025c64efaf693c7`
- **Sealed Version:** `v1.6.1.1.2.4` (`parent_remediation_version: v1.6.1.1.2.1`)
- **Engineering Status:** **COMPLETE (Verification Passing)** | **PR #19 Remains OPEN & UNMERGED**
- **Model Training Gate:** `NO-GO / FROZEN` (**M003.8 BLOCKED**, `DeterministicOnlyProvider`, **₹0** external spend)

---

## 1. Remediations Implemented

1. **Cross-Platform Sealed Audit Parity ([remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py)):**
   - Added `_normalize_completeness_audit_for_parity()` inside `_verify_existing_candidate_json()` so cross-OS LF/CRLF working-tree telemetry (`raw_hash_cross_eol_diffs`) is tolerated only after verifying `completeness_passed is True`, `hash_mismatches == []`, `unexpected_binary_transformations == []`, `non_regular_working_tree_entries == []`, and every listed path has `eol_mode == "canonical_lf_text"`.
2. **Explicit Binary, Symlink, & Transformation Diagnostics ([freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py), [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)):**
   - Added `_looks_binary_bytes()` and `_determine_artifact_eol_mode()` enforcing `exact_bytes` on all `data/**` paths AND all binary files regardless of directory.
   - Replaced symlink-following tree walks with explicit `followlinks=False` traversal plus `_discover_working_tree_symlinks()` (`non_regular_working_tree_entries`).
   - Added `raw_byte_differences`, `canonical_content_differences`, `unexpected_binary_transformations`, and `non_regular_working_tree_entries` across `ManifestCompletenessAuditReport`, `GitIndexReconciliationReport`, and `LeakageDetectedError` details.
   - Upgraded preserved artifact immutability to `ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES` (`101` files = `95` historical pre-M003.7.1.1.2.1 + `6` `v1.6.1.1.2.1` manifests) while retaining empty-repo `tmp_path` bootstrap compatibility for legacy unit tests.
3. **Versioned Runner & Two-Phase `v1.6.1.1.2.4` Seal ([run_m003_7_1_1_2_4_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_2_4_hardening.py)):**
   - Added `prepare_v1_6_1_1_2_4_freeze_inputs()`, `reconcile_v1_6_1_1_2_4_only()`, and `run_m003_7_1_1_2_4_hardening()` plus CLI runner `scripts/run_m003_7_1_1_2_4_hardening.py`.

---

## 2. Post-Fix Cross-OS Verification Matrix (On Sealed `v1.6.1.1.2.4` Commit `08976e1` Parent `fdca1fa`)

Reproduced in isolated temporary `git clone` workspaces (`phase_e_repro.py`) across all 4 checkout matrices (`diagnostic_only=True`):

| Matrix | Git Config | `verification_status` | `reconciliation_passed` | `completeness_passed` | `raw_hash_cross_eol_diffs` | `hash_mismatches` | `unexpected_binary_transformations` |
|---|---|---|---|---|---:|---|---|
| **A: Linux LF** | `autocrlf=false`, `core.eol=lf` | **`PASS`** | `true` | `true` | `307` | `[]` | `[]` |
| **B: Windows CRLF** | `autocrlf=true` | **`PASS`** | `true` | `true` | `5` | `[]` | `[]` |
| **C: Windows LF** | `autocrlf=false` | **`PASS`** | `true` | `true` | `307` | `[]` | `[]` |
| **D: `.gitattributes` reset** | `autocrlf=true` + index reset | **`PASS`** | `true` | `true` | `5` | `[]` | `[]` |

---

## 3. Historical Immutability & Sealed `v1.6.1.1.2.4` Digests (`08976e1`)

- **`95/95` pre-M003.7.1.1.2.1 vs `origin/main` (`c5912b98`):** `0` mismatches (`[]`).
- **`101/101` pre-M003.7.1.1.2.4 vs PR #19 HEAD (`eea5a6d3`):** `0` mismatches (`[]`).
- **Sealed `v1.6.1.1.2.4` Artifact SHA-256 Digests (`766` artifacts in declared freeze scope):**

| Artifact | SHA-256 |
|---|---|
| `data/manifests/cluster_uncertainty_v1_6_1_1_2_4.json` | `828021834737014b67602a80a125b3f9604e499632473a616f8bb378555ee575` |
| `data/manifests/independent_eval_v1_6_1_1_2_4.json` | `4f65ac9970613e46cacea17644be751f25e35382adea228074933712d86a946b` |
| `data/manifests/tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json` | `00bb4046b2af52468f8933e62ae867ac58b2b456b94668e33ba1bc64d2becd59` |
| `data/manifests/manifest_completeness_audit_v1_6_1_1_2_4.json` | `480978e0b28bd44e7549916cab7b91577984c6e02621e515e646c37ac295c40c` |
| `data/manifests/git_manifest_reconciliation_v1_6_1_1_2_4.json` | `48d54f0615d039444aa452a770f292b076b39e79db8fdb98771a8a640a4ba3dc` |
| `data/manifests/m003_7_1_1_2_4_remediation_summary.json` | `35724e50e3c3c03da5515ea87c969b92ebe556dede9093dcfa80404f0abab9de` |

---

## 4. Phase E Verification Summary (Executed on Sealed `08976e1`)

- `uv lock --check`: Exit `0` (`44` packages)
- `uv run ruff check .`: Exit `0` (`All checks passed!`)
- `uv run mypy apps packages scripts`: Exit `0` (`86` source files clean)
- Targeted M003.7.1* test suites (`6` files): Exit `0` (**`96 passed`** in `235.78s`)
- Full `pytest` suite (`uv run pytest -o addopts="--strict-markers" -q`): Exit `0` (**`291 passed`, `0` failed** in `653.59s`)
- `uv run python scripts/build_tracebench.py --offline`: Exit `0` (`leakage_status: PASS`, 11 timestamps restored)
- `uv run python scripts/run_m003_7_1_1_2_4_hardening.py --diagnostic-only`: Exit `0` (`verification_status: PASS`, `certificates_published: false`, `expected_files: 766`)
- `uv run python scripts/run_m003_7_1_1_2_4_hardening.py --reconcile-only`: Exit `0` (`verification_status: PASS`, `git_index_blobs_hashed: 766`, `reconciliation_passed: true`, timestamp restored)

## 5. Corrected Reviewer CLI Usage (`M-01` Note) & Remaining Limitations

- Reviewers must invoke `--diagnostic-only` alone (or `--reconcile-only` alone + `git checkout -- ...`), never `--reconcile-only --diagnostic-only` together (`exit 1` `InvalidArguments`).
- **Repository governance state unchanged:** PR #19 remains **OPEN & UNMERGED** (`REVIEW_REQUIRED` / `BLOCKED` pending external collaborator review); **M003.8 remains `BLOCKED` / `NO-GO / FROZEN`**.
