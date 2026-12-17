# TRACEGUARD — M003.7.1.1.2.4 Root Cause Analysis (`M-03`)

- **Repository:** `mahitss/TRACEGUARD-open-weight-model`
- **Base PR #19 Head SHA (Preserved Unchanged):** `eea5a6d35c50eaaa512abbf453a5dde1c510282c`
- **Audit / Fix Branch:** `fix/m003-7-1-1-2-4-cross-platform-reproducibility`
- **Finding Remediated:** `M-03` — Step 8 `_verify_existing_candidate_json()` failing on fresh clones

---

## 1. Phase A Baseline Forensics (Pre-Fix Reproduction on `eea5a6d`)

Reproduced in isolated temporary `git clone` workspaces from `eea5a6d` (`phase_a_repro.py`):

| Matrix | Git Config | `completeness_passed` | Stored `raw_hash_cross_eol_diffs` | Actual `raw_hash_cross_eol_diffs` | `reconcile_passed` | `git_index_vs_wt_raw_eol_diffs_count` | Pipeline `diagnostic_only=True` |
|---|---|---:|---:|---:|---:|---:|---|
| **A: Linux LF** | `autocrlf=false`, `core.eol=lf` | `True` | `0` (`[]`) | `307` | `True` (`PASS`) | `0` | **FAIL** (`PREPARE_CANDIDATE_CONFLICT`) |
| **B: Windows CRLF** | `autocrlf=true` | `True` | `0` (`[]`) | `4` | `True` (`PASS`) | `311` | **FAIL** (`PREPARE_CANDIDATE_CONFLICT`) |
| **C: Windows LF** | `autocrlf=false` | `True` | `0` (`[]`) | `307` | `True` (`PASS`) | `0` | **FAIL** (`PREPARE_CANDIDATE_CONFLICT`) |
| **D: `.gitattributes` reset** | `autocrlf=true` + index reset | `True` | `0` (`[]`) | `4` | `True` (`PASS`) | `311` | **FAIL** (`PREPARE_CANDIDATE_CONFLICT`) |

### Representative Concrete Hashes Recorded in Phase A (`eea5a6d`)

- `packages/dataset/independent_eval.py` (`eol_mode: canonical_lf_text`):
  - Git index blob SHA-256 (LF): `eff6dffdea024d1934740a690d90152a060c93da5716aad0255a2391dd5ed022`
  - Working-tree raw SHA-256 under `autocrlf=true` (CRLF): `77fdc1944f2d17db62c7fbadb8e10f32088bde1230c9882dd5ea8f1558825a2d`
  - Canonical LF SHA-256 (both): `eff6dffdea024d1934740a690d90152a060c93da5716aad0255a2391dd5ed022`
  - Manifest `raw_sha256`: `eff6dffdea024d1934740a690d90152a060c93da5716aad0255a2391dd5ed022`
- `uv.lock` (`eol_mode: canonical_lf_text`):
  - Git index blob SHA-256 (LF): `faf748b09b785e3d5c87504ede4606478eb37f0bfdceb97acdb3ebafd874e47b`
  - Manifest `raw_sha256` (CRLF from original dev working tree): `51199546d915268ddc1399754fbd02828f2ef6a9ad0802c4ad6a6a8f834a13a6`
  - Manifest `canonical_lf_sha256`: `faf748b09b785e3d5c87504ede4606478eb37f0bfdceb97acdb3ebafd874e47b`

---

## 2. Exact Root Cause Classification

The failure was a **cross-platform canonicalization parity defect in `_verify_existing_candidate_json()`**, compounded by a mixed-EOL local working tree when the `v1.6.1.1.2.1` manifest was generated:

1. In the sealing workspace, `307` non-`data/` text files were CRLF on disk while `4` edited `.py` files (`packages/dataset/independent_eval.py`, `scripts/run_m003_7_1_1_2_1_hardening.py`, `scripts/run_m003_7_1_1_2_hardening.py`, `scripts/run_m003_7_1_remediation.py`) were LF on disk. Because `_hash_artifact()` records raw working-tree hashes in `raw_sha256`, committed [manifest_completeness_audit_v1_6_1_1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/manifest_completeness_audit_v1_6_1_1_2_1.json) stored `raw_hash_cross_eol_diffs: []`.
2. When **any** fresh clone checks out the repository:
   - On Linux / `core.autocrlf=false`, Git writes all `311` text files as LF (`307` differ in raw bytes from sealed CRLF hashes).
   - On Windows `core.autocrlf=true`, Git writes all `311` text files as CRLF (`4` differ in raw bytes from sealed LF hashes).
3. `audit_complete_freeze_manifest()` and `reconcile_git_index_and_freeze_manifest()` both **passed** (`canonical_lf_sha256` matched 100%, `hash_mismatches=[]`), **but** Step 8 `_verify_existing_candidate_json()` stripped only `generated_at`/`frozen_at` before comparing `disk_obj == expected_payload`. The host-dependent `raw_hash_cross_eol_diffs` list triggered `PREPARE_CANDIDATE_CONFLICT` on every fresh clone regardless of OS.
4. Additionally, `_hash_artifact()` previously selected `exact_bytes` only via `rel.startswith("data/")` without binary content/extension inspection outside `data/`, and `_walk_tree()` relied on `Path.is_file()` without explicit working-tree symlink rejection.
