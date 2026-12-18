# TRACEGUARD — M003.7.1.1.2.4 Cross-Platform Integrity Policy

Implemented across [freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py), [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py), and [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py):

---

## 1. Per-Artifact Verification Policy

| Artifact Class | `eol_mode` | Line-Ending Normalization | Rule on Raw Byte Difference |
|---|---|---|---|
| **`data/**` (`data/manifests/`, `data/tracebench/`, `data/oracles/`, etc.)** | `exact_bytes` | **Forbidden** | Any byte change (including `\n` ↔ `\r\n`) fails verification (`hash_mismatches` + `unexpected_binary_transformations`). |
| **Binary files anywhere** (`.png`, `.jpg`, `.pdf`, `.zip`, `.bin`, `.db`, `.sqlite*`, `.whl`, `.tgz`, `.safetensors`, `.gguf`, etc., or NUL bytes `\x00`, or invalid UTF-8) | `exact_bytes` | **Forbidden** | Verified strictly by raw SHA-256 (`_determine_artifact_eol_mode`); CRLF/LF corruption flags `unexpected_binary_transformations` and fails closed. |
| **Text / source files outside `data/`** (`packages/**`, `apps/**`, `scripts/**`, UTF-8 `tests/fixtures/**`, `pyproject.toml`, `uv.lock`, `.gitattributes`, `.github/workflows/ci.yml`) | `canonical_lf_text` | `b"\r\n"` → `b"\n"` only | Cross-OS LF/CRLF checkout diffs are permitted iff `canonical_lf_sha256` matches across Git index blob, working tree, and freeze manifest. Unexpected binary conversion (`NUL`/non-UTF-8) or missing trailing newline fails closed. |
| **Symlinks (Git index `120000` or working tree)** | Rejected (`FAIL`) | Not followed (`followlinks=False`) | Git index non-regular entries (`mode != 100644/100755`) populate `non_regular_git_index_entries`; working-tree symlinks in declared scopes populate `non_regular_working_tree_entries` (`_discover_working_tree_symlinks`). Both fail closed. |

---

## 2. Fail-Closed Parity Boundary (`_normalize_completeness_audit_for_parity`)

During Step 8 verification of a sealed `ManifestCompletenessAuditReport`, `raw_hash_cross_eol_diffs` differences between environments are accepted **only when all 5 conditions hold**:
1. `completeness_passed is True`
2. `hash_mismatches == []`
3. `unexpected_binary_transformations == []`
4. `non_regular_working_tree_entries == []`
5. Every path in `raw_hash_cross_eol_diffs` exists in the verified `CompleteFreezeManifest` with `eol_mode == "canonical_lf_text"` (never `exact_bytes`, never `data/**`, never binary).

All remaining fields (`manifest_sha256`, `expected_file_count`, `discovered_file_count`, `hashed_file_count`, `missing_files`, `unexpected_files`, `hash_mismatches`, `canonical_content_differences`, `unexpected_binary_transformations`, `non_regular_working_tree_entries`, `historical_pin_mismatches`, `category_coverage`, `failure_reasons`) remain strictly verified.

---

## 3. Diagnostic Fields Populated

- `raw_hash_cross_eol_diffs` / `raw_byte_differences` / `git_index_vs_working_tree_raw_eol_diffs_count` (raw byte diffs)
- `canonical_content_differences` / `hash_mismatches` / `git_index_vs_working_tree_content_mismatches` (canonical content diffs)
- `non_regular_git_index_entries` / `non_regular_working_tree_entries` (unsupported modes / symlinks)
- `unexpected_binary_transformations` (EOL conversion on `exact_bytes`/binary or text→binary corruption)
- `missing_git_objects` (missing Git blobs)
- `git_index_vs_manifest_hash_mismatches` / `working_tree_vs_manifest_hash_mismatches` / `manifest_hash_mismatches` (manifest mismatches)
