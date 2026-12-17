# TRACEGUARD — M003.7.1 Complete Benchmark Freeze & Completeness Audit (R1)

**Manifest:** [tracebench_v1_6_1_complete_freeze_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json) (`sha256`: `2c5c0e47e930282342ae34442537b4ac868965d951e2d0b30275b171d5e0507c`)  
**Audit Report:** [manifest_completeness_audit_v1_6_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/manifest_completeness_audit_v1_6_1.json) (`sha256`: `bd25a86353e69c026393b225c149b446c14042029d015f22d57229280fafd540`)  
**Implementation:** [freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py), [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)

---

## 1. Defect Diagnosed in M003.7

The `v1.6` held-out freeze manifest (`tracebench_v1_6_freeze_manifest.json`) declared `analyzer_code_frozen: true`, yet covered only `181` files (`tracebench_dev_v1_6.jsonl`, `tracebench_test_quarantined_v1_6.jsonl`, `real_oss_evidence_v1_5`, and `real_oss_evidence_v1_6`). It omitted analyzer/evaluator source modules (`packages/**/*.py`, `apps/**/*.py`), build/audit scripts (`scripts/**/*.py`), dependency locks (`uv.lock`, `pyproject.toml`), fixtures (`tests/fixtures/**`), raw OpenAPI specifications (`data/raw/**`), earlier consumer bundles (`v1_2`, `v1_5_1`), SDK manifest JSONs (`sdk_*.json`), and evaluation prediction/report manifests.

---

## 2. Cross-Platform Integrity & Disjoint Category Design

- **Eight mutually disjoint Git-tracked artifact categories (`733` total artifacts):** Every tracked non-cache file in scope belongs to exactly one declared category. Gitignored local runtime/cache directories (`data/raw/` `.bin` HTTP cache, `data/artifacts/traceguard.db`, and platform-generated `bin/oasdiff_manifest.json`, while pinned `oasdiff` SHA-256 checksums for both Linux and Windows are frozen inside `scripts/install_oasdiff.py`) are excluded so fresh Linux CI and Windows worktrees verify identically (`UNTRACKED_IN_MANIFEST == 0`).
- **Line-ending normalization integrity:** `.gitattributes` preserves exact binary bytes (`-text`) only for `data/**`, whereas Git checks out text files under `packages/`, `apps/`, `scripts/`, `tests/fixtures/`, and root locks with CRLF on Windows and LF on Linux CI. Each `CompleteFreezeArtifact` stores **both** `raw_sha256` and `canonical_lf_sha256` and verifies:
  - `eol_mode = "exact_bytes"` (`verified_hash_basis = "raw_sha256"`) for all `data/**` artifacts, and
  - `eol_mode = "canonical_lf_text"` (`verified_hash_basis = "canonical_lf_sha256"`) for Git-managed LF text artifacts outside `data/**`.
- **Self-referential exclusion:** `data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json` and `data/manifests/manifest_completeness_audit_v1_6_1.json` are excluded from the manifest's input file list to avoid self-hash circularity; their digests are explicitly recorded in the audit report and docs.
- **Immutable `v1.0`–`v1.6` historical pins (`68` files):** Combines `ALL_HISTORICAL_IMMUTABLE_FILES` (`51` files from `v1.0`–`v1.5.2`) and `V1_6_IMMUTABLE_FILES` (`17` frozen `v1.6` files). `assert_non_historical_write_target()` fails closed with `HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN` if any writer targets them.

---

## 3. Completeness Audit Breakdown

| Category | Scope | Expected | Discovered | Hashed | Missing | Unexpected | Hash Mismatches | Coverage |
|---|---|---|---|---|---|---|---|---|
| `analyzer_and_evaluator_code` | `packages/**`, `apps/**` | 64 | 64 | 64 | 0 | 0 | 0 | 100% |
| `dataset_construction_and_eval_scripts` | `scripts/**` (incl. `install_oasdiff.py` binary checksums) | 17 | 17 | 17 | 0 | 0 | 0 | 100% |
| `runtime_and_dependency_locks` | `pyproject.toml`, `uv.lock`, `.gitattributes`, `.github/workflows/ci.yml` | 4 | 4 | 4 | 0 | 0 | 0 | 100% |
| `benchmark_fixtures` | Non-spec consumer/oracle files in `tests/fixtures/**` and `data/oracles/**` | 137 | 137 | 137 | 0 | 0 | 0 | 100% |
| `raw_api_specifications` | Tracked `v1.json`/`v2.json` OpenAPI contracts across `tests/fixtures/**` and `data/tracebench/**` | 190 | 190 | 190 | 0 | 0 | 0 | 100% |
| `real_consumer_evidence` | Non-spec, non-SDK files in `data/tracebench/real_oss_*` | 191 | 191 | 191 | 0 | 0 | 0 | 100% |
| `sdk_operation_mappings` | `_sdk_sources/**`, `data/manifests/sdk_*.json` | 25 | 25 | 25 | 0 | 0 | 0 | 100% |
| `labels_and_predictions` | `data/tracebench/*.jsonl`, `data/manifests/*` (excl. self-cert) | 105 | 105 | 105 | 0 | 0 | 0 | 100% |
| **Total** | **All 8 declared Git-tracked scopes** | **733** | **733** | **733** | **0** | **0** | **0** | **100%** |

- `completeness_passed`: `true`
- `historical_pins_checked`: `68` (`0` mismatches)
- `raw_hash_cross_eol_diffs`: `0` on the reference machine; canonical LF enforcement ensures CI parity across Linux and Windows.
