# TRACEGUARD — M003.7.1.1 Git-Index & Filesystem Manifest Reconciliation (S3)

**Implementation:** [`reconcile_git_index_and_freeze_manifest()`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py), [`GitIndexReconciliationReport`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)  
**Output Artifact:** [git_manifest_reconciliation_v1_6_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/git_manifest_reconciliation_v1_6_1_1.json)

---

## 1. Exact Declared Scope vs Whole-Repository Clarification

Neither the preserved `733`-file `v1.6.1` manifest nor the `739`-file `v1.6.1.1` manifest claims to hash every tracked file in the repository. Both manifests strictly cover **eight declared benchmark, analyzer, script, fixture, spec, consumer, SDK, and label/prediction scopes**, while leaving unit/integration tests, markdown documentation, and repository root docs outside the frozen manifest.

Reconciliation explicitly uses `git ls-files -z` as an independent source of truth against local filesystem traversal (`discover_complete_freeze_scope_files()`), verifying both **total-set identity** and **per-category parity**.

---

## 2. Three-Way Live Reconciliation (`v1.6.1.1`)

| Declared Category | Scope Rule | Git-Tracked | Filesystem | Manifest (`v1.6.1.1`) | Delta |
|---|---|---|---|---|---|
| `analyzer_and_evaluator_code` | `packages/**`, `apps/**` | 64 | 64 | 64 | 0 |
| `dataset_construction_and_eval_scripts` | `scripts/**` | 18 | 18 | 18 | 0 |
| `runtime_and_dependency_locks` | `pyproject.toml`, `uv.lock`, `.gitattributes`, `.github/workflows/ci.yml` | 4 | 4 | 4 | 0 |
| `benchmark_fixtures` | Non-spec files under `tests/fixtures/**` and `data/oracles/**` | 137 | 137 | 137 | 0 |
| `raw_api_specifications` | Tracked `v1.json`/`v2.json` specs in `tests/fixtures/**` & `data/tracebench/**` | 190 | 190 | 190 | 0 |
| `real_consumer_evidence` | Non-spec, non-SDK files under `data/tracebench/real_oss_*` | 191 | 191 | 191 | 0 |
| `sdk_operation_mappings` | `_sdk_sources/**`, `data/manifests/sdk_*.json` | 25 | 25 | 25 | 0 |
| `labels_and_predictions` | `data/tracebench/*.jsonl`, `data/manifests/*` (excl. self-cert) | 110 | 110 | 110 | 0 |
| **Total In Declared Scopes** | **All 8 declared freeze scopes** | **739** | **739** | **739** | **0** |

### Explicitly Enumerated Exclusions & Outside-Scope Files

- **Untracked files inside declared scopes:** `0` (`untracked_files_in_declared_scopes = []`)
- **Missing Git-tracked or manifest files:** `0`
- **Hash mismatches against `v1.6.1.1` manifest:** `0`
- **Intentionally excluded self-referential certificates (`3`):** `data/manifests/git_manifest_reconciliation_v1_6_1_1.json`, `data/manifests/manifest_completeness_audit_v1_6_1_1.json`, `data/manifests/tracebench_v1_6_1_1_complete_freeze_manifest.json`.
- **Intentionally excluded gitignored caches/binaries:** Local `.gitignore`d files in `data/raw/`, `data/artifacts/`, `bin/`, `__pycache__` (reported telemetry count excludes `.venv` / test runner caches).
- **Tracked files intentionally outside the 8 freeze scopes (`163` of `905` Git-tracked files; remaining `3` are the self-referential `v1.6.1.1` certificates):** `docs/` (`123`), `tests/unit/` (`20`), `tests/integration/` (`1`), and repository root markdown/config files (`19`, e.g., `README.md`, `PROJECT_CHARTER.md`, `ARCHITECTURE_DECISIONS.md`, `RISK_REGISTER.md`, `.gitignore`), recorded in [git_manifest_reconciliation_v1_6_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/git_manifest_reconciliation_v1_6_1_1.json).

---

## 3. Preserved `733`-File `v1.6.1` Snapshot Audit

Reconciling the preserved `v1.6.1` `733`-file manifest (`2c5c0e47e930282342ae34442537b4ac868965d951e2d0b30275b171d5e0507c`) against the live M003.7.1.1 branch establishes transparently:
- **`0` non-code mismatches:** Every fixture (`137`), raw OpenAPI spec (`190`), real consumer file (`191`), SDK mapping (`25`), runtime lockfile (`4`), prior `v1.6.1` label/prediction (`105`), and all `68` historical `v1.0`–`v1.6` pinned artifacts match byte-for-byte.
- **Explicit M003.7.1.1 code & manifest deltas (`4` hash changes + `7` new files):** Only the 4 hardened `packages/` source files (`freeze.py`, `independent_eval.py`, `remediation_v1_6_1.py`, `models.py`), `scripts/run_m003_7_1_1_hardening.py`, and the `6` new `v1.6.1.1`/`m003_7_1_1` artifacts under `data/manifests/` differ from `v1.6.1`.
