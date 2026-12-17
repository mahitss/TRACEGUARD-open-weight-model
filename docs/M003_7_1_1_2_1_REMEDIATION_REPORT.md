# TRACEGUARD — M003.7.1.1.2.1 Remediation Report
## Failed-Gate Artifact Rollback & Repository Governance

- **Milestone:** M003.7.1.1.2.1 (`v1.6.1.1.2.1`)
- **Repository:** `mahitss/TRACEGUARD-open-weight-model`
- **Branch:** `research/m003-7-1-1-2-1-rollback-governance`
- **Verified Base (`origin/main`):** `c5912b987088e19b5df7f6691025c64efaf693c7` (PR #18 merge commit)
- **Model Training Gate:** `NO-GO / FROZEN` (**M003.8 BLOCKED**)
- **Inference Mode:** `DeterministicOnlyProvider`
- **Budget Spent:** ₹0

---

## 1. Rollback Defect Reproduced Before Remediation

Prior to M003.7.1.1.2.1 (`c5912b987088e19b5df7f6691025c64efaf693c7`), rollback in `_run_hardening_pipeline()` (`packages/dataset/remediation_v1_6_1.py`) was exception-driven only. When reproduced against an unprepared temporary Git repository:

- `run_m003_7_1_1_2_hardening(repo_root=repo, require_git_index_verification=False, include_historical_pins=False)` returned `status=NOT_VERIFIED` normally while stranding all 4 candidate artifacts on disk (`cluster_uncertainty_v1_6_1_1_2.json`, `independent_eval_v1_6_1_1_2.json`, `manifest_completeness_audit_v1_6_1_1_2.json`, `tracebench_v1_6_1_1_2_complete_freeze_manifest.json`).
- `run_m003_7_1_1_2_hardening(repo_root=repo, fail_on_reconciliation_failure=False, include_historical_pins=False)` returned `status=FAIL` normally while stranding the same 4 candidate artifacts on disk.
- Step 11 wrote `git_manifest_reconciliation_*.json` and `m003_7_1_1_2_remediation_summary*.json` sequentially without a multi-file atomic transaction or pre-existing byte snapshot, risking partial publication if certificate 2 failed after certificate 1 was written.
- `reconcile_git_index_and_freeze_manifest()` wrote `output_path` prior to checking `report.reconciliation_passed`.

---

## 2. Implemented Engineering Remediations (S1–S3)

### S1 & S3 — Single Transaction Boundary & Two-Phase Certificate Publication (`_ArtifactPublicationTransaction`)
- Added `_ArtifactPublicationTransaction` in `packages/dataset/remediation_v1_6_1.py`:
  - Validates every destination with `assert_non_historical_write_target()` before any write.
  - Records newly created paths separately from pre-existing files (snapshotting original bytes before mutation).
  - Stages Step 11 certificates (`git_manifest_reconciliation_v1_6_1_1_2_1.json` and `m003_7_1_1_2_1_remediation_summary.json`) into unique sibling `.tx.*.stage.tmp` files and commits them atomically in order (`os.replace`).
  - `rollback()` deletes **only** files newly created during the current invocation, restores any pre-existing files byte-for-byte via atomic temp replacement, and removes all `.tmp` / `.stage.tmp` / `.restore.tmp` files.
- Enforced a single rollback/exit boundary in `_run_hardening_pipeline()`:
  - Any non-`PASS` outcome in normal `verify` mode (`require_git_index_verification=False`, `fail_on_reconciliation_failure=False`, path-only mode, reconciliation mismatch, manifest mismatch, S1/S2 parity mismatch, completeness failure, historical immutability violation, or publication exception) triggers `tx.rollback()` and raises `LeakageDetectedError` / `SecurityViolationError` with `rollback_executed=True`, `rolled_back_paths`, and full diagnostics attached.
- Updated `atomic_write_text()`, `build_complete_freeze_manifest_v1_6_1()`, `audit_complete_freeze_manifest()`, and `reconcile_git_index_and_freeze_manifest()` in `packages/dataset/freeze.py` to use PID + UUID unique temp files, fail-closed write guards (`verification_status == "PASS"` for reconciliation reports; `completeness_passed or not fail_on_incomplete` for completeness audits), and guaranteed temp cleanup.

### S2 — Explicit 4-Mode Contract

| Mode | Entrypoint / CLI Flag | Throws on Non-PASS? | Leaves Candidate Inputs on Disk? | Publishes PASS Certificates? |
|---|---|---|---|---|
| **verify** (default) | `run_m003_7_1_1_2_1_hardening()`, `run_m003_7_1_1_2_hardening()`, `run_m003_7_1_1_1_hardening()`, `run_m003_7_1_1_hardening()` | **Yes** (`LeakageDetectedError`) | **No** (rolled back unconditionally) | **Yes, iff PASS** (atomic multi-file transaction) |
| **diagnostic-only** | `diagnostic_only=True` / `--diagnostic-only` | **No** (after Steps 1–3 schema & Step 10 immutability checks) | **No** (always rolled back) | **Never** (`certificates_published=False`) |
| **prepare** | `prepare_v1_6_1_1_2_1_freeze_inputs()` / `--prepare` | On Steps 1–8 / 10 failure only | **Yes, on clean prepare** (4 freeze inputs only; CLI exits `2`) | **Never** |
| **reconciliation-only** | `reconcile_v1_6_1_1_2_1_only()`, `reconcile_v1_6_1_1_2_only()`, `reconcile_v1_6_1_1_1_only()` / `--reconcile-only` | **Yes** (unless `diagnostic_only=True`) | N/A | **Iff PASS & `output_path` & not diagnostic** |

---

## 3. Repository Governance (S5)

GitHub branch protection on `mahitss/TRACEGUARD-open-weight-model` `main` was configured via `PUT /repos/mahitss/TRACEGUARD-open-weight-model/branches/main/protection` and read back cleanly:

- `required_pull_request_reviews.required_approving_review_count`: `1` (requires approval from a user other than PR author)
- `required_pull_request_reviews.dismiss_stale_reviews`: `true`
- `required_pull_request_reviews.require_last_push_approval`: `true`
- `required_status_checks`: `{"strict": true, "contexts": ["verify"]}`
- `enforce_admins`: `true`
- `allow_force_pushes`: `false`
- `allow_deletions`: `false`

**Governance limitation noted:** Because this is a single-owner personal public repository (`mahitss`), a second reviewer collaborator or maintainer account must submit the approving review on PRs targeting `main` while `enforce_admins=true` remains active; the PR author cannot self-approve a pull request on GitHub.

---

## 4. Historical Immutability & Sealed `v1.6.1.1.2.1` Digests

All **`95`** pre-M003.7.1.1.2.1 artifacts remain byte-identical and write-protected (`68` `v1.0`–`v1.6` + `9` `v1.6.1` + `6` `v1.6.1.1` + `6` `v1.6.1.1.1` + `6` `v1.6.1.1.2`).

### Versioned `v1.6.1.1.2.1` Artifact Digests (SHA-256)

| Artifact | SHA-256 |
|---|---|
| `data/manifests/cluster_uncertainty_v1_6_1_1_2_1.json` | `66244483e3125c2bcde462bd339a1f54efcbeaa3643ced0109fd0e8095eb0007` |
| `data/manifests/independent_eval_v1_6_1_1_2_1.json` | `00288ca5f47f4c19848f7c5b035c5796806cc30640a4aa321e7e128d37d35233` |
| `data/manifests/tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json` | `329c3759abb8f5ca927a2b9da0f6fbc48beae4fcd3127267fe134e695705c91d` |
| `data/manifests/manifest_completeness_audit_v1_6_1_1_2_1.json` | `da667fd0a4b92334fcf6198216f39a50410f3c20f0c4d61e4e532cf9bafc7882` |
| `data/manifests/git_manifest_reconciliation_v1_6_1_1_2_1.json` | `6f327c0cde38e450dc7a5ac7ce3433a3d427c581ae1de0a3a3955a420d1b1950` |
| `data/manifests/m003_7_1_1_2_1_remediation_summary.json` | `6fa29540e67d5f86e45e6f1174497ca5066436a8a123e171249de4c8ef47694a` |

- **Declared freeze scope verified:** `759` artifacts across Git index blobs, working tree, and manifest (`0` mismatches, `0` conflicts, `0` untracked in scope, `0` staged deltas).
- **Code commits preceding seal:** `76e4cd8`, `cd68261`, `4bd64ec`.
