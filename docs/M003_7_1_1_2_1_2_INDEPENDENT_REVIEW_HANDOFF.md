# TRACEGUARD — M003.7.1.1.2.1.2 Independent Review Handoff & Governance Closeout

- **Repository:** `mahitss/TRACEGUARD-open-weight-model`
- **Pull Request:** [#19 — M003.7.1.1.2.1: Failed-Gate Artifact Rollback & Repository Governance](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/19)
- **PR State:** **OPEN & UNMERGED** (`mergeStateStatus: BLOCKED`, `reviewDecision: REVIEW_REQUIRED`, `autoMergeRequest: null`)
- **Feature Branch:** `research/m003-7-1-1-2-1-rollback-governance`
- **Base Branch (`main`):** `c5912b987088e19b5df7f6691025c64efaf693c7` (PR #18 merge commit)
- **Verified Pre-Handoff Code/Freeze HEAD:** `151a9c232073e2ee88f30b60df25a491406617e8`
- **Model Training Gate:** `NO-GO / FROZEN` (**M003.8 BLOCKED**)
- **Inference Mode:** `DeterministicOnlyProvider`
- **Budget Spent:** ₹0

> **Notice on Epistemic Separation:** This document separates **implementation evidence**, **CI evidence**, **user-provided UI evidence**, and **independent reviewer conclusions**. Nothing in this handoff or in the author's earlier remediation reports constitutes an independent review or approval.

---

## 1. Problem History & Corrective Context

1. **M003.7.1.1.2 (`c5912b98`):** Introduced fail-closed Git-index reconciliation gates (`--prepare` / `--reconcile-only` / `verify`) and versioned `v1.6.1.1.2` manifests, but relied primarily on exception-driven cleanup and wrote Step 11 certificates sequentially.
2. **M003.7.1.1.2.1 (`76e4cd8`–`641a3b8`):** Remediated non-exception rollback gaps, multi-file certificate publication atomicity (`_ArtifactPublicationTransaction`), the 4-mode execution contract, 95-file historical immutability, and `main` branch protection.
3. **M003.7.1.1.2.1.1 (`79ada23`–`151a9c2`):** Remediated three post-push edge cases discovered during review of `641a3b8`:
   - `prepare` mode clobbering pre-existing candidate freeze inputs;
   - Contradictory execution-mode argument combinations and unvalidated runtime `mode` strings in `_resolve_execution_mode()`;
   - Misleading `"rollback_executed": True` diagnostics in `_reconcile_version_only()` when no transaction or cleanup ran.
4. **M003.7.1.1.2.1.2 (this handoff):** Corrects stale PR #19 documentation (`641a3b8` / `281` tests), records verified branch-protection state, and equips an independent reviewer with exact adversarial reproduction targets and commands.

---

## 2. Exact Defects Identified & Resolutions Implemented

| Defect ID & Origin | Exact Defect Before Fix | Resolution Implemented | Primary File(s) |
|---|---|---|---|
| **S1 (M003.7.1.1.2.1)** Non-exception stranded artifacts | `_run_hardening_pipeline()` returned normally with `status=NOT_VERIFIED` or `FAIL` when `require_git_index_verification=False` or `fail_on_reconciliation_failure=False`, leaving 4 candidate JSON files on disk. `reconcile_git_index_and_freeze_manifest()` also wrote `output_path` before checking `reconciliation_passed`. | Single exit/rollback boundary in `_run_hardening_pipeline()` calling `tx.rollback()` on every non-`PASS` outcome and raising `LeakageDetectedError` / `SecurityViolationError` with `rollback_executed=True` diagnostics. Added fail-closed write guards (`verification_status == "PASS"`; `completeness_passed or not fail_on_incomplete`). | [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py), [freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py) |
| **S3 (M003.7.1.1.2.1)** Partial Step 11 certificate publication & clobbering on rollback | Sequential writes of `git_manifest_reconciliation_*.json` and `m003_7_1_1_2_remediation_summary*.json` risked half-published certificates if write 2 failed; rollback lacked pre-existing byte snapshots. | `_ArtifactPublicationTransaction` validates targets via `assert_non_historical_write_target()`, tracks newly created vs pre-existing files (snapshotting bytes prior to overwrite), stages Step 11 certificates in `.tx.*.stage.tmp` files, commits atomically via `os.replace`, deletes only newly created files, and restores pre-existing bytes on rollback. PID+UUID temp naming added to `atomic_write_text()`. | [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py), [freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py) |
| **S1 (M003.7.1.1.2.1.1)** Prepare-mode overwrite of existing candidates | `prepare` mode overwrote pre-existing candidate outputs (`cluster_path`, `indep_path`, `freeze_path`, `audit_path`) directly without parity check or original-byte preservation. | Scans `pre_existing_candidates` before writing; validates schema + deterministic parity of existing JSONs via `_verify_existing_candidate_json()` without overwriting identical files; rejects mismatches or malformed JSON with `PREPARE_CANDIDATE_CONFLICT`; writes only missing candidates; rolls back only newly created files on mid-prepare failure. | [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py) |
| **S2 (M003.7.1.1.2.1 + .1)** Ambiguous & contradictory execution modes | `fail_on_reconciliation_failure=False` could suppress failure; later `_resolve_execution_mode()` did not reject contradictory flags (`mode="verify"` with `diagnostic_only=True`, invalid strings, etc.) or expose `mode` uniformly across wrappers. | Hardened `_resolve_execution_mode()` to reject all contradictory `mode` / `prepare_uncommitted_outputs` / `diagnostic_only` combinations and invalid/non-string `mode` values with `SecurityViolationError(..., code="INVALID_EXECUTION_MODE")`. Exposed `mode` on `run_m003_7_1_1_2_1_hardening`, `run_m003_7_1_1_2_hardening`, `run_m003_7_1_1_1_hardening`, and `run_m003_7_1_1_hardening` while keeping legacy `mode=None` compatibility. | [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py), [run_m003_7_1_1_2_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_2_hardening.py), [run_m003_7_1_1_2_1_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_2_1_hardening.py), [run_m003_7_1_1_1_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_1_hardening.py) |
| **S3 (M003.7.1.1.2.1.1)** Untruthful `rollback_executed` in `--reconcile-only` | `_reconcile_version_only()` could report `"rollback_executed": True` even when no transaction or file cleanup took place (e.g., `require_git_index_verification=False` or `diagnostic_only=True`). | Returns `"rollback_executed": False`, `"cleanup_executed": False`, `"rolled_back_paths": []`, `"restored_paths": []`, never writes certificates, never reports `PASS` on disabled/failing verification, and leaves pre-existing certificate files untouched. | [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py) |

---

## 3. Relevant Source, Manifest, Documentation, and Test Files

All `18` code/manifest/test/report files modified on PR #19 prior to this handoff document (`origin/main..151a9c2`):

- **Core Implementation:**
  - [remediation_v1_6_1.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py)
  - [freeze.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py)
  - [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)
- **CLI Entrypoints:**
  - [run_m003_7_1_1_2_1_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_2_1_hardening.py)
  - [run_m003_7_1_1_2_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_2_hardening.py)
  - [run_m003_7_1_1_1_hardening.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_7_1_1_1_hardening.py)
- **Tests:**
  - [test_m003_7_1_1_2_1_rollback_and_governance.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_1_2_1_rollback_and_governance.py) (primary S1–S4 adversarial rollback, prepare non-clobbering, mode contract, and reconcile diagnostic suite)
  - [test_m003_7_1_1_2_fail_closed_gates.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_1_2_fail_closed_gates.py)
  - [test_m003_7_1_1_1_validation_and_git_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_1_1_validation_and_git_integrity.py)
  - [test_m003_7_1_1_statistical_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_1_statistical_integrity.py)
  - [test_m003_7_1_audit_remediation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_audit_remediation.py)
- **Versioned `v1.6.1.1.2.1` Artifacts (`docs/` is outside the 759-file declared freeze scope):**
  - [cluster_uncertainty_v1_6_1_1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/cluster_uncertainty_v1_6_1_1_2_1.json) (`sha256: a82c5fb2371c044521e95080e734a89ff47ae49477d9a845218ab933859dfe8b`)
  - [independent_eval_v1_6_1_1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/independent_eval_v1_6_1_1_2_1.json) (`sha256: 71fddb4218486aab1c26c6f613001b9e57ff1b05f45ce8cf53788787f42f6476`)
  - [tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json) (`sha256: 4083b151d89216a9599c64d1c8ab73ca0f8d5a8aaf0bfc51b46506d58c044afe`)
  - [manifest_completeness_audit_v1_6_1_1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/manifest_completeness_audit_v1_6_1_1_2_1.json) (`sha256: ca7ea4b88fdc2a82d7940fc592d5fe23472b2116709fdaa27605ed5c64e47eda`)
  - [git_manifest_reconciliation_v1_6_1_1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/git_manifest_reconciliation_v1_6_1_1_2_1.json) (`sha256: 0bf0e1c7e8aed1f67f773eee8779cc19ca1e7569a1f898684f5b25459721d3a2`)
  - [m003_7_1_1_2_1_remediation_summary.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/m003_7_1_1_2_1_remediation_summary.json) (`sha256: 66cb2b1248e5248de433beea99520f5b468b3f0362d3c24637a52595ebccfbbb`)
- **Reports:**
  - [M003_7_1_1_2_1_REMEDIATION_REPORT.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_7_1_1_2_1_REMEDIATION_REPORT.md)
  - [M003_7_1_1_2_1_2_INDEPENDENT_REVIEW_HANDOFF.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_7_1_1_2_1_2_INDEPENDENT_REVIEW_HANDOFF.md) (this document)

---

## 4. Behavioral Contracts & Adversarial Cases for Independent Reproduction

Reviewers should inspect and independently run these cases rather than assuming author tests cover every nuance:

1. **Transaction Rollback & Byte Preservation (`verify` / Step 11 crash / disabled Git check):**
   - Expected behavior: When normal `verify` fails for any reason (`require_git_index_verification=False`, `fail_on_reconciliation_failure=False`, path-only mode, reconciliation/manifest/S1-S2/completeness failure, historical immutability violation, or injected write failure between the two Step 11 certificates), `tx.rollback()` deletes **only** newly created candidate files, restores any pre-existing files **byte-for-byte** (exact original formatting/whitespace), leaves `.tmp`/`.stage.tmp`/`.restore.tmp` absent, emits structured diagnostics (`rollback_executed=True`, `rolled_back_paths`, `restored_paths`), and raises fail-closed (`LeakageDetectedError` / `SecurityViolationError`).
   - Covered programmatically in `test_1_cli_skip_git_verification_rolls_back_and_emits_diagnostics`, `test_2_and_3_normal_verify_fails_closed_even_with_disabled_flags`, `test_4_and_5_rollback_removes_only_new_files_and_preserves_existing`, and `test_7_and_9_and_10_publication_transaction_rollback_and_success`.

2. **Prepare-Mode Non-Clobbering (`--prepare` / `prepare_v1_6_1_1_2_1_freeze_inputs`):**
   - Expected behavior:
     - **Identical pre-existing candidate(s):** `_verify_existing_candidate_json()` validates schema and deterministic parity; exact pre-existing bytes (e.g., custom indentation or preserved formatting) are left untouched (`bytes_after == bytes_before`), while missing candidates among the 4 freeze inputs are written with `NOT_VERIFIED` status (no PASS certificates published; CLI exits `2`).
     - **Conflicting or malformed pre-existing candidate:** Rejects with `SecurityViolationError(..., code="PREPARE_CANDIDATE_CONFLICT")`, preserves pre-existing conflicting bytes unmodified, and removes any newly written files/temps from that call.
     - **Partial pre-existing candidate sets + mid-prepare error:** Only candidates newly created during the failing invocation are deleted; pre-existing files remain byte-identical.
   - Covered programmatically in `test_8_prepare_preserves_inputs_only_and_cleans_on_prepare_error` and `test_s1_prepare_non_clobbering_identical_conflicting_and_partial_sets`.

3. **Execution-Mode Contradiction Cases (`_resolve_execution_mode`):**
   - Expected behavior: Explicitly rejects:
     - `mode="verify"` with `prepare_uncommitted_outputs=True` or `diagnostic_only=True`
     - `mode="prepare"` with `diagnostic_only=True`
     - `mode="diagnostic"` with `prepare_uncommitted_outputs=True`
     - `prepare_uncommitted_outputs=True` with `diagnostic_only=True`
     - Unknown or non-string `mode` values (e.g., `mode="invalid"`, `mode=123`)
   - All rejections fail closed with `SecurityViolationError(..., code="INVALID_EXECUTION_MODE")` across `run_m003_7_1_1_2_1_hardening`, `run_m003_7_1_1_2_hardening`, `run_m003_7_1_1_1_hardening`, and `run_m003_7_1_1_hardening`, as well as CLI flag mutual exclusions.
   - Covered programmatically in `test_s2_explicit_execution_mode_contract_across_wrappers_and_cli`.

4. **Diagnostic-Mode Truthfulness (`_reconcile_version_only` & `diagnostic_only=True`):**
   - Expected behavior: Diagnostic execution never writes or overwrites PASS certificates, never returns `verification_status="PASS"` when verification is disabled or fails, preserves pre-existing certificate bytes, and returns `"rollback_executed": False`, `"cleanup_executed": False`, `"rolled_back_paths": []`, `"restored_paths": []` when no transaction/cleanup ran.
   - Covered programmatically in `test_s3_reconcile_only_diagnostic_truthfulness`.

5. **Historical Artifact Preservation (`95` Pre-M003.7.1.1.2.1 Artifacts):**
   - Expected behavior: All `95` historical artifacts (`68` `v1.0`–`v1.6` + `9` `v1.6.1` + `6` `v1.6.1.1` + `6` `v1.6.1.1.1` + `6` `v1.6.1.1.2`) remain byte-identical to `origin/main` (`c5912b987088e19b5df7f6691025c64efaf693c7`), and `assert_non_historical_write_target()` / `check_historical_artifacts_immutable()` guard against accidental mutation.
   - Covered programmatically in `test_6_and_live_95_preserved_digests_and_v1_6_1_1_2_1_certificates` and verified via SHA-256 comparison against `origin/main`.

---

## 5. Evidence Taxonomy (Strictly Separated)

### A. Implementation Evidence (Author Environment)
Observed on commit `151a9c232073e2ee88f30b60df25a491406617e8` (and re-run on the final doc-only commit per closeout report):
- `uv lock --check` (44 packages), `uv run ruff check .`, `uv run mypy apps packages scripts` (85 source files), targeted `pytest` (`89 passed`), full `pytest` (`284 passed`, `0` failed), `build_tracebench.py --offline` (`leakage_status: PASS`), `run_m003_7_1_1_2_1_hardening.py --reconcile-only` (`verification_status: PASS`, `git_index_blobs_hashed: 759`), and 95-file SHA-256 parity against `origin/main`.

### B. CI Evidence (GitHub Actions)
Observed on PR #19 commit `151a9c232073e2ee88f30b60df25a491406617e8`:
- Workflow run [`50072506989`](https://github.com/mahitss/TRACEGUARD-open-weight-model/actions/runs/50072506989) (`status: completed`, `conclusion: success`)
- Job `verify` (`databaseId: 154371444788`, started `2026-12-17T14:11:50Z`, completed `2026-12-17T14:14:28Z`): all steps (steps 1–10: checkout, `uv`, Python sync, Node.js 24, `oasdiff v1.42.0`, `ruff`, `mypy`, unit/security/integration `pytest`, offline TraceBench build & leakage audit) reported `conclusion: success`.
- *(Pushing this handoff commit triggers a new `verify` workflow run for the final HEAD SHA; see PR #19 description and closeout output for that final run ID.)*

### C. User-Provided Evidence (Product Owner Screenshots)
Provided directly by Mahit on `2026-12-17` from GitHub PR #19 UI before this handoff commit:
- Shows PR #19 (`OPEN`), `Checks: 1` (`All checks have passed`), `Approvals: 1 still required`, `Review required: At least 1 approving review is required by reviewers with write access`, and `Merging is blocked: New changes require approval from someone other than the last pusher`.

### D. Independent Reviewer Conclusions
- **STATUS: PENDING (NOT YET PERFORMED).**
- `mahitss` submitted one formal `COMMENTED` review (`PRR_kwDOWKcnTM8AAAABfQRUsQ` on `641a3b8` at `2026-12-17T13:40:25Z`), with `0` approving reviews (`reviewDecision: REVIEW_REQUIRED`) and `0` inline review comments.
- Independent human/reviewer verification and explicit `APPROVE` on the **latest pushed commit** remain required before PR #19 can merge.

---

## 6. Repository Governance Verification (`main` Protection)

Read-only inspection via `gh api repos/mahitss/TRACEGUARD-open-weight-model/branches/main/protection` and `.../rulesets` returned the following active settings on `main`:

| Setting | Verified API Value | Effect |
|---|---|---|
| `required_pull_request_reviews.required_approving_review_count` | `1` | Requires at least 1 approving review from someone with write access other than the author/last pusher |
| `required_pull_request_reviews.require_last_push_approval` | `true` | Requires approval on the latest pushed commit (last pusher cannot approve their own push) |
| `required_pull_request_reviews.dismiss_stale_reviews` | `true` | New pushes dismiss prior approvals |
| `required_pull_request_reviews.require_code_owner_reviews` | `false` | Any reviewer with write access (not strictly CODEOWNERS) satisfies the count |
| `required_status_checks` | `{"strict": true, "contexts": ["verify"], "checks": [{"app_id": 15368, "context": "verify"}]}` | Branch must be up to date with `main` and GitHub Actions `verify` check must pass |
| `enforce_admins.enabled` | `true` | Repository administrators cannot bypass protection rules |
| `allow_force_pushes.enabled` | `false` | Force pushes to `main` blocked |
| `allow_deletions.enabled` | `false` | Deleting `main` blocked |
| `required_conversation_resolution.enabled` | `false` | Review thread resolution is not enforced by branch protection |
| `lock_branch.enabled` | `false` | `main` is read/write via PRs, not locked read-only |
| `rulesets` (`/rulesets`) | `[]` | No GitHub Repository Rulesets configured |

### Governance Verification Limitations & Admin UI Inspection Path
- The API token used here has read access to `branches/main/protection` and `rulesets`, which directly confirms the settings above, **but repository-level UI settings outside those endpoints** (e.g., collaborator write-access roster, auto-merge enablement, organization policies) require administrator confirmation in the GitHub web UI:
  - **Branch protection:** `https://github.com/mahitss/TRACEGUARD-open-weight-model/settings/branches` -> **Branch protection rules** -> **`main`**
  - **Rulesets:** `https://github.com/mahitss/TRACEGUARD-open-weight-model/settings/rules`
  - **Collaborators (to grant write access to an independent reviewer):** `https://github.com/mahitss/TRACEGUARD-open-weight-model/settings/access`
  - **Pull Request / Auto-merge toggle:** `https://github.com/mahitss/TRACEGUARD-open-weight-model/settings` -> **General** -> **Pull Requests**

---

## 7. Remaining Known Limitations

1. **Single-owner review deadlock while `enforce_admins=true`:** On GitHub, a PR author/last pusher cannot approve their own PR (`required_approving_review_count=1`, `require_last_push_approval=true`, `enforce_admins=true`). A second collaborator account with write access is required to review and approve PR #19 without disabling protections.
2. **Thread resolution not enforced on `main`:** `required_conversation_resolution` is `false`; reviewers and maintainers should manually ensure all review comments are resolved before merging.
3. **TraceBench build/reconcile side effects on clean checkout:** Running `scripts/build_tracebench.py --offline` rewrites timestamps in 11 historical `v1.0`/`v1.1` outputs in place during verification runs, and `--reconcile-only` without `--diagnostic-only` rewrites `generated_at` in `git_manifest_reconciliation_v1_6_1_1_2_1.json` if targeted directly; always confirm `git status` is clean after local verification or inspect ephemeral outputs cleanly.
4. **Research & model gate remains frozen:** TRACEGUARD stays strictly at deterministic analysis (`DeterministicOnlyProvider`, ₹0 budget, **M003.8 BLOCKED**, **NO-GO / FROZEN**).

---

## 8. Reviewer Readiness Checklist

Each item below maps existing automated test coverage (`test_m003_7_1_1_2_1_rollback_and_governance.py`) to **pending independent verification**:

- [ ] **Existing candidate files with identical content:** Covered by `test_s1_prepare_non_clobbering_identical_conflicting_and_partial_sets`; **independent reviewer verification pending.**
- [ ] **Existing candidate files with conflicting content:** Covered by `test_s1_prepare_non_clobbering_identical_conflicting_and_partial_sets` (`PREPARE_CANDIDATE_CONFLICT`, zero mutation of original bytes); **independent reviewer verification pending.**
- [ ] **Partial pre-existing candidate sets:** Covered by `test_s1_prepare_non_clobbering_identical_conflicting_and_partial_sets` (existing preserved, missing created, cleanup preserves existing); **independent reviewer verification pending.**
- [ ] **Failure during preparation after partial writes:** Covered by `test_8_prepare_preserves_inputs_only_and_cleans_on_prepare_error` & `test_s1_...`; **independent reviewer verification pending.**
- [ ] **All contradictory mode combinations:** Covered by `test_s2_explicit_execution_mode_contract_across_wrappers_and_cli` (`INVALID_EXECUTION_MODE` across all 4 public wrappers + CLI); **independent reviewer verification pending.**
- [ ] **Invalid runtime mode strings / non-strings:** Covered by `test_s2_explicit_execution_mode_contract_across_wrappers_and_cli`; **independent reviewer verification pending.**
- [ ] **Diagnostic reconciliation with verification disabled:** Covered by `test_s3_reconcile_only_diagnostic_truthfulness` (`rollback_executed=False`, `cleanup_executed=False`, non-PASS, zero writes); **independent reviewer verification pending.**
- [ ] **No partial artifacts after failed preparation or verification:** Covered by `test_1_...`, `test_2_and_3_...`, `test_7_and_9_and_10_...`, `test_s1_...`; **independent reviewer verification pending.**
- [ ] **Exact byte preservation of pre-existing candidate & unrelated files:** Covered by `test_4_and_5_...`, `test_7_and_9_and_10_...`, `test_s1_...`; **independent reviewer verification pending.**
- [ ] **Historical artifact preservation (`95` pre-M003.7.1.1.2.1 files):** Covered by `test_6_and_live_95_preserved_digests_and_v1_6_1_1_2_1_certificates` + Git SHA-256 diff vs `origin/main`; **independent reviewer verification pending.**
- [ ] **Live GitHub PR #19 CI status check (`verify`) on final HEAD SHA:** Verify latest commit run conclusion is `success`; **independent reviewer confirmation pending.**
- [ ] **Independent reviewer `APPROVE` review submitted on latest commit:** Currently `0` approvals (`REVIEW_REQUIRED`); **required before merge.**

---

## 9. Exact Commands for Independent Local Verification

Run from a clean checkout of PR #19 (`research/m003-7-1-1-2-1-rollback-governance`):

```bash
# 1. Dependency lock, lint, and strict static type checks
uv lock --check
uv run ruff check .
uv run mypy apps packages scripts

# 2. Targeted M003.7.1 -> M003.7.1.1.2.1 test suites
uv run pytest -o addopts="--strict-markers" -q \
  tests/unit/test_m003_7_1_audit_remediation.py \
  tests/unit/test_m003_7_1_1_statistical_integrity.py \
  tests/unit/test_m003_7_1_1_1_validation_and_git_integrity.py \
  tests/unit/test_m003_7_1_1_2_fail_closed_gates.py \
  tests/unit/test_m003_7_1_1_2_1_rollback_and_governance.py

# 3. Full repository test suite
uv run pytest -o addopts="--strict-markers" -q

# 4. Offline TraceBench reproducibility & leakage audit
#    (Note: updates generated_at timestamps in 11 v1.0/v1.1 artifacts; restore afterwards via `git checkout -- data/` if inspecting clean tree)
uv run python scripts/build_tracebench.py --offline

# 5. Live Git-index reconciliation verification for v1.6.1.1.2.1
#    (Use --diagnostic-only for read-only check without touching timestamps, or restore timestamp delta afterwards)
uv run python scripts/run_m003_7_1_1_2_1_hardening.py --reconcile-only --diagnostic-only
```
