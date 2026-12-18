# TRACEGUARD — M003.7.1.1.2.6 Independent Reviewer Handoff Package

- **Repository:** [`mahitss/TRACEGUARD-open-weight-model`](https://github.com/mahitss/TRACEGUARD-open-weight-model)
- **Live `origin/main` SHA at Handoff:** `c5912b987088e19b5df7f6691025c64efaf693c7`
- **Primary PRs Under Review (Merge Order):**
  1. **PR #19:** [`https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/19`](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/19) (`M003.7.1.1.2.1`)
  2. **PR #20:** [`https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/20`](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/20) (`M003.7.1.1.2.4`)
- **Model Training & Budget Posture:** `M003.8 = BLOCKED`, Training Gate = `NO-GO / FROZEN`, Provider = `DeterministicOnlyProvider`, External Spend = `₹0`.

> **Epistemic & Governance Notice:** Existing author tests and GitHub Actions CI passes (`50092763599`, `50136057270`) are supporting verification telemetry only and are **never** a substitute for independent human code and evidence review. Do not rely on summary claims without inspecting the diffs and running local verification commands.

---

## 1. Repository Purpose & Milestone Context

**TRACEGUARD** is an open-weight API evolution and consumer-impact intelligence project combining deterministic OpenAPI contract diffing (`oasdiff v1.42.0`), Tree-sitter consumer AST analysis, schema compatibility reasoning, evidence citation validation, and fail-closed benchmark governance (`TraceBench`).

Following M003.7's independent scientific audit of `TraceBench v1.6`, a multi-step remediation chain was built on top of `origin/main`:

1. **PR #19 (`M003.7.1.1.2.1` + `.1` + `.2`):** Enforces transactional artifact rollback (`_ArtifactPublicationTransaction`), atomic multi-file Step 11 certificate publication, strict 4-mode execution separation, prepare-mode non-clobbering, truthful reconciliation diagnostics, and `95`-file historical artifact immutability against `origin/main`.
2. **PR #20 (`M003.7.1.1.2.4`):** Stacked directly on PR #19 HEAD (`eea5a6d`), remediating finding `M-03` (cross-platform LF/CRLF completeness parity failure on fresh Windows/Linux clones) while enforcing `exact_bytes` immutability on `data/**` and all binary files, explicit symlink rejection (`120000` Git index + working-tree symlink scan), and `101`-file pre-M003.7.1.1.2.4 historical immutability (`v1.6.1.1.2.4`, `766` artifacts).

---

## 2. Exact PR URLs, Commit SHAs & Dependency Structure

| Pull Request | Branch (`head` → `base`) | Head SHA | Base SHA | Commits | Files Changed | Current CI (`verify`) | Current Review Decision |
|---|---|---|---|---:|---:|---|---|
| **PR #19** | `research/m003-7-1-1-2-1-rollback-governance` → `main` | `eea5a6d35c50eaaa512abbf453a5dde1c510282c` | `c5912b987088e19b5df7f6691025c64efaf693c7` | `9` | `19` (`+16042 / -306`) | [`50092763599`](https://github.com/mahitss/TRACEGUARD-open-weight-model/actions/runs/50092763599) (`SUCCESS`) | `REVIEW_REQUIRED` (`0` approvals; `1` `COMMENTED` by `mahitss` on `641a3b8`) |
| **PR #20** | `fix/m003-7-1-1-2-4-cross-platform-reproducibility` → `main` | `aaab692be5957c595e35880158983f56eb1ffca9` | `c5912b987088e19b5df7f6691025c64efaf693c7` | `15` (`9` + `6`) | `32` (`+36402 / -347`) | [`50136057270`](https://github.com/mahitss/TRACEGUARD-open-weight-model/actions/runs/50136057270) (`SUCCESS`) | `REVIEW_REQUIRED` (`0` reviews) |

**Dependency proof:** `eea5a6d35c50eaaa512abbf453a5dde1c510282c` is a direct ancestor of `aaab692be5957c595e35880158983f56eb1ffca9`. PR #20 is **stacked on PR #19** and modifies `8` of PR #19's `19` files further (`21` files in PR #20's delta over PR #19; `32` files total vs `origin/main`).

### Commit Inventory

- **PR #19 (`origin/main..eea5a6d`):**
  - `76e4cd8` — `feat(integrity): enforce transactional rollback and explicit verification modes (M003.7.1.1.2.1)`
  - `cd68261` — `test(integrity): add adversarial rollback and governance tests (M003.7.1.1.2.1)`
  - `4bd64ec` — `data(freeze): seal v1.6.1.1.2.1 inputs and completeness audit before verification gate`
  - `641a3b8` — `docs(integrity): publish verified v1.6.1.1.2.1 certificates and governance report`
  - `79ada23` — `fix(integrity): enforce non-clobbering prepare mode and strict mode contract (M003.7.1.1.2.1.1)`
  - `934a112` — `data(freeze): re-seal v1.6.1.1.2.1 inputs after prepare non-clobbering fix`
  - `d2c185b` — `docs(integrity): update verified v1.6.1.1.2.1 certificates and M003.7.1.1.2.1.1 report`
  - `151a9c2` — `test(integrity): remove stale setup manifest before prepare in end-to-end test`
  - `eea5a6d` — `docs(review): add M003.7.1.1.2.1.2 independent review handoff for PR #19`
- **PR #20 Delta (`eea5a6d..aaab692`):**
  - `60840ab` — `fix(integrity): resolve cross-platform completeness parity and binary/symlink checks (M003.7.1.1.2.4)`
  - `bb272e0` — `data(freeze): seal v1.6.1.1.2.4 inputs and completeness audit before verification gate`
  - `fdca1fa` — `data(freeze): publish verified v1.6.1.1.2.4 reconciliation and summary certificates`
  - `64ff686` — `fix(integrity): allow unsealed tmp_path sandbox v1.6.1.1.2.1 bootstrap and re-seal v1.6.1.1.2.4`
  - `08976e1` — `data(freeze): publish verified v1.6.1.1.2.4 reconciliation and summary certificates`
  - `aaab692` — `docs(integrity): publish M003.7.1.1.2.4 RCA, policy, test report, and verification certificate`

---

## 3. PR #19 Review Scope & Critical Files

Inspect diff with `git diff origin/main..eea5a6d35c50eaaa512abbf453a5dde1c510282c`:

- **Core Implementation:**
  - `packages/dataset/remediation_v1_6_1.py` — `_ArtifactPublicationTransaction`, single fail-closed rollback boundary in `_run_hardening_pipeline()`, `_resolve_execution_mode()` strict mode matrix, `_verify_existing_candidate_json()` non-clobbering prepare validation, truthful `_reconcile_version_only()`.
  - `packages/dataset/freeze.py` — PID + UUID unique temp naming in `atomic_write_text()`, fail-closed completeness/reconciliation write guards, `ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES` (`95` files).
  - `packages/domain/models.py` — schema alignment for `v1.6.1.1.2.1` governance/diagnostic fields.
- **CLI Runners:**
  - `scripts/run_m003_7_1_1_2_1_hardening.py`, `scripts/run_m003_7_1_1_2_hardening.py`, `scripts/run_m003_7_1_1_1_hardening.py`.
- **Adversarial & Regression Tests:**
  - `tests/unit/test_m003_7_1_1_2_1_rollback_and_governance.py` (primary rollback, non-clobbering prepare, contradictory mode, and diagnostic truthfulness suite)
  - `tests/unit/test_m003_7_1_1_2_fail_closed_gates.py`, `tests/unit/test_m003_7_1_1_1_validation_and_git_integrity.py`, `tests/unit/test_m003_7_1_1_statistical_integrity.py`, `tests/unit/test_m003_7_1_audit_remediation.py`.
- **Sealed `v1.6.1.1.2.1` Manifests (`6` JSONs) & Docs:**
  - `data/manifests/*_v1_6_1_1_2_1*.json`, `data/manifests/m003_7_1_1_2_1_remediation_summary.json`, `docs/M003_7_1_1_2_1_REMEDIATION_REPORT.md`, `docs/M003_7_1_1_2_1_2_INDEPENDENT_REVIEW_HANDOFF.md`.

---

## 4. PR #20 Review Scope & Critical Files

Inspect delta diff with `git diff eea5a6d35c50eaaa512abbf453a5dde1c510282c..aaab692be5957c595e35880158983f56eb1ffca9` (and verify the post-PR-#19 update merge commit adds zero unexpected file deltas):

- **Core Implementation (`8` files overlap PR #19 — verify closely):**
  - `packages/dataset/remediation_v1_6_1.py` — `_normalize_completeness_audit_for_parity()` (enforces 5 fail-closed invariants so `raw_hash_cross_eol_diffs` never masks `data/**`, binary, symlink, or canonical mismatches) and `v1.6.1.1.2.4` two-phase pipeline (`prepare_v1_6_1_1_2_4_freeze_inputs`, `reconcile_v1_6_1_1_2_4_only`, `run_m003_7_1_1_2_4_hardening`).
  - `packages/dataset/freeze.py` — `_looks_binary_bytes()`, `_determine_artifact_eol_mode()` (`exact_bytes` on all `data/**` and binary files regardless of directory), `followlinks=False` walk, `_discover_working_tree_symlinks()`, `ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES` (`101` files), and unsealed `tmp_path` bootstrap handling.
  - `packages/domain/models.py` — `raw_byte_differences`, `canonical_content_differences`, `unexpected_binary_transformations`, `non_regular_working_tree_entries`.
- **CLI & Tests:**
  - `scripts/run_m003_7_1_1_2_4_hardening.py`
  - `tests/unit/test_m003_7_1_1_2_4_cross_platform_integrity.py` (15-scenario cross-OS, binary, symlink, merge-conflict, missing-object, rollback, and `101`-file immutability suite) plus test updates across the `5` existing `test_m003_7_1*` files.
- **Sealed `v1.6.1.1.2.4` Manifests (`6` JSONs, `766` declared scope artifacts) & Docs:**
  - `data/manifests/*_v1_6_1_1_2_4*.json`, `data/manifests/m003_7_1_1_2_4_remediation_summary.json`, `docs/M003_7_1_1_2_4_*.{md,json}`.

---

## 5. Required Local Verification Commands

### A. Reviewing PR #19 (`eea5a6d35c50eaaa512abbf453a5dde1c510282c`)

> **Important:** Run PR #19 `v1.6.1.1.2.1` checks in a clean **LF checkout** (`-c core.autocrlf=false` on Windows, or Linux), and invoke `--diagnostic-only` alone (see Section 7 on `M-01` and `M-03`).

```bash
git clone -c core.autocrlf=false https://github.com/mahitss/TRACEGUARD-open-weight-model.git traceguard-pr19
cd traceguard-pr19
git checkout eea5a6d35c50eaaa512abbf453a5dde1c510282c

uv sync --dev --frozen
uv lock --check
uv run ruff check .
uv run mypy apps packages scripts
uv run pytest -o addopts="--strict-markers" -q tests/unit/test_m003_7_1_audit_remediation.py \
  tests/unit/test_m003_7_1_1_statistical_integrity.py \
  tests/unit/test_m003_7_1_1_1_validation_and_git_integrity.py \
  tests/unit/test_m003_7_1_1_2_fail_closed_gates.py \
  tests/unit/test_m003_7_1_1_2_1_rollback_and_governance.py
uv run pytest -o addopts="--strict-markers" -q

# Diagnostic check without publishing/rewriting certificates:
uv run python scripts/run_m003_7_1_1_2_1_hardening.py --diagnostic-only

# Offline TraceBench reproducibility (restoring generated_at timestamps in 11 v1.0/v1.1 files afterwards):
uv run python scripts/build_tracebench.py --offline
git status --short
```

### B. Reviewing PR #20 (`aaab692be5957c595e35880158983f56eb1ffca9` or updated post-PR-#19 merge tip)

Works identically on **Linux** and **Windows (`core.autocrlf=true` or `false`)**:

```bash
git clone https://github.com/mahitss/TRACEGUARD-open-weight-model.git traceguard-pr20
cd traceguard-pr20
git checkout fix/m003-7-1-1-2-4-cross-platform-reproducibility

uv sync --dev --frozen
uv lock --check
uv run ruff check .
uv run mypy apps packages scripts
uv run pytest -o addopts="--strict-markers" -q tests/unit/test_m003_7_1_1_2_4_cross_platform_integrity.py
uv run pytest -o addopts="--strict-markers" -q

# Cross-platform parity + 766-file Git-index/working-tree reconciliation (non-mutating):
uv run python scripts/run_m003_7_1_1_2_4_hardening.py --diagnostic-only
```

---

## 6. Historical Artifact Integrity Requirements

1. **Zero mutation of pre-M003.7.1.1.2.1 evidence (`95` files):** Every file in `ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES` (`68` `v1.0`–`v1.6` + `9` `v1.6.1` + `6` `v1.6.1.1` + `6` `v1.6.1.1.1` + `6` `v1.6.1.1.2`) must remain byte-for-byte identical (SHA-256) to `origin/main` (`c5912b987088e19b5df7f6691025c64efaf693c7`).
2. **Zero mutation of pre-M003.7.1.1.2.4 evidence (`101` files):** On PR #20, all `101` files in `ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES` (`95` historical + `6` `v1.6.1.1.2.1` manifests) must remain byte-for-byte identical to PR #19 HEAD (`eea5a6d`).
3. **Strict `exact_bytes` boundary:** No EOL normalization is permitted anywhere under `data/**` or on binary files in any directory.

---

## 7. Known Findings & Limitations

1. **`M-03` on PR #19 (`eea5a6d`):** Under `core.autocrlf=true` or fresh LF clones against `v1.6.1.1.2.1`, `ManifestCompletenessAuditReport.raw_hash_cross_eol_diffs` triggers `PREPARE_CANDIDATE_CONFLICT` in `_verify_existing_candidate_json()`. PR #19 is intentionally preserved immutable (`#19` unchanged) while PR #20 (`M003.7.1.1.2.4`) resolves `M-03` cleanly without relaxing `data/**` or binary verification.
2. **`M-01` CLI flag usage note:** In both `v1.6.1.1.2.1` and `v1.6.1.1.2.4`, `--reconcile-only` and `--diagnostic-only` are mutually exclusive CLI flags (`exit 1`, `InvalidArguments`). Invoke `--diagnostic-only` alone for read-only inspection.
3. **Windows symlink test constraint:** In `test_9_to_13_git_index_and_working_tree_tampering`, Git index symlink mode `120000` is tested directly on real temp repositories, while working-tree symlink detection (`_discover_working_tree_symlinks`) uses `monkeypatch` on `Path.is_symlink` to avoid unprivileged Windows `WinError 1314`.
4. **TraceBench offline timestamp side effect:** Running `scripts/build_tracebench.py --offline` updates timestamps in `11` `v1.0`/`v1.1` outputs in place (`git checkout -- data/` restores a clean tree when verifying locally).
5. **Current repository collaborator gap:** At handoff time, only `mahitss` (`admin`) has write access (`invitations: []`), so an independent reviewer must be added with **Write** (or higher) access before any `APPROVE` satisfies branch protection.

---

## 8. Acceptance Criteria

Approve **only if** you independently verify all of the following on the latest PR commit:

- [ ] Diff inspection confirms changes are strictly scoped to integrity hardening, tests, sealed manifests, and docs (`0` training/model/provider/credit/application-feature changes; `M003.8 = BLOCKED`, `NO-GO / FROZEN`, `₹0`).
- [ ] All targeted adversarial tests and full `pytest` suite pass locally on the exact commit SHA under review (`0` skipped or weakened assertions).
- [ ] Rollback deletes only newly created files and restores pre-existing bytes verbatim on non-exception and injected Step 11 failures (PR #19).
- [ ] Cross-OS canonical parity never tolerates `data/**`, binary, symlink, or canonical mismatches (PR #20).
- [ ] Historical SHA-256 parity holds (`95/95` vs `origin/main` on PR #19; `101/101` vs PR #19 HEAD on PR #20; `0` mismatches).
- [ ] Fresh `verify` CI check is `SUCCESS` on the **latest** commit SHA of the PR under review.

---

## 9. How to Submit Your Review (`APPROVE` or `REQUEST_CHANGES`)

Because `main` enforces `required_approving_review_count: 1`, `require_last_push_approval: true`, and `dismiss_stale_reviews: true`, your review **must** come from a GitHub account other than `mahitss` with **Write** permission (or higher) and target the **latest pushed commit SHA** on the PR.

### Option A — GitHub Web UI
1. Open the PR (**[#19](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/19)** first; **[#20](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/20)** only *after* PR #19 merges and PR #20 is updated with `main` + passes fresh `verify` CI).
2. Click **Files changed** → verify the latest commit SHA at the top of the diff → click **Review changes**.
3. Select **Approve** (if all acceptance criteria pass) or **Request changes** (listing exact file/line findings and reproduction steps), summarize your independently executed checks, and click **Submit review**.

### Option B — GitHub CLI (`gh`)
Confirm first that `gh pr view <NUM> --json headRefOid` matches the commit SHA you actually inspected:

```bash
# To approve after full verification:
gh pr review 19 --approve --body "Independently verified on eea5a6d35c50eaaa512abbf453a5dde1c510282c: local ruff/mypy/pytest passed, rollback & historical 95/95 SHA parity verified."

# Or to request changes if any defect or discrepancy is found:
gh pr review 19 --request-changes --body "Found blocking issue on commit <SHA>: <exact reproduction & expected vs actual behavior>."
```

Repeat the same process for **PR #20** only **after** Step 6 of [M003_7_1_1_2_6_SEQUENTIAL_MERGE_RUNBOOK.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_7_1_1_2_6_SEQUENTIAL_MERGE_RUNBOOK.md) confirms `verify` CI is `SUCCESS` on the updated PR #20 tip.
