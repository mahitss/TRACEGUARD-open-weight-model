# TRACEGUARD — M003.7.1.1.2.6 Sequential Merge Runbook (PR #19 → PR #20)

- **Repository:** [`mahitss/TRACEGUARD-open-weight-model`](https://github.com/mahitss/TRACEGUARD-open-weight-model)
- **Target Branch:** `main` (Baseline SHA: `c5912b987088e19b5df7f6691025c64efaf693c7`)
- **Governance Rules Preserved Throughout:** `enforce_admins: true`, `required_approving_review_count: 1`, `require_last_push_approval: true`, `dismiss_stale_reviews: true`, `required_status_checks.strict: true` (`verify`)
- **Merge Strategy Mandate:** **Use regular merge commits (`Create a merge commit`) ONLY. Do NOT squash either PR.**

---

## Dependency Rationale: Why PR #19 Must Merge First (Without Squashing)

PR #20 (`fix/m003-7-1-1-2-4-cross-platform-reproducibility` at `aaab692`) is branched directly from PR #19 HEAD (`research/m003-7-1-1-2-1-rollback-governance` at `eea5a6d`) and includes all `9` PR #19 commits plus `6` M003.7.1.1.2.4 commits (`15` commits total), touching `8` of the same files (`packages/dataset/freeze.py`, `packages/dataset/remediation_v1_6_1.py`, `packages/domain/models.py`, and `5` `test_m003_7_1*` suites).

- **If PR #19 merges via a regular merge commit first:** `main` contains commit `eea5a6d` in its ancestry with a tree identical to `eea5a6d`. Updating PR #20 with `main` then yields a clean merge commit with **zero file conflicts** and **zero diff against `v1.6.1.1.2.4`'s `766` sealed files**.
- **If either PR were squashed:** Shared ancestor commits (`76e4cd8..eea5a6d`) would lose commit-identity parity, creating noisy diff overlap across `19` PR #19 files and risk of merge conflicts across the `8` re-edited files.
- **If PR #20 merged before PR #19:** PR #19's dedicated review gate would be bypassed while leaving PR #19 open against a diverged `main`.

---

## Exact 9-Step Sequential Merge Procedure

### Step 1 — Onboard an Independent Reviewer (`Write` Access or Higher)
- **Owner:** Product Owner (`mahitss`)
- **Action:**
  1. Navigate to `https://github.com/mahitss/TRACEGUARD-open-weight-model/settings/access`.
  2. Invite a separate GitHub user (`!= mahitss`) with **Write** (or **Maintain**) permissions.
  3. Confirm the invitation is accepted and visible under `/collaborators`:
     ```bash
     gh api repos/mahitss/TRACEGUARD-open-weight-model/collaborators --jq '.[].login'
     ```
- **Gate:** At least one collaborator account other than `mahitss` has `permissions.push == true`. If none exists, **STOP** (`WAITING_FOR_INDEPENDENT_REVIEWER`).

### Step 2 — Review PR #19 at Its Latest Commit
- **Owner:** Independent Reviewer (`!= mahitss`)
- **Target:** [`pull/19`](https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/19), commit `eea5a6d35c50eaaa512abbf453a5dde1c510282c`.
- **Action:** Execute code audit, local verification commands (`-c core.autocrlf=false` or Linux), and `95`-file historical SHA-256 parity check per [M003_7_1_1_2_6_INDEPENDENT_REVIEWER_HANDOFF.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_7_1_1_2_6_INDEPENDENT_REVIEWER_HANDOFF.md).

### Step 3 — Obtain Independent Approval on the Latest PR #19 Commit
- **Owner:** Independent Reviewer (`!= mahitss`)
- **Action:** Confirm no new commits were pushed after `eea5a6d35c50eaaa512abbf453a5dde1c510282c` and submit `APPROVE` via GitHub UI or `gh pr review 19 --approve`.
- **Verification Gate:**
  ```bash
  gh pr view 19 --json headRefOid,reviewDecision,mergeStateStatus,statusCheckRollup
  ```
  Expect `headRefOid == eea5a6d35c50eaaa512abbf453a5dde1c510282c`, `reviewDecision == APPROVED`, `verify` `SUCCESS`, and `mergeStateStatus == CLEAN`.

### Step 4 — Merge PR #19 Using a Merge Commit (Preserve Ancestry)
- **Owner:** Product Owner (`mahitss`)
- **Action:** Merge PR #19 with **Create a merge commit** (NEVER squash, NEVER rebase):
  ```bash
  gh pr merge 19 --merge
  ```
  *(Or select **Create a merge commit** in the GitHub PR #19 UI; do **not** pass `--delete-branch` until after verifying ancestry if still referencing remote branch names, or verify `eea5a6d` is reachable from `origin/main` first.)*
- **Verification Gate:** Record the resulting `origin/main` merge commit SHA (`<MAIN_AFTER_PR19>`):
  ```bash
  git fetch origin
  git merge-base --is-ancestor eea5a6d35c50eaaa512abbf453a5dde1c510282c origin/main
  ```

### Step 5 — Update PR #20 with the Newly Advanced `main`
- **Owner:** Repository Maintainer / PR Author
- **Why required:** `main` branch protection enforces `required_status_checks.strict: true`. Once PR #19 advances `main`, PR #20 becomes `BEHIND`.
- **Action:** Update `fix/m003-7-1-1-2-4-cross-platform-reproducibility` by merging `main` into the PR branch (**never** force-push or rebase):
  - **GitHub UI:** Click **Update branch** (*Update with merge commit*) on PR #20, **or**
  - **Git CLI:**
    ```bash
    git checkout fix/m003-7-1-1-2-4-cross-platform-reproducibility
    git fetch origin
    git merge --no-ff origin/main -m "chore(merge): sync PR #20 with main after PR #19 merge"
    git diff aaab692be5957c595e35880158983f56eb1ffca9..HEAD --stat   # Must show 0 file changes
    git push origin fix/m003-7-1-1-2-4-cross-platform-reproducibility
    ```
- **Invariant Check:** Confirm `git diff aaab692..HEAD` is empty (no file changes introduced by merging PR #19's merge commit, preserving all `766` sealed `v1.6.1.1.2.4` artifacts untouched).

### Step 6 — Wait for Fresh `verify` CI Success on PR #20
- **Owner:** Automated CI (`TRACEGUARD M002 CI`) + Maintainer verification
- **Action:** Wait until the workflow run triggered for the updated PR #20 tip (`<PR20_UPDATED_HEAD>`) completes with `conclusion: success`:
  ```bash
  gh pr view 20 --json headRefOid,mergeStateStatus,statusCheckRollup
  ```
- **Gate:** Do **not** ask the reviewer to submit `APPROVE` before this push/CI cycle completes, because `dismiss_stale_reviews: true` and `require_last_push_approval: true` will clear any earlier approval or block merging.

### Step 7 — Obtain Independent Approval on the Updated PR #20 Tip
- **Owner:** Independent Reviewer (`!= mahitss`)
- **Action:**
  1. Inspect PR #20 delta (`eea5a6d..aaab692`) plus confirm `aaab692..<PR20_UPDATED_HEAD>` has `0` unexpected file changes.
  2. Complete local reproduction checks from [M003_7_1_1_2_6_INDEPENDENT_REVIEWER_HANDOFF.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_7_1_1_2_6_INDEPENDENT_REVIEWER_HANDOFF.md) (including `--diagnostic-only` and `101`-file historical immutability).
  3. Submit `APPROVE` targeting `<PR20_UPDATED_HEAD>`.
- **Verification Gate:** `reviewDecision == APPROVED`, `verify` `SUCCESS`, and `mergeStateStatus == CLEAN`.

### Step 8 — Merge PR #20 Using a Merge Commit
- **Owner:** Product Owner (`mahitss`)
- **Action:** Merge PR #20 with **Create a merge commit** (NEVER squash):
  ```bash
  gh pr merge 20 --merge
  ```

### Step 9 — Verify Final `main`, CI, Commit Ancestry & Historical Artifact Integrity
- **Owner:** Maintainer / Independent Reviewer
- **Action:** On a clean checkout of final `origin/main` (`<FINAL_MAIN_SHA>`):
  1. Confirm post-merge CI push run on `main` completes with `verify = SUCCESS`.
  2. Confirm full commit ancestry is preserved on `main`:
     ```bash
     git fetch origin
     git merge-base --is-ancestor eea5a6d35c50eaaa512abbf453a5dde1c510282c origin/main
     git merge-base --is-ancestor aaab692be5957c595e35880158983f56eb1ffca9 origin/main
     ```
  3. Run final verification gates on `origin/main`:
     ```bash
     uv lock --check
     uv run ruff check .
     uv run mypy apps packages scripts
     uv run pytest -o addopts="--strict-markers" -q
     uv run python scripts/run_m003_7_1_1_2_4_hardening.py --diagnostic-only
     ```
  4. Verify historical artifact immutability (`95/95` pre-M003.7.1.1.2.1 vs `c5912b98` and `101/101` pre-M003.7.1.1.2.4 vs `eea5a6d` both report `0` mismatches).
  5. Confirm `M003.8 = BLOCKED`, `NO-GO / FROZEN`, `DeterministicOnlyProvider`, and `₹0` spend remain unchanged.

---

## Rollback / Stop Conditions During Execution

Stop immediately without forcing or bypassing governance if any of the following occurs:
- `git diff aaab692..HEAD` after Step 5 shows unexpected file modifications (`101`-file parity or `v1.6.1.1.2.4` certificate mismatch).
- Any `verify` CI check fails on PR #20 after updating with `main` or on final `main`.
- An independent reviewer files `REQUEST_CHANGES` (address findings on the PR branch, re-run CI, and obtain a fresh `APPROVE` on the new tip).
