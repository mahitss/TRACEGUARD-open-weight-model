# TRACEGUARD M003.5.1 — Known Limitations & Scope Boundaries

**Milestone:** M003.5.1  
**Cost / Runtime Policy:** ₹0 Budget, Static Parsing & Offline Archived REST Artifacts Only

---

## 1. Data & Empirical Coverage Limitations

1. **Zero Verified Level-C Real-World Breakages (`0 / 4`):**
   - Although all 4 GitHub issues are now cryptographically authenticated against GitHub REST API responses (`200 OK`), all 4 fail causal/temporal requirements (`2` Slack CLI/export issues occurred in June 2020 before `slackapi/slack-api-specs` removed `/channels.list` on Oct 6, 2020; `apache/superset#29480` lacks a 2024 post-removal OpenAPI commit; `zaproxy/action-full-scan#134` failed due to HTTP 403 workflow permissions rather than an API removal).
2. **Zero Held-Out Verified Migrations or Breakages in `test_quarantined`:**
   - All 6 verified Level-D migrations sit in `dev_train` under `stripe` (`stripe_usage_billing_v1` and `stripe_invoices_v1`). `dev_val` (`28` records) and `test_quarantined` (`24` records) contain `0` confirmed Level-C or Level-D targets.
3. **Mutable `sdk_version="HEAD"` Labels (`1,069 / 1,227`):**
   - Eight of eleven bundled SDK source files carry the string `"HEAD"` in `sdk_version` (though every entry is cryptographically pinned to an immutable 40-hex commit SHA, Git blob SHA-1, and file SHA-256).
4. **Generated Table Dominance in SDK Registry:**
   - `1,079 / 1,227` SDK entries come from generated tables (`octokit` `src/generated/endpoints.ts`: 1,033, `stripe`: 46) rather than hand-written SDK methods (`148 / 1,227`), so `VERIFIED_GENERATED` and `VERIFIED_DIRECT` remain explicitly segregated.

---

## 2. Verifier & Authenticity Limitations

1. **Issue Comments Pagination Bound:** `authenticate_github_issue_artifact()` requests `/comments?per_page=50`, which covers short/medium issues; long threads exceeding 50 comments would require explicit pagination if added later.
2. **CI Workflow Logs vs Job Metadata:** `authenticate_github_ci_artifact()` verifies workflow run identity, repository identity, `head_sha`, and `/actions/runs/{run_id}/jobs` JSON metadata (plus any excerpt contained therein); downloading full multi-megabyte zipped CI step logs without authentication requires authenticated tokens on GitHub and was intentionally left optional under the ₹0 public policy.
3. **No Live Third-Party Code Execution:** Consumer breakage is established strictly by static AST analysis plus authenticated issue/CI evidence artifacts, never by executing external consumer codebases.
