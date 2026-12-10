# M003.5 Level-D Strict Migration Verification v2

Implemented in `packages/dataset/level_d_verifier.py` via `verify_level_d_migration_strict`.

## 1. Strict Level-D v2 Requirements

Building on M003.2.1.1 H-08 parity, M003.5 adds cryptographic Git-object authentication, commit ancestry verification, merge-commit parent disambiguation, TS cast/wrapper unwrapping, and verified SDK registry resolution:

1. **Git Commit Ancestry (`verify_git_commit_relationship`)**:
   - Verifies 40-hex distinct `before_commit` and `migration_commit`.
   - Checks commit metadata (`parents`) and rejects commits lacking direct-parent or bounded linear-ancestor provenance (rejects unmerged PR heads or unrelated commits).
   - Multi-parent merge commits (`len(parents) > 1`) fail closed unless `merge_commit_parent_role` explicitly disambiguates the verified parent role.
   - Verifies that `file_path` or `after_file_path` was modified by `migration_commit` with differing before/after SHA-256 digests.
2. **Cryptographic Blob Authentication**:
   - Before and after files must validate against both SHA-256 and canonical Git object SHA-1 (`sha1("blob <len>\0" + bytes)`).
   - Unauthenticated or tampered `.bin`/`.meta.json` local cache entries are rejected via `authenticate_cached_blob(..., require_authenticated=True)`.
3. **Secret/PII Scan & Exact Source Grounding**:
   - Rejects files containing embedded credentials/secrets or tampered excerpts.
4. **Operation-Level Transition via AST or Verified Official SDKs**:
   - Extracts pre-migration and post-migration AST references with `resolve_wrappers=True` (supporting TS `as`/parenthesized casts and constructor aliases such as `s = getStripe()`, `stripe = new Stripe(...)`).
   - Matches HTTP calls or resolved `sdk://` calls exclusively against **non-ambiguous**, pinned official SDK mappings whose target `(HTTP method, normalized path)` exists in `old_spec_dict` / `new_spec_dict`.
   - Enforces all three transition invariants:
     - Old operation verified present **before** migration (`old_before >= 1`).
     - Replacement operation verified present **after** migration (`new_after >= 1`).
     - Old operation verified **absent** after migration (`old_after == 0`).
   - Ignores stored `MigrationMapping.verification_status="VALIDATED"` unless all checks pass independently.

## 2. Real OSS Level-D Audit Outcomes (`data/manifests/level_d_v2_audit_report_v1_5.json`)

Audited offline across `10` curated real OSS migration candidates (`6 confirmed`, `0 downgraded`, `1 rejected`, `3 uncertain`):

| Record ID | Consumer Repo & File | Transition Verified | License | Outcome | Notes |
|---|---|---|---|---|---|
| `m032_mig_stripe_wplevy_dottiedeeds_js` | `WPLEVY/dottiedeeds` (`stripe-worker.js`) | `POST /v1/subscription_items/{subscription_item}/usage_records` -> `POST /v1/billing/meter_events` | `MIT` | `CONFIRMED` | Intra-file wrapper + Stripe Node `v14.25.0`/`HEAD` SDK mappings; L244->L249; old absent after. |
| `m035_mig_stripe_revealui_ts` | `RevealUIStudio/revealui` (`apps/api/src/routes/billing.ts`) | `usage_records` -> `meter_events` | `MIT` | `CONFIRMED` | Unwraps TS type cast on `stripe.subscriptionItems.createUsageRecord`; old absent after. |
| `m035_mig_stripe_animclaw_ts` | `floweralicee/animclaw_desktop` (`apps/web/lib/usage.ts`) | `usage_records` -> `meter_events` | `MIT` | `CONFIRMED` | Direct Stripe Node SDK transition (`createUsageRecord` -> `meterEvents.create`). |
| `m035_mig_stripe_agentpayments_js` | `adambrzosko/AgentPayments` (`api/stripe-billing.js`) | `usage_records` -> `meter_events` | `MIT` | `CONFIRMED` | Resolves `s = getStripe()` alias; old absent after. |
| `m035_mig_stripe_eventflow_js` | `rhysllwydlewis/EventFlow` (`routes/subscriptions-v2.js`) | `GET /v1/invoices/upcoming` -> `POST /v1/invoices/create_preview` | `MIT` | `CONFIRMED` | Verified method + path transition via Stripe Node `v14.25.0`/`HEAD` `Invoices.ts`. |
| `m035_mig_stripe_languagestory_ts` | `contentking-de/languagestory` (`lib/payments/stripe.ts`) | `GET /v1/invoices/upcoming` -> `POST /v1/invoices/create_preview` | `MIT` | `CONFIRMED` | Verified TypeScript migration with old operation removed post-commit. |
| `m035_mig_stripe_nemoguardian_partial_py` | `claudlos/nemoguardian` (`nemoguardian/billing/metered.py`) | Legacy usage + `meter_event.create` | `Apache-2.0` | `UNCERTAIN` | **Negative control**: dynamic `getattr` runtime fallback prevents strict static removal proof. |
| `m035_mig_github_austenstone_action_ts` | `austenstone/action-typescript` (`src/index.ts`) | Octokit REST endpoints | `MIT` | `REJECTED` | **Negative control**: commits are from an unmerged PR branch, not direct parent ancestry. |
| `m035_mig_github_ziku_refactor_ts` | `tktcorporation/ziku` (`src/utils/github.ts`) | `repos.getContent` -> `git.getTree` | `MIT` | `UNCERTAIN` | **Negative control**: consumer refactor rather than API breaking evolution. |
| `m035_mig_github_woocommerce_automations_js` | `woocommerce/automations` (`branch-create-handler.js`) | Test mock edit | `MIT` | `UNCERTAIN` | **Negative control**: additive test mock without operation replacement. |
