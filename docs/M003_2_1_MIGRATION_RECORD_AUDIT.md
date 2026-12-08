# TRACEGUARD — M003.2.1 Migration Record Audit (`H-02`)

**Document ID:** TG-M003.2.1-02  
**Machine-Readable Audit Artifact:** [migration_evidence_audit_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/migration_evidence_audit_v1_2_1.json)

---

## 1. Complete Audit Accounting Across M003.2 & v1.1 (`[Verified fact]`)

Implemented deterministically in [migration_audit.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/migration_audit.py) (`run_migration_evidence_audit`) without mutating historical `v1.0`, `v1.1`, or `v1.2` source artifacts:

- **Historical `TraceBench v1.1`:** `0` records carried migration fields.
- **Historical `TraceBench v1.2` (`N = 66`):** `1` accepted corpus record (`m032_mig_stripe_wplevy_dottiedeeds_js`) + `10` candidate-log entries (`m032_mig_*` in [real_consumer_candidates_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/real_consumer_candidates_v1_2.jsonl)) = **`11` unique migration items audited** (`0` silent omissions, `0` duplicates).

| Summary Counter | Count |
|---|---:|
| Original `v1.2` Corpus Records | **`66`** |
| Total Migration Records & Candidates Audited | **`11`** |
| Confirmed Migrations Retained (`CONFIRMED_MIGRATION`) | **`0`** |
| Downgraded Records (`CONFIRMED_MIGRATION` -> `UNCERTAIN` / `LOW`) | **`1`** |
| Rejected Mining Candidates (`UNVERIFIED`) | **`10`** |
| Possible Migrations (`migration_commit` -> `POSSIBLE_BREAKING`) | **`0`** |

---

## 2. Itemized Migration Audit Table (`N = 11`) (`[Verified fact]`)

| Record / Candidate ID | Repo | File | Original Status -> Final Status (`Conf`) | Exact Audit Disposition & Reason |
|---|---|---|---|---|
| `m032_mig_stripe_wplevy_dottiedeeds_js` | `WPLEVY/dottiedeeds` | `stripe-worker.js` | `CONFIRMED_MIGRATION` (`HIGH`) -> **`UNCERTAIN`** (`LOW`) | **DOWNGRADED.** Parent `bd673c2365c1` (`sha256: 72d4558b...`) -> Commit `c69299f6be88` (`sha256: d61bb622...`): missing explicit validated `MigrationMapping`; Tree-sitter AST returned **`matched_refs_full_file = 0`** (before & after) and **`matched_refs_stored_excerpt = 0`** (`lines 34-65` contain `stripe()` wrapper `fetch('/v1/{path}')`, omitting call sites); contradictory `level_b` vs `level_d` text. |
| `m032_mig_stripe_usage_billing_v1_wplevy_dottiede_1d38ed` | `WPLEVY/dottiedeeds` | `stripe-worker.js` | `CANDIDATE_QUARANTINED_LEAKAGE_RISK` -> `UNVERIFIED` | **REJECTED.** Duplicate/near-duplicate snippet hash of `WPLEVY/dottiedeeds` caught during discovery. |
| `m032_mig_stripe_usage_billing_v1_zaidtutoree_gre_3812b5` | `zaidtutoree/greencaller1` | `supabase/functions/stripe-webhooks/index.ts` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'` blocked by fail-closed permissive license check. |
| `m032_mig_stripe_usage_billing_v1_giwdal_roots_sr_6a4267` | `giwdal/roots` | `src/app/api/webhooks/stripe-billing/route.ts` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |
| `m032_mig_stripe_usage_billing_v1_mattrickslauer__f9590d` | `mattrickslauer/sonar` | `infra/lambda/channel-meter-tick/index.js` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |
| `m032_mig_stripe_usage_billing_v1_shieldnestorg_t_13100e` | `ShieldnestORG/team-dashboard` | `packages/db/src/schema/intel_billing.ts` | `CANDIDATE_REJECTED_NO_AST_MATCH` -> `UNVERIFIED` | **REJECTED.** `0` extracted Tree-sitter API calls matching Stripe target paths. |
| `m032_mig_stripe_usage_billing_v1_shogo_labs_shog_3c7465` | `shogo-labs/shogo-ai` | `apps/api/src/__tests__/billing-service.test.ts` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** Copyleft `SPDX: 'AGPL-3.0'` blocked. |
| `m032_mig_stripe_invoices_upcoming_v1_jwieringa25_e006ce` | `jwieringa2522/gex-heatmap-app` | `app.py` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |
| `m032_mig_stripe_invoices_upcoming_v1_crvouga_moc_846cd4` | `crvouga/mockingbird` | `packages/service/stripe/scripts/vendor.ts` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |
| `m032_mig_stripe_invoices_upcoming_v1_core829digi_47142c` | `core829digital/onespec-platform` | `convex/billing.ts` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |
| `m032_mig_stripe_invoices_upcoming_v1_botwa2000_b_e02c9b` | `botwa2000/bonifatus-dms` | `backend/app/api/billing_subscriptions.py` | `CANDIDATE_REJECTED_LICENSE` -> `UNVERIFIED` | **REJECTED.** `SPDX: 'MISSING'`. |

---

## 3. Verification Conclusion (`[Verified fact]`)

The remediation audit confirms **`0` confirmed migrations (`real_source_observed_migration = 0`)** in `TraceBench v1.2.1`. Supporting commit metadata on `WPLEVY/dottiedeeds` is retained transparently as non-confirmed evidence without fabricating missing AST proofs.
