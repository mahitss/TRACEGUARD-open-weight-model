# TRACEGUARD M003.5.1 — Level-D v2 Regression Audit (`H-04`)

**Manifest:** `data/manifests/level_d_v2_audit_report_v1_5_1.json`  
**Historical Preservation:** `data/manifests/level_d_v2_audit_report_v1_5.json` untouched (`sha256: c9375e40cf36da7bbeb3b1df0df59d066420b0b4f8053ac8cd5fbcdbe7587a27`).

---

## 1. Regression Verification Under `v1.5.1`

`run_level_d_regression_audit_v1_5_1()` re-evaluated all 10 curated migration candidates using `verify_level_d_migration_strict(..., require_authenticated_cache=True)` against pinned before/after Git blobs, Git blob SHA-1 + content SHA-256 checks, parent commit ancestry checks, OpenAPI operation verification, post-migration absence of the old operation, and bundled verified SDK mappings (`load_and_verify_bundled_sdk_registry(..., output_manifest_path=None)`).

### Summary Counts
- `total_candidates_audited`: `10`
- `confirmed_migrations_count`: `6`
- `downgraded_count`: `0`
- `rejected_count`: `1`
- `uncertain_count`: `3`
- `incomplete_count`: `0`
- `source_retrieval_failures_count`: `0`
- `partial_migration_count`: `0`

---

## 2. Candidate Outcomes

| `record_id` | Repository | Split | Ancestry Role | Old Op Absent After | Outcome |
|---|---|---|---|---|---|
| `m032_mig_stripe_wplevy_dottiedeeds_js` | `WPLEVY/dottiedeeds` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_revealui_ts` | `RevealUIStudio/revealui` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_animclaw_ts` | `floweralicee/animclaw_desktop` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_agentpayments_js` | `adambrzosko/AgentPayments` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_eventflow_js` | `rhysllwydlewis/EventFlow` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_languagestory_ts` | `contentking-de/languagestory` | `dev_train` | `direct_parent` | `True` | `CONFIRMED_MIGRATION` |
| `m035_mig_stripe_nemoguardian_partial_py` | `claudlos/nemoguardian` | `dev_train` | `direct_parent` | `True` | `UNCERTAIN` |
| `m035_mig_github_austenstone_action_ts` | `austenstone/action-typescript` | `test_quarantined` | *(non-ancestor)* | `True` | `REJECTED` |
| `m035_mig_github_ziku_refactor_ts` | `tktcorporation/ziku` | `test_quarantined` | `direct_parent` | `True` | `UNCERTAIN` |
| `m035_mig_github_woocommerce_automations_js` | `woocommerce/automations` | `test_quarantined` | `direct_parent` | `True` | `UNCERTAIN` |

Additional M003.5.1 negative-control regression tests in `tests/unit/test_m003_5_1_authenticity_and_governance.py` verify rejection/downgrade for old operation retained after migration, mutable `"HEAD"` commit refs, swapped Git blob SHA-1 hashes, and missing replacement operations.
