# TRACEGUARD M003.5.1 — Held-Out Empirical Readiness & Split Governance (`H-05`)

**Governance Manifest:** `data/manifests/m003_5_1_readiness_report.json`  
**Training Decision:** **`NO-GO / FROZEN`**  
**Inference Mode:** **`DeterministicOnlyProvider`**  
**Budget Spent:** `₹0`

---

## 1. Per-Partition Empirical Ground Truth Breakdown (TraceBench v1.5, 89 Records)

Inspecting `tracebench_dev_v1_5.jsonl` and `tracebench_test_quarantined_v1_5.jsonl` directly produces the following exact split distribution:

| Partition (`split`) | Total | Synthetic | Real Source | Confirmed Level C | Confirmed Level D | `UNCERTAIN`/`UNVERIFIED` | Providers |
|---|---|---|---|---|---|---|---|
| `dev_train` | 37 | 21 | 16 | **0** | **6** | 1 | `stripe` (10), `resend` (6), synthetic fixtures/oracles (21) |
| `dev_val` | 28 | 9 | 19 | **0** | **0** | 2 | `twilio` (13), `figma` (6), synthetic fixtures/oracles (9) |
| `test_quarantined` | 24 | 8 | 16 | **0** | **0** | 7 | `github` (10), `slack` (3), `discord` (3), synthetic fixtures/oracles (8) |
| **Total** | **89** | **38** | **51** | **0** | **6** | **10** | 6 real providers + synthetic suites |

*(Note: 4 `dev_val` remote-only Twilio spec records are excluded as `remote_upstream_spec_only_no_local_fixture_or_consumer` during static evaluation, yielding `85` evaluated records.)*

---

## 2. Diversity & Held-Out Empirical Generalization Gaps

1. **Zero Held-Out Empirical Evidence (`test_quarantined`):**
   - `held_out_test_quarantined_confirmed_level_c_count = 0`
   - `held_out_test_quarantined_confirmed_level_d_count = 0`
   - All 4 GitHub/Slack Level-C issue candidates evaluated to `0` verified cases (`3` downgraded uncertain, `1` rejected). All 3 held-out GitHub migration controls evaluated to `0` confirmed migrations (`1` rejected non-ancestor, `2` uncertain).
2. **Note on `semantic_impact_eval_report_v1_5_test.json` Scope:**
   - The frozen `v1.5` test subreport prints the cohort-global `level_d_evaluation_metrics` (`6/10 = 0.6`) alongside the 24 test records because the Level-D candidate cohort spans both `dev_train` (7 candidates) and `test_quarantined` (3 negative controls). `M003.5.1` keeps historical `v1.5` files untouched and publishes split-exact counts in `m003_5_1_readiness_report.json` so held-out `test_quarantined` is explicitly shown to hold **0** confirmed Level-C or Level-D targets.
3. **Single-Provider, Narrow-Pattern Migration Concentration in `dev_train`:**
   - All **6** confirmed Level-D migrations live in `dev_train`, come exclusively from **`stripe`**, and cover only **2** distinct operation transition pairs:
     - `POST /v1/subscription_items/{subscription_item}/usage_records -> POST /v1/billing/meter_events` (`4` repos: `wplevy/dottiedeeds`, `revealuistudio/revealui`, `floweralicee/animclaw_desktop`, `adambrzosko/agentpayments`)
     - `GET /v1/invoices/upcoming -> POST /v1/invoices/create_preview` (`2` repos: `rhysllwydlewis/eventflow`, `contentking-de/languagestory`)
   - Only **2** `api_family_id` values appear among confirmed migrations (`stripe_usage_billing_v1`, `stripe_invoices_v1`).

**Conclusion:** With 0 held-out Level-C or Level-D examples and only 2 migration operation patterns under 1 training provider, training or claiming cross-family learned migration generalization would be statistically invalid. **`NO-GO / FROZEN` remains firmly in place.**
