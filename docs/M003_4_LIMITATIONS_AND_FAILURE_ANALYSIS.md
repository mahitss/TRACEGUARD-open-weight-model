# M003.4 Limitations, Failure Analysis, and Residual Risks

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Audit Sources:** `data/manifests/semantic_impact_eval_report_v1_4.json`, `request_resolution_audit_v1_4.json`, `response_usage_audit_v1_4.json`, `schema_compatibility_audit_v1_4.json`, `evidence_graph_audit_v1_4.json`

---

## 1. Before / After Failure Analysis Table (Phase 4)

| Failure Case | Original Behavior (v1.3) | Root Cause | Fix Implemented (M003.4) | Regression Test | Before (v1.3) | After (v1.4) | Remaining Limitations |
|---|---|---|---|---|---|---|---|
| `case_13_false_negative_optional_prop_py` | Structural `WARN` / consumer FN (`expected_breaking=true`, `predicted_breaking=false`) | Engine ignored optional property removal unless required, even when consumer did unguarded `data["carrier_code"]` | `response_analyzer.py` tracks `DICT_INDEX` with `nullability_handled=False`; `schema_compat.py` classifies `OPTIONAL_PROPERTY_REMOVED` as `CONFIRMED` consumer-breaking (`POL-07`) | `test_19_dictionary_access_and_case_13`, `test_31_optional_response_property_removal_case_13` | `predicted_op_breaking_impact = False` (FN) | `predicted_op_breaking_impact = True`, `predicted_consumer_impact = True`, `evidence_pointer_recall = 2/2` | Depends on static recognition of the HTTP response binding (`requests.get(...).json()`); custom wrapper methods still abstain |
| `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a` | Consumer FN (`method_mismatch=3088`, dynamic path unlinked) | Multi-file / wrapper / dynamic request parameter assembly across helper methods (`_make_request` / dynamic inputs) | Intra-scope `request_resolver.py` preserves partial prefixes and marks dynamic variables as `DYNAMIC` / `POSSIBLE_REFERENCE`; does not hallucinate static exact routes | `test_08_dynamic_url_and_env_negative_control`, `test_13_unknown_helper_function` | `predicted_op_breaking_impact = False`, `predicted_abstain = True` | **Explicitly Retained Dynamic FN** (`predicted_op_breaking_impact = False`, `predicted_abstain = True`, `ambiguous_reference_count = 2`) | Cross-file / inter-procedural wrapper tracing intentionally excluded to avoid speculative unsoundness |
| `m032_figma_files_uncertain_v1_b3nnyl_figgo_lib_s_d9ffee` | Syntax-fragment `service.ts` risked wrong scope resolution | Partial TypeScript fragment wrapped in Tree-sitter `ERROR` caused enclosing scope fallback bugs | `ast_utils.enclosing_scope` returns topmost root node (`ERROR` / `program`) when no function wraps the fragment | `test_m003_3` + v1.4 corpus replay | `predicted_abstain = True` (`CONFIRMED_REFERENCE` on `GET /v1/files/{param_1}`) | Preserved (`predicted_consumer_impact = True`, `predicted_abstain = True`, `33/33` verified citations) | Fragment remains `UNCERTAIN` upstream (`figma_files_uncertain_v1`); static analysis alone cannot prove runtime breakage |
| `m032_discord_messages_real_v10_moazbuilds_claude_8b8e25` | `POST /channels/{channel_id}/messages` | Multi-change Discord schema diff alongside consumer `send.ts` | Bounded `$ref` schema compat evaluation + exact op identity (`POST /channels/{param_1}/messages`) | v1.4 corpus replay | `predicted_op_breaking_impact = True` | `predicted_breaking = True`, `predicted_consumer_impact = True`, `56/56` citations, `2/2` pointers | Static consumer impact only (`real_source_observed_breakage = 0`) |
| `m032_stripe_usage_billing_v1_jackeddisciple_jaro_f868f2` | `POST /v1/subscription_items/{subscription_item}/usage_records` | SDK/HTTP endpoint reference checked statically | Exact operation identity + schema compat (`117/117` citations, `2/2` pointers) | v1.4 corpus replay | `predicted_consumer_impact = True` | `predicted_breaking = True`, `predicted_consumer_impact = True`, `predicted_op_breaking_impact = True` | Static impact only; no Level-C observed runtime failure |
| `m032_resend_emails_v1_skoruppa_stremio_community_be78cc` | `POST /emails` (`non_breaking`, `31` method mismatches skipped) | Same path with unrelated methods / additive schema changes | Method-exact filtering skipped `31` mismatched changes; `NO_IMPACT` / non-breaking preserved | v1.4 corpus replay | `predicted_breaking = False` | `predicted_breaking = False`, `predicted_consumer_impact = True`, `49/49` verified citations | Dynamic construct (`ambiguous_reference_count = 1`) still flags one unresolvable call |
| `m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076` | `GET` & `POST /2010-04-01/Accounts/{AccountSid}/Messages.json` | Secondary structural diff item (`fnd-0002-chg-0002-f57333a2fd66`) emitted without anchorable spec citation pointer | `graph.py` detected `findings_without_sufficient_evidence = ["fnd-0002-chg-0002-f57333a2fd66"]`, downgraded unbacked claim | v1.4 `evidence_graph_audit_v1_4.json` | Unaudited graph node | `4/4` consumer citations verified; secondary unbacked finding caught and downgraded (`POL-03`) | Deep external/complex Twilio spec changes can emit diff items lacking line-anchored JSON pointers |
| `m032_mig_stripe_wplevy_dottiedeeds_js` | Level-D migration candidate downgraded in M003.2.1/1.1 | Missing verified before/after operation transition + `stripe-worker.js` HTTP pointer mismatch | M003.2.1.1 Level-D gate preserved (`0` confirmed migrations); v1.4 keeps `evidence_pointer_recall` penalized by missing `stripe-worker.js` HTTP route | `test_64_and_65_historical_migration_and_method_mismatch_regression` | `verified_real_source_migrations = 0/1` | `verified_real_source_migrations = 0/1`, `predicted_consumer_impact = False`, `missing_pointers = ["stripe-worker.js"]` | Official Stripe Node SDK method calls (`stripe.subscriptionItems.createUsageRecord`) without raw HTTP paths are not falsely upgraded |
| `case_11_false_positive_unused_endpoint` | Structural `DELETE /v1/admin/purge` breaking, unused by consumer | Unused endpoint check | `schema_compat.py` emits `consumer_use_status = NONE`, `consumer_impact_status = NO_IMPACT` (`false_positive_rate = 0/70`) | `v1.4` quarantined test suite | `predicted_op_breaking_impact = False` | `predicted_structural_breaking = True`, `predicted_op_breaking_impact = False`, `false_positive = False` | None within static scope |
| `v14_case_01`–`v14_case_10` (10 authored semantic cases) | N/A (new in v1.4) | Covered base URL chains, template concat, optional chaining `?.`, nested destructuring, already-supplied body field, literal enum narrowing, env negative control, param location move, comment/string mention only, quarantined nullable/required body | Implemented across `request_resolver.py`, `response_analyzer.py`, `request_compat.py`, `schema_compat.py`, `confidence.py` | `test_01`..`test_65`, `test_h10` | N/A | `10/10` semantic impact verdicts match expected breaking/safe/abstain labels; `3` pointer normalization gaps & `1` abstain co-occurrence residual noted below | See Section 2 |

---

## 2. Residual False Positives, False Negatives, and Honest Limitations

### A. Explicit Residual Anomalies in `v1.4` (`all`, `n = 72`)

1. **`abstention_accuracy = 69/72 (95.83%)` — Exact `3` Mismatches:**
   - `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a`: `expected_abstain=False, predicted_abstain=True`. Consumer delegates HTTP requests through dynamic helpers; static resolver refuses to guess exact URL (`retained_dynamic_false_negatives_for_safety`). Yields `consumer_impact_recall = 59/60 (98.33%)`, `false_negative_rate = 1/60 (1.67%)`.
   - `m032_mig_stripe_wplevy_dottiedeeds_js`: `expected_abstain=True, predicted_abstain=False`. Uses official Stripe Node SDK calls that do not produce an unverified HTTP dynamic URL trigger, so harness reports `predicted_consumer_impact=False, predicted_abstain=False` while `migration_abstention_rate = 1/1 (100%)`.
   - `v14_case_08_param_location_moved_py`: `expected_abstain=False, predicted_abstain=True`. `GET /v1/reports` moved `x_tenant` from `query` to `header`; `oasdiff` emitted **both** `new-required-request-parameter` (`ERR` -> `CONFIRMED` consumer-breaking!) **and** `request-parameter-removed` (`WARN` -> `UNCERTAIN`). Because any `UNCERTAIN` finding sets `predicted_abstain=True` at record level (`POL-02`), the record triggers both a confirmed semantic breaking impact AND a secondary abstention flag.

2. **`evidence_pointer_recall = 133/137 (97.08%)` — Exact `4` Unmatched Pointers:**
   - `m032_mig_stripe_wplevy_dottiedeeds_js`: misses `stripe-worker.js` (uses Node SDK call rather than raw URL string).
   - `v14_case_02_template_concat_ts`, `v14_case_04_nested_destructure_breaking_js`, `v14_case_07_dynamic_env_abstain_ts`: expected pointers normalized `{param_1}` in one representation vs `{invoice_id}`/`{account_id}`/`{alert_id}` in citation JSON strings (`1` pointer missed per fixture).

3. **`dynamic_resolution_abstention_accuracy = 2/4 (50.00%, INCONCLUSIVE)`:**
   - `case_12_ambiguous_dynamic_abstention` and `v14_case_07_dynamic_env_abstain_ts` matched dynamic abstention (`2/4`); two SDK-wrapper real-source `POSSIBLE_REFERENCE` controls (`wplevy` and `real_04` / `real_06`) were classified under `SDK` wrapper abstraction rather than dynamic URL construction.

4. **`request_param_compatibility_recall = 9/17 (52.94%, INCONCLUSIVE)`:**
   - Of `17` non-abstaining parameter/body checks extracted, `9` resolved statically to `COMPATIBLE`/`INCOMPATIBLE` (`precision = 9/9`), while `8` fell back to `UNCERTAIN` because arguments were passed via variables or partial/dynamic dicts (`param_fn = 8`).

5. **Zero Observed Real-World Breakages or Migrations:**
   - `real_source_observed_breakage = 0`
   - `real_source_observed_migration = 0`
   - `verified_real_source_migration_rate = 0/1 (0.00%)`
   - `real_source_migration_precision` & `real_source_migration_recall` = `UNDEFINED_ZERO_DENOMINATOR`

6. **Architectural Scope Boundaries (Intentional):**
   - Request construction analysis is strictly intra-scope (`max_resolution_depth = 8`); inter-procedural call graphs across modules, dynamic `eval`, and runtime dependency injection remain intentionally out of bounds.
   - `execution_oracle` remains restricted to authored mock fixtures (`15` synthetic oracle records); no real external repository code is executed.
