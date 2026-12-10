# M003.5 Limitations & Failure Analysis

TRACEGUARD M003.5 expands empirical ground truth conservatively while uncovering structural limits of public OSS API evidence and purely static intra-file analysis.

## 1. Empirical Evidence Bottlenecks Observed

1. **Zero strictly verified Level-C observed breakages (`0/4`)**:
   - **OpenAPI Spec-Publication Lag**: Real downstream Python consumers (`zach-snell/slack-export#37` on `2020-06-22` and `regisb/slack-cli#40` on `2020-06-10`) hit `slacker.Error: method_deprecated` on `channels.list` months before `slackapi/slack-api-specs` published commit `dfea73e0` (`2020-10-06T21:27:48Z`). Rather than relaxing causal timestamp ordering, TRACEGUARD downgrades both to `UNCERTAIN` (`LEVEL_B_CORRELATED` static impact).
   - **Archived Upstream OpenAPI Spec Repos**: `apache/superset#29480` (`slack_sdk` `/files.upload` deprecation in July 2024) has a real traceback, yet `slackapi/slack-api-specs` was archived on `2021-09-07` and contains no 2024 OpenAPI commit proving the removal.
   - **Misleading Failure Symptoms**: `zaproxy/action-full-scan#134` surfaces a `2028` sunset notice inside an HTTP `403 Resource not accessible by integration` workflow permissions failure — correctly rejected as a non-contract cause.
2. **Provider & Split Concentration of Level-D Migrations**:
   - All `6` strictly confirmed real-source migrations belong to `stripe` inside `dev_train` (`4` on `usage_records -> meter_events`, `2` on `invoices.retrieveUpcoming -> invoices.createPreview`).
   - Zero confirmed Level-D migrations exist yet in `test_quarantined` (`github` controls were negative controls) or across `dev_val`.
3. **Swagger 2.0 Tuple `items` Dialect in Official Upstream Specs**:
   - `slackapi/slack-api-specs` Swagger 2.0 documents use JSON Schema draft-04 array-typed `items: [...]` on `objs_channel/properties/latest/items`, `objs_conversation/items`, and `objs_message/properties/bot_id/items`. OpenAPI 3.0 parsers (`oasdiff` Go `kin-openapi`) reject array-typed `items`, requiring normalization (`items -> oneOf`) inside `convert_swagger2_to_openapi3` (`packages/contracts/normalizer.py`).

## 2. Static Consumer Analyzer Failure Modes (`consumer_impact_recall = 44/68`)

- **Cross-module wrapper calls (`m035_iss_slack_cli_channels_py`)**: `slack.client().channels.list()` obtains its `Slacker` instance across module boundaries (`slack.py`); intra-file static resolution refuses to guess cross-module return types and abstains (`predicted_abstain = True`).
- **Dynamic metaprogramming (`m035_mig_stripe_nemoguardian_partial_py`)**: Uses `getattr` fallback between legacy `create_usage_record` and `meter_events`; static AST correctly flags partial/dynamic uncertainty and abstains.
- **Unmapped third-party SDKs (`m035_iss_superset_slack_files_py`, Resend v1 controls)**: `slack_sdk.WebClient.files_upload` and non-evolving `resend` v1 controls remain `NO_REFERENCE_FOUND` or `POSSIBLE_REFERENCE` when not backed by a pinned breaking OpenAPI diff + verified SDK extraction.
- **Inherited M003.4 gaps preserved without metric tuning**: `case_13_false_negative_optional_prop_py`, `v14_case_04_nested_destructure_breaking_js`, and `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a` remain honest recall misses under conservative deterministic guards.
