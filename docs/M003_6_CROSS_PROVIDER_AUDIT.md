# M003.6 Cross-Provider Evidence Audit (`v1.6`)

**Status:** Complete (₹0 spent, `DeterministicOnlyProvider`, training `NO-GO / FROZEN`)  
**Machine-readable manifest:** [`data/manifests/cross_provider_evidence_audit_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/cross_provider_evidence_audit_v1_6.json)

## 1. Provider Selection Summary (12 Audited Ecosystems)

All 12 candidate API ecosystems were inspected against verifiable public OpenAPI specifications, permissive OSI-approved licenses (`MIT`, `Apache-2.0`, `BSD-3-Clause`), non-fork upstream repositories, and 40-hex commit pins (`mutable_head_refs_detected = 0` across all curated `v1.6` specs/consumers).

| Provider | Split Assignment | Spec Repo & License | Consumer Records | Verified Level-D | Verified Level-C | Status |
|---|---|---|---:|---:|---:|---|
| `stripe` | `dev_train` | `stripe/openapi` (`MIT`) | 10 | 6 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `resend` | `dev_train` | `resend/resend-openapi` (`MIT`) | 6 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `twilio` | `dev_val` | `twilio/twilio-oai` (`MIT`) | 13 (`4` spec-only excluded) | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `figma` | `dev_val` | `figma/rest-api-spec` (`MIT`) | 6 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `openai` | `dev_val` | `openai/openai-openapi` (`MIT`) | 1 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `github` | `test_quarantined` | `github/rest-api-description` (`MIT`) | 10 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `discord` | `test_quarantined` | `discord/discord-api-spec` (`MIT`) | 3 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `slack` | `test_quarantined` | `slackapi/slack-api-specs` (`MIT`, archived 2021) | 8 | 0 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `cloudflare` | `test_quarantined` | `cloudflare/api-schemas` (`BSD-3-Clause`) | 3 | 1 | 0 | `VERIFIED_SPEC_AND_CONSUMERS` |
| `anthropic` | — | No public OpenAPI spec repo (84 repos checked) | 0 | 0 | 0 | `EXCLUDED_NO_PUBLIC_OPENAPI_SPEC` |
| `shopify` | — | `Shopify/shopify-api-js` archived 2024-04-11; GraphQL-centric | 0 | 0 | 0 | `EXCLUDED_ARCHIVED_REST` |
| `linear` | — | `linear/linear` (`MIT`), GraphQL-only | 0 | 0 | 0 | `EXCLUDED_GRAPHQL_ONLY` |

**Disjoint partition guarantee:** `provider_disjoint_across_splits = true`. No provider appears in more than one of `dev_train` (`stripe`, `resend`), `dev_val` (`twilio`, `figma`, `openai`), or `test_quarantined` (`github`, `discord`, `slack`, `cloudflare`).

## 2. Newly Acquired M003.6 Real OSS Evidence Cases (9 Records)

All files under `data/tracebench/real_oss_evidence_v1_6/` are commit-pinned with exact SHA-256 and Git blob SHA-1 verification:

| Record ID | Split | Provider | Consumer Repository & License | Target Commit / Evidence |
|---|---|---|---|---|
| `m036_mig_openai_creador_js` | `dev_val` | `openai` | `CyberAula/CreadorAgentesIA` (`MIT`) | [`77be5c7ac79a`](https://github.com/CyberAula/CreadorAgentesIA/commit/77be5c7ac79a658b295be7ef0b145bda85d9c89a) |
| `m036_mig_slack_bobbit_py` | `test_quarantined` | `slack` | `pbui/bobbit` (`MIT`) | [`2ff2ee9e2196`](https://github.com/pbui/bobbit/commit/2ff2ee9e219651f394e77909408981b079191d24) |
| `m036_mig_slack_machine_py` | `test_quarantined` | `slack` | `DonDebonair/slack-machine` (`MIT`) | [`7c433ed85831`](https://github.com/DonDebonair/slack-machine/commit/7c433ed858313de1241eed1de16047476a2a55f4) |
| `m036_mig_slack_botkit_ts` | `test_quarantined` | `slack` | `howdyai/botkit` (`MIT`) | [`6643a027225b`](https://github.com/howdyai/botkit/commit/6643a027225ba5e5f744a706d5d565d5fcf0e6cc) |
| `m036_mig_slack_greetingslack_py` | `test_quarantined` | `slack` | `kapalko/greetingslack` (`MIT`) | [`a03d2e39cab3`](https://github.com/kapalko/greetingslack/commit/a03d2e39cab3a9428c7bec80d09e4ab75c7311bd) |
| `m036_mig_slack_irslackd_js` | `test_quarantined` | `slack` | `adsr/irslackd` (`Apache-2.0`) | [`974e40b22002`](https://github.com/adsr/irslackd/commit/974e40b22002cf53f391a5e37eaad1de076f0431) |
| `m036_mig_cloudflare_cfmobile_ts` | `test_quarantined` | `cloudflare` | `imtaqin/CFMobile` (`MIT`) | [`7abf004b53f4`](https://github.com/imtaqin/CFMobile/commit/7abf004b53f42c8b3b7127d0b863bc8ba63fb63e) (PR #14) |
| `m036_static_cloudflare_serverkit_py` | `test_quarantined` | `cloudflare` | `jhd3197/ServerKit` (`MIT`) | [`5ec5be4b31ba`](https://github.com/jhd3197/ServerKit/blob/5ec5be4b31ba50adc36f21a65ef2a44bccf9844a) |
| `m036_iss_cfmobile_firewall_ts` | `test_quarantined` | `cloudflare` | `imtaqin/CFMobile` (`MIT`) | [Issue #9](https://github.com/imtaqin/CFMobile/issues/9) at commit `06970ba8dada` |

## 3. Observed Real-World Spec-Lag & Verification Findings

1. **Cloudflare `api-schemas` vs runtime `410 Gone`:** Between pinned commits `66a429006fcf` and `2a1696ffbef3`, `cloudflare/api-schemas` marks `GET /zones/{zone_id}/firewall/rules` as `deprecated: true` while live Cloudflare production returns `HTTP 410 firewallrules.api.deprecated` (reported in `imtaqin/CFMobile` Issue #9). TRACEGUARD preserves this distinction without weakening schema checks.
2. **Slack `slackapi/slack-api-specs` archive (`2021-09-07`):** Comparing `3f1e8b4a0385` -> `bc08db496256` cleanly yields 43 removed pre-Conversations paths (`/channels.list`, `/im.open`, `/channels.history`). Strict Level-D v2 marks all 5 Slack migrations `UNCERTAIN` (`0/5`) because consumer code either targets `/api/channels.list` URL prefixes/wrappers or SDK call shapes that do not directly verify `(method, path)` transition under strict `level_d_verifier.py` rules.
3. **Genuine non-Stripe held-out Level-D migration (`1/1` Cloudflare):** `m036_mig_cloudflare_cfmobile_ts` passes strict Level-D v2 verification (`GET /zones/{zone_identifier}/firewall/rules` -> `GET /zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint`, old operation absent after migration, authenticated Git blobs).
4. **OpenAI deprecation migration (`dev_val`):** `CyberAula/CreadorAgentesIA` migrated away from deprecated Assistants `/threads/{thread_id}/runs` toward `/responses`, but `openai/openai-openapi` (`213863160cc5` -> `f74d8bb259ed`) keeps `/threads/{thread_id}/runs` as `deprecated: true` rather than removing it, and consumer SDK wrappers leave Level-D as `UNCERTAIN`.
