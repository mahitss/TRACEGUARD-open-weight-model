# TRACEGUARD — M003.2 Source Catalog

**Document ID:** TG-M003.2-02  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Verified Upstream OpenAPI Specification Sources (`[Verified fact]`)

All `6` upstream specification repositories are permissive `MIT`-licensed GitHub repositories pinned to immutable 40-hex commit SHAs verified via `gh api`:

| Family ID | Spec Repo (`SPDX`) | Spec File | Old Tag / Ref -> Commit SHA | New Tag / Ref -> Commit SHA | Target Split | Normalization / Slicing Notes |
|---|---|---|---|---|---|---|
| `stripe_usage_billing_v1` | `stripe/openapi` (`MIT`) | `openapi/spec3.sdk.json` | `v1600` (`d4ef91673b29a5cd3c2c6dfd54cee23a646592c4`) | `v1700` (`7998bbf1cd3172e07d7a4ee2060d8f5e2bfa30fa`) | `dev_train` | 8.5+ MB spec sliced deterministically around `/v1/subscription_items/{subscription_item}/usage_records` and `/v1/billing/meter_events` (`114` changes, `55` breaking). |
| `stripe_payments_core_v1` | `stripe/openapi` (`MIT`) | `openapi/spec3.sdk.json` | `v1800` (`9db020d19b15f94793533bbbd954ebcaf0155b56`) | `v2603` (`3ecf9b6dc6393a115c1e3170b62a448467387f7d`) | `dev_train` | Sliced around `/v1/payment_intents`, `/v1/refunds`, `/v1/customers` (`6,084` changes, `2,823` breaking). |
| `twilio_core_messages_v2010` | `twilio/twilio-oai` (`MIT`) | `spec/json/twilio_api_v2010.json` | `2.0.0` (`1e8e397de6ca2e7ac3a8340a28bf66e80283c603`) | `2.12.0` (`67eef840d6932e4cb5f6f43db59cda2bbfcd82bf`) | `dev_train` | Sliced around `/2010-04-01/Accounts/{AccountSid}/Messages.json` (`5` changes, `2` breaking `GET`, `3` non-breaking `POST`). |
| `resend_emails_v1` | `resend/resend-openapi` (`MIT`) | `resend.yaml` | `v1.1.0` (`6faf2706bfc0be85579ba2924ef0b490a42c23a2`) | `v1.5.0` (`8f88a4205b18f2a4c36b79e38445bba235fa03d3`) | `dev_train` | Un-sliced full `resend.yaml` triggers `oasdiff` error 104 duplicate path params; self-contained slice on `/emails`, `/emails/batch`, `/domains` diffs cleanly (`38` changes, `0` breaking). |
| `figma_variables_rest_v1` | `figma/rest-api-spec` (`MIT`) | `openapi/openapi.yaml` | `v0.41.0` (`e854a2c2dff3ff8cb743e9a06575fbbf225faa33`) | `v0.47.0` (`9becbe47085e17769d89942dc380513549fa1f9b`) | `dev_val` | Sliced on `/v1/files/{file_key}/variables/local` & `/v1/files/{file_key}/variables/published` (`11` changes, `3` breaking). |
| `figma_files_uncertain_v1` | `figma/rest-api-spec` (`MIT`) | `openapi/openapi.yaml` | `v0.41.0` (`e854a2c2dff3ff8cb743e9a06575fbbf225faa33`) | `v0.47.0` (`9becbe47085e17769d89942dc380513549fa1f9b`) | `dev_val` | Sliced on `/v1/files/{file_key}` & `/v1/files/{file_key}/nodes` (`20` changes, `0` breaking, WARN `UNCERTAIN` diffs). |
| `github_audit_log_real_v1` | `github/rest-api-description` (`MIT`) | `descriptions/api.github.com/dereferenced/api.github.com.deref.json` | `v1.1.4` (`aa584423687d4c6d6d03fb5f75a6e34f7aba7b91`) | `v2.1.0` (`c8142ac6c70bf74a638137deeecdae4b7fc8eb61`) | `test_quarantined` | Sliced around `/orgs/{org}/audit-log` (`1` breaking removal); avoids SCIM external `$ref` examples present in unrelated paths. |
| `discord_messages_real_v10` | `discord/discord-api-spec` (`MIT`) | `specs/openapi.json` | `a5df5eb81ff14b1644f7ef416d3051a90d0742d6` | `654230017d4f5ee3e6a59a769ffc40cf61001e3f` | `test_quarantined` | Sliced on `/channels/{channel_id}/messages` & `/{message_id}` (`44` changes, `4` breaking). |

*(Note: Verify `resend_emails_v1` `new` commit is `8f88a4205b18f2a4c36b79e38445bba235fa03d3` as recorded in [real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) and [registry.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/registry.py). Also note two additional tasks configured in [mine_real_consumers.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/mine_real_consumers.py) — `stripe_invoices_upcoming_v1` (`206` changes) and `github_codespaces_real_v1` (`6` changes) — yielded `0` accepted consumers after strict AST/license filters.)*

---

## 2. Accepted Real Downstream OSS Consumer Catalog (`N = 22`) (`[Verified fact]`)

All `22` downstream repositories were verified non-fork (`fork == false`) with explicit `MIT` (`19`) or `Apache-2.0` (`3`) SPDX licenses in [source_licenses_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/source_licenses_v1_2.json) and pinned to 40-hex commits:

| Record ID | Split | Consumer Repo (`Commit[:10]`) | File (`Lines`) | Lang | SPDX | Origin Class | Ground Truth |
|---|---|---|---|---|---|---|---|
| `m032_mig_stripe_wplevy_dottiedeeds_js` | `dev_train` | `WPLEVY/dottiedeeds` (`bd673c2365` -> `c69299f6be`) | `stripe-worker.js` (`34-65`) | js | `MIT` | `ADAPTED_SOURCE_DERIVED` | `CONFIRMED_MIGRATION` |
| `m032_stripe_usage_billing_v1_jackeddisciple_jaro_f868f2` | `dev_train` | `jackeddisciple/jaroku.app` (`d08da12e8b`) | `server/src/billing/usageReporter.ts` (`189-220`) | ts | `Apache-2.0` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a` | `dev_train` | `andrewyng/openworker` (`176764f77b`) | `coworker/connectors/integration_tools.py` (`372-398`) | py | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa` | `dev_train` | `tinbase/tinbase` (`074a8bcef1`) | `src/auth/sms.ts` (`61-92`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076` | `dev_train` | `Oolab-labs/patchwork-os` (`13272f5429`) | `src/connectors/twilio.ts` (`269-334`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_resend_emails_v1_tommymerlin_anotify_anotif_06f232` | `dev_train` | `TommyMerlin/ANotify` (`c9e4621f6e`) | `ANotify/Nresend.py` (`1-29`) | py | `MIT` | `DIRECT_SOURCE_EXTRACT` | `CONFIRMED_NON_BREAKING` |
| `m032_resend_emails_v1_skoruppa_stremio_community_be78cc` | `dev_train` | `skoruppa/stremio-community-subtitles` (`2e4ffcb0b1`) | `app/email.py` (`56-80`) | py | `MIT` | `ADAPTED_SOURCE_DERIVED` | `CONFIRMED_NON_BREAKING` |
| `m032_resend_emails_v1_meliwat_spectr_worker_noti_5f5675` | `dev_train` | `Meliwat/spectr` (`9ae35d1f5b`) | `worker/notify.py` (`1-59`) | py | `MIT` | `DIRECT_SOURCE_EXTRACT` | `CONFIRMED_NON_BREAKING` |
| `m032_resend_emails_v1_asamgx_andrewsam_xyz_auth__589555` | `dev_train` | `asamgx/andrewsam.xyz` (`5a163e4214`) | `auth.ts` (`1-40`) | ts | `MIT` | `DIRECT_SOURCE_EXTRACT` | `CONFIRMED_NON_BREAKING` |
| `m032_resend_emails_v1_shadcn_labs_framecn_lib_au_169d6f` | `dev_train` | `shadcn-labs/framecn` (`d4d71d2ff5`) | `lib/auth.ts` (`31-68`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `CONFIRMED_NON_BREAKING` |
| `m032_resend_emails_v1_nolanzhao_learn_english_sr_2edc20` | `dev_train` | `nolanzhao/learn-english` (`1047e57a46`) | `src/email.ts` (`1-30`) | ts | `MIT` | `DIRECT_SOURCE_EXTRACT` | `CONFIRMED_NON_BREAKING` |
| `m032_figma_unused_icons_control_ts` | `dev_val` | `primer/react` (`83386f4064`) | `packages/react/script/figma-connect-icons.ts` (`83-109`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `CONFIRMED_NON_BREAKING` |
| `m032_figma_variables_rest_v1_heygen_com_hyperfra_72f34b` | `dev_val` | `heygen-com/hyperframes` (`9825614d91`) | `packages/core/src/figma/client.ts` (`348-375`) | ts | `Apache-2.0` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_figma_variables_rest_v1_openameba_spindle_p_6d18eb` | `dev_val` | `openameba/spindle` (`b2925ae01a`) | `packages/spindle-tokens/lib/figma.ts` (`1-19`) | ts | `MIT` | `DIRECT_SOURCE_EXTRACT` | `POSSIBLE_BREAKING` |
| `m032_figma_variables_rest_v1_terrazzoapp_terrazz_ce845a` | `dev_val` | `terrazzoapp/terrazzo` (`0309733914`) | `packages/cli/src/shared.ts` (`166-193`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_figma_files_uncertain_v1_b3nnyl_figgo_lib_s_d9ffee` | `dev_val` | `B3nnyL/figgo` (`f78cbc5d09`) | `lib/service.ts` (`1-54`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `UNCERTAIN` |
| `m032_figma_files_uncertain_v1_axorax_tkforge_cor_86e8f8` | `dev_val` | `Axorax/tkforge` (`5f264c3e09`) | `core.py` (`1-22`) | py | `Apache-2.0` | `ADAPTED_SOURCE_DERIVED` | `UNCERTAIN` |
| `m032_github_audit_log_real_v1_badchars_github_se_579200` | `test_quarantined` | `badchars/github-security-mcp` (`4197b5cd59`) | `src/org/audit-log.ts` (`1-105`) | ts | `MIT` | `DIRECT_SOURCE_EXTRACT` | `POSSIBLE_BREAKING` |
| `m032_github_audit_log_real_v1_pwideman_find_sha1_3163e2` | `test_quarantined` | `pwideman/find-sha1-hulud-activity` (`2a487e1800`) | `src/audit-log.ts` (`30-112`) | ts | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_discord_messages_real_v10_moazbuilds_claude_8b8e25` | `test_quarantined` | `moazbuilds/claudeclaw` (`3b7ea53b6d`) | `src/commands/send.ts` (`1-103`) | ts | `MIT` | `DIRECT_SOURCE_EXTRACT` | `POSSIBLE_BREAKING` |
| `m032_discord_messages_real_v10_george_iam_midjou_153763` | `test_quarantined` | `George-iam/Midjourney_api` (`997527f453`) | `receiver.py` (`25-50`) | py | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |
| `m032_discord_messages_real_v10_wanikua_danghuang_beb775` | `test_quarantined` | `wanikua/danghuangshang` (`1e8be461e7`) | `gui/server/index.js` (`1714-1833`) | js | `MIT` | `ADAPTED_SOURCE_DERIVED` | `POSSIBLE_BREAKING` |

---

## 3. Excluded Spec & Consumer Ecosystems (`[Verified fact]`)

- Spec ecosystems excluded or deferred per [registry.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/registry.py): `slackapi/slack-api-specs` (Swagger 2.0 normalization error), `openai/openai-openapi` (YAML anchor/alias bomb trigger), `digitalocean/openapi` (external relative `$ref`), `APIs-guru` proprietary/missing-license subset.
- Consumer discovery excluded `143 / 165` candidates cleanly (details in [M003_2_LICENSE_AND_ATTRIBUTION_AUDIT.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_2_LICENSE_AND_ATTRIBUTION_AUDIT.md) and [M003_2_CONSUMER_MINING_DESIGN.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_2_CONSUMER_MINING_DESIGN.md)).
