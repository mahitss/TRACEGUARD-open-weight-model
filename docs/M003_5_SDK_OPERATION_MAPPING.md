# M003.5 Pinned Official SDK-to-Operation Mapping Registry

Implemented in `packages/dataset/sdk_registry.py` and serialized to `data/manifests/sdk_operation_mappings_v1_5.json`.

## 1. Design Principles

TRACEGUARD never infers SDK-to-HTTP mappings via LLMs, variable-name heuristics, or documentation prose alone. Mappings are extracted deterministically via AST/pattern parsers from **pinned permissive upstream SDK source files** archived under `data/tracebench/real_oss_evidence_v1_5/_sdk_sources/` with full SHA-256 and Git blob SHA-1 manifests (`sdk_sources_manifest.json`):

| Extractor | Upstream SDK Repository | Pinned Revision / Tag | File Extracted | License |
|---|---|---|---|---|
| `extract_stripe_node_resource_ts` | `stripe/stripe-node` | `6adfbb48c76c92f4bd1679513e688ecedf424d03` (`v14.25.0`) & `789543169b8e4483881c92b74cde57c914995b2e` (`HEAD`) | `SubscriptionItems.ts`, `Invoices.ts`, `Billing/MeterEvents.ts`, `Customers.ts` | `MIT` |
| `extract_stripe_python_service_py` | `stripe/stripe-python` | `64d6b0f56970a5f14f0f7cf5eb9000b40ca66420` (`HEAD`) | `stripe/billing/_meter_event_service.py`, `_invoice_service.py`, `_customer_service.py` | `MIT` |
| `extract_octokit_endpoints_ts` | `octokit/plugin-rest-endpoint-methods.js` | `72b969439000425a16b46c61f369a3c9d52c2b0f` (`HEAD`) | `src/generated/endpoints.ts` | `MIT` |
| `extract_resend_python_emails_py` | `resend/resend-python` | `c28680564d9b46dbe0218cef1760f0f0da1ada57` (`HEAD`) | `resend/emails/_emails.py` | `MIT` |
| `extract_slacker_python_py` | `os/slacker` | `3c7f43f75ee838be1121342c1aea1360388015e8` (`0.14.0`) | `slacker/__init__.py` | `Apache-2.0` |

## 2. Ambiguity & Verification Policy (`SdkMappingStatus`)

1. **`VERIFIED_DIRECT`** (`148` entries): Extracted directly from hand-written resource/service method definitions (`stripeMethod(...)`, `self._request(...)`, `self.get(...)`, `request.perform_with_content(...)`).
2. **`VERIFIED_GENERATED`** (`1,079` entries): Extracted from official generated endpoint definition tables (`octokit/plugin-rest-endpoint-methods.js/src/generated/endpoints.ts`).
3. **`DOCUMENTED_UNVERIFIED`** (`0` committed; tested in unit suite): Documentation-only hints are never permitted to confirm consumer impact or migrations.
4. **`AMBIGUOUS`** (`0` committed; tested in unit suite): When `(sdk_package_name, sdk_version, sdk_method_symbol)` maps to more than one distinct `(HTTP method, normalized path)`, **all** entries for that tuple are automatically demoted to `AMBIGUOUS` inside `build_sdk_mapping_registry()`.
5. **`UNSUPPORTED`** / Stale check: `resolve_sdk_call_with_registry()` rejects unmapped calls AND refuses resolution if the mapped `(method, path)` does not exist in the pinned `spec_dict`.

## 3. Consumer Analyzer Integration

When `analyze_consumer_workspace(..., resolve_wrappers=True)` runs, `packages/consumer_analyzer/wrapper_and_sdk.py` normalizes intra-file TS `as`/parenthesized casts and constructor variable bindings (`stripe`, `Stripe`, `getStripe`, `Octokit`, `Resend`, `Twilio`, `Slacker`), emitting canonical `sdk://<symbol>` references resolved against the registry inside `build_findings()` and `verify_level_d_migration_strict()`.
