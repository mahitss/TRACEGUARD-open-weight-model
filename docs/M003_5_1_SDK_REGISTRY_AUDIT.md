# TRACEGUARD M003.5.1 — Full 1,227-Entry SDK Registry Integrity Audit (`H-06`)

**Audit Manifest:** `data/manifests/sdk_registry_audit_v1_5_1.json`  
**Source Registry Verified (Unmodified):** `data/manifests/sdk_operation_mappings_v1_5.json` (`sha256: d61f0e692d5de4f8c63750a5a2b9f81b318061aec064b6d57a7b5bd3597ba5de`)  
**Source Bundle Manifest:** `data/tracebench/real_oss_evidence_v1_5/_sdk_sources/sdk_sources_manifest.json`

---

## 1. Verification Results Across All 1,227 Entries

`run_sdk_registry_audit_v1_5_1()` verified every serialized entry in `sdk_operation_mappings_v1_5.json` against the 11 pinned SDK source files in `real_oss_evidence_v1_5/_sdk_sources/`:
- **Total Mappings Inspected:** `1,227`
- **`VERIFIED_DIRECT` (`sdk_source_implementation`):** `148` (`os/slacker`: 136, `resend/resend-python`: 12)
- **`VERIFIED_GENERATED` (`generated_openapi_operation_def`):** `1,079` (`octokit/plugin-rest-endpoint-methods.js`: 1,033, `stripe/stripe-node`: 30, `stripe/stripe-python`: 16)
- **`DOCUMENTED_UNVERIFIED` / `AMBIGUOUS` / `UNSUPPORTED`:** `0` / `0` / `0`
- **All 1,227 entries valid 40-hex `source_commit_sha`:** `True`
- **All 1,227 entries valid `source_file_sha256` matching disk:** `True`
- **All 1,227 entries valid `git_blob_sha1` matching disk:** `True`
- **All 1,227 entries valid `[source_line_start, source_line_end]` bounds:** `True`
- **All 1,227 `source_excerpt` values matched exact indexed lines:** `True`
- **`failed_entry_ids`:** `[]` (`0` failures)

---

## 2. Mutable `sdk_version="HEAD"` Governance Finding

Across all 11 audited SDK source files:
- **8 source files** (`stripe_node_head_MeterEvents.ts`, `stripe_node_head_Invoices.ts`, `stripe_node_head_Customers.ts`, `stripe_py_head_meter_event.py`, `stripe_py_head_invoice.py`, `stripe_py_head_customer.py`, `octokit_rest_endpoints.ts`, `resend_py_emails.py`) accounting for **1,069 / 1,227** entries carry the display label `sdk_version = "HEAD"`.
- **3 source files** (`stripe_node_v14_SubscriptionItems.ts` and `stripe_node_v14_Invoices.ts` at `v14.25.0`, plus `slacker_py_init.py` at `0.14.0`) accounting for **158 / 1,227** entries carry release tags.

**Security/Reproducibility Distinction:** Every single entry—including all `1,069` with `sdk_version="HEAD"`—is cryptographically pinned to an immutable 40-hex `source_commit_sha`, `git_blob_sha1`, and `source_file_sha256`. `verify_sdk_entry_integrity()` and `SdkOperationMappingEntry` explicitly reject a mutable `"HEAD"` string inside `source_commit_sha`, and `resolve_sdk_call_with_registry()` rejects conflicting `sdk_version` queries. `VERIFIED_DIRECT` (hand-authored SDK bindings) and `VERIFIED_GENERATED` (generated OpenAPI resource/endpoint tables such as `octokit/src/generated/endpoints.ts`) remain strictly separated in reporting.
