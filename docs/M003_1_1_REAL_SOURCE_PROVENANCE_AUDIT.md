# TRACEGUARD — M003.1.1 Real-Source Provenance & Execution Scope Audit

**Milestone:** M003.1.1 (`H-03`, `H-05`)  
**Manifests:** [dataset_quality_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_1.json), [source_licenses_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/source_licenses_v1_1.json)

---

## 1. Provenance Taxonomy (`SpecOriginClassification` & `ConsumerOriginClassification`)

To replace ambiguous `"derived from ..."` phrasing with fail-closed machine-validated origin semantics ([models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)):

- **`SpecOriginClassification` (`v1.1` total = `44`):**
  - `DIRECT_SOURCE_EXTRACT` (**`16`**): Scoped OpenAPI `v1`/`v2` specification pairs extracted from pinned permissive upstream commits preserving full upstream file SHA-256 notes and license metadata.
  - `SYNTHETIC_AUTHORED` (**`28`**): Authored synthetic OpenAPI contract pairs (`case_01`–`case_13`, `ora_01`–`ora_15`).
- **`ConsumerOriginClassification` (`v1.1` total = `44`):**
  - `SYNTHETIC_AUTHORED` (**`26`**): Authored synthetic consumer fixtures paired with synthetic specs (`11` static `case_*` + `15` `ora_*`).
  - `AUTHORED_PATTERN_MODELED_ON_SOURCE` (**`11`**): Authored Python/TS/JS consumer snippets modeled on verified real OpenAPI paths and companion MIT SDK conventions (`real_01`–`real_10`, `real_12`); **NOT** verbatim file extracts from upstream SDK repositories.
  - `NONE` (**`6`**): Spec-only records with no consumer fixture (`case_09`, `case_10` + `4` `tb-oss-twilio_*`).
  - `UNVERIFIED_ORIGIN` (**`1`**): `real_11_github_grants_deprecated_py`, conservatively downgraded because its prior `consumer_source_url` miscited the OpenAPI spec repo rather than a downstream Python SDK/client repo.
- **`execution_evidence_scope` (`v1.1` total = `44`):**
  - `synthetic_controlled_mock` (**`15`**): `ora_01`–`ora_15` running against local mock `127.0.0.1` HTTP routes.
  - `real_upstream_or_verified_mock` (**`0`**): **Zero** real-source-derived records have execution-oracle verification.
  - `none` (**`29`**): `13` `case_*` + `12` `real_*` + `4` `tb-oss-*`.

---

## 2. Case-by-Case Audit Table for Real-Source-Derived Fixtures (`real_01`–`real_12`) (`[Verified fact]`)

| Record ID | Split | Spec Origin (`spec_origin_classification`) | Upstream Spec Source (Version Delta) | Consumer Origin (`consumer_origin_classification`) | Consumer Companion Reference / Action Taken | Execution Scope |
|---|---|---|---|---|---|---|
| `real_01_twilio_verify_type_py` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-python@249b365dd7c0` (MIT); rewrote `normalization_notes` to state modeled authored snippet | `none` |
| `real_02_twilio_video_status_ts` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-node@7866e5e43057` (MIT); Account SID sanitized; rewrote notes | `none` |
| `real_03_twilio_conversations_enum_py` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-python@249b365dd7c0` (MIT); Account SID sanitized; rewrote notes | `none` |
| `real_04_twilio_messaging_vetting_uncertain_js` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-node@7866e5e43057` (MIT); Account SID sanitized; rewrote notes | `none` |
| `real_05_stripe_credit_balance_py` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `stripe/openapi` (`v1800 -> v2603`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `stripe/stripe-python@659aa57bad2f` (MIT); rewrote notes | `none` |
| `real_06_twilio_chat_sdk_uncertain_ts` | `dev_train` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-node@7866e5e43057` (MIT); Account SID sanitized; rewrote notes | `none` |
| `real_07_twilio_messaging_oneof_js` | `dev_val` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-node@7866e5e43057` (MIT); Account SID sanitized; rewrote notes | `none` |
| `real_08_twilio_voice_unused_ts` | `dev_val` | `DIRECT_SOURCE_EXTRACT` | `twilio/twilio-oai` (`2.0.0 -> 2.12.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `twilio/twilio-node@7866e5e43057` (MIT); rewrote notes | `none` |
| `real_09_github_audit_log_removed_ts` | `test_quarantined` | `DIRECT_SOURCE_EXTRACT` | `github/rest-api-description` (`v1.1.4 -> v2.1.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `octokit/rest.js@8537cf478f55` (MIT); rewrote notes | `none` |
| `real_10_github_codespaces_enum_js` | `test_quarantined` | `DIRECT_SOURCE_EXTRACT` | `github/rest-api-description` (`v1.1.4 -> v2.1.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `octokit/rest.js@8537cf478f55` (MIT); rewrote notes | `none` |
| **`real_11_github_grants_deprecated_py`** | `test_quarantined` | `DIRECT_SOURCE_EXTRACT` | `github/rest-api-description` (`v1.1.4 -> v2.1.0`) | **`UNVERIFIED_ORIGIN`** | **Downgraded:** cleared miscited `github/rest-api-description@b92256ce46b5` from `consumer_source_url`/`consumer_commit_sha`/`consumer_license_spdx`; retained for non-breaking deprecation test | `none` |
| `real_12_github_cred_auth_unused_ts` | `test_quarantined` | `DIRECT_SOURCE_EXTRACT` | `github/rest-api-description` (`v1.1.4 -> v2.1.0`) | `AUTHORED_PATTERN_MODELED_ON_SOURCE` | `octokit/rest.js@8537cf478f55` (MIT); rewrote notes | `none` |

All `4` additional `tb-oss-twilio_*` records (`accounts_v1`, `lookups_v2`, `events_v1`, `monitor_v1`) carry `spec_origin_classification = "DIRECT_SOURCE_EXTRACT"`, `consumer_origin_classification = "NONE"`, and `execution_evidence_scope = "none"`.

---

## 3. Non-Conflation of Synthetic Oracles vs Real APIs (`H-03`, `[Verified fact]`)

From [dataset_quality_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_1.json):
- `synthetic_authored_static_records`: **`13`**
- `synthetic_execution_oracle_records`: **`15`** (`13` decisive + `2` `INCONCLUSIVE`: `ora_10`, `ora_15`)
- `real_source_derived_static_records`: **`12`**
- `real_source_spec_only_records`: **`4`**
- `real_source_derived_execution_verified_records`: **`0`**

`TraceBenchRecord._validate_provenance_integrity()` rejects at construction time any attempt to mix `is_synthetic=True` with `REAL_SOURCE_DERIVED` / `DIRECT_SOURCE_EXTRACT` / `real_upstream_or_verified_mock`, or any `is_spec_only=True` record claiming `EXECUTION_VERIFIED`.

---

## 4. Known Limitations & Unresolved Risks

- **`[Known limitation]`** Real OpenAPI specs in `real_01`–`real_12` are scoped self-contained slices retaining only target path(s) + transitive `#/components` so local YAML/JSON byte limits stay bounded and deterministic, while consumer snippets represent clean HTTP-client usage patterns rather than full upstream multi-file SDK abstractions.
- **`[Unresolved risk]`** Measuring true end-to-end generalization on real downstream OSS consumer repositories still requires mining verbatim `DIRECT_SOURCE_EXTRACT` consumer PRs/commits with real repository file layouts in M003.2.
