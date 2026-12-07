# TRACEGUARD — TraceBench v1 Data Pipeline & Leakage Governance

**Modules:** `packages/dataset/registry.py`, `packages/dataset/pipeline.py`, `packages/dataset/leakage.py`  
**Script:** `scripts/build_tracebench.py` (`--offline` flag supported for CI)  
**Outputs:** `data/tracebench/tracebench_dev.jsonl`, `data/tracebench/tracebench_test_quarantined.jsonl`, `data/manifests/{source_licenses,tracebench_manifest,leakage_audit}.json`

---

## 1. Audited Permissive Source Registry (`CANDIDATE_SOURCES`)

All upstream specifications and SDK repositories are restricted to `PERMISSIVE_SPDX_ALLOWLIST = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})`. Repositories returning non-allowlisted SPDX licenses trigger `SecurityViolationError` (`UNLICENSED_OR_RESTRICTED_SOURCE`).

| Source ID | Repository | Role | API Family | Verified SPDX | License File |
| --- | --- | --- | --- | --- | --- |
| `stripe-openapi` | `stripe/openapi` | `spec_repo` | `stripe_rest` | `MIT` | `LICENSE` |
| `stripe-python` | `stripe/stripe-python` | `consumer_sdk_repo` | `stripe_rest` | `MIT` | `LICENSE` |
| `github-rest-api-description` | `github/rest-api-description` | `spec_repo` | `github_rest` | `MIT` | `LICENSE.md` |
| `octokit-js` | `octokit/octokit.js` | `consumer_sdk_repo` | `github_rest` | `MIT` | `LICENSE` |
| `twilio-oai` | `twilio/twilio-oai` | `spec_repo` | `twilio_multi_service` | `MIT` | `LICENSE` |
| `twilio-python` | `twilio/twilio-python` | `consumer_sdk_repo` | `twilio_multi_service` | `MIT` | `LICENSE` |
| `digitalocean-openapi` | `digitalocean/openapi` | `spec_repo` | `digitalocean_rest` | `Apache-2.0` | `LICENSE` |

Raw upstream snapshots fetched into `data/raw/` are gitignored and never redistributed inside the repository.

---

## 2. Corpus Construction & Annotation Provenance

`build_tracebench_corpus()` constructs immutable `TraceBenchRecord` entries from two explicitly tagged provenance classes:

1. **`human_reviewed_execution_verified` (`13` records):**
   - Curated version-pair + consumer-repo test fixtures in `tests/fixtures/tracebench_cases/case_01..case_13` covering endpoint removal, Swagger 2.0 parameter changes, optional->required transitions, response field removal, type narrowing, enum narrowing, auth tightening, `$ref` changes, description-only edits, exact no-ops, unused-endpoint false positives (`case_11`), dynamic JS/TS abstention (`case_12`), and optional-property false negatives (`case_13`).
2. **`rule_generated` (`4` records):**
   - Real MIT-licensed `twilio/twilio-oai` service specs pinned across releases `2.10.0 -> 2.12.0` (`twilio_accounts_v1`, `twilio_lookups_v2`, `twilio_events_v1`, `twilio_monitor_v1`), processed safely through `parse_openapi_bytes` + `diff_specs` (`oasdiff v1.42.0`). `rule_generated` records intentionally keep `expected_consumer_impact = NO_REFERENCE_FOUND` because downstream consumer code is not automatically paired without human review.

Note on online license refresh: when unauthenticated GitHub REST rate limits or network failures occur during `refresh_registry_licenses`, `build_tracebench_corpus` logs `license_verification_mode = "cached_registry_fallback"` rather than silently mislabeling; passing `--offline` skips network requests cleanly (`"offline_registry"`).

---

## 3. Deduplication, Family-Level Split Isolation & Leakage Audit

1. **Deduplication (`deduplicate_records`):** Hashes `(old_spec_sha256, new_spec_sha256, consumer_repo_id, sorted(required_evidence_pointers), expected_change_category)` and drops duplicate pairs.
2. **API-Family Grouping (`split_by_api_family`):** Assigns every record sharing an `api_family_id` into exactly one partition so different versions of the same API cannot leak between training and evaluation:
   - `dev_train` (`10` records) & `dev_val` (`3` records, families `users_api_v1`, `inventory_ts_v1`, `twilio_events_v1`) -> `data/tracebench/tracebench_dev.jsonl`
   - `test_quarantined` (`4` records, families `orders_api_v1`, `auth_gateway_v1`, `billing_sdk_v1`, `twilio_monitor_v1`) -> `data/tracebench/tracebench_test_quarantined.jsonl`
3. **Zero-Leakage Audit (`audit_no_leakage`):** Enforces zero intersection across partitions for `api_family_id`, `(old_spec_sha256, new_spec_sha256)` pairs, and non-`"none"` `consumer_repo_id` values (`LeakageDetectedError` otherwise). Current build status in `data/manifests/leakage_audit.json`: **`"PASS"`** (`api_family_overlap: []`, `spec_pair_overlap_count: 0`, `consumer_overlap: []`).
