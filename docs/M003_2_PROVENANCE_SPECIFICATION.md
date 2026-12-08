# TRACEGUARD — M003.2 Provenance Specification

**Document ID:** TG-M003.2-04  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Strict `RealConsumerBenchmarkRecord` Schema (`[Verified fact]`)

Defined in [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py) with Pydantic fail-closed validation (`extra="forbid"`). Every accepted real OSS record (`N = 22`) in [real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) conforms to all mandatory fields:

| Field Group | Required Fields | Fail-Closed Validator Constraint |
|---|---|---|
| **Identity & Split** | `dataset_version="v1.2"`, `record_id`, `api_family_id`, `api_provider`, `split`, `collection_timestamp` | `split` strictly validated (`dev_train`, `dev_val`, `test_quarantined`). |
| **Upstream OpenAPI Contract** | `api_spec_repository`, `api_spec_commit_old`, `api_spec_commit_new`, `api_spec_file_old`, `api_spec_file_new`, `api_spec_sha256_old`, `api_spec_sha256_new`, `scoped_old_spec_file`, `scoped_new_spec_file`, `scoped_old_spec_sha256`, `scoped_new_spec_sha256` | Commit SHAs MUST be full 40 lowercase hex characters (`re.fullmatch(r"[0-9a-f]{40}")`); file SHA-256 MUST be 64 lowercase hex characters. |
| **Downstream Consumer Source** | `consumer_repository`, `consumer_commit`, `consumer_file_path`, `consumer_file_sha256`, `consumer_language`, `excerpt_file_path`, `excerpt_start_line`, `excerpt_end_line`, `excerpt_sha256` | `consumer_commit` MUST be 40-hex; `consumer_file_sha256` & `excerpt_sha256` MUST be 64-hex; `excerpt_start_line <= excerpt_end_line`. |
| **Origin Classification** | `spec_origin_classification`, `consumer_origin_classification` | `spec_origin_classification == DIRECT_SOURCE_EXTRACT`; `consumer_origin_classification` MUST strictly be `DIRECT_SOURCE_EXTRACT` (full file) or `ADAPTED_SOURCE_DERIVED` (line-bounded excerpt; never `SYNTHETIC_AUTHORED` or `AUTHORED_PATTERN_MODELED_ON_SOURCE`). |
| **License & Fork Lineage** | `license_spdx`, `spec_license_spdx`, `consumer_license_spdx`, `license_evidence_url`, `attribution_notice`, `consumer_repo_is_fork`, `consumer_fork_parent` | All SPDX IDs must belong to `PERMISSIVE_LICENSE_SPDX` (`NOASSERTION`/missing/copyleft fail); `attribution_notice` required non-empty; forks must be rejected prior to collection. |
| **Migration & Ground Truth** | `evolution_category`, `migration_commit`, `before_migration_commit`, `migration_evidence_url`, `ground_truth_status`, `ground_truth_evidence`, `confidence_level`, `execution_evidence_scope="none"` | Structured A/B/C/D proof validation (detailed in [M003_2_GROUND_TRUTH_PROTOCOL.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_2_GROUND_TRUTH_PROTOCOL.md)). |

---

## 2. Classification Boundary: `DIRECT_SOURCE_EXTRACT` vs `ADAPTED_SOURCE_DERIVED` (`[Verified fact]`)

To maintain full audit transparency without conflating excerpts with full repository clones:

- **`DIRECT_SOURCE_EXTRACT` (`7 / 22` mined records):** Persisted unmodified full file (`start_line == 1` and `end_line == total_lines`; `consumer_file_sha256 == excerpt_sha256`). Examples: `TommyMerlin/ANotify`, `Meliwat/spectr`, `asamgx/andrewsam.xyz`, `nolanzhao/learn-english`, `openameba/spindle`, `badchars/github-security-mcp`, `moazbuilds/claudeclaw`.
- **`ADAPTED_SOURCE_DERIVED` (`15 / 22` mined records):** Contiguous verbatim line-bounded slice (`excerpt_start_line`–`excerpt_end_line`, preserving exact upstream source bytes for that range without rewriting code tokens), paired with scoped `v1.json`/`v2.json` OpenAPI extracts (`excerpt_sha256` recorded alongside full upstream `consumer_file_sha256` and `api_spec_sha256_old`/`new`).

---

## 3. On-Disk Provenance Bundle Structure (`[Verified fact]`)

Each record under `data/tracebench/real_oss_consumers_v1_2/<record_id>/` contains:

1. `v1.json` & `v2.json` — self-contained sliced OpenAPI specifications.
2. `consumer/<basename>` — pinned verbatim source file or contiguous line-bounded excerpt.
3. `NOTICE.txt` — SPDX license attribution for both consumer repository and OpenAPI specification repo, pinned commit SHAs, line range, and SHA-256 digests.
4. `metadata.json` — projected `TraceBenchRecord` fields + embedded full `real_consumer_record` payload.

All `22` directories match `real_oss_consumers_v1_2.jsonl` 1-for-1 (`0` orphan directories) and are continuously verified offline by [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py).
