# M003.4 API, Storage, and Backward Compatibility (`H-10`)

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**API Entrypoint:** `apps/api/main.py`  
**Persistence:** `apps/api/storage.py::RunRepository` (SQLite/SQLAlchemy)  
**Domain Models:** `packages/domain/models.py`

---

## 1. Compatibility Contract

M003.4 adds request resolution, response property usage, schema compatibility assessments, confidence decision records, and a verifiable `EvidenceGraph` without breaking M002, M003.1, M003.2, or M003.3 clients or invalidating existing SQLite rows.

### Schema Versioning Strategy

| Model / Endpoint | Pre-M003.4 Payload | M003.4 Live API Output | Compatibility Mechanism |
|---|---|---|---|
| `AnalysisReport` (`packages/domain/models.py`) | `schema_version` omitted -> defaults to `"1.0"` | `schema_version: "1.4"` (set explicitly in `apps/api/main.py`) | All new fields have additive defaults (`semantic_summary={}`, `evidence_graph=None`, `operation_summary={}`) |
| `Finding` (`packages/domain/models.py`) | No `semantic_confidence`, `schema_assessment`, `request_compatibility`, `response_usages`, `confidence_decision` | Populated via `build_findings` & `build_and_verify_evidence_graph` | All M003.4 fields default to `None` or `[]` |
| `ConsumerReference` | No `resolved_request` | `resolved_request: ResolvedRequestExpression \| None = None` | Optional field (`None` on legacy JSON) |
| `ConsumerScanResult` | No `resolved_requests`, `response_usages`, `request_parameter_usages`, `resource_warnings` | Populated statically | Default empty `[]` on legacy JSON |

---

## 2. Database and Migration Safety

`apps/api/storage.py::RunRepository` persists `AnalysisReport` serialized as JSON inside the `analysis_runs.report_json` (`Text`) column alongside fixed indexed columns (`run_id`, `created_at`, `old_spec_sha256`, `new_spec_sha256`, `consumer_repo_id`).

- **Destructive DDL migrations:** **None required (`0`)**.
- **Rollback safety:** Because `report_json` is validated via `AnalysisReport.model_validate_json(row.report_json)` and every M003.4 attribute has a safe default, older `"1.0"` and `"1.3"` rows stored in existing SQLite databases deserialize cleanly under M003.4 code, and older API code can ignore unknown JSON keys if rolled back.

---

## 3. API Endpoint Compatibility (`apps/api/main.py`)

- `POST /v1/analyze`:
  - Preserves multipart form contract (`old_spec`, `new_spec`, `consumer_repo_id`, optional `consumer_zip`).
  - Preserves streaming bounded upload enforcement (`413` on `max_spec_bytes` / `max_archive_bytes`).
  - Adds `EvidenceGraph` validation and sets `schema_version="1.4"`, `semantic_summary` counts (`confirmed_findings`, `possible_findings`, `uncertain_findings`, `unsupported_findings`, `no_impact_findings`, `consumer_breaking_findings`, `unique_verified_citations`, `deduped_duplicate_citations`), and `evidence_graph`.
- `GET /v1/runs/{run_id}`:
  - Returns stored `"1.0"` reports verbatim for legacy runs (`schema_version == "1.0"`, `evidence_graph is None`) and `"1.4"` payloads for newly created M003.4 runs.
- `POST /v1/evidence/validate`:
  - Preserves explicit source-hash, line-range, and spec JSON pointer validation semantics (`strict` and non-strict modes) without accepting unverified client flags.

---

## 4. Verification Coverage

`tests/unit/test_m003_4_semantic_compatibility.py::test_h10_legacy_api_and_sqlite_backward_compatibility` validates:
1. Deserializing a raw legacy M002 `AnalysisReport` payload lacking all M003.3/M003.4 fields (`schema_version == "1.0"`, `semantic_summary == {}`, `evidence_graph is None`, `semantic_confidence is None`).
2. Saving and reading the legacy payload through `RunRepository` in SQLite and serving it over `GET /v1/runs/run-legacy001`.
3. Submitting a live `POST /v1/analyze` request with `case_13_false_negative_optional_prop_py`, asserting HTTP 200, `schema_version == "1.4"`, `semantic_summary["consumer_breaking_findings"] == 1`, non-null `evidence_graph`, and clean `GET /v1/runs/{run_id}` retrieval.
