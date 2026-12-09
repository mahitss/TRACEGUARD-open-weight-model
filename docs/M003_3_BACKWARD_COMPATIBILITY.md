# TRACEGUARD — M003.3 Backward Compatibility & API Contract Review (`H-10`)

**Reviewed Modules:** [apps/api/main.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/main.py), [apps/api/storage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/storage.py), [packages/domain/models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py), [packages/dataset/eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py)

---

## 1. Additive Schema Extensions (100% Backward Compatible)

All API endpoints (`/health`, `POST /v1/analyze`, `GET /v1/runs/{run_id}`, `POST /v1/evidence/validate`) preserve existing URL paths, HTTP methods, request signatures, and existing response field names/semantics. New M003.3 fields are strictly **additive with safe defaults**:

| Model | Added Optional Fields (Safe Defaults) | Existing Field Preservation |
| --- | --- | --- |
| `SpecDocument` | `operations: list[OperationIdentity] = []` | `endpoints`, `endpoint_count`, `canonical_spec` preserved |
| `ContractChange` | `path: str = ""`, `normalized_path: str = ""`, `operation_identity: OperationIdentity | None = None`, `new_operation_identity: OperationIdentity | None = None`, `operation_change_kind = "NON_OPERATION"` | `endpoint`, `method`, `json_path`, `category` preserved |
| `ConsumerReference` | `operation_identity: OperationIdentity | None = None`, `method_confidence = "MISSING"`, `path_confidence = "MISSING"`, `is_ambiguous = False` | `http_method`, `endpoint_candidate`, `status` preserved |
| `Finding` | `operation_id: str = ""`, `operation_identity: OperationIdentity | None = None`, `operation_change_kind = "NON_OPERATION"`, `method_mismatch_skipped_count: int = 0` | `affected_endpoint`, `old_spec_ref`, `new_spec_ref`, `confidence_status`, `consumer_citations`, `spec_citations` preserved |
| `AnalysisReport` | `operation_summary: dict[str, int] = {}` | `run_id`, `findings`, `unsupported_files`, `warnings` preserved |
| `EvalMetricsReport` | `operation_level_consumer_metrics`, `migration_evaluation_metrics`, `path_vs_operation_comparison`, `source_manifest_hashes` | Historical `structural_rules_metrics`, `static_consumer_metrics`, `evidence_metrics` preserved |

---

## 2. Persistence & Historical Compatibility Guarantees

1. **SQLite Deserialization:** Verified in `test_h10_api_contracts_operation_fields_and_server_base_path()` that `RunRepository.get_report()` cleanly loads JSON payloads lacking `operation_summary` or `operation_identity` via safe Pydantic defaults, while rejecting malformed `OperationIdentity` payloads with strict `StrictModel` validation (`ValidationError` -> fail closed).
2. **Legacy Path-Level Evaluation Isolation:** `evaluate_deterministic_pipeline()` (`v1.0`–`v1.2.1`) passes `resolve_server_base_paths=False` cleanly to `build_findings()`, keeping legacy `v1.2.1` evaluation metrics bit-for-bit reproducible (`consumer_impact_recall = 0.9216`) without conflating `v1.3` OpenAPI `servers[].url` improvements (`0.9804`).
