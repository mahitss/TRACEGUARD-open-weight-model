# TRACEGUARD — Evidence Engine & Citation Validation Schema

**Modules:** `packages/evidence/builder.py`, `packages/evidence/validator.py`, `packages/domain/models.py`  
**API Endpoint:** `POST /v1/evidence/validate`

---

## 1. Evidence-Backed `Finding` Schema

Every reported API change is represented by a strict Pydantic v2 `Finding` (`extra="forbid"`), built deterministically by `build_findings(diff_result, consumer_scan, consumer_files_map)`:

| Field | Type | Deterministic Source |
| --- | --- | --- |
| `finding_id` | `str` | `f"fnd-{idx:04d}-{change.change_id}"` |
| `source_document_hash` | `str` | `f"{diff_result.old_spec_sha256}:{diff_result.new_spec_sha256}"` (canonical SHA-256 pair) |
| `old_spec_ref` | `str` | Spec document ID, JSON path, and source line (`old_spec:$.paths...#L...`) |
| `new_spec_ref` | `str` | Spec document ID, JSON path, and source line (`new_spec:$.paths...#L...`) |
| `affected_endpoint` | `str` | Normalized `<METHOD> <path>` or `global` |
| `change_category` | `ChangeCategory` | `BREAKING`, `NON_BREAKING`, `UNCERTAIN`, `DESCRIPTION_ONLY`, `NO_OP` |
| `evidence_location` | `str` | Combined spec location and first consumer file/line span (`file:Lstart-Lend`) |
| `consumer_repo_id` | `str` | Target consumer repository identifier |
| `consumer_citations` | `list[EvidenceCitation]` | Exact AST spans, verbatim excerpt, and SHA-256 of extracted source file |
| `analysis_method` | `str` | e.g., `oasdiff_deterministic+tree_sitter_ast` or `canonical_text_diff+tree_sitter_ast` |
| `confidence_status` | `ReferenceStatus` | `CONFIRMED_REFERENCE`, `POSSIBLE_REFERENCE`, `NO_REFERENCE_FOUND`, `ANALYSIS_UNSUPPORTED` |
| `summary` | `str` | Deterministic change description (`ContractChange.message`) |
| `uncertain_reasons` | `list[str]` | Explicit reasons for `UNCERTAIN`, `POSSIBLE_REFERENCE`, `ANALYSIS_UNSUPPORTED`, or rejected citations |

---

## 2. Deterministic Citation Validation (`validator.py`)

Before any finding leaves TRACEGUARD, `validate_report_citations` runs `validate_citation` on every `EvidenceCitation` where `source_type == "consumer_code"`:

1. **File Existence Check:** Verifies `citation.file_path` exists in `consumer_files_map` (the exact secret-redacted text extracted by the analyzer).
2. **Line Bounds Check:** Verifies `1 <= start_line <= end_line <= len(lines)`.
3. **Verbatim Excerpt Verification:** Extracts `"\n".join(lines[start_line - 1 : end_line])` and checks `citation.excerpt.strip() in actual_slice`.
4. **Content Digest Verification:** Computes SHA-256 of the source file and verifies equality if `content_sha256` is present.

### Rejection Behavior
- **Strict mode (`strict=True` or via `POST /v1/evidence/validate` payload):** Raises `CitationValidationError` (HTTP `422` in FastAPI handler).
- **Safe Report Sanitization (`strict=False`, used in `/v1/analyze` and evaluation harness):** Drops fabricated citations, records the exact failure reason in `uncertain_reasons`, and automatically downgrades `CONFIRMED_REFERENCE` -> `POSSIBLE_REFERENCE` when no valid consumer citations remain.
