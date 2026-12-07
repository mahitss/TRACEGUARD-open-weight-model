# TRACEGUARD — Post-M002 Hardening Report

**Branch:** `fix/m002-post-merge-hardening` (branched cleanly from merged `main` at `3eaac4d`)  
**Reviewers:** ChatGPT (Principal Architect) & Mahit (Product Owner)  
**Scope:** Strictly scoped security, evidence, split-leakage, and evaluation-metric fixes without altering M002 history or starting M003.

---

## 1. Summary of Review Findings & Implemented Fixes

### H001 — Bounded HTTP Upload Reads `[HIGH]`
- **Original Finding:** [`apps/api/main.py`](../apps/api/main.py) called `await old_spec.read()`, `await new_spec.read()`, and `await consumer_zip.read()`, loading full payloads into memory before size limits executed.
- **Root-Cause Fix:**
  - Added `AsyncReadableStream` and `read_bounded_async_upload` in [`packages/security/limits.py`](../packages/security/limits.py), reading incrementally in fixed 65 KiB chunks capped dynamically at `min(chunk_size, remaining + 1)` so streams abort immediately at `max_bytes + 1` bytes.
  - Ignores spoofed or missing multipart `Content-Length` headers as sole protection, clears temporary `bytearray` buffers on overflow, raises `ResourceLimitError` (`HTTP 413`), and closes all `UploadFile` handles in `finally` blocks even on early failure.
  - Updated `/v1/analyze` in [`apps/api/main.py`](../apps/api/main.py) to parse specs sequentially, release `old_bytes`, `new_bytes`, and `zip_bytes` immediately after parsing/extraction, and enforce `max_spec_bytes` on both specs and `max_archive_bytes` on `consumer_zip`.
- **Regression Tests:**
  - [`tests/unit/test_security.py`](../tests/unit/test_security.py): `test_bounded_async_upload_stops_early_and_closes_on_limit` proves stream closes cleanly and stops pulling bytes at `101` out of `10,000` bytes.
  - [`tests/integration/test_api_and_eval.py`](../tests/integration/test_api_and_eval.py): `test_h001_bounded_upload_limits_and_spoofed_headers` tests exact `2048`-byte boundary success (`HTTP 200`), `2049`-byte (`limit + 1`) rejection (`HTTP 413`) on `old_spec`, `new_spec`, and `consumer_zip`, plus spoofed small/large part `Content-Length` headers.

### H002 — Evidence Citation Verification `[HIGH]`
- **Original Finding:** `validate_citation` in [`packages/evidence/validator.py`](../packages/evidence/validator.py) unconditionally returned `verified=True` whenever `citation.source_type != "consumer_code"`, allowing fabricated `spec_old`/`spec_new` citations and client-supplied `verified=True` flags via `POST /v1/evidence/validate`.
- **Root-Cause Fix:**
  - Added `SpecEvidenceSource` and `Finding.spec_citations` in [`packages/domain/models.py`](../packages/domain/models.py) and set `CitationValidationError.status_code = 422` in [`packages/domain/errors.py`](../packages/domain/errors.py).
  - Rewrote [`packages/evidence/validator.py`](../packages/evidence/validator.py) so `validate_citation` always resets `verified=False`, rejects empty excerpts, validates `consumer_code` SHA-256 digests (`not citation.content_sha256` rejected), and requires explicit `SpecEvidenceSource` payloads (`old_spec`/`new_spec`) for `spec_old`/`spec_new` with matching SHA-256 hash, resolvable RFC 6901 JSON Pointer (`#/...`) or TRACEGUARD JSONPath (`$....`) via shared `resolve_spec_pointer`, and matching source line/serialized node excerpts.
  - Updated `build_findings` ([`packages/evidence/builder.py`](../packages/evidence/builder.py)), `POST /v1/evidence/validate` and `/v1/analyze` ([`apps/api/main.py`](../apps/api/main.py)), `run_end_to_end_case` ([`packages/dataset/pipeline.py`](../packages/dataset/pipeline.py)), and `evaluate_deterministic_pipeline` ([`packages/dataset/eval_harness.py`](../packages/dataset/eval_harness.py)). Preserves `CONFIRMED_REFERENCE` -> `POSSIBLE_REFERENCE` downgrading when all consumer citations fail.
- **Regression Tests:**
  - [`tests/unit/test_evidence.py`](../tests/unit/test_evidence.py): `test_h002_spec_citations_require_explicit_verified_evidence` validates RFC 6901 `#/...` and JSONPath `$....` spec citations, rejects missing evidence, wrong pointers, wrong excerpts, wrong/empty hashes, and client-supplied `verified=True`, and tests strict vs non-strict modes + consumer downgrade.
  - [`tests/integration/test_api_and_eval.py`](../tests/integration/test_api_and_eval.py): `test_h002_api_rejects_fabricated_spec_citations` verifies `POST /v1/evidence/validate` rejects fabricated `spec_old` citations (`verified=True` spoofed) in both `strict=False` (`200` stripped with reason) and `strict=True` (`422`).

### H003 — Complete Split Leakage Audit `[MEDIUM]`
- **Original Finding:** `audit_no_leakage` in [`packages/dataset/leakage.py`](../packages/dataset/leakage.py) only compared `dev` vs `test_quarantined` for `spec_pairs` and `consumers`, missing `dev_train` vs `dev_val` checks and relying on minimal placeholder checks (`!= "none"`).
- **Root-Cause Fix:**
  - Added `PLACEHOLDER_CONSUMER_IDS` and `normalize_consumer_repo_id` (consistently ignoring `""`, `"none"`, `"null"`, `"na"`, `"n/a"`, `"unknown"`, `"unspecified"`, `"-"`, while normalizing case/whitespace for real repos).
  - Updated `audit_no_leakage` to check all three pairs (`dev_train_vs_dev_val`, `dev_train_vs_test_quarantined`, `dev_val_vs_test_quarantined`) across `api_family_id`, `(old_spec_sha256, new_spec_sha256)`, and normalized `consumer_repo_id`.
  - Updated [`data/manifests/leakage_audit.json`](../data/manifests/leakage_audit.json) schema to expose `splits_checked`, `pairs_checked`, `dev_train_families`, `dev_val_families`, `test_families`, and per-pair `pairwise_overlap` details, while reporting exact sorted identifiers in `LeakageDetectedError.details`.
- **Regression Tests:**
  - [`tests/unit/test_dataset_and_leakage.py`](../tests/unit/test_dataset_and_leakage.py): `test_h003_complete_pairwise_leakage_checks_and_placeholders` tests clean splits with varied placeholder IDs, train/val consumer overlap, train/val spec-pair overlap, dev/test overlap, val/test overlap, and cross-split families.

### H004 — Evidence Metric Integrity `[MEDIUM]`
- **Original Finding:** [`packages/dataset/eval_harness.py`](../packages/dataset/eval_harness.py) used substring matching for `required_evidence_pointers`, defaulted `evidence_precision` to `1.0` when `cit_total == 0`, omitted metric denominators, and lacked per-case diagnostics.
- **Root-Cause Fix:**
  - Defined explicit pointer normalization (`normalize_evidence_pointer`, `deduplicate_pointers`, `match_evidence_pointers`) using exact normalized equality across HTTP endpoints (`GET /v1/users`), POSIX workspace paths (`src/payments.py`), and JSONPath/JSON Pointers (`$.paths...`, `$`).
  - Added `MetricCount` and `CaseEvaluationDiagnostic` to `EvalMetricsReport` ([`packages/domain/models.py`](../packages/domain/models.py)), emitting `value: null` and `status: "UNDEFINED_ZERO_DENOMINATOR"` when denominator is `0` and exposing exact `(numerator, denominator)` counts across structural, consumer, abstention, and evidence metrics alongside `skipped_unpaired_records` and `evaluated_provenance_counts`.
- **Regression Tests:**
  - [`tests/unit/test_eval_harness.py`](../tests/unit/test_eval_harness.py): tests empty citation set (`evidence_precision is None`), empty required-evidence set (`evidence_recall is None`), exact match, partial-string false matches, duplicate pointers, missing required pointers, broken JSON round-trip, and zero-record reports.

---

## 2. Verification Results & Metric Denominators

- `uv run ruff check .`: Passed (`0` errors)
- `uv run mypy apps packages scripts`: Passed (`0` issues across `38` source files, `strict = true`)
- `uv run pytest -v`: **`46 passed`** in `13.30s` (`0` failed, `0` skipped)
- `uv run python scripts/build_tracebench.py --offline`: `13` records (`dev_train=8`, `dev_val=2`, `test_quarantined=3`), `leakage_status: "PASS"`
- `uv run python scripts/build_tracebench.py`: `17` records (`13` `human_reviewed_execution_verified` + `4` `rule_generated`), `live_github_api_verified`, `dev_train=10`, `dev_val=3`, `test_quarantined=4`, `leakage_status: "PASS"`
- `uv run python scripts/run_baseline_eval.py`:
  - `breaking_precision`: `8 / 9` (`0.8889`, `DEFINED`)
  - `breaking_recall`: `8 / 9` (`0.8889`, `DEFINED`)
  - `breaking_f1`: `16 / 18` (`0.8889`, `DEFINED`)
  - `consumer_impact_precision`: `9 / 9` (`1.0`, `DEFINED`)
  - `consumer_impact_recall`: `9 / 9` (`1.0`, `DEFINED`)
  - `abstention_accuracy`: `12 / 13` (`0.9231`, `DEFINED`)
  - `evidence_precision`: `54 / 54` (`1.0`, `DEFINED`)
  - `evidence_recall`: `23 / 23` (`1.0`, `DEFINED`)
  - `json_validity`: `13 / 13` (`1.0`, `DEFINED`)
  - `pretrained_model_status`: `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` (`deterministic_only`; zero Adaption credits spent)

---

## 3. Known Limitations & Remaining Risks

1. **Multipart Temp Spooling Below ASGI Layer:** `read_bounded_async_upload` streams `UploadFile` cleanly in 65 KiB chunks once FastAPI dispatches the endpoint; Starlette's `python-multipart` parser initially parses incoming multipart parts up to ASGI memory/spool limits before the route handler runs. For production hardening in M004+, configuring an ASGI body-size middleware or reverse-proxy `client_max_body_size` provides defense-in-depth before multipart parsing.
2. **Evaluated Sample Size (`13` Labeled Fixtures):** Only the `13` human-reviewed local fixtures include paired consumer repositories (`4` `rule_generated` upstream Twilio specs remain excluded from accuracy denominators as `skipped_unpaired_records: 4`). Statistical confidence bounds will expand in M003/M004 once real open-source consumer repos are paired and human-verified.
3. **Rule Taxonomy vs Consumer Impact Gap:** `oasdiff v1.42.0` still treats `response-optional-property-removed` (`case_13`) as `NON_BREAKING` and `request-parameter-removed` (`case_02`) as `WARN`/`UNCERTAIN`; M003 will target semantic classification and impact reasoning once GPU/Adaption training is approved.
4. **External `$ref` Multi-File Specs Quarantined:** Specs containing relative/network `$ref` targets remain blocked under `allow_external_refs=False` until safe intra-repo bundling is added.
5. **Pretrained / Fine-Tuned Model Unavailable Locally:** Current hardware (`Windows 11`, `16 GB RAM`, integrated Radeon graphics) cannot run unquantized 4B+ GPU inference cleanly, so LLM reasoning remains disabled in `deterministic_only` mode with zero credits spent.
