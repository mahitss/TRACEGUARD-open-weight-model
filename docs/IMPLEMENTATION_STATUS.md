# TRACEGUARD — M002 Implementation Status

**Milestone:** M002 + Post-M002 Hardening (`fix/m002-post-merge-hardening`)  
**Branch:** `fix/m002-post-merge-hardening` (based on merged `main` `3eaac4d`)  
**Owner:** Mahit | **Runtime Baseline:** Windows 11 CPU (AMD Ryzen 5 7000 series, 16 GB RAM, zero paid infra)

---

## 1. Summary of Completed Components

| Subsystem | Package / Entrypoint | Status in M002 | Key Implementation Highlights |
| --- | --- | --- | --- |
| Domain & Configuration | `packages/domain/` | Implemented & Tested | Strict Pydantic v2 `StrictModel` (`extra="forbid"`), `TRACEGUARD_*` env configuration (`TraceGuardSettings`), structured UTC JSON logging (`JsonFormatter`), centralized `TraceGuardError` hierarchy |
| Security & Bounds | `packages/security/` | Implemented & Hardened | Bounded chunked async upload reader (`read_bounded_async_upload`), YAML alias rejection (`_NoAliasSafeLoader`), depth/node bounds, non-local `$ref` blocking, ZIP traversal/symlink/zip-bomb checks, secret redaction, `shell=False` scrubbed-env subprocess runner |
| OpenAPI Contract Engine | `packages/contracts/` | Implemented & Tested | Swagger 2.0 -> OpenAPI 3.0.3 up-conversion (`swagger2_to_openapi3`), OpenAPI 3.0 & 3.1 validation, recursive canonicalization (`canonicalize_value`), deterministic `canonical_sha256`, positional path normalization (`normalize_path_template`) |
| Pinned Diff Engine | `packages/diff_engine/` | Implemented & Tested | SHA-256 verified `oasdiff v1.42.0` binary (`install_oasdiff.py`), strict Pydantic validation of CLI JSON (`RawOasdiffChange`), taxonomy mapping (`BREAKING`, `UNCERTAIN`, `NON_BREAKING`, `DESCRIPTION_ONLY`, `NO_OP`), prose fallback (`detect_description_only_changes`) |
| Consumer Code Analyzer | `packages/consumer_analyzer/` | Implemented & Tested | Tree-sitter zero-execution static AST parsing for Python, TypeScript/TSX, and JavaScript (`requests`, `httpx`, `aiohttp`, `fetch`, `axios`, `ky`, `got`, `stripe`, `twilio`, `octokit`), epistemic status classification (`CONFIRMED_REFERENCE`, `POSSIBLE_REFERENCE`, `NO_REFERENCE_FOUND`, `ANALYSIS_UNSUPPORTED`) |
| Evidence & Citation Engine | `packages/evidence/` | Implemented & Hardened | 11+-field `Finding` builder (`build_findings`) with grounded `spec_citations` + `consumer_citations`; deterministic `validate_citation`/`validate_report_citations` verifying consumer spans/hashes AND explicit `SpecEvidenceSource` pointers/hashes/excerpts while ignoring client `verified=True` |
| Modular-Monolith API & Persistence | `apps/api/` | Implemented & Hardened | FastAPI endpoints (`GET /health`, `POST /v1/analyze`, `GET /v1/runs/{run_id}`, `POST /v1/evidence/validate`) with incremental upload byte bounds (`HTTP 413`), guaranteed upload closing, and SQLAlchemy SQLite persistence (`analysis_runs`) |
| Pluggable Inference Layer | `packages/inference/` | Implemented & Tested | `InferenceProvider` protocol with `DeterministicOnlyProvider` default, `MockInferenceProvider` for CI, and `OpenAICompatibleEndpointProvider` for optional free local (`llama.cpp`) or external endpoints |
| Dataset & Benchmark Harness | `packages/dataset/` & `scripts/` | Implemented & Hardened | Audited MIT/Apache-2.0 source registry, live/offline TraceBench v1 builder (`build_tracebench.py`), deduplication, complete pairwise (`dev_train`/`dev_val`/`test_quarantined`) leakage audit (`audit_no_leakage`), exact pointer-matching evaluator with denominator tracking & per-case diagnostics |
| CI & Test Suite | `.github/workflows/ci.yml` & `tests/` | Implemented & Verified | GitHub Actions workflow (`ruff`, `mypy`, `pytest`, offline TraceBench smoke build); 46 passing tests across unit, security, regression, hardening, and FastAPI integration suites |

---

## 2. Verification Snapshot (Post-M002 Hardening)

- **Linter (`uv run ruff check .`):** Passed (`0` errors).
- **Typecheck (`uv run mypy apps packages scripts`):** Passed (`0` issues in `38` source files, strict mode).
- **Test Suite (`uv run pytest -v`):** `46 passed` in `13.30s` (`0` failed, `0` skipped).
- **TraceBench Build (`--offline` & full):**
  - Offline (`--offline`): `13` records (`dev_train=8`, `dev_val=2`, `test_quarantined=3`), `leakage_status: "PASS"`.
  - Full (`build_tracebench.py`): `17` records (`13` `human_reviewed_execution_verified` + `4` `rule_generated`), `live_github_api_verified`, `dev_train=10`, `dev_val=3`, `test_quarantined=4`, `leakage_status: "PASS"`.
- **Baseline Evaluation (`uv run python scripts/run_baseline_eval.py`):** Evaluated `13` paired fixtures (`skipped_unpaired_records=4`) with explicit denominators (`8/9`, `9/9`, `12/13`, `54/54`, `23/23`, `13/13`), `0` Adaption credits, and `0` GPU dependencies. See [POST_M002_HARDENING_REPORT.md](POST_M002_HARDENING_REPORT.md).

---

## 3. Explicit M002 Non-Goals & Deferred Scope (M003+)

Per M001.1 architecture decisions and M002 boundaries, the following remain intentionally unimplemented in M002:

- **No Frontend / Web UI:** Deferred until backend determinism and model evaluation gates are approved.
- **No Model Training or Adaption Spend:** `0` Adaption credits consumed; fine-tuning `Qwen/Qwen3.5-4B` via Adaption SFT/LoRA awaits M002 approval.
- **No Cloud Deployment:** API runs locally on CPU via FastAPI/Uvicorn and SQLite.
- **No Pretrained GPU Inference in Default Environment:** Current workstation lacks a dedicated GPU; `InferenceProvider` reports `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` cleanly and falls back deterministically.
- **No Automated Code / Patch Execution:** Uploaded consumer repositories and proposed remediations are never executed or auto-applied.
