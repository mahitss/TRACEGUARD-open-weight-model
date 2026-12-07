# TRACEGUARD — M002 Implementation Status

**Milestone:** M002 — Deterministic Core, Corpus Pipeline & TraceBench v1  
**Branch:** `feat/m002-deterministic-core`  
**Owner:** Mahit | **Runtime Baseline:** Windows 11 CPU (AMD Ryzen 5 7000 series, 16 GB RAM, zero paid infra)

---

## 1. Summary of Completed Components

| Subsystem | Package / Entrypoint | Status in M002 | Key Implementation Highlights |
| --- | --- | --- | --- |
| Domain & Configuration | `packages/domain/` | Implemented & Tested | Strict Pydantic v2 `StrictModel` (`extra="forbid"`), `TRACEGUARD_*` env configuration (`TraceGuardSettings`), structured UTC JSON logging (`JsonFormatter`), centralized `TraceGuardError` hierarchy |
| Security & Bounds | `packages/security/` | Implemented & Tested | UTF-8/null-byte/25 MiB byte checks, YAML alias/anchor rejection (`_NoAliasSafeLoader`), JSON/YAML depth (`64`) & node (`500_000`) bounds, non-local `$ref` blocking, ZIP traversal/symlink/zip-bomb checks, secret scanning & redaction, `shell=False` scrubbed-env subprocess runner |
| OpenAPI Contract Engine | `packages/contracts/` | Implemented & Tested | Swagger 2.0 -> OpenAPI 3.0.3 up-conversion (`swagger2_to_openapi3`), OpenAPI 3.0 & 3.1 validation, recursive canonicalization (`canonicalize_value`), deterministic `canonical_sha256`, positional path normalization (`normalize_path_template`) |
| Pinned Diff Engine | `packages/diff_engine/` | Implemented & Tested | SHA-256 verified `oasdiff v1.42.0` binary (`install_oasdiff.py`), strict Pydantic validation of CLI JSON (`RawOasdiffChange`), taxonomy mapping (`BREAKING`, `UNCERTAIN`, `NON_BREAKING`, `DESCRIPTION_ONLY`, `NO_OP`), prose fallback (`detect_description_only_changes`) |
| Consumer Code Analyzer | `packages/consumer_analyzer/` | Implemented & Tested | Tree-sitter zero-execution static AST parsing for Python, TypeScript/TSX, and JavaScript (`requests`, `httpx`, `aiohttp`, `fetch`, `axios`, `ky`, `got`, `stripe`, `twilio`, `octokit`), epistemic status classification (`CONFIRMED_REFERENCE`, `POSSIBLE_REFERENCE`, `NO_REFERENCE_FOUND`, `ANALYSIS_UNSUPPORTED`) |
| Evidence & Citation Engine | `packages/evidence/` | Implemented & Tested | 11+-field `Finding` builder (`build_findings`), deterministic citation validator (`validate_citation`, `validate_report_citations`) verifying real file paths, line ranges, source slices, and SHA-256 checksums |
| Modular-Monolith API & Persistence | `apps/api/` | Implemented & Tested | FastAPI endpoints (`GET /health`, `POST /v1/analyze`, `GET /v1/runs/{run_id}`, `POST /v1/evidence/validate`), centralized error handlers, SQLAlchemy SQLite persistence (`RunRepository` using `analysis_runs` table) |
| Pluggable Inference Layer | `packages/inference/` | Implemented & Tested | `InferenceProvider` protocol with `DeterministicOnlyProvider` default, `MockInferenceProvider` for CI, and `OpenAICompatibleEndpointProvider` for optional free local (`llama.cpp`) or external endpoints |
| Dataset & Benchmark Harness | `packages/dataset/` & `scripts/` | Implemented & Tested | Audited MIT/Apache-2.0 source registry (`CANDIDATE_SOURCES`), live/offline TraceBench v1 builder (`build_tracebench.py`), deduplication, API-family split isolation & leakage auditor (`audit_no_leakage`), reproducible baseline evaluator (`run_baseline_eval.py`) |
| CI & Test Suite | `.github/workflows/ci.yml` & `tests/` | Implemented & Verified | GitHub Actions workflow (`ruff`, `mypy`, `pytest`, offline TraceBench smoke build); 37 passing tests across unit, security, regression, and FastAPI integration suites |

---

## 2. Verification Snapshot (M002 Final Check)

- **Linter (`uv run ruff check .`):** Passed (`0` errors).
- **Typecheck (`uv run mypy apps packages scripts`):** Passed (`0` issues in `38` source files, strict mode).
- **Test Suite (`uv run pytest -v`):** `37 passed` in `8.49s` (`0` failed, `0` skipped).
- **TraceBench Build (`uv run python scripts/build_tracebench.py`):** `17` records (`13` `human_reviewed_execution_verified` + `4` `rule_generated` upstream Twilio pairs), `0` duplicates removed, `leakage_status: "PASS"`.
- **Baseline Evaluation (`uv run python scripts/run_baseline_eval.py`):** Evaluated `13` human-reviewed regression fixtures deterministically with `0` Adaption credits and `0` GPU dependencies.

---

## 3. Explicit M002 Non-Goals & Deferred Scope (M003+)

Per M001.1 architecture decisions and M002 boundaries, the following remain intentionally unimplemented in M002:

- **No Frontend / Web UI:** Deferred until backend determinism and model evaluation gates are approved.
- **No Model Training or Adaption Spend:** `0` Adaption credits consumed; fine-tuning `Qwen/Qwen3.5-4B` via Adaption SFT/LoRA awaits M002 approval.
- **No Cloud Deployment:** API runs locally on CPU via FastAPI/Uvicorn and SQLite.
- **No Pretrained GPU Inference in Default Environment:** Current workstation lacks a dedicated GPU; `InferenceProvider` reports `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` cleanly and falls back deterministically.
- **No Automated Code / Patch Execution:** Uploaded consumer repositories and proposed remediations are never executed or auto-applied.
