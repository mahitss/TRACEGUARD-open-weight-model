# TRACEGUARD — Architecture Decision Records (M001 / M001.1)

**Document ID:** TG-M001.1-ADR  
**Status:** Proposed for M002 Approval  
**Date:** 2026-12-07  

---

## ADR-001: Modular Monolith Over Microservices
- **Status:** Proposed (`[Engineering recommendation]`)
- **Context:** Single-team hackathon project running locally on Windows 11 with 16 GB RAM and $0 infrastructure budget.
- **Decision:** Build a single-repo Python + FastAPI modular monolith (`ingest`, `diff_engine`, `consumer_scan`, `slicer`, `inference`, `citation_gate`, `patch_verifier`, `reports`, `storage`) alongside a Next.js frontend.
- **Rejected Alternative:** Separate microservices (API gateway, diff service, scan service, broker, worker pods) — rejected due to unnecessary network/deployment overhead and RAM consumption on 16 GB Windows 11.
- **Reversal Trigger:** Scale or multi-team separation post-competition requiring independent horizontal scaling of static AST workers.

## ADR-002: Wrap `oasdiff` Deterministically Rather Than Rebuilding OpenAPI Diff Rules
- **Status:** Proposed (`[Engineering recommendation]`)
- **Context:** `oasdiff` (`Apache-2.0`) implements **796** deterministic OpenAPI 3.x checks across 10 areas (`365` breaking `ERR`, `24` `WARN`, `407` `INFO`) ([oasdiff Breaking Changes](https://www.oasdiff.com/docs/breaking-changes)).
- **Decision:** Invoke a SHA-256 pinned Windows x64 `oasdiff` binary (`--format json`) inside `diff_engine` after safe local-only YAML/JSON pre-validation; never let AI override deterministic `ERR` findings.
- **Rejected Alternative:** Rewriting OpenAPI structural diffing from scratch in Python or asking an LLM to diff raw OpenAPI files directly — rejected due to high bug/hallucination risk.

## ADR-003: Static Tree-sitter AST Scanning Only (Zero Automatic Consumer Code Execution)
- **Status:** Proposed (`[Engineering recommendation]`)
- **Context:** Uploaded consumer repositories may contain malicious install scripts, `.git` hooks, or arbitrary side effects ([THREAT_MODEL.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/THREAT_MODEL.md)).
- **Decision:** Use **Tree-sitter** (`python`, `typescript`) static AST extraction on CPU with zero code execution, `eval`, `import`, or package installation during ingestion and scanning.
- **Rejected Alternative:** Executing `pytest`/`tsc` automatically upon repo upload — rejected as an unacceptable host RCE vector.

## ADR-004: Remove Mandatory Local `vLLM`; Adopt Pluggable `InferenceProvider` With Deterministic-Only Default
- **Status:** Proposed (`[Engineering recommendation]`, M001.1 Correction)
- **Context:** Target dev hardware is **Windows 11, AMD Ryzen 5 7000 series, 16 GB RAM, integrated AMD Radeon graphics, no confirmed dedicated GPU, $0 cloud budget**. `vLLM` is Linux/CUDA-oriented and BF16 `Qwen/Qwen3.5-4B` (~9.3 GB weights alone) exceeds practical 16 GB shared-RAM headroom.
- **Decision:** Remove `vLLM` from local dev requirements. Introduce a pluggable `InferenceProvider` interface supporting:
  1. **`DeterministicOnlyProvider` (Default, 0 GPU):** Full `oasdiff` + Tree-sitter AST + deterministic citation/policy report.
  2. **`LocalLlamaCppProvider` (Optional Quantized Local):** `llama.cpp` `win-cpu-x64` (`Q4_K_M` = `2.55 GiB` / `IQ4_XS` = `2.31 GiB`) ONLY if LoRA-to-GGUF conversion and CPU RAM/latency verify in M002/M003 ([unsloth/Qwen3.5-4B-GGUF](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF), [llama.cpp releases](https://github.com/ggml-org/llama.cpp/releases)).
  3. **`ExternalOpenAICompatibleProvider` (Optional Free Remote GPU):** Connects to an optional user-provided free external GPU notebook (e.g., Google Colab free T4 / Kaggle) for `TraceBench` batch runs or live demos without making external GPUs mandatory.
  4. **`MockInferenceProvider` (CI):** Deterministic Pytest/Playwright verification on free GitHub Actions runners.
- **Rejected Alternative:** Requiring local `vLLM` or paid cloud GPU inference — rejected as incompatible with hardware and zero-cost constraints.

## ADR-005: `Qwen/Qwen3.5-4B` Primary Candidate; `Qwen/Qwen3.5-9B` Unapproved Experimental Alternative
- **Status:** Proposed (`[Engineering recommendation]`, M001.1 Clarification)
- **Context:** `Qwen/Qwen3.5-4B` (`Apache-2.0`, ungated, `4.66B` params) is the only `<10B` AutoScientist model supporting `train_with_reasoning: true`, `warm_start: yes`, and `131K` SFT context ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/), [Qwen/Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B)).
- **Decision:** Lock `Qwen/Qwen3.5-4B` as the primary candidate (subject to runtime verification via `autoscientist.list_models()`). Classify **`Qwen/Qwen3.5-9B` strictly as an unapproved experimental alternative** requiring explicit PO + Principal Architect sign-off before any training credits or serving resources are committed.
- **Rejected Alternative:** Automatic unapproved escalation to `Qwen/Qwen3.5-9B` — rejected to protect the `1,000`-credit budget and 16 GB RAM envelope.

## ADR-006: Provisional 1,000-Credit Budget & Minimum-Cost SFT Pilot Strategy
- **Status:** Proposed (`[Engineering recommendation]`, M001.1 Addition)
- **Context:** Provisional budget is **`1,000` initial Adaption credits** (+ confirmed bonuses). `datasets.*` methods support `estimate=True`, whereas **`autoscientist.create` has NO API `estimate=True` parameter** ([MCP Docs](https://docs.adaptionlabs.ai/tools/mcp/)), only showing an interactive order summary in the Adaption web app before launch ([AutoScientist Walkthrough](https://docs.adaptionlabs.ai/runbooks/autoscientist-app-walkthrough/)).
- **Decision:** Run the cheapest credible SFT pilot first:
  - Upload deterministic/AST-sliced training rows via **`processing_mode="raw"`** (`0` adaptation credits) ([Run on non-adapted data](https://docs.adaptionlabs.ai/autoscientist/run-on-non-adapted-data/)).
  - Reserve `datasets.adapt` + `Forge` strictly for a small high-value semantic/changelog subset (always `estimate=True` first).
  - Target **`1,000–1,200` effective rows** (exact AutoScientist SFT floor) and **`max_iterations=1`** (minimum `1–5` setting), confirming exact credit cost in the Adaption app Step 5 summary prior to launch.
  - Defer DPO (`>=12,000` rows) unless verified remaining credits allow it.
- **Rejected Alternative:** Immediate `20,000`-row adaptation + 3-iteration SFT + 12K-row DPO — rejected as high risk of exhausting `1,000` credits on Run 1.

## ADR-007: SQLite-First Dev Storage (PostgreSQL-Compatible Layer) & Two-Tier Patch Verification
- **Status:** Proposed (`[Engineering recommendation]`, M001.1 Adjustment)
- **Context:** Running always-on Docker Desktop + PostgreSQL + Next.js + FastAPI on 16 GB Windows 11 wastes memory during normal dev/testing.
- **Decision:** Use SQLAlchemy/SQLModel repository interfaces defaulting to local **SQLite** in dev (seamless upgrade to **PostgreSQL** in multi-user/CI/prod profiles). Split patch validation into **Tier 1 (Default Native Static Guard + `ast.parse`/`tsc --noEmit` syntax check, zero execution)** and **Tier 2 (Opt-in `--network=none` container test run only when Docker/Podman is present)**.
- **Rejected Alternative:** Requiring Docker Desktop + PostgreSQL daemons for every local unit test or UI launch.

## ADR-008: Strict `api_family_id` Split Isolation & Citation/Abstention Verification
- **Status:** Proposed (`[Engineering recommendation]`)
- **Context:** Four mega-providers hold over half of `APIs-guru/openapi-directory` (`azure.com` 1,829 versions, `googleapis.com` 464, `amazonaws.com` 286, `apisetu.gov.in` 181), creating severe leakage risk; LLMs also hallucinate file paths/lines when evidence is sparse.
- **Decision:** Group all `TraceBench` splits strictly by `api_family_id` + `provider_id`, restrict HF payload redistribution to permissive SPDX licenses (`CC0`/`MIT`/`Apache-2.0`/`CC-BY`), and enforce a deterministic post-inference citation checker that downgrades any ungrounded claim and rewards calibrated `ABSTAIN_INSUFFICIENT_EVIDENCE` outputs.
