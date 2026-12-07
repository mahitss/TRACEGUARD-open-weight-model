# TRACEGUARD — Initial System Architecture & Stack Assessment (M001)

**Document ID:** TG-M001-09  
**Status:** M001 Architecture Proposal (Pending PO & Principal Architect Approval)  
**Date:** 2026-12-07  

---

## 1. Architectural Philosophy: Modular Monolith + Strict Grounding Boundary

- **`[Engineering recommendation]`** Adopt a **single-repo modular monolith** over premature microservices. Separate deterministic verification (`oasdiff` + Tree-sitter AST + citation checker) from probabilistic AI inference (`vLLM`-served `Qwen/Qwen3.5-4B` LoRA) and isolate any untrusted execution inside an explicit opt-in ephemeral sandbox container.

```mermaid
flowchart TD
    UI["Next.js + TypeScript + Tailwind + shadcn/ui"] --> API["FastAPI Modular Monolith (Python + Pydantic v2)"]
    API --> PG["PostgreSQL (Runs, Provenance, Reports, Job Queue)"]
    API --> OBJ["Artifact Store (Local Filesystem / MinIO S3)"]
    API --> WORKER["In-Repo Async Worker (SKIP LOCKED)"]

    WORKER --> ING["1. Safe Ingest & Secret Scanner"]
    ING --> NORM["2. Spec Normalizer (Local $ref Only)"]
    NORM --> DIFF["3. Deterministic Diff Engine (oasdiff CLI)"]
    ING --> AST["4. Static Consumer Scanner (Tree-sitter AST)"]

    DIFF --> SLICE["5. Bounded Evidence Slicer"]
    AST --> SLICE
    SLICE --> VLLM["6. Local vLLM Inference (Qwen3.5-4B LoRA)"]
    VLLM --> CITE["7. Deterministic Citation Verifier & Abstention Gate"]
    CITE --> PG

    API -- "Explicit User Opt-In Only" --> SBX["8. Isolated Offline Sandbox Container (Network=None)"]
    SBX --> PG

    subgraph "Offline Training & Evaluation Pipeline (M002-M003)"
        CORPUS["License-Audited OpenAPI + SDK Corpora"] --> ADP["Adaption SDK (Adaptive Data / Forge / Blueprint / Expand)"]
        ADP --> AS["Adaption AutoScientist (SFT / DPO LoRA)"]
        AS --> CHK["Exported .safetensors LoRA Adapter"]
        CHK --> VLLM
        CHK --> TB["TraceBench Evaluator (Baseline vs. Treatment)"]
    end
```

---

## 2. Stack Assessment & Justified Deviations

| Layer | Proposed Component | Verdict | Justification & Recommended Adjustments |
|---|---|---|---|
| **Frontend** | Next.js, TypeScript, Tailwind CSS, shadcn/ui | **Accept** | Clean developer UX for side-by-side OpenAPI diffs, clickable `file:line` consumer evidence badges, and unified-diff patch reviews. Restrict MVP to 4 core views to avoid UI over-engineering. |
| **Backend Core** | Python, FastAPI, Pydantic (v2) | **Accept** | Strong typed contract validation (Pydantic), native integration with Python ML/data tooling and `adaption` SDK (`adaption >= 0.16.0`), and clean modular package layout inside one FastAPI repo. |
| **Deterministic Diff (Deviation 1)** | Wrap **`oasdiff`** (`Apache-2.0` Go binary) inside `diff_engine` module | **Add** | Re-implementing `oasdiff`'s **796** OpenAPI 3.x checks ([oasdiff.com](https://www.oasdiff.com/docs/breaking-changes)) in pure Python would consume weeks and introduce parity bugs. Running `oasdiff` as a pinned-checksum local subprocess with strict timeout and `--format json` gives deterministic `ERR`/`WARN`/`INFO` facts on Day 1. |
| **Consumer Scanner (Deviation 2)** | **Tree-sitter** (`tree-sitter-python`, `tree-sitter-typescript`) static AST | **Add** | Regex-only scanning breaks on multiline calls and aliases; executing consumer ASTs via `import`/runtime is unsafe. Tree-sitter parses untrusted Python/TS/JS code safely with zero execution. |
| **Async Job Execution (Deviation 3)** | PostgreSQL `SKIP LOCKED` job worker (in-repo worker process) | **Adjust** | Diffing large specs, AST scanning consumer repos, LLM inference, and sandbox test runs will block FastAPI HTTP request handlers if run synchronously. A Postgres-backed worker inside the same codebase provides reliable async jobs without adding Celery/RabbitMQ/Kubernetes complexity. |
| **ML Fine-Tuning** | `Qwen/Qwen3.5-4B` + Adaption SDK + LoRA | **Accept (with escalation)** | `Qwen/Qwen3.5-4B` (`Apache-2.0`) supports AutoScientist LoRA, `train_with_reasoning: true`, `131K` SFT context, and `warm_start` ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)). Retain `Qwen/Qwen3.5-9B` as capacity escalation if 4B underperforms on multi-file patch synthesis. |
| **ML Inference Serving (Deviation 4)** | Self-hosted **`vLLM >= 0.17.0`** (OpenAI-compatible API) | **Add** | Adaption's Inference Stacks currently document hosted frontier/open models and do **not** document uploading custom AutoScientist `.safetensors` LoRA checkpoints ([Inference Models](https://docs.adaptionlabs.ai/inference-stacks/models/)). `Qwen/Qwen3.5-4B` natively supports `vLLM >= 0.17.0` ([Qwen/Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B)). |
| **Data & Storage** | PostgreSQL + Versioned Dataset Artifacts + Object Storage | **Accept (Scoped)** | Use PostgreSQL for run state, citations, and audit logs; immutable Parquet/JSONL artifacts with SHA-256 manifests for `TraceBench`. For local/hackathon MVP object storage, use a filesystem-or-MinIO S3-compatible abstraction to avoid paid cloud storage dependencies until production deployment. |
| **Testing & CI** | Pytest, Playwright, GitHub Actions | **Accept** | Pytest for parser, citation verifier, leakage checks, and API tests; Playwright for core UI E2E flows; GitHub Actions for lint (`ruff`/`mypy`), unit tests, and benchmark regression smoke tests. |

---

## 3. Modular Monolith Module Layout (Proposed for M002+)

```text
traceguard/
├── backend/
│   ├── app/
│   │   ├── ingest/            # Safe YAML/JSON loader, archive bounds, secret scrubber
│   │   ├── diff_engine/       # Spec normalization + pinned oasdiff CLI wrapper
│   │   ├── consumer_scan/     # Tree-sitter Python/TS AST call-site & field extractor
│   │   ├── slicer/            # Token-budgeted context builder (no full-spec dumping)
│   │   ├── llm_gateway/       # vLLM client + schema parser + citation/abstention verifier
│   │   ├── patch_sandbox/     # Explicit opt-in network-disabled container verifier
│   │   ├── reports/           # Deterministic + AI report merger (provenance-tagged)
│   │   └── jobs/              # Postgres SKIP LOCKED async job queue & worker
│   └── tests/                 # Pytest unit, security, and contract tests
├── ml/
│   ├── corpus/                # License-audited APIs.guru + OSS spec/SDK miners
│   ├── adaption_pipeline/     # Adaptive Data / Forge / Blueprint / AutoScientist scripts
│   └── tracebench/            # Dataset builder, leakage auditor, Baseline vs. Treatment eval
└── frontend/                  # Next.js + TypeScript + Tailwind + shadcn/ui
```

---

## 4. Hardware & Latency Assumptions

- **`[Unverified assumption]`** Local/cloud GPU inference budget: Serving `Qwen/Qwen3.5-4B` (BF16 ~9.3 GB weights or FP8/AWQ ~4–5 GB + KV cache) with LoRA adapters smoothly requires a single `>=16 GB` VRAM GPU (e.g., RTX 4080/4090, L4, T4/A10G) for interactive latency; CPU-only quantized GGUF fallback is slow and must be benchmarked if no GPU is available during demo.
- **`[Engineering recommendation]`** Backend inference gateway must gracefully support deterministic-only mode (`oasdiff` + AST report without AI) whenever the `vLLM` model endpoint is unavailable.
