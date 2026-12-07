# TRACEGUARD — Initial System Architecture & Stack Assessment (M001.1 Revised)

**Document ID:** TG-M001-09 (Rev M001.1)  
**Status:** M001.1 Revised Architecture (Pending M002 Approval)  
**Date:** 2026-12-07  
**Revision Reason:** Removed mandatory local `vLLM` assumption; aligned runtime design to Windows 11 (AMD Ryzen 5 7000, 16 GB RAM, integrated AMD Radeon graphics, no confirmed dedicated GPU, zero-cost infra) with deterministic-first execution, optional quantized CPU inference, and optional free external GPU inference.

---

## 1. Architectural Philosophy: Deterministic-First Modular Monolith + Pluggable Inference

- **`[Engineering recommendation]`** **Core Principle:** TRACEGUARD MUST operate end-to-end as a deterministic API evolution and static consumer-impact auditor on a **16 GB RAM Windows 11 CPU laptop at zero infrastructure cost**, treating open-weight AI inference as a strictly decoupled, pluggable layer (`InferenceProvider`) that degrades gracefully to deterministic-only mode whenever no local quantized or external free GPU endpoint is active.

```mermaid
flowchart TD
    UI["Next.js + TypeScript + Tailwind + shadcn/ui (Optional Dev UI / Lightweight)"] --> API["FastAPI Modular Monolith (Python + Pydantic v2)"]
    API --> PG["SQLite (Local Zero-Cost Dev) / PostgreSQL (Prod Profile)"]
    API --> OBJ["Local Filesystem Artifact Store (SHA-256 Versioned)"]
    API --> WORKER["In-Process Async Background Worker"]

    WORKER --> ING["1. Safe Ingest & Secret Scanner"]
    ING --> NORM["2. Spec Normalizer (Local $ref Only)"]
    NORM --> DIFF["3. Deterministic Diff Engine (oasdiff Win64 CLI)"]
    ING --> AST["4. Static Consumer Scanner (Tree-sitter AST, CPU)"]

    DIFF --> SLICE["5. Bounded Evidence Slicer"]
    AST --> SLICE
    SLICE --> PROV{"6. Pluggable InferenceProvider"}

    PROV -- "Default / Offline" --> DET["6a. Deterministic-Only Fallback (Zero GPU/RAM)"]
    PROV -- "Optional Local (If Benchmarked)" --> GGUF["6b. llama.cpp Server (Q4_K_M GGUF ~2.55 GiB)"]
    PROV -- "Optional Free Remote GPU" --> EXT["6c. Free External GPU Endpoint (Colab/Kaggle OpenAI-Compatible API)"]

    DET --> CITE["7. Deterministic Citation Verifier & Abstention Gate"]
    GGUF --> CITE
    EXT --> CITE
    CITE --> PG

    API -- "Explicit User Opt-In Only" --> SBX["8. Isolated Patch Verifier (AST/Typecheck + Optional --network=none Container)"]
    SBX --> PG

    subgraph "Offline Training & Evaluation Pipeline (Adaption Cloud + Free External GPU)"
        CORPUS["License-Audited OpenAPI + SDK Corpora"] --> ADP["Adaption SDK (Forge / Blueprint / Expand / raw)"]
        ADP --> AS["Adaption AutoScientist (Qwen3.5-4B SFT, Budget-Gated)"]
        AS --> CHK["Exported .safetensors LoRA Adapter"]
        CHK --> EXT
        CHK --> GGUF
        CHK --> TB["TraceBench Evaluator (Baseline vs. Treatment)"]
    end
```

---

## 2. Target Hardware & Zero-Cost Constraints (M001.1)

- **`[Verified fact]`** **Development Machine:** Windows 11, AMD Ryzen 5 7000 series, **16 GB total system RAM** (shared with integrated AMD Radeon graphics), **no confirmed dedicated GPU**, **$0 external infrastructure budget**.
- **`[Engineering recommendation]`** **Why `vLLM` Is Rejected for Local Execution:**
  - `vLLM` targets Linux + dedicated NVIDIA/ROCm GPUs and cannot run reliably on Windows 11 with integrated graphics and 16 GB shared RAM.
  - Even BF16 weights for `Qwen/Qwen3.5-4B` (~9.3 GB) leave inadequate OS/IDE/database/frontend memory on a 16 GB host.
- **`[Engineering recommendation]`** **Memory Budget Policy on 16 GB Windows 11:**
  - **Deterministic-only profile** (FastAPI + Python worker + `oasdiff.exe` + Tree-sitter + Next.js + SQLite/Postgres): typically `< 2.5–3.5 GB` total project footprint.
  - **Optional `llama-server` quantized profile** (`unsloth/Qwen3.5-4B-GGUF` `Q4_K_M` = `2.55 GiB` or `IQ4_XS` = `2.31 GiB`): requires closing heavy apps and **must** pass M002/M003 latency and LoRA conversion checks before being enabled by default.
  - **Heavy LoRA merging, full-precision evaluation, and batch `TraceBench` runs** should execute on **free external GPUs (Colab/Kaggle)** if used, keeping the Windows laptop fast and responsive.

---

## 3. Stack Assessment & Justified Deviations (M001.1 Updated)

| Layer | Proposed / Revised Component | Verdict | Justification & Hardware-Aligned Adjustments |
|---|---|---|---|
| **Frontend** | Next.js, TypeScript, Tailwind CSS, shadcn/ui | **Accept** | Clear separation of deterministic diff/AST evidence vs. `AI_INFERENCE` predictions and `UNVALIDATED_AI_PATCH` badges across 4 core MVP views. |
| **Backend Core** | Python, FastAPI, Pydantic (v2) | **Accept** | Clean modular monolith; runs natively on Windows 11 CPU with minimal memory overhead. |
| **Deterministic Diff** | **`oasdiff`** (`Apache-2.0` prebuilt Windows x64 binary, SHA-256 pinned) | **Add** | Native Windows execution, zero GPU, deterministic **796** OpenAPI checks ([oasdiff.com](https://www.oasdiff.com/docs/breaking-changes)). |
| **Consumer Scanner** | **Tree-sitter** (`tree-sitter-python`, `tree-sitter-typescript`) static AST | **Add** | Pure CPU C-extension parsing, zero code execution, sub-second per repository slice. |
| **Inference Gateway (REVISED)** | **`InferenceProvider` Interface**: (1) `DeterministicOnlyProvider` (default), (2) optional `LocalLlamaCppProvider` (`llama.cpp` `win-cpu-x64` GGUF), (3) optional `ExternalOpenAICompatibleProvider` (free Colab/Kaggle GPU) | **Revised (Drop mandatory `vLLM`)** | Eliminates Windows 11 / no-GPU / 16 GB RAM failure mode while supporting optional local quantized CPU inference (`2.31–2.55 GiB` GGUF) and optional free external GPU inference via one OpenAI-compatible adapter. |
| **Database & Jobs (REVISED)** | **SQLite + AsyncIO/SQLite Queue (Local Dev Profile)** behind SQLAlchemy/SQLModel repository layer + **PostgreSQL** (`SKIP LOCKED`) compatibility | **Adjusted for 16 GB Dev** | Zero-setup zero-cost local dev without requiring an always-on Docker Postgres daemon on 16 GB Windows 11; clean SQLAlchemy abstraction preserves seamless PostgreSQL promotion when desired. |
| **Artifact Storage** | Local versioned filesystem store (`./data/artifacts` + SHA-256 manifests); optional S3-compatible interface | **Accept (Zero-Cost)** | Zero paid cloud storage; immutable JSONL/Parquet `TraceBench` artifacts and exported `.tgz` adapters. |
| **Patch Verifier** | **Tier 1 (Default, Native Windows):** Static diff safety checks + `ast.parse`/`tsc --noEmit` in temp dir (no execution). **Tier 2 (Opt-in):** Mocked unit tests inside `--network=none` container (if Docker/Podman available) or explicit restricted test runner. | **Adjusted for Windows 11** | Avoids forcing Docker Desktop (heavy WSL2 RAM overhead on 16 GB Windows) just to run static syntax/AST verification, while still forbidding automatic execution of untrusted code. |
| **ML Fine-Tuning** | Adaption SDK + `Qwen/Qwen3.5-4B` (LoRA SFT) | **Accept (Budget-Gated)** | Trained remotely on Adaption infrastructure (`1,000` provisional credit budget); zero local GPU required for training. |
| **Testing & CI** | Pytest, Playwright, GitHub Actions | **Accept** | Uses `MockInferenceProvider` + `DeterministicOnlyProvider` so CI runs cleanly on standard free GitHub Ubuntu runners with zero GPU. |

---

## 4. Modular Monolith Module Layout (Proposed for M002+)

```text
traceguard/
├── backend/
│   ├── app/
│   │   ├── ingest/            # Safe YAML/JSON loader, archive bounds, secret scrubber
│   │   ├── diff_engine/       # Spec normalization + pinned oasdiff CLI wrapper
│   │   ├── consumer_scan/     # Tree-sitter Python/TS AST call-site & field extractor
│   │   ├── slicer/            # Token-budgeted context builder (no full-spec dumping)
│   │   ├── inference/         # InferenceProvider (DeterministicOnly / LlamaCpp / ExternalOpenAI / Mock)
│   │   ├── citation_gate/     # Deterministic JSONPath & file:line verifier + abstention gate
│   │   ├── patch_verifier/    # Tier 1 static patch guard; Tier 2 opt-in isolated sandbox
│   │   ├── reports/           # Deterministic + AI report merger (provenance-tagged)
│   │   └── storage/           # SQLAlchemy (SQLite dev / Postgres prod) + local SHA-256 artifact store
│   └── tests/                 # Pytest unit, security, and contract tests (CPU-only)
├── ml/
│   ├── corpus/                # License-audited APIs.guru + OSS spec/SDK miners
│   ├── adaption_pipeline/     # Adaptive Data / Forge / Blueprint / AutoScientist scripts
│   └── tracebench/            # Dataset builder, leakage auditor, Baseline vs. Treatment eval
└── frontend/                  # Next.js + TypeScript + Tailwind + shadcn/ui
```
