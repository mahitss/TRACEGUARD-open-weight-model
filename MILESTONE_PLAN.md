# TRACEGUARD — Milestone Execution Plan (M001–M005, M001.1 Revised)

**Document ID:** TG-M001-11 (Rev M001.1)  
**Status:** M001.1 Revised Planning Deliverable  
**Date:** 2026-12-07  
**Revision Reason:** Added M001.1 gate, aligned local development milestones to Windows 11 CPU / 16 GB RAM / zero-cost infrastructure, enforced 1,000-credit budget gating with cheapest credible SFT pilot, and restricted `Qwen/Qwen3.5-9B` to unapproved experimental status.

---

## 1. Milestone Roadmap

| Milestone | Objective | Key Deliverables | Exit Gate & Verification |
|---|---|---|---|
| **M001: Discovery & Feasibility Audit** | Validate problem, datasets, models, Adaption platform, benchmark, architecture, and security before coding. | 13 initial M001 deliverables pushed to `main` (`88de7707aefcef4379c142ab27d051da8b6c8bfd`). | **Conditional Approval Received** (Architect requested M001.1 GitHub verification + hardware/credit architecture correction). |
| **M001.1: Architecture Corrections & Repo Verification (CURRENT)** | Confirm GitHub publication, remove local `vLLM`/GPU assumption, establish 1,000-credit budget plan & ADR log. | Updated `MODEL_FEASIBILITY.md`, `INITIAL_SYSTEM_ARCHITECTURE.md`, `MILESTONE_PLAN.md`, `RISK_REGISTER.md` + new `ARCHITECTURE_DECISIONS.md` and `M001_1_VERIFICATION_REPORT.md` pushed to `main`. | **Gate 1B (PO + Principal Architect):** Sign-off on CPU-first architecture, `1,000`-credit SFT pilot plan, and M002 green light. |
| **M002: Deterministic Core, `TraceBench` v1 & Hardware Probe** | Build zero-GPU deterministic diff + Tree-sitter AST pipeline, leakage-free `TraceBench`, and test optional quantized/external inference paths. | (1) `oasdiff` Windows x64 wrapper + safe normalizer + secret scrubber; (2) Tree-sitter Python/TS consumer AST scanner; (3) License-audited `stripe`/`github`/`twilio`/`digitalocean` + filtered `APIs-guru` + **Forge** changelog pipeline; (4) `TraceBench-Dev` & quarantined `TraceBench-Test` with leakage audit; (5) Stock `Qwen/Qwen3.5-4B` baseline eval (via free Colab/Kaggle or `llama.cpp` `Q4_K_M` CPU benchmark) + verify `Qwen/Qwen3.5-4B` in `client.autoscientist.list_models()`. | Pytest passes on Windows 11 CPU; zero `api_family_id` overlap across splits; stock baseline `TraceBench-Test` metrics recorded; `llama.cpp` CPU latency/RAM headroom empirically measured. |
| **M003: Budget-Gated Adaption SFT Pilot & Evaluation** | Execute the cheapest credible SFT experiment on `Qwen/Qwen3.5-4B` within the `1,000`-credit provisional budget and compare Baseline vs. Treatment. | (1) Prepare `~1,000–1,200` effective rows (`processing_mode="raw"` for deterministic/AST pairs + small `estimate=True` adapted/Forge semantic subset + `200–400` `general_rows` replay); (2) Run **1-iteration SFT pilot (`max_iterations=1`)** after reviewing Adaption dashboard Step 5 credit summary; (3) Download `.tgz` LoRA adapter; (4) Evaluate Baseline vs. Treatment on `TraceBench-Test`; (5) Only scale iterations or consider DPO (`>=12K` rows) if remaining credits permit; **do NOT touch `9B` unless explicitly approved by PO & Architect**. | Treatment evaluated head-to-head against stock `Qwen/Qwen3.5-4B` on held-out `TraceBench-Test` (Classification F1, Consumer Impact Accuracy, Citation Precision, Abstention Accuracy, Patch Validity) with exact Adaption credit spend logged. |
| **M004: Modular Monolith App & Optional Quantized/External Serving** | Ship TRACEGUARD FastAPI + SQLite/Postgres + Next.js app that works seamlessly on Windows 11 CPU (`DeterministicOnlyProvider` default) plus optional `llama.cpp` / external free GPU endpoint. | (1) FastAPI backend + async worker + `InferenceProvider` (`DeterministicOnly`, `LlamaCpp`, `ExternalOpenAI`, `Mock`); (2) Citation verifier & abstention gate; (3) Tier-1 static patch verifier (plus optional Tier-2 sandbox if Docker available); (4) Next.js + Tailwind + shadcn/ui UI; (5) Optional LoRA-to-GGUF conversion / free Colab demo notebook. | Pytest + security suite (YAML bomb, external `$ref` SSRF, prompt injection, path traversal) + Playwright E2E pass on Windows 11 CPU and GitHub Actions CI with zero GPU. |
| **M005: Hardening, Open-Weight Release & Submission** | Final audit, reproducible artifacts, Hugging Face dataset/adapter release, and submission package. | (1) Publish license-clean `TraceBench` / training dataset + `Qwen/Qwen3.5-4B` LoRA adapter (`Apache-2.0`) on Hugging Face with complete cards; (2) Final CI green run; (3) Final verified evaluation & budget report. | All CI checks pass; zero leaked keys; HF artifact hashes match exported `.tgz` and `TraceBench` manifests. |

---

## 2. Hard Gating Rules

- **`[Engineering recommendation]`** **NO M002 code implementation, NO training jobs, NO deployments, and ZERO Adaption credit expenditure until M001.1 is approved.**
- **`[Engineering recommendation]`** **Never launch AutoScientist without first (a) verifying `Qwen/Qwen3.5-4B` via `autoscientist.list_models()`, (b) running `estimate=True` on any paid `datasets.*` call, and (c) inspecting the Adaption dashboard order summary for `max_iterations=1` SFT credit cost.**
- **`[Engineering recommendation]`** **`Qwen/Qwen3.5-9B` is blocked unless explicitly authorized in writing by Product Owner and Principal Architect.**
