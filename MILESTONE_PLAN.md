# TRACEGUARD — Milestone Execution Plan (M001–M005)

**Document ID:** TG-M001-11  
**Status:** M001 Planning Deliverable  
**Date:** 2026-12-07  

---

## 1. Milestone Roadmap

| Milestone | Objective | Key Deliverables | Exit Gate & Verification |
|---|---|---|---|
| **M001: Discovery & Feasibility Audit (CURRENT)** | Validate problem, datasets, models, Adaption platform, benchmark, architecture, and security **before coding**. | All 13 M001 Markdown deliverables + verified source bibliography + explicit PO decision requests. | **Gate 1 (PO + Principal Architect):** Mahit approves architecture, dataset plan, `Qwen/Qwen3.5-4B` primary choice, and competition constraints. |
| **M002: Deterministic Core & `TraceBench` v1** | Build reproducible data pipeline, deterministic OpenAPI diff + AST scanner, and leakage-free `TraceBench`. | (1) `oasdiff` wrapper + spec normalizer + secret scrubber; (2) Tree-sitter Python/TS AST consumer scanner; (3) License-audited corpus pipeline (`stripe`, `github`, `twilio`, `digitalocean` + filtered `APIs-guru` + **Forge** changelog extractor); (4) `TraceBench-Dev` & quarantined `TraceBench-Test` with human verification + sandbox execution oracles + automated leakage audit script. | Pytest passes on normalizer/AST/scrubber; zero `api_family_id` overlap across splits; Cohen's $\kappa$ measured on dual-annotated subset; baseline stock `Qwen/Qwen3.5-4B` benchmark scores recorded. |
| **M003: Adaption Post-Training & Benchmark Evaluation** | Train custom open-weight model via Adaption and rigorously benchmark against stock baseline. | (1) Adaptive Data dataset prep with **Blueprint** constraints (`prompt_rephrase=False`, `reasoning_traces=True`) + **Visualize** audit; (2) Credit-estimated SFT run (`estimate=True` on data steps) via `AutoScientist` on `Qwen/Qwen3.5-4B` (`max_iterations=2-3`); (3) Optional Stage-2 DPO if `>=12K` valid preference pairs and credits allow; (4) Head-to-head `TraceBench-Test` evaluation (Baseline vs. Treatment); escalate to `Qwen/Qwen3.5-9B` only if 4B misses target patch validity. | Treatment demonstrates reproducible metric gains over Baseline on held-out `TraceBench-Test` (Classification F1, Consumer Impact Accuracy, Citation Precision, Abstention Accuracy, Sandbox Patch Pass@1) with exported `.safetensors` adapter. |
| **M004: Modular Monolith App & Isolated Sandbox** | Ship end-to-end TRACEGUARD web app, API, and sandbox patch verifier. | (1) FastAPI modular monolith + Postgres `SKIP LOCKED` job worker + local `vLLM` gateway; (2) Deterministic citation verifier & abstention gate; (3) Network-disabled container sandbox for opt-in patch validation; (4) Next.js + Tailwind + shadcn/ui frontend (upload, deterministic vs. AI report, unified diff viewer, `TraceBench` dashboard). | Pytest + security tests (YAML bomb, external `$ref` SSRF, prompt injection, path traversal) pass; Playwright E2E passes; full workflow runs cleanly with deterministic fallback when `vLLM` is offline. |
| **M005: Hardening, Open-Weight Release & Submission** | Final audit, reproducible artifacts, model/dataset publication, and demo packaging. | (1) Publish license-clean `TraceBench` / training dataset & LoRA weights on Hugging Face with complete model/dataset cards; (2) Final GitHub Actions CI green run; (3) Reproducible evaluation report & competition submission bundle. | All CI checks pass; zero leaked credentials; external Hugging Face artifacts match exported SHA-256 hashes. |

---

## 2. Hard Gating Rule

- **`[Engineering recommendation]`** **NO M002 implementation begins until Product Owner (Mahit) signs off on M001 exit decisions.**
- **`[Engineering recommendation]`** **Never launch AutoScientist training (M003) before M002's `TraceBench` leakage audit passes** and credit estimates for `datasets.adapt` / `datasets.augment` are reviewed.
