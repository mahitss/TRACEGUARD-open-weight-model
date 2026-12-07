# TRACEGUARD — M001.1 Verification & Architecture Correction Report

**Document ID:** TG-M001.1-REP  
**Project:** TRACEGUARD (`https://github.com/mahitss/TRACEGUARD-open-weight-model`)  
**Milestone:** M001.1 — Architecture Corrections & Repository Verification  
**Date:** 2026-12-07  
**Status:** Ready for M002 Approval  

---

## 1. Executive Summary

M001.1 resolves both conditions raised during Principal Architect review:
1. **GitHub Publication Verified:** Diagnosed and fixed the stalled GitHub push (`task-161` had hung awaiting GitHub credentials in a non-interactive background shell), completed official GitHub CLI device authentication (`mahitss`), pushed all 13 initial M001 deliverables non-destructively to `main` at commit `88de7707aefcef4379c142ab27d051da8b6c8bfd`, and verified all 13 files directly via the GitHub REST API.
2. **Architecture & Budget Corrected:** Eliminated the unrealistic local `vLLM`/dedicated-GPU requirement for our **Windows 11, AMD Ryzen 5 7000 series, 16 GB RAM, integrated AMD Radeon, zero-cost** environment; replaced it with a deterministic-first modular monolith + pluggable `InferenceProvider`; and established a credit-protected SFT pilot under the **`1,000`-credit** provisional budget keeping **`Qwen/Qwen3.5-4B`** as primary candidate (subject to platform verification) and **`Qwen/Qwen3.5-9B`** strictly as an unapproved experimental alternative.

---

## 2. Task 1 — GitHub Publication Audit & Resolution

### 2.1 Root-Cause Diagnosis of Prior Empty Repo
- **`[Verified fact]`** Initial local commit `88de7707aefcef4379c142ab27d051da8b6c8bfd` succeeded locally, but background push task `task-161` stalled because:
  1. `gh auth status` reported no authenticated GitHub hosts (`You are not logged into any GitHub hosts`).
  2. `cmdkey /list` showed no cached GitHub credentials in Windows Credential Manager and `C:\Users\pc\.ssh` contained only `known_hosts`.
  3. Non-interactive background execution prevented a GUI credential pop-up from appearing.

### 2.2 Resolution & Non-Destructive Push Verification
- **`[Verified fact]`** Completed documented GitHub CLI OAuth device flow (`gh auth login --hostname github.com --git-protocol https --web`) as user `mahitss`, configured `gh auth setup-git`, and executed `git push -u origin main` cleanly with exit code `0` (zero force-pushing; zero history rewrites).
- **`[Verified fact]`** **Verified Local Git & Remote State (Before M001.1 Edits):**
  - **Branch:** `main` tracking `origin/main`
  - **Configured Remote:** `https://github.com/mahitss/TRACEGUARD-open-weight-model.git`
  - **Verified Remote Commit SHA (Initial M001 Publication):** `88de7707aefcef4379c142ab27d051da8b6c8bfd`
  - **Commit Message:** `docs(m001): add principal engineering discovery and feasibility audit`
  - **GitHub API Verification (`gh api repos/mahitss/TRACEGUARD-open-weight-model/contents`):** Confirmed all **13** M001 files present on `main`:
    1. `ADAPTION_PLATFORM_MAPPING.md` (`8,066` bytes)
    2. `BENCHMARK_DESIGN.md` (`9,553` bytes)
    3. `COMPETITOR_ANALYSIS.md` (`6,876` bytes)
    4. `DATASET_FEASIBILITY.md` (`10,870` bytes)
    5. `INITIAL_SYSTEM_ARCHITECTURE.md` (`7,360` bytes)
    6. `MILESTONE_PLAN.md` (`3,843` bytes)
    7. `MODEL_FEASIBILITY.md` (`10,389` bytes)
    8. `MVP_REQUIREMENTS.md` (`6,224` bytes)
    9. `PROBLEM_VALIDATION.md` (`9,220` bytes)
    10. `PROJECT_CHARTER.md` (`6,687` bytes)
    11. `RESEARCH_SOURCES.md` (`7,927` bytes)
    12. `RISK_REGISTER.md` (`6,056` bytes)
    13. `THREAT_MODEL.md` (`6,965` bytes)

*(Note: After committing and pushing M001.1 revisions cleanly on top of `88de7707aefcef4379c142ab27d051da8b6c8bfd`, the new head SHA and updated 15-file tree on `main` are verified again via GitHub API and reported in the M001.1 completion summary.)*

---

## 3. Task 2 — Runtime Architecture Correction Summary

- **`[Engineering recommendation]`** Target dev environment (**Windows 11, AMD Ryzen 5 7000, 16 GB RAM, integrated Radeon graphics, no dedicated GPU, $0 infra**) now drives all runtime choices:
  1. **Deterministic Analysis Without a GPU:** `oasdiff` (Windows x64 binary) + Tree-sitter Python/TS AST scanner + deterministic citation verifier run natively on CPU (`< 2.5–3.5 GB` total project footprint with SQLite dev profile).
  2. **Model Training Through Adaption:** Offloaded completely to Adaption cloud (`AutoScientist`), requiring zero local GPU.
  3. **Removed Local `vLLM` Assumption:** Replaced `vLLM` with a pluggable `InferenceProvider` contract (`DeterministicOnlyProvider` default, `LocalLlamaCppProvider` optional, `ExternalOpenAICompatibleProvider` optional, `MockInferenceProvider` for CI).
  4. **Optional Quantized Local Inference (`llama.cpp`):** `unsloth/Qwen3.5-4B-GGUF` `Q4_K_M` (`2.55 GiB`) / `IQ4_XS` (`2.31 GiB`) + `ggml-org/llama.cpp` `win-cpu-x64` (`b13046`) are documented strictly as an **opt-in path** pending M002/M003 verification of LoRA-to-GGUF conversion on multimodal `Qwen3_5ForConditionalGeneration` and real CPU latency on 16 GB RAM.
  5. **Optional Free External GPU Inference:** Supported via `ExternalOpenAICompatibleProvider` pointing to an optional free Colab T4 / Kaggle notebook strictly for batch `TraceBench` evaluation or live demos — never mandatory.
  6. **Deterministic-Only Fallback:** Guaranteed first-class execution path when any model backend is offline or disabled.

---

## 4. Task 3 — Credit & Model Constraints Analysis (`1,000`-Credit Provisional Budget)

- **`[Verified fact]`** **Credit Transparency Gap:** `datasets.adapt`, `augment`, `translate`, `localize`, `extend_trajectories`, and `invent` support `estimate=True` (`expand` = `1 credit / 100 rows`; multimodal `creditMultiplier` = `10 credits / 100 output rows`; `get_preprocessing_credits` quotes Forge page extraction) ([Configure Adaptive Data](https://docs.adaptionlabs.ai/adaptive-data/configure-adaptive-data/), [Datasets API](https://docs.adaptionlabs.ai/api/resources/datasets/)). However, **`autoscientist.create` has NO API `estimate=True` mode** ([MCP Docs](https://docs.adaptionlabs.ai/tools/mcp/)); training credit cost is only revealed in the Adaption web app Step 5 order summary prior to confirmation ([AutoScientist Walkthrough](https://docs.adaptionlabs.ai/runbooks/autoscientist-app-walkthrough/)).
- **`[Engineering recommendation]`** **Cheapest Credible SFT Experiment (Zero Credits Spent Yet):**
  - **Primary Model:** `Qwen/Qwen3.5-4B` (`Apache-2.0`, `train_with_reasoning: true`, `warm_start: yes`), verified via `autoscientist.list_models()` before launch.
  - **Experimental Alternative Status:** `Qwen/Qwen3.5-9B` is explicitly locked as an **unapproved experimental alternative** (no spend without explicit PO + Architect approval).
  - **Minimal-Spend SFT Protocol:**
    1. Upload ~`800–1,000` deterministic/AST-sliced training rows via **`processing_mode="raw"`** (`0` adaptation credits).
    2. Use `estimate=True` first for a small (~`200` row) **Forge** + **Adaptive Data (`Blueprint` + `reasoning_traces`)** semantic/changelog slice + ~`200–400` `general_rows` replay (`2–4` Expand credits) to meet AutoScientist's hard **`1,000`-row SFT minimum**.
    3. Launch AutoScientist with **`max_iterations=1`** (lowest valid setting in `1–5`), inspecting `recommend_hyperparams()` and the **Adaption app Step 5 order summary** before confirming spend.
    4. Defer DPO (`>=12,000` rows minimum) and multi-iteration searches unless remaining credits clearly support them.

---

## 5. Task 4 — M001.1 Documentation Change Log

| File | Action | Reason for Change |
|---|---|---|
| [MODEL_FEASIBILITY.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/MODEL_FEASIBILITY.md) | **Updated** | Removed local `vLLM` requirement; verified `unsloth/Qwen3.5-4B-GGUF` (`2.31–2.55 GiB`) + `llama.cpp` Windows builds; added `1,000`-credit budget & cheapest credible SFT pilot; marked `Qwen/Qwen3.5-9B` as unapproved experimental alternative. |
| [INITIAL_SYSTEM_ARCHITECTURE.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/INITIAL_SYSTEM_ARCHITECTURE.md) | **Updated** | Replaced `vLLM` box with pluggable `InferenceProvider` (`DeterministicOnly` default + optional `LlamaCpp` + optional free `ExternalOpenAI` + CI `Mock`); adjusted dev storage to SQLite-first (Postgres-compatible) & two-tier patch verifier for Windows 11 16 GB RAM. |
| [MILESTONE_PLAN.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/MILESTONE_PLAN.md) | **Updated** | Inserted M001.1 gate; added M002 `list_models()` & Windows CPU GGUF benchmark checks; converted M003 to a credit-gated `1,000–1,200`-row `max_iterations=1` SFT pilot; blocked unapproved `9B` escalation. |
| [RISK_REGISTER.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/RISK_REGISTER.md) | **Updated** | Updated R-04 (`9B` unapproved), R-05 (`1,000`-credit cap), R-07/R-09 (Windows 11 no-GPU / no-`vLLM` design), and added R-11 (hybrid LoRA-to-GGUF conversion) & R-12 (16 GB RAM contention). |
| [RESEARCH_SOURCES.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/RESEARCH_SOURCES.md) | **Updated** | Added verified URLs for `unsloth/Qwen3.5-4B-GGUF`, `ggml-org/llama.cpp` releases, and `mahitss/TRACEGUARD-open-weight-model`. |
| [ARCHITECTURE_DECISIONS.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/ARCHITECTURE_DECISIONS.md) | **Added** | Formalized ADR-001 through ADR-008 locking hardware, deterministic-first, pluggable inference, budget, model, and leakage decisions. |
| [M001_1_VERIFICATION_REPORT.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/M001_1_VERIFICATION_REPORT.md) | **Added** | Audited Task 1 GitHub diagnostics & verification, Task 2 hardware revisions, Task 3 credit feasibility, and change log. |

---

## 6. Unresolved Blockers & Items Awaiting M002 Approval

1. **`[Unverified assumption]`** **Actual AutoScientist Iteration Credit Cost:** Exact credits charged by AutoScientist per iteration for `Qwen/Qwen3.5-4B` on `~1,000–1,200` rows cannot be queried via `estimate=True` in the SDK and must be verified on the Adaption app Step 5 confirmation screen during M003 (after M002 prep).
2. **`[Unverified assumption]`** **Confirmed Bonus Credits & Challenge Rules:** Exact Adaption Adaptive Intelligence Challenge 2026 bonus credit grant, deadline, and whether external free Colab/Kaggle GPU LoRA fallback is allowed if credits exhaust.
3. **`[Unverified assumption]`** **Runtime Model Availability (`Qwen/Qwen3.5-4B`):** Requires live `client.autoscientist.list_models()` check once `ADAPTION_API_KEY` is configured in M002/M003.
4. **`[Unverified assumption]`** **Local Quantized LoRA-to-GGUF & CPU Latency:** Must be benchmarked on the target Ryzen 5 7000 / 16 GB Windows 11 machine in M002/M003 before enabling `LocalLlamaCppProvider` for demos.
5. **M002 Approval Gate:** Waiting on Product Owner & Principal Architect approval of M001.1 revisions (`ADR-001`–`ADR-008`) before starting M002 code or data collection.
