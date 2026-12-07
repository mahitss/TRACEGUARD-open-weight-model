# TRACEGUARD — M003 Cost & Infrastructure Plan

**Milestone:** M003 Readiness & Research Validation  
**Hardware Constraint:** Windows 11, AMD Ryzen 5 7000 series CPU, 16 GB RAM, integrated Radeon graphics, **$0 external infra budget**.  
**Date:** 2026-12-08

---

## 1. Confirmed vs. Unconfirmed Credit & Pricing Inventory

### A. Confirmed Adaption Documentation Rates (`docs.adaptionlabs.ai`)
- **`processing_mode="raw"` Ingestion (`datasets.upload_file`):** Bypasses Adaptive Data generation (`0` adaptation credits consumed).
- **Pre-Run Cost Quotes (`estimate=True`):** Supported by `datasets.adapt`, `datasets.augment`, `translate`, `localize`, `extend_trajectories`, and `invent` before spending credits; Forge exposes `datasets.get_preprocessing_credits` before `launch_preprocessing`.
- **`expand` Rate (`configure-adaptive-data/index.md`):** **`1 credit per 100 rows`**, rounded up, applied on top of adaptation charges.
- **Image Multimodal Multiplier (`adapt/index.md`):** **`10 credits per 100 output rows`** when image context is enabled (does **not** apply to our text-only JSON/code workflow).
- **Hosted Responses API Catalog (`inference-stacks/models/index.md`):** Rates apply only to Adaption's listed catalog models (e.g., `qwen3.8-27b`: `0.039` input / `1.25` output credits per 1M tokens) and do **not** cover custom downloaded AutoScientist LoRA checkpoints.

### B. Unconfirmed Costs & Account Unknowns (Cannot Be Fabricated)
- **AutoScientist SFT Training Cost:** **`autoscientist.create` has NO `estimate=True` parameter.** No fixed per-row or per-GPU-hour table is published in `docs.adaptionlabs.ai`; actual credit charge appears interactively in **Web App Step 5 ("Confirm your optimization choices")** before clicking launch.
- **Mahit's Live Account Balance & Bonus Credits:** Unverified (`0` credits spent; account login/API key required from PO).

---

## 2. Bounded Minimum-Cost SFT Pilot Budget Strategy

1. **Zero-Credit Dataset Preparation (`0`–`50` estimated credits):**
   - Generate deterministic AST+diff training rows and `v1/v2` sandbox fixtures locally on CPU (`$0`).
   - Upload pre-formatted prompt/completion/reasoning rows using `processing_mode="raw"` (`0` adaptation credits).
   - If optional semantic changelog rows (~`200` rows via Forge/Adapt + `Blueprint`) or `200` `general_rows` replay (`2` Expand credits) are used, run `estimate=True` and `get_preprocessing_credits()` first and stop if total prep quote exceeds **`150` credits**.
2. **Single-Iteration SFT Pilot (`max_iterations = 1`):**
   - Run `recommend_hyperparams(dataset_id=..., model="Qwen/Qwen3.5-4B")` (free, launches nothing).
   - Inspect exact training + augmentation quote on **Step 5 of the Adaption Web UI** for `~1,000–1,200` effective rows at `max_iterations = 1` (`1–5` allowed range; overrides default `3`).
   - Proceed ONLY if Step 5 total sits comfortably within verified available credits (retaining reserve for validation/iteration). Never run 12K-row DPO (`alignment`) in Phase 1.

---

## 3. Zero-Cost Serving, Evaluation & CPU Fallback Plan

| Component | Target Environment | Cost | Feasibility Notes & Constraints |
| --- | --- | --- | --- |
| **Deterministic Engine + API + AST + Security** | Windows 11 16 GB Laptop (CPU) | **`$0`** | Runs natively today (`DeterministicOnlyProvider`); `< 1s/case`, `46/46` pytest passing. Mandatory product core requires **zero GPU**. |
| **Stock Base & Tuned LoRA Batch Evaluation** | Free External GPU (Google Colab T4 16 GB VRAM or Kaggle P100/T4) | **`$0`** | Loads `Qwen/Qwen3.5-4B` (`Qwen3_5ForConditionalGeneration`) in BF16/4-bit + exported `.tgz` LoRA adapter for reproducible evaluation of Arm 1 vs Arm 2 against `TraceBench-Test`, pushing results via `ExternalOpenAICompatibleProvider` if live demoed. |
| **Optional Local Quantized CPU Inference** | Windows 11 16 GB (`llama.cpp` `win-cpu-x64`) | **`$0`** | Base `unsloth/Qwen3.5-4B-GGUF` (`Q4_K_M` = `2.55 GiB`, `IQ4_XS` = `2.31 GiB`) fits 16 GB RAM, **but** PEFT merge / `convert_lora_to_gguf.py` for hybrid `qwen3_5` must run on free Colab GPU (too large for BF16 merge on 16 GB host) and CPU tokens/sec remains to be benchmarked in M003+. |
| **Fallback When Credits or GPUs Are Unavailable** | Windows 11 CPU Only | **`$0`** | App and CI stay 100% functional via `DeterministicOnlyProvider` (structural `oasdiff` diff + Tree-sitter AST + verified citations + calibrated abstention), with honest `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` reporting and zero paid API calls. If Adaption credits prove insufficient, dataset expansion + PEFT/TRL open-source LoRA on free Colab/Kaggle T4 serves as zero-credit fallback (subject to HackCulture rules verification). |
