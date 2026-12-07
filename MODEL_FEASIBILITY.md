# TRACEGUARD — Model Feasibility Assessment (M001.1 Revised)

**Document ID:** TG-M001-05 (Rev M001.1)  
**Status:** M001.1 Revised Deliverable  
**Date:** 2026-12-07  
**Revision Reason:** Corrected local runtime assumptions for Windows 11 CPU/16 GB RAM (no dedicated GPU), added 1,000-credit provisional Adaption budget plan with cheapest credible SFT design, and explicitly designated `Qwen/Qwen3.5-9B` as an unapproved experimental alternative.

---

## 1. Candidate Open-Weight Models & Adaption Support Matrix

Direct verification against `docs.adaptionlabs.ai/autoscientist/supported-models/` and the Hugging Face Hub API establishes exact parameters, licensing, and AutoScientist constraints for candidate models under 10B parameters ("Tiny AutoScientist" tier) ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/), [AutoScientist Page](https://adaptionlabs.ai/auto-scientist)):

| Candidate Model | HF Repo / Verified Parameters | License & Gating | AutoScientist Support | SFT / DPO Context | `training_type` | Reasoning Support (`train_with_reasoning`) | `warm_start` | Min Rows | Status in TRACEGUARD |
|---|---|---|---|---|---|---|---|---|---|
| **Qwen 3.5 4B** | [`Qwen/Qwen3.5-4B`](https://huggingface.co/Qwen/Qwen3.5-4B) (`4,659,865,088` params; `Qwen3_5ForConditionalGeneration`; hidden=2560, 32 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Multimodal track) | 131,072 / 65,536 | `lora` only | **Yes (`true`)** | **Yes** | 1,000 (SFT) / 12,000 (DPO) | **Primary Candidate** *(subject to platform verification)* |
| **Qwen 3.5 9B** | [`Qwen/Qwen3.5-9B`](https://huggingface.co/Qwen/Qwen3.5-9B) (`9,653,104,368` params; hidden=4096, 32 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Multimodal track) | 65,536 / 49,152 | `lora` only | **No (`false`)** | **Yes** | 1,000 (SFT) / 12,000 (DPO) | **Unapproved Experimental Alternative** *(requires explicit PO & Architect approval)* |
| **Qwen 3.5 0.8B** | [`Qwen/Qwen3.5-0.8B`](https://huggingface.co/Qwen/Qwen3.5-0.8B) (`873,438,784` params; hidden=1024, 24 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Text track) | 131,072 / 131,072 | `lora` only | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) | Smoke-test / extreme low-RAM reference only |
| **Gemma 3 4B Instruct** | [`google/gemma-3-4b-it`](https://huggingface.co/google/gemma-3-4b-it) (`4,300,079,472` params) | `gemma` custom (`gated: manual`) | **Yes** | 131,072 / 65,536 | `lora`, `full` | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) | Rejected for primary (gated custom license) |
| **Llama 3.2 3B Instruct** | [`meta-llama/Llama-3.2-3B-Instruct`](https://huggingface.co/meta-llama/Llama-3.2-3B-Instruct) (`3,212,749,824` params) | `llama3.2` custom (`gated: manual`) | **Yes** | 131,072 / 65,536 | `lora`, `full` | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) | Rejected for primary (gated custom license) |
| **Mistral 7B Instruct v0.2** | [`mistralai/Mistral-7B-Instruct-v0.2`](https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.2) (`7,241,732,096` params) | `Apache-2.0` (`gated: False`) | **Yes** | 32,768 / 32,768 | `lora` only | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) | Not selected (smaller ctx, no reasoning/warm_start) |
| **Qwen3-4B / Qwen2.5-Coder-7B / Phi-4-mini** | [`Qwen/Qwen3-4B`](https://huggingface.co/Qwen/Qwen3-4B), [`Qwen/Qwen2.5-Coder-7B-Instruct`](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct), [`microsoft/Phi-4-mini-instruct`](https://huggingface.co/microsoft/Phi-4-mini-instruct) | `Apache-2.0` / `MIT` | **Not listed** on AutoScientist | N/A | N/A | N/A | N/A | N/A | Out of AutoScientist native scope |

---

## 2. Evaluation of `Qwen/Qwen3.5-4B` as Primary Candidate

- **`[Verified fact]`** **Architecture & Context:** `Qwen/Qwen3.5-4B` uses a hybrid Gated DeltaNet linear attention + Gated Attention architecture across 32 layers (`hidden_size=2560`, `262,144` max context; `131,072` SFT / `65,536` DPO on AutoScientist) under **Apache-2.0** licensing ([Qwen/Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B), [Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
- **`[Verified fact]`** **Unique AutoScientist Fit:** Among `<10B` models listed in `docs.adaptionlabs.ai/autoscientist/supported-models/`, **`Qwen/Qwen3.5-4B` is the ONLY model supporting `train_with_reasoning: true`, `warm_start: yes`, `131K` SFT context, and ungated `Apache-2.0` weights** ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
- **`[Verified fact]`** **Multimodal Base & Platform Verification Gate:** Adaption categorizes `Qwen/Qwen3.5-4B` under **SFT / Alignment (multimodal)** (`Qwen3_5ForConditionalGeneration`). AutoScientist docs require adapters to match the full vision-language architecture (`"For vision-language bases, an adapter trained on a text-only load of the model has different layer names and is rejected"`) ([Train from your checkpoint](https://docs.adaptionlabs.ai/autoscientist/train-from-your-checkpoint/)). Before launching training in M003, `client.autoscientist.list_models()` and `recommend_hyperparams()` MUST verify runtime availability of `Qwen/Qwen3.5-4B` on our Adaption account.
- **`[Research finding]`** **Capacity Risk & `Qwen/Qwen3.5-9B` Policy:** AutoScientist's troubleshooting docs note: *"Flat or negative win rate: use at least a 7–8B model"* ([AutoScientist App Walkthrough](https://docs.adaptionlabs.ai/runbooks/autoscientist-app-walkthrough/)). However, under M001.1 governance, **`Qwen/Qwen3.5-9B` remains an unapproved experimental alternative**: it consumes significantly more compute/RAM at inference and cannot be trained or served without explicit Product Owner and Principal Architect approval after 4B results are observed.

---

## 3. Critical Scientific Caveat: Structural Diffing ≠ Consumer Impact Prediction

- **`[Engineering recommendation]`** Structural diff accuracy does **not** prove downstream consumer impact accuracy. Predicting consumer breakage requires grounding in static consumer call-site ASTs (`file:line`, HTTP method/path, payload keys, accessed response fields) and calibrated abstention when usage is dynamic. TRACEGUARD keeps structural diffing (`oasdiff`) and AST extraction (`Tree-sitter`) strictly deterministic, reserving `Qwen/Qwen3.5-4B` for semantic adjudication, consumer impact reasoning, and patch synthesis.

---

## 4. Local Development Hardware Constraints & Quantized / External Inference Feasibility

- **`[Verified fact]`** **Target Dev Hardware Profile (M001.1):** Windows 11, AMD Ryzen 5 7000 series CPU, **16 GB system RAM**, integrated AMD Radeon graphics, **no confirmed dedicated GPU**, **zero-cost infrastructure requirement**.
- **`[Engineering recommendation]`** **Correction from M001 (`vLLM` Removed as Local Requirement):**
  - BF16 `Qwen/Qwen3.5-4B` weights alone (`4.66B` params ≈ `9.3 GB`) plus KV cache and Windows 11 OS memory leave **insufficient RAM headroom** for local `vLLM` serving, and `vLLM` is not a native Windows CPU/integrated-Radeon runtime. **We do NOT assume `vLLM` can run efficiently (or at all) on this development machine.**
- **`[Verified fact]`** **Verified CPU-Friendly Quantized Footprint (`GGUF` + `llama.cpp`):**
  - Community `Apache-2.0` GGUF quantizations exist for `Qwen/Qwen3.5-4B` at [`unsloth/Qwen3.5-4B-GGUF`](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF): `Qwen3.5-4B-Q4_K_M.gguf` (`2,740,937,888` bytes / **2.55 GiB**) and `Qwen3.5-4B-IQ4_XS.gguf` (`2,477,053,088` bytes / **2.31 GiB**).
  - Official [`ggml-org/llama.cpp`](https://github.com/ggml-org/llama.cpp/releases) publishes prebuilt Windows x64 binaries (`llama-b13046-bin-win-cpu-x64.zip` for CPU and `llama-b13046-bin-win-vulkan-x64.zip` for optional Vulkan testing).
- **`[Unverified assumption]`** **LoRA-to-GGUF & CPU Latency Verification Needed:** While base `Qwen3.5-4B` GGUFs fit inside 16 GB Windows RAM (~2.6 GiB model + KV cache), **two practical risks remain unverified until M002/M003 testing**: (1) converting/merging AutoScientist's multimodal LoRA adapter (`adapter_model.safetensors` on `Qwen3_5ForConditionalGeneration`) into a GGUF/LoRA bundle for `llama.cpp`, since merging BF16 weights locally on 16 GB RAM may exceed memory (requiring merge inside a free Colab/Kaggle notebook instead), and (2) actual tokens/sec latency on Ryzen 5 7000 CPU/iGPU for 4K–8K context slices.
- **`[Engineering recommendation]`** **Three-Mode Inference Contract:**
  1. **Default Mode (Always Works Locally, 0 GB Model RAM):** `DeterministicOnlyProvider` (`oasdiff` + Tree-sitter AST + deterministic citation/policy report).
  2. **Optional Quantized Local Mode:** `LocalLlamaCppProvider` (`llama-server` OpenAI-compatible localhost HTTP with `Q4_K_M`/`IQ4_XS` GGUF) — enabled **only** if M002/M003 hardware testing confirms clean LoRA conversion and acceptable latency on Windows 11 16 GB RAM.
  3. **Optional Free External GPU Mode:** `ExternalOpenAICompatibleProvider` pointing to an optional free external GPU runtime (e.g., Google Colab free T4 or Kaggle GPU running `Transformers`/`PEFT` or `vLLM` for batch `TraceBench` evaluation or live demos) — strictly optional, never mandatory for dev/CI.

---

## 5. Adaption Credit Feasibility & Cheapest Credible SFT Plan (`1,000`-Credit Provisional Budget)

- **`[Engineering recommendation]`** **Provisional Budget:** **`1,000` initial Adaption credits** (plus any confirmed bonus credits). **Zero training or credit-spending jobs are launched in M001/M001.1.**
- **`[Verified fact]`** **Documented Adaption Credit Mechanics (`docs.adaptionlabs.ai`):**
  - **Pre-run `estimate=True` Available:** `datasets.adapt`, `datasets.augment`, `datasets.translate`, `datasets.localize`, `datasets.extend_trajectories`, and `datasets.invent` accept `estimate=True` (zero-cost quote) ([Datasets API](https://docs.adaptionlabs.ai/api/resources/datasets/)). `datasets.get_preprocessing_credits` (Forge) quotes page extraction costs before `launch_preprocessing` ([Unstructured Docs](https://docs.adaptionlabs.ai/runbooks/processing-unstructured-documents/)).
  - **Documented Fixed Rates:** `expand` (`similar_rows` / `domain_rows` / `general_rows`) costs **1 credit per 100 rows**, rounded up, on top of adaptation; multimodal runs apply a `creditMultiplier` of **10 credits per 100 output rows** ([Configure Adaptive Data](https://docs.adaptionlabs.ai/adaptive-data/configure-adaptive-data/), [Datasets API](https://docs.adaptionlabs.ai/api/resources/datasets/)).
  - **Unquoted AutoScientist Training:** **`autoscientist.create` has NO `estimate=True` API parameter** ([MCP Docs](https://docs.adaptionlabs.ai/tools/mcp/)). AutoScientist's per-run training credit cost is NOT published as a flat formula in docs; instead, the **Adaption web app Step 5 ("Confirm your optimization choices") displays the separated order summary** for domain expansion, diversity expansion, and AutoScientist training before confirmation ([AutoScientist App Walkthrough](https://docs.adaptionlabs.ai/runbooks/autoscientist-app-walkthrough/)).
- **`[Verified fact]`** **Documented Minimum Training Dataset Requirements:**
  - SFT (`instruction`) minimum: **`1,000` effective rows** (recommended quality target: `20,000` rows; DPO `alignment` hard minimum: **`12,000` effective preference pairs**) ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/), [Running AutoScientist](https://docs.adaptionlabs.ai/autoscientist/running-autoscientist/)).
- **`[Engineering recommendation]`** **Cheapest Credible SFT Experiment (Budget-Protected Protocol):**
  1. **Maximize `processing_mode="raw"` for Deterministic-Grounded Rows (0 Adaptation Credits):** `client.datasets.upload_file(..., processing_mode="raw")` ingests pre-curated local prompt/completion rows directly for AutoScientist SFT without invoking paid Adaptive Data generation ([Run on non-adapted data](https://docs.adaptionlabs.ai/autoscientist/run-on-non-adapted-data/)). Reserve paid `datasets.adapt` (`Blueprint` + `reasoning_traces`) and `Forge` strictly for a small, high-value semantic/changelog subset (e.g., `200–400` rows), verifying `estimate=True` and `get_preprocessing_credits` before every paid data call.
  2. **Target the Exact SFT Minimum (`~1,000–1,200` Effective Rows):** Combine ~`800–1,000` curated TRACEGUARD rows (`raw` + compact `adapt` semantic subset) with `200–400` `general_rows` replay (`2–4` credits for Expand) to satisfy AutoScientist's `1,000`-row SFT minimum without paying for `20,000`-row generation or `12,000`-row DPO.
  3. **Run `max_iterations=1` First (`1`–`5` valid range):** Override `max_iterations` from default `3` down to **`1`** on the initial SFT validation run, inspect `recommend_hyperparams()` first, and verify the exact credit charge in the **Adaption app Step 5 order summary** before confirming!
  4. **Gate Subsequent Runs:** Only expand to `max_iterations=2–3`, larger dataset mixtures, or DPO (`>=12,000` rows) if remaining credits after the 1-iteration SFT probe comfortably fit the observed per-iteration cost.
  5. **Zero-Cost Contingency:** If `1,000` credits are exhausted before convergence, export the adapted dataset (`datasets.download`) and execute LoRA training via open-source `PEFT`/`TRL` on free Google Colab T4 / Kaggle GPU (requires PO confirmation of competition eligibility for hybrid/external training fallback).

---

## 6. Model Feasibility Verdict

**Verdict: FEASIBLE (Subject to Platform Verification, Budget-Gated SFT, and Decoupled Inference).**  
`Qwen/Qwen3.5-4B` remains the strongest primary candidate (`Apache-2.0`, ungated, `train_with_reasoning: true`, `warm_start: yes`, `131K` SFT context). Runtime feasibility on a 16 GB Windows 11 Ryzen 5 laptop is preserved by **eliminating mandatory local `vLLM`**, guaranteeing **100% deterministic functionality with zero GPU**, supporting optional quantized `llama.cpp` GGUF (`~2.55 GiB`) or optional free external GPU inference, and bounding initial Adaption spend via a `1,000–1,200`-row, `max_iterations=1` SFT pilot. `Qwen/Qwen3.5-9B` remains strictly an unapproved experimental alternative.
