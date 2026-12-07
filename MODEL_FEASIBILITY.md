# TRACEGUARD — Model Feasibility Assessment (M001)

**Document ID:** TG-M001-05  
**Status:** M001 Research Deliverable  
**Date:** 2026-12-07  

---

## 1. Candidate Open-Weight Models & Adaption Support Matrix

Direct verification against `docs.adaptionlabs.ai/autoscientist/supported-models/` and the Hugging Face Hub API establishes exact parameters, licensing, and AutoScientist constraints for candidate models under 10B parameters ("Tiny AutoScientist" tier) ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/), [AutoScientist Page](https://adaptionlabs.ai/auto-scientist)):

| Candidate Model | HF Repo / Verified Parameters | License & Gating | AutoScientist Support | SFT / DPO Context | `training_type` | Reasoning Support (`train_with_reasoning`) | `warm_start` | Min Rows |
|---|---|---|---|---|---|---|---|---|
| **Qwen 3.5 4B (Primary Candidate)** | [`Qwen/Qwen3.5-4B`](https://huggingface.co/Qwen/Qwen3.5-4B) (`4,659,865,088` params; `Qwen3_5ForConditionalGeneration`; hidden=2560, 32 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Multimodal track) | 131,072 / 65,536 | `lora` only | **Yes (`true`)** | **Yes** | 1,000 (SFT) / 12,000 (DPO) |
| **Qwen 3.5 9B (Capacity Escalation)** | [`Qwen/Qwen3.5-9B`](https://huggingface.co/Qwen/Qwen3.5-9B) (`9,653,104,368` params; hidden=4096, 32 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Multimodal track) | 65,536 / 49,152 | `lora` only | **No (`false`)** | **Yes** | 1,000 (SFT) / 12,000 (DPO) |
| **Qwen 3.5 0.8B (Smoke Baseline)** | [`Qwen/Qwen3.5-0.8B`](https://huggingface.co/Qwen/Qwen3.5-0.8B) (`873,438,784` params; hidden=1024, 24 layers) | `Apache-2.0` (`gated: False`) | **Yes** (Text track) | 131,072 / 131,072 | `lora` only | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) |
| **Gemma 3 4B Instruct** | [`google/gemma-3-4b-it`](https://huggingface.co/google/gemma-3-4b-it) (`4,300,079,472` params) | `gemma` custom (`gated: manual`) | **Yes** | 131,072 / 65,536 | `lora`, `full` | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) |
| **Llama 3.2 3B Instruct** | [`meta-llama/Llama-3.2-3B-Instruct`](https://huggingface.co/meta-llama/Llama-3.2-3B-Instruct) (`3,212,749,824` params) | `llama3.2` custom (`gated: manual`) | **Yes** | 131,072 / 65,536 | `lora`, `full` | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) |
| **Mistral 7B Instruct v0.2** | [`mistralai/Mistral-7B-Instruct-v0.2`](https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.2) (`7,241,732,096` params) | `Apache-2.0` (`gated: False`) | **Yes** | 32,768 / 32,768 | `lora` only | **No (`false`)** | **No** | 1,000 (SFT) / 12,000 (DPO) |
| **Qwen3-4B / Qwen2.5-Coder-7B / Phi-4-mini** | [`Qwen/Qwen3-4B`](https://huggingface.co/Qwen/Qwen3-4B), [`Qwen/Qwen2.5-Coder-7B-Instruct`](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct), [`microsoft/Phi-4-mini-instruct`](https://huggingface.co/microsoft/Phi-4-mini-instruct) | `Apache-2.0` / `MIT` | **Not currently listed** on AutoScientist | N/A | N/A | N/A | N/A | N/A |

---

## 2. Evaluation of `Qwen/Qwen3.5-4B` as Primary Candidate

- **`[Verified fact]`** **Architecture & Context:** `Qwen/Qwen3.5-4B` has native `262,144` max context (`131,072` SFT / `65,536` DPO on AutoScientist), hybrid Gated DeltaNet linear attention + Gated Attention across 32 layers (`hidden_size=2560`), native `vLLM >= 0.17.0` and `SGLang` support, and **Apache-2.0** licensing ([Qwen/Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B), [Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
- **`[Verified fact]`** **Unique AutoScientist Advantage:** Among `<10B` models on AutoScientist, **`Qwen/Qwen3.5-4B` is the ONLY model that simultaneously supports `train_with_reasoning: true`, `warm_start: yes`, `131K` SFT context, and ungated `Apache-2.0` licensing** ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
- **`[Verified fact]`** **Critical Multimodal / Warm-Start Caveat:** Adaption places `Qwen/Qwen3.5-4B` under **SFT / Alignment (multimodal)** (`Qwen3_5ForConditionalGeneration`). AutoScientist docs explicitly warn: *"For vision-language bases, an adapter trained on a text-only load of the model has different layer names and is rejected"* and *"Multimodal datasets cannot currently be augmented"* ([Train from your checkpoint](https://docs.adaptionlabs.ai/autoscientist/train-from-your-checkpoint/), [Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)). Text-only datasets CAN run on `Qwen/Qwen3.5-4B`, and exported adapters bind to `Qwen/Qwen3.5-4B`'s full multimodal base class.
- **`[Research finding]`** **Capacity Risk Flag:** AutoScientist's own troubleshooting guidance notes: *"Flat or negative win rate: use at least a 7–8B model"* ([AutoScientist App Walkthrough](https://docs.adaptionlabs.ai/runbooks/autoscientist-app-walkthrough/)). While 4B is ideal for single-GPU serving (16 GB VRAM) and competition speed, `Qwen/Qwen3.5-9B` (`Apache-2.0`, `warm_start: yes`, `max_batch=8`) must be retained as our pre-planned capacity fallback if 4B plateaus on multi-file migration patch synthesis.

---

## 3. Critical Scientific Caveat: Structural Diffing ≠ Consumer Impact Prediction

- **`[Engineering recommendation]`** **Do NOT equate structural diff accuracy with downstream consumer impact accuracy.**
  - Recognizing that an OpenAPI schema deleted `user.phone` is a local syntactic diff task.
  - Predicting whether a real consumer repository breaks requires tracing **multi-hop evidence**: (1) Does the consumer invoke that HTTP method + path? (2) Does it serialize/deserialize that exact field or silently ignore extra/missing keys? (3) Does its error-handling branch tolerate the new status code or unit change? (4) Should the model **abstain** when URLs are dynamically built?
  - Therefore, TRACEGUARD separates **Deterministic Grounding** (`oasdiff` + Tree-sitter AST call-site extractor) from **Learned Reasoning** (`Qwen/Qwen3.5-4B` LoRA), and trains/evaluates specifically on consumer-grounded and abstention examples rather than pure spec-pair classification.

---

## 4. Training, Dataset, Export & Inference Constraints

- **`[Verified fact]`** **Dataset Minimums & Anti-Forgetting Mix:**
  - AutoScientist enforces a minimum of **1,000 effective rows** for SFT (`instruction`) and **12,000 effective rows** for DPO (`alignment`), recommending **20,000 domain rows** plus general-purpose replay rows (e.g., 40% general ratio) to prevent catastrophic forgetting ([Running AutoScientist](https://docs.adaptionlabs.ai/autoscientist/running-autoscientist/), [Data Augmentation](https://docs.adaptionlabs.ai/autoscientist/data-augmentation/)).
  - Because `Qwen/Qwen3.5-4B` has `SFT` context `131,072` and `DPO` context `65,536`, training examples must **NOT** dump raw 500 KB OpenAPI files; instead, deterministic preprocessors slice only the changed endpoint/schema sub-graphs + AST-matched consumer spans into compact prompts (`<= 8K–16K` tokens) so sequences avoid silent truncation ([Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
- **`[Verified fact]`** **LoRA & Fine-Tuning Constraints on `Qwen/Qwen3.5-4B`:**
  - `training_type` is **`lora` only** (`full` is not supported on AutoScientist for `Qwen/Qwen3.5-4B`).
  - `lora_r` range: `1–64`; `lora_alpha`: `1x` or `2x lora_r`; `max_batch`: `8` (`batch_size="max"` recommended); `gradient_accumulation`: `1`; `n_epochs`: `1–5`; `learning_rate`: `[1e-6, 5e-4]` ([Hyperparameters](https://docs.adaptionlabs.ai/autoscientist/recommended-hyperparameters/), [Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/)).
  - For `alignment` (SFT → DPO), LoRA config is frozen from the winning SFT stage (`alignment_dpo_fraction` controls SFT vs. DPO split) ([AutoScientist API](https://docs.adaptionlabs.ai/api/resources/autoscientist/)).
- **`[Verified fact]`** **Checkpoint Export & Redistribution:**
  - `GET /api/v1/autoscientist/{experiment_id}/download` streams a `.tgz` archive containing `adapter_config.json`, `adapter_model.safetensors`, `tokenizer.json`, and `trainer_state.json` ([Download the model](https://docs.adaptionlabs.ai/autoscientist/download-the-model/)).
  - Builders retain ownership of trained weights ([Adaption llms.txt](https://adaptionlabs.ai/llms.txt)). Since `Qwen/Qwen3.5-4B` is **Apache-2.0**, LoRA adapters trained on permissively licensed (`MIT`/`Apache-2.0`/`CC0`/`CC-BY`) datasets can be legally redistributed on Hugging Face with full Apache-2.0 attribution.
- **`[Verified fact]`** **Inference Hosting Reality Check:**
  - Adaption's Inference Stacks (`docs.adaptionlabs.ai/inference-stacks/models/`) currently list hosted large models (`gemma-4-31b-it`, `qwen3.5-397b`, `qwen3.8-27b`, `deepseek-v4-flash`, etc.) and **do NOT document serving custom downloaded AutoScientist LoRA checkpoints on Adaption Inference Stacks** ([Inference Models](https://docs.adaptionlabs.ai/inference-stacks/models/)).
  - **Consequence:** TRACEGUARD must serve the downloaded `Qwen/Qwen3.5-4B` + LoRA adapter locally or on a dedicated GPU inference endpoint via **`vLLM >= 0.17.0`** (with LoRA serving enabled) or Hugging Face PEFT/Transformers.
- **`[Unverified assumption]`** **Adaption Credit Consumption:** While `datasets.adapt`, `augment`, `translate`, `localize`, `invent`, and `launch_preprocessing` expose exact credit quotes (`estimate=True` / `get_preprocessing_credits`), **`autoscientist.create` has NO `estimate=True` dry-run mode** ([MCP Docs](https://docs.adaptionlabs.ai/tools/mcp/)). Actual credit burn per `Qwen/Qwen3.5-4B` SFT/DPO iteration (`max_iterations` 1–5) is **unverified** until tested or confirmed with Adaption credit tables / PO budget.

---

## 5. Model Feasibility Verdict

**Verdict: FEASIBLE (Conditional on Budget & Slicing Discipline).**  
`Qwen/Qwen3.5-4B` is Apache-2.0, ungated, natively supported by AutoScientist for both SFT (with reasoning traces) and DPO via LoRA, exports cleanly as `.safetensors` adapters, and runs self-hosted via `vLLM >= 0.17.0`. Key risks—4B capacity ceiling on complex patch synthesis and unquoted AutoScientist training credit burn—are mitigated by pre-slicing prompts deterministically, starting with `max_iterations=2` on SFT before attempting expensive 12K-row DPO, and holding `Qwen/Qwen3.5-9B` as fallback.
