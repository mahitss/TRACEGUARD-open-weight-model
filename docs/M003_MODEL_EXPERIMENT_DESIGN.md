# TRACEGUARD — M003 Model Research & Experiment Design

**Milestone:** M003 Readiness & Research Validation  
**Primary Candidate:** `Qwen/Qwen3.5-4B` (subject to live PO account `list_models()` confirmation)  
**Unapproved Alternative:** `Qwen/Qwen3.5-9B` (remains blocked without explicit PO + Architect sign-off)  
**Date:** 2026-12-08

---

## 1. Candidate Verification: `Qwen/Qwen3.5-4B`

Direct inspection of Hugging Face (`https://huggingface.co/Qwen/Qwen3.5-4B/raw/main/config.json`) and Adaption's supported-model spec verifies:

- **Architecture:** `Qwen3_5ForConditionalGeneration` (`model_type = "qwen3_5"`), combining **hybrid Gated DeltaNet `linear_attention` (`24` layers) + `full_attention` (`8` layers across `32` layers)**, `hidden_size = 2560`, `intermediate_size = 9216`, `num_attention_heads = 16`, `num_key_value_heads = 4`, `head_dim = 256`, `vocab_size = 248320`, and `vision_config` (`depth = 24`).
- **License & Access:** `Apache-2.0`, `gated = False` (`sha = 851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`).
- **AutoScientist LoRA Feasibility:**
  - `training_type`: `lora` only (`lora_r` `1`–`64`, `lora_alpha = 1×` or `2× lora_r`, `batch_size = "max"` resolving to `8`, `gradient_accumulation = 1`).
  - `Supports reasoning training`: `true` (`reasoning_trace` supported on `instruction` SFT).
  - `warm_start`: `yes`, **strictly requiring full multimodal VLM layer naming** (adapters trained on text-only weights fail loading).
- **Context Window vs Measured Payload Footprint:**
  - Native `max_position_embeddings = 262,144`; Adaption AutoScientist SFT cap = `131,072` tokens (`65,536` DPO).
  - Empirical payload measurements across `TraceBench`: raw `twilio_events_v1` spec alone is `133,065 B` (`~33.3K` tokens per side = `~66K` raw tokens before code), and real `stripe/openapi` (`11.5 MB`) / `github` (`14.5 MB`) specs exceed `131K` tokens by `20×`!
  - **Architectural Consequence:** Full specs MUST never be stuffed into prompts. TRACEGUARD's **deterministic diff + Tree-sitter AST slicer** (`1,295`–`3,727` total bytes / `~325–930` tokens on localized slices, bounded `< 8K` tokens per prompt) fits comfortably within both SFT context limits and 16 GB CPU / free T4 GPU KV-cache constraints.
- **CPU / GPU & Quantized Conversion Risks:**
  - **16 GB Windows 11 Host:** BF16 `4.66B` weights (`~9.3 GB`) + Windows + IDE leave insufficient margin for local PyTorch/PEFT inference or BF16 LoRA merging (`R-09`, `R-11`, `R-12`).
  - **GGUF / `llama.cpp` Risk:** While `Qwen3.5-4B-Q4_K_M.gguf` (`2.55 GiB`) fits in 16 GB RAM, `Qwen3.5` packs hybrid `linear_attention` + `full_attention` tensors and VLM layers (`Qwen3_5ForConditionalGeneration`). Community/upstream `llama.cpp` `convert_lora_to_gguf.py` frequently requires latest builds or full-weight PEFT `merge_and_unload()` + `convert_hf_to_gguf.py` on a GPU VM (`>= 16 GB VRAM` / free Colab T4/Kaggle) rather than 16 GB CPU RAM.

---

## 2. Precise Model Contribution & Non-Determinism Guardrails

The adapted model MUST NOT merely paraphrase `oasdiff` output or claim authority over structural checks or file existence:

- **Deterministic Floor (Untouched Control):** `oasdiff` produces immutable contract changes (`BREAKING` / `UNCERTAIN` / `NON_BREAKING` / `DESCRIPTION_ONLY` / `NO_OP`); Tree-sitter extracts static consumer references (`CONFIRMED_REFERENCE`, `POSSIBLE_REFERENCE`, `NO_REFERENCE_FOUND`, `ANALYSIS_UNSUPPORTED`); `validate_report_citations` validates every citation against source content.
- **Four Target AI Capabilities for M003 Experimental Investigation:**
  1. **(A) Consumer-Aware Breaking-Change Adjudication:** Distinguish when a contract-breaking change (`ERR`) actually breaks the supplied consumer AST call site vs. leaves it unaffected (`case_11`), and detect consumer-fatal changes rated `INFO` structurally (`case_13` optional response field unconditionally indexed by consumer).
  2. **(B) Semantic & Ambiguous Change Interpretation:** Interpret prose/description unit changes (`cents` -> `dollars`, default sort/pagination shifts) and resolve `oasdiff` `WARN`/`UNCERTAIN` items (`case_02`, narrowed constraints) conditioned on consumer usage without trusting prompt-injected prose directives.
  3. **(C) Evidence-Grounded Migration Recommendations:** Emit structured JSON recommendations + minimal unified diffs strictly referencing verified AST lines and spec JSON pointers (never fabricating paths or line numbers; never auto-applied).
  4. **(D) Calibrated Abstention:** Output explicit abstention (`ABSTAIN_INSUFFICIENT_EVIDENCE` / `POSSIBLE_REFERENCE` / `ANALYSIS_UNSUPPORTED`) whenever consumer code uses dynamic URLs (`case_12`), metaprogramming (`eval`/`exec`), or unsupported languages.

*Scientific Caveat:* We explicitly do **not** assume a single `1,000`-row LoRA SFT run on a 4B model will master all four capabilities (especially multi-hunk code synthesis `[C]` and subtle semantic reasoning `[B]`). Each capability will be measured independently in ablation/per-category metrics.

---

## 3. Experimental Arms (Controlled Comparison)

| Arm | Model / Stack | Purpose |
| --- | --- | --- |
| **Arm 0: Deterministic Control** | Existing `oasdiff v1.42.0` + `Tree-sitter` + `validate_report_citations` (`DeterministicOnlyProvider`) | Pure deterministic baseline (`0` LLM tokens) |
| **Arm 1: Unadapted Base Model** | Stock `Qwen/Qwen3.5-4B` (identical prompt & bounded diff+AST slices) on free Colab/Kaggle GPU | Isolates zero-shot pretrained capability |
| **Arm 2: Adaption SFT Treatment** | Adaption AutoScientist SFT LoRA (`max_iterations=1` pilot, `raw` + optional `reasoning_traces`) on `Qwen/Qwen3.5-4B` | Measures true fine-tuning lift over **both** Arm 0 and Arm 1 |

---

## 4. Mandatory Reproducible Experiment Manifest Schema

Every future M003 training/evaluation experiment MUST emit an immutable JSON manifest recording:

```json
{
  "experiment_id": "exp-m003-qwen35-4b-sft-001",
  "base_model_id": "Qwen/Qwen3.5-4B",
  "base_model_hf_revision": "<exact-git-commit-sha>",
  "training_config": {
    "training_method": "instruction",
    "training_type": "lora",
    "processing_mode": "raw",
    "max_iterations": 1,
    "hyperparams": {}
  },
  "dataset_version": "tracebench-dev-v1.1",
  "dataset_sha256": "<sha256>",
  "leakage_audit_sha256": "<sha256>",
  "adaption_job_id": "<autoscientist-run-id>",
  "credits_spent": {"dataset": 0, "autoscientist": 0, "total": 0},
  "checkpoint_artifact_sha256": "<sha256-of-downloaded-tgz>",
  "evaluation_dataset_version": "tracebench-test-v1.1",
  "evaluation_dataset_sha256": "<sha256>",
  "evaluation_metrics": {},
  "software_versions": {
    "python": "3.14.x",
    "oasdiff": "1.42.0",
    "traceguard": "0.2.0"
  }
}
```
