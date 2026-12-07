# TRACEGUARD — Adaption Platform & Challenge Readiness Verification

**Milestone:** M003 Readiness & Research Validation  
**Date:** 2026-12-08  
**Verification Sources:** Live HTTP retrieval from `https://docs.adaptionlabs.ai/*.md` and `https://hackculture.io/hackathons/adaptive-intelligence-challenge`; local environment audit (`Env:`, `.env`, `uv`/Python packages); web search cross-checks.

---

## 1. Local Account & Environment Audit

Inspecting the workspace directly confirmed:

- `ADAPTION_API_KEY` (and other Adaption/HF tokens) in environment variables: **Absent (`0` keys found)**.
- `.env` file present in repository root: **`False`**.
- `adaption` CLI executable on `PATH`: **Not installed**.
- Python package `adaption` in `.venv`: **Not installed (`None`)**.
- Browser automation / authenticated web sessions: Chrome remote debugging (`DevToolsActivePort`) and `browse` MCP relay (`127.0.0.1:19988`) were both unavailable in this environment.

**Honesty Constraint:** Because no Adaption API key or authenticated dashboard session is accessible to the agent, account balances, bonus credit grants, challenge registration validity, live account model ACLs, and pre-launch AutoScientist Step 5 credit quotes are **explicitly unverified** and MUST NOT be guessed.

---

## 2. Competition Status & Student Eligibility Audit

| Question | Observed Evidence | Verification Status |
| --- | --- | --- |
| **Event Identity** | **Adaptive Intelligence Challenge** hosted by **Adaption** on **HackCulture** (`https://hackculture.io/hackathons/adaptive-intelligence-challenge`, hackathon ID `6af9bc9f5be0411abaf67ce6`) | **Verified in public page SSR metadata** |
| **Submission Window / Deadlines** | HackCulture HTML metadata reports `event:start_time = 2026-11-19T12:30:00Z` and `event:end_time = 2026-12-21T18:29:00Z` (today is `2026-12-08`). Note: secondary web search summaries mention `December 17` as submission deadline, whereas two sibling 2026 Adaption challenges are closed (`AutoScientist Challenge` Jun–Aug 2026; Hackyard `Adaption Dataset Challenge` closed Dec 6, 2026). | **Partially Verified (portal cutoff confirmation required)** |
| **Student Eligibility** | HackCulture page JSON-LD schema specifies `"audienceType": "Developers, Students, Professionals, Innovators"` and client registration UI includes student profile fields (`student_year_of_graduation_min/max`, `student_year_of_study_min/max`). Web summaries confirm students qualify. | **Verified in schema; exact year filter if any requires logged-in portal check** |
| **Open-Weight & Credit Mechanics** | HackCulture metadata reads: *"Build a custom model. Set new benchmarks. Release open weights."* Client bundle shows Adaption signup unlocks hackathon credits (`"You'll use these credits to build and work on the hackathon"`). | **Verified; exact INR/USD prize & credit rules require logged-in portal check** |
| **PO Registration & Credit Balance** | Mahit's HackCulture registration status and Adaption organization credit balance (plus any bonus credits) | **UNVERIFIED — Requires Product Owner action** |

---

## 3. Verified Adaption Platform Capabilities (`docs.adaptionlabs.ai`)

All findings below come verbatim from official Markdown endpoints fetched on `2026-12-08`:

### A. Supported Models & `Qwen/Qwen3.5-4B` (`/autoscientist/supported-models/index.md`)

- **Authoritative Runtime Gate:** Docs explicitly note: *"The runtime model list is authoritative; use this page as a planning reference"* via `client.autoscientist.list_models()`.
- **Primary Candidate Entry (`Qwen/Qwen3.5-4B`):**
  - Category: **`SFT / Alignment (multimodal)`** (`Qwen/Qwen3.5-4B`, `4B`).
  - Methods: `SFT, DPO` (`training_method`: `"instruction"` or `"alignment"`).
  - Supported `training_type`: **`lora` only** (`full` fine-tuning is **not** available for `Qwen/Qwen3.5-4B`).
  - Reasoning training (`train_with_reasoning`): **`true`** (supports `column_mapping.reasoning_trace` on `instruction` runs).
  - Warm start (`warm_start`): **`yes`** (LoRA or full `.safetensors` from HF, requiring exact `Qwen3_5ForConditionalGeneration` multimodal architecture).
  - Per-model limits: `Context (SFT) = 131,072`, `Context (DPO) = 65,536`, `Max batch (SFT/DPO) = 8`, `Gradient accumulation = 1`, `Maximum lora_r = 64` (`lora_alpha` must be `1x` or `2x lora_r`). Note: batch size defaults to `"max"` in SFT and custom integers risk `400` launch rejection (`"In SFT, must be 'max'"` in recommended-hyperparameters doc vs `"Each model has one valid batch size"`).
  - Minimum effective dataset rows: **`1,000`** for SFT (`instruction`), **`12,000`** hard minimum for DPO (`alignment`) regardless of model (note `20,000` is the recommended quality target). **Crucial rule:** *"Text datasets can use augmentation to reach a minimum. Multimodal datasets cannot currently be augmented, so they must already contain enough processed rows."*

### B. Training Configuration, Dataset Formats & Export Limits

- **Dataset Ingestion (`datasets/methods/create` & `run-on-non-adapted-data`):**
  - Formats: `CSV`, `JSON`, `JSONL`, `Parquet` (plus unstructured documents via Forge).
  - Direct SFT without Adaptive Data cost: `processing_mode="raw"` supports local CSV/JSON/JSONL/Parquet with explicit `prompt` / `completion` mapping (`data_format="chat"` default or `"instruction"`), and can pass `reasoning_trace` (`instruction` runs).
  - Crucial guard: Disable `prompt_rephrase` whenever running `datasets.adapt`, so OpenAPI pointers and source identifiers stay intact.
- **AutoScientist Configuration & Pre-Confirmation Quotes:**
  - Pre-launch hyperparameter preview: `POST /api/v1/autoscientist/recommend-hyperparams` inspects derived config (`n_epochs` `1–5`, `learning_rate` in `[1e-6, 5e-4]`, `lora_r`, `lora_alpha`, `lora_trainable_modules`, `train_on_inputs`, `max_iterations` `1–5`) **without launching training**.
  - **Credit Estimate Gap:** `datasets.adapt`, `datasets.augment`, `translate`, `localize`, and `generate_dataset` support `estimate=True` (`expand` = `1 credit / 100 rows`; image multimodal `creditMultiplier` = `10 credits / 100 output rows`). **`autoscientist.create` has NO `estimate=True` parameter.** Per `autoscientist-app-walkthrough`, exact AutoScientist training credits are shown only on **Step 5 ("Confirm your optimization choices")** in the Adaption Web UI (`adaptionlabs.ai/app`).
- **Checkpoint Export & Evaluation Reproducibility:**
  - `GET /api/v1/autoscientist/{experiment_id}/download` streams `.tgz` containing the best iteration's LoRA adapter (`adapter_config.json`, `adapter_model.safetensors`, `tokenizer.json`, `trainer_state.json`).
  - Manual HF upload is supported (`"download the model, create a blank Hugging Face repository, and upload the files"`).
  - **Evaluation Gap:** AutoScientist's `best_win_rate` compares iterations only against an internal dataset-derived holdout using head-to-head judging. Custom downloaded LoRA weights are **not** documented as hostable on Adaption's hosted Inference Stacks (`inference-stacks/models` lists only fixed base catalog models such as `qwen3.5-397b`, `gemma-4-31b-it`, `qwen3.8-27b`). Therefore, independent TraceBench evaluation MUST stream the exported `.tgz` and evaluate deterministically via external PEFT/Transformers (or verified `llama.cpp`) harness.

---

## 4. Exact Product Owner Actions Required Before Training

To close Platform Readiness Blockers without exposing credentials or spending unapproved credits, **Mahit (PO) must perform and report:**

1. **HackCulture Portal Verification:** Sign into `https://hackculture.io/hackathons/adaptive-intelligence-challenge`, confirm your active registration (`registered = True`), exact final submission cutoff timestamp (`Dec 17` vs `Dec 21`), any student graduation/team restrictions, and exact submission artifact requirements.
2. **Adaption Dashboard Credit Verification:** Sign into `https://adaptionlabs.ai/app`, record current base + bonus credits, and confirm `Qwen/Qwen3.5-4B` appears under **Tiny AutoScientist (`<10B`)**.
3. **Read-Only API Key Verification (Optional Local Check):** Generate an Adaption API key scoped to `adaption-mcp:read` only in **Settings -> API keys**, set `ADAPTION_API_KEY` locally inside gitignored `.env`, and run a read-only `client.autoscientist.list_models()` check (0 credits consumed).
4. **AutoScientist Pre-Confirmation Quote:** When ready with a `>= 1,000`-row draft dataset, inspect Step 5 (**Confirm your optimization choices**) in the Adaption Web UI with `max_iterations=1` to record the exact pre-launch credit cost **before** clicking launch.
