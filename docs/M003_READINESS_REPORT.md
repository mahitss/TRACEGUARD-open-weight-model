# TRACEGUARD — M003 Readiness Report

**Milestone:** M003 Readiness & Research Validation  
**Branch:** `research/m003-readiness-validation` (branched cleanly from `main` at `dd7d1ec`)  
**Product Owner:** Mahit | **Principal Architect:** ChatGPT  
**Date:** 2026-12-08

---

## 1. Executive Summary

TRACEGUARD's deterministic engineering core, security boundaries, split-leakage auditor, and evaluation harness on `main` (`dd7d1ec`) are **verified and operational**. However, based on direct platform inspection, local environment checks, and a granular audit of all `17` records in `TraceBench` v1, TRACEGUARD is **not yet ready to launch an Adaption AutoScientist fine-tuning run today**.

- **Recommendation:** **`NO-GO` for immediate model training launch; `CONDITIONAL GO` strictly gated on completing PO account/platform verification and expanding the non-leaking dataset to AutoScientist's `>= 1,000`-row SFT floor plus a statistically powered `TraceBench-Test` split.**

---

## 2. Verified Repository & Baseline State (`main` @ `dd7d1ec`)

Both M002 (`3eaac4d`, PR #1) and post-M002 hardening (`dd7d1ec`, PR #2) are merged cleanly on `main`. Re-running all checks cleanly on `research/m003-readiness-validation` confirmed:

| Check | Command | Observed Result |
| --- | --- | --- |
| Linter | `uv run ruff check .` | `All checks passed!` (`0` errors) |
| Typecheck | `uv run mypy apps packages scripts` | `Success: no issues found in 38 source files` (`strict = true`) |
| Test Suite | `uv run pytest -v` | **`46 passed`** in `17.59s` (`0` failed, `0` skipped) |
| Baseline Eval | `uv run python scripts/run_baseline_eval.py` | Evaluated `13` paired fixtures (`skipped_unpaired_records = 4`); exact denominators verified |

### Control Baseline Metrics (`13` Evaluated Fixtures)

- **Structural Rules (`oasdiff v1.42.0`):** `breaking_precision = 8/9 (0.8889)`, `breaking_recall = 8/9 (0.8889)`, `breaking_f1 = 16/18 (0.8889)`
- **Static Consumer Analyzer (`Tree-sitter`):** `consumer_impact_precision = 9/9 (1.0)`, `consumer_impact_recall = 9/9 (1.0)`, `abstention_accuracy = 12/13 (0.9231)`
- **Evidence Engine (`validate_report_citations`):** `evidence_precision = 54/54 (1.0)`, `evidence_recall = 23/23 (1.0)`, `json_validity = 13/13 (1.0)`
- **Pretrained Model (`Qwen/Qwen3.5-4B`):** `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` (`deterministic_only` mode active; `0` Adaption credits spent)

---

## 3. Summary Across Validation Pillars

1. **Adaption Platform & Challenge Readiness ([M003_ADAPTION_PLATFORM_VERIFICATION.md](M003_ADAPTION_PLATFORM_VERIFICATION.md)):**
   - Public `docs.adaptionlabs.ai` confirms `Qwen/Qwen3.5-4B` (`Apache-2.0`, `lora` only, `train_with_reasoning: true`, `warm_start: yes`, `131,072` SFT / `65,536` DPO context, `1,000` SFT min rows) and downloadable `.tgz` LoRA archives (`adapter_config.json`, `adapter_model.safetensors`, `tokenizer.json`).
   - Public HackCulture metadata shows the **Adaptive Intelligence Challenge** (`https://hackculture.io/hackathons/adaptive-intelligence-challenge`) window (`event:start_time = 2026-11-19T12:30:00Z`, `event:end_time = 2026-12-21T18:29:00Z`, audience includes `Students`, with secondary search notes citing Dec 17 submission cutoff).
   - **Blocking Account Gap:** Local environment has no `ADAPTION_API_KEY`, no `.env`, no `adaption` Python SDK installed, and no active browser relay/DevTools connection. Challenge registration status, confirmed credit/bonus balance, runtime `client.autoscientist.list_models()` availability, and Step 5 pre-launch AutoScientist credit quotes remain **unverified pending PO dashboard action**.
2. **Dataset Readiness ([M003_DATASET_AUDIT.md](M003_DATASET_AUDIT.md)):**
   - `TraceBench` contains `17` records (`dev_train = 10`, `dev_val = 3`, `test_quarantined = 4`; `leakage_status = "PASS"` across all 3 split pairs).
   - Only `13` fixtures carry consumer context/labels (`10` in `dev`, `3` in `test_quarantined`), all are tiny synthetic units (`3–7` consumer lines, `111–934` B OpenAPI JSON), `0/13` have archived execution-test transcripts despite the `human_reviewed_execution_verified` tag, `case_02` has an unresolved label ambiguity, and the `4` upstream `twilio/twilio-oai` records include `2` NO-OPs, `0` breaking changes, and `0` consumer mappings.
   - **Critical Deficit:** `8`–`10` dev examples cannot meet AutoScientist's `1,000`-row SFT minimum, and `3` paired `TraceBench-Test` examples yield statistically inconclusive confidence intervals (`95%` Wilson CI on `3/3` is `[0.4385, 1.000]`).
3. **Model & Experiment Readiness ([M003_MODEL_EXPERIMENT_DESIGN.md](M003_MODEL_EXPERIMENT_DESIGN.md)):**
   - Primary candidate `Qwen/Qwen3.5-4B` remains appropriate (`Qwen3_5ForConditionalGeneration`, hybrid `linear_attention` + `full_attention`). Deterministic diff+AST slicing keeps typical inputs compact (`~320–930` tokens on fixtures; `twilio` raw specs reach `~33K` tokens each) vs full-spec overflow.
   - Because `Qwen/Qwen3.5-4B` is a multimodal hybrid VLM checkpoint, local LoRA merging or `llama.cpp` `convert_lora_to_gguf.py` conversion can hit memory limits on 16 GB Windows RAM or tensor-mapping issues (`linear_attention` layers), making free external Colab T4 / Kaggle GPU verification essential.
4. **Evaluation, Schema & Budget Readiness:**
   - Strict comparative evaluation protocol ([M003_EVALUATION_PROTOCOL.md](M003_EVALUATION_PROTOCOL.md)), 13-field training schema ([M003_TRAINING_DATA_SCHEMA.md](M003_TRAINING_DATA_SCHEMA.md)), and credit-guarded cost plan ([M003_COST_AND_INFRASTRUCTURE_PLAN.md](M003_COST_AND_INFRASTRUCTURE_PLAN.md)) are specified below with zero credit spend and full security preservation.

---

## 4. Critical Blockers to M003 Training

| ID | Blocker | Impact | Required Owner & Action |
| --- | --- | --- | --- |
| **B-1** | **Unverified Adaption Account, Balance & Registration** | Cannot confirm credit budget, challenge deadline/eligibility, live `Qwen/Qwen3.5-4B` access, or AutoScientist Step 5 cost | **Mahit (PO):** Verify HackCulture registration & deadline in portal, inspect Adaption balance/bonus credits, generate scoped `ADAPTION_API_KEY`, run read-only `list_models()`, and check Step 5 order summary without launching training. |
| **B-2** | **SFT Dataset Volume Deficit (`10` dev vs `1,000` min)** | AutoScientist hard-requires `>= 1,000` effective rows for SFT | **Engineering (Post-Gate):** Build real license-verified dataset (`stripe`, `github`, `twilio`, `digitalocean`, filtered `APIs-guru`) + sandbox execution fixtures (`>= 1,000` effective rows). |
| **B-3** | **Underpowered Held-Out Test & Missing Execution Oracles** | `3` paired test cases yield inconclusive metrics; `0/13` fixtures store execution transcripts | **Engineering:** Pair held-out families (`>= 100–200` quarantined examples) with real `v1 PASS -> v2 FAIL -> patched PASS` test transcripts & dual human review; fix `case_02` and provenance tags. |
| **B-4** | **Unverified Free External GPU Baseline & LoRA Conversion** | Stock `Qwen/Qwen3.5-4B` control score is unmeasured locally on CPU/16 GB RAM | **Engineering:** Measure stock `Qwen/Qwen3.5-4B` control metrics on free Colab T4 / Kaggle GPU before launching treatment SFT. |
