# TRACEGUARD — Project Charter (M001)

**Document ID:** TG-M001-01  
**Project:** TRACEGUARD  
**Competition:** Adaption Adaptive Intelligence Challenge 2026  
**Product Owner:** Mahit  
**Milestone:** M001 — Principal Engineering Discovery & Feasibility Audit  
**Status:** Draft for Product Owner & Principal Architect Approval  
**Date:** 2026-12-07  

---

## Epistemic Tagging Legend

All statements across TRACEGUARD M001 documentation are explicitly classified as:
- **`[Verified fact]`** — Directly verified in primary official documentation, source code repositories, Hugging Face/GitHub API metadata, or peer-reviewed/preprint records inspected during M001, accompanied by a direct URL.
- **`[Research finding]`** — Empirical measurement or documented capability synthesized from primary datasets, academic papers, or vendor studies, accompanied by a direct URL.
- **`[Engineering recommendation]`** — Proposed architectural, dataset, modeling, security, or process decision derived from verified technical constraints.
- **`[Unverified assumption]`** — Hypothesis, external operational unknown, or competition detail not yet directly verified against primary sources; tracked explicitly as a blocker or question for Product Owner resolution.

---

## 1. Mission & Problem Statement

- **`[Engineering recommendation]`** **Mission:** Build **TRACEGUARD**, an open-weight AI system that combines deterministic API contract diffing and static consumer code analysis with a custom fine-tuned small open-weight language model (`Qwen/Qwen3.5-4B` candidate) to detect breaking API changes, reason about semantic/behavioral compatibility, predict downstream consumer impact, and propose evidence-grounded migration patches verified in an isolated sandbox.
- **`[Research finding]`** Real-world public API specifications frequently introduce breaking changes without incrementing major versions: in the Routebase 2026 corpus study of 1,927 origin URLs from `APIs-guru/openapi-directory`, 48.9% of 493 standalone comparable contracts changed structurally between 2023 and 2026, 66.8% of changed contracts introduced at least one breaking change, and **88.8%** of those breaking changes shipped without a major version bump (**53.4%** kept `info.version` completely unchanged) ([Routebase Blog](https://routebase.dev/blog/public-api-specs-three-years-later/), [routebase-dev/openapi-corpus-study](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)).
- **`[Verified fact]`** Existing open-source contract diff engines (e.g., `oasdiff`, which implements 796 syntactic checks across 10 OpenAPI areas: 365 breaking `error`, 24 `warn`, 407 `info`) operate purely on the specification surface ([oasdiff Breaking Changes](https://www.oasdiff.com/docs/breaking-changes)). They cannot tell whether a contract edit affects a specific downstream consumer codebase, cannot reliably adjudicate semantic/behavioral breaks hidden in documentation prose or `warn`-level ambiguities, and do not generate or validate consumer migration code.

---

## 2. Project Isolation & Governance Rules

- **`[Engineering recommendation]`** **Clean Project Identity:** TRACEGUARD is an independent greenfield repository rooted at `c:\Users\pc\OneDrive\Desktop\TRACEGUARD`. No architectures, configurations, codebases, credentials, or implicit assumptions from unrelated projects are imported or reused.
- **`[Engineering recommendation]`** **M001 Scope Boundary (Documentation-Only):** M001 produces 13 audited engineering and research deliverables. **Zero** application code, frontend scaffolding, backend endpoints, model training runs, cloud deployments, or paid external services are executed during M001.
- **`[Engineering recommendation]`** **Truthfulness & Non-Fabrication Policy:**
  - Never conflate deterministic structural diff output with AI reasoning.
  - Never present unvalidated AI-generated patches as safe.
  - Never report Adaption internal training win rates (`best_win_rate`) as ground-truth benchmark performance on held-out consumer-impact evaluations.
  - Never fabricate benchmark numbers, test passes, dataset counts, or API keys.

---

## 3. Competition & Open-Weight Alignment

- **`[Verified fact]`** Adaption Labs (`adaptionlabs.ai`) builds **Adaptive Data** (data optimization, **Forge** document extraction, **Blueprint** behavioral specification, **Expand** augmentation/localization, **Invent a Dataset**), **AutoScientist** (automated co-optimization of training data and SFT/DPO LoRA/full fine-tuning recipes, including **Tiny AutoScientist** for models `<10B`), and **Visualize** (interactive dataset exploration) ([Adaption Docs](https://docs.adaptionlabs.ai/), [Adaption llms.txt](https://adaptionlabs.ai/llms.txt)).
- **`[Verified fact]`** AutoScientist outputs downloadable model weights/LoRA adapters (`adapter_config.json` + `adapter_model.safetensors` + `tokenizer.json`) via `GET /api/v1/autoscientist/{experiment_id}/download`, and `Qwen/Qwen3.5-4B` is natively supported under `Apache-2.0` licensing ([AutoScientist Download](https://docs.adaptionlabs.ai/autoscientist/download-the-model/), [AutoScientist Supported Models](https://docs.adaptionlabs.ai/autoscientist/supported-models/), [Qwen/Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B)).
- **`[Unverified assumption]`** **Competition Specifics:** While Adaption's public dataset/intelligence challenges (e.g., Hackyard's Nov 2026 Adaption Dataset Challenge at [hackyard.org](https://hackyard.org/)) commonly provide platform credits and require open-weight releases ([Adaption Challenge Context](https://adaptionlabs.ai/llms.txt)), the exact official rubric, credit cap, submission deadline, and dataset-release terms for the **Adaption Adaptive Intelligence Challenge 2026** track Mahit is entering have **not** yet been verified against an official 2026 challenge brief and must be confirmed by the Product Owner.

---

## 4. Roles, Approval Gates & Exit Criteria

| Role | Responsibility |
|---|---|
| **Mahit (Product Owner)** | Approves problem scope, competition constraints, open-source dataset/model licensing policy, credit budget, and M001 → M002 gate transition. |
| **Principal Architect / ML Engineer (Agent)** | Executes technical research, designs system/benchmark/security architecture, and enforces scientific rigor (no premature coding or fabricated metrics). |

**M001 Exit Criteria:** All 13 documents delivered, every factual claim backed by a verified URL, dataset and model feasibility verdicts rendered honestly, security threats and blockers enumerated, and explicit Product Owner decisions requested before any M002 code begins.
