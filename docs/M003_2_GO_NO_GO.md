# TRACEGUARD — M003.2 Go / No-Go Decision & Research Readiness Assessment

**Document ID:** TG-M003.2-11  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion  
**Product Owner:** Mahit  
**Principal Architect & Independent Reviewer:** ChatGPT

---

## 1. Decision Matrix (`[Verified fact]` / `[Engineering recommendation]`)

| Evaluation Question | Decision | Grounding Evidence |
|---|---|---|
| **Does M003.2 pass milestone exit criteria for PR review (`research/m003-2-real-consumer-dataset` -> `main`)?** | **PASS / READY FOR INDEPENDENT REVIEW** | **`[Verified fact]`** Delivered provenance-first miner, `22` verified permissive real OSS consumers (`7` full files + `15` verbatim bounded excerpts), `TraceBench v1.2` (`66` records, `62` evaluated), 9-dimension `PASS` leakage audit, separated 6-cohort eval harness, `11` audit reports, `ruff` + `mypy` + `66/66 pytest` passing, zero secrets/PII leaks, and `0` modifications to `v1.0`/`v1.1` baselines. |
| **Is TRACEGUARD ready to launch M003 Adaption AutoScientist SFT model training?** | **NO-GO (Maintain Training Freeze)** | **`[Verified fact]`** Zero credits spent (`₹0` budget preserved). Three critical readiness gates remain unmet (see Section 2). |

---

## 2. Why SFT Model Training Remains `NO-GO` (`[Verified fact]`)

1. **Corpus Scale Shortfall (`N = 22` New Real OSS vs `1,000`-Row SFT Floor & `N >= 30` Test Statistical Power):**
   - Overall `TraceBench v1.2` has **`66`** records (`26 dev_train`, `24 dev_val`, `16 test_quarantined`).
   - Strict real-consumer cohorts remain small: `real_source_static` has `N = 28` overall (`20` dev, `8` test), `real_source_observed_migration` has `N = 1`, and `real_source_observed_breakage` has `N = 0`.
   - On `test_quarantined` (`N = 16`, real subset `N = 8`), `consumer_impact_recall` (`0.7692`, `[0.4974, 0.9182]`) and `evidence_recall` (`0.8966`, `[0.7361, 0.9642]`) both carry `inconclusive: true`.
2. **Zero Real-Source Level-C Observed Breakage (`CONFIRMED_BREAKING = 0`) & Un-Sandboxed Real Execution (`R-16`):**
   - `real_source_derived_execution_verified_records = 0`; execution-oracle transcripts remain `100%` scoped to synthetic mock routes (`15/15`) because third-party OSS execution without container/microVM kernel isolation violates safety boundaries.
   - Multi-method REST paths (`tinbase`, `Oolab-labs`) still couple path-level breaking flags (`GET`) with consumer `POST` calls (`R-19`).
3. **Deterministic Analyzer Baseline Has Unfixed Rule Gaps First & Unverified Gate G-1 (`R-15`, `R-20`):**
   - Unlike `v1.1` where deterministic recall was `1.0000`, `v1.2` **proved genuine empirical headroom**: `real_source_static` test recall dropped to **`4/7` (`0.5714`)** because `discord/discord-api-spec` declares `/api/v10` in OpenAPI `servers[].url` rather than `paths` (`3/3` test misses), and `andrewyng/openworker` + `WPLEVY/dottiedeeds` use dynamic helpers.
   - However, basePath/server URL extraction (`discord /api/v10`) is cleanly solvable deterministically before spending paid model capacity on ambiguous dynamic helpers, and `ADAPTION_API_KEY` / Step 5 SFT cost quote (`R-15`) remain unverified by PO.

---

## 3. Recommended M003.3 / Post-Review Progression (`[Engineering recommendation]`)

Before requesting SFT training authorization (`Gate G-1/G-2/G-3`):

1. **Deterministic BasePath Fix & Operation-Scoped `v1.3` Labels (M003.3):** Add OpenAPI `servers[].url` basePath prefix resolution in `consumer_analyzer` (unlocking `/api/v10` matches without LLM guesswork) while preserving helper/f-string dynamic resolution as genuine small-model benchmark tasks; upgrade `TraceBench v1.3` schema to score `(method, path)` per-operation breaking status.
2. **Scale Real Permissive Consumer + Containerized Execution Collection:** Expand paginated GitHub code/commit mining to reach **`>= 100` unseen held-out test records** and **`>= 1,000` dev rows**, pairing historical breaking commits with container/microVM (`--network=none`, `--read-only`, `--cap-drop=ALL`) runtime failure transcripts (`CONFIRMED_BREAKING` Level C) where permissible.
3. **PO Adaption Gate G-1 Verification:** Confirm `ADAPTION_API_KEY`, live `Qwen/Qwen3.5-4B` ACL, Step 5 credit cost, and challenge rubric prior to running any stock-model vs SFT evaluation.
