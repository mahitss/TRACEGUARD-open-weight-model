# TRACEGUARD — M003.2 Research Plan
## Real OSS Consumer Dataset & Ground-Truth Expansion

**Document ID:** TG-M003.2-01  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion  
**Product Owner:** Mahit  
**Principal Architect & Independent Reviewer:** ChatGPT  
**Branch:** `research/m003-2-real-consumer-dataset` (branched from `main` `22ebde66ea3ba281ad795a29ec17dc9a5223991b`)  
**Budget Constraints:** ₹0 (strictly non-training data & research milestone)

---

## 1. Starting Baseline & M003.2 Motivation (`[Verified fact]`)

At the end of M003.1.1 (`main` `22ebde66ea3ba281ad795a29ec17dc9a5223991b`):

1. Historical baselines remained intact (`13` records in M002 `v1.0`; `44` total / `40` evaluated records in M003.1.1 `v1.1`).
2. `TraceBench v1.1` contained **`0`** verbatim extracted downstream OSS application consumers (`11` `AUTHORED_PATTERN_MODELED_ON_SOURCE` fixtures + `1` `UNVERIFIED_ORIGIN` fixture + synthetic/spec-only controls), leaving a large synthetic-vs-real gap.
3. All `15` execution-oracle transcripts covered synthetic mock HTTP routes (`synthetic_controlled_mock`), and `test_quarantined` had only `N = 11` evaluated paired cases where deterministic baselines scored `1.0000` on consumer impact and abstention (`0` empirical headroom to motivate model training).

---

## 2. Research Objectives & Scope (`[Verified fact]`)

M003.2 set out to replace synthetic/authored patterns with a reproducible, provenance-first mining and evaluation pipeline (`TraceBench v1.2`):

1. **Real Upstream Spec Catalog:** Pin real permissive OpenAPI repositories (`stripe/openapi`, `twilio/twilio-oai`, `resend/resend-openapi`, `figma/rest-api-spec`, `github/rest-api-description`, `discord/discord-api-spec`) to immutable 40-hex commit SHAs.
2. **Real Downstream Consumer Discovery:** Discover real permissive non-fork OSS downstream consumer files and verified migration commits cleanly without executing arbitrary third-party repositories.
3. **Fail-Closed Ground-Truth Separation:** Enforce strict provenance schemas ([RealConsumerBenchmarkRecord](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)) separating Level A (structural diff), Level B (static Tree-sitter AST link), Level C (observed breakage), and Level D (observed migration commit), never fabricating unverified claims.
4. **Nine-Dimension Leakage Prevention:** Enforce split isolation across `api_family_id`, `spec_repository`, `consumer_repository`, fork lineage, migration commit, file hash, near-duplicate AST/snippet fingerprints, pinned source commit SHAs, and synthetic-vs-real boundaries.
5. **Separated Cohort Evaluation:** Extend the baseline evaluator ([eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py)) to report cohorts strictly independently (`synthetic_authored`, `synthetic_execution_oracle`, `real_source_static`, `real_source_observed_breakage`, `real_source_observed_migration`, `uncertain_and_unverified`) while leaving M002 `v1.0` and M003.1.1 `v1.1` historical files unmodified.

---

## 3. Explicit Non-Goals & Restrictions Observed (`[Verified fact]`)

- **No model training or fine-tuning:** Zero Adaption API calls, zero AutoScientist jobs, and zero token/compute spend (`pretrained_model_status = UNAVAILABLE_IN_ZERO_COST_CPU_ENV`).
- **No dynamic execution of external OSS repositories:** M003.2 performs static analysis (`oasdiff` + Tree-sitter AST + secret/PII scan) only; `real_source_derived_execution_verified_records = 0`.
- **No synthetic inflation:** Accepted only real OSS records passing strict license (`MIT` / `Apache-2.0`), non-fork, non-vendored, secret/PII, and AST/migration gates (`22 / 165` candidates accepted).

---

## 4. Key Research Findings Summary (`[Engineering recommendation]` / `[Verified fact]`)

- **`[Verified fact]`** Mining across `165` live GitHub code/commit candidates yielded **`22`** strictly verified real OSS consumer records (`7` `DIRECT_SOURCE_EXTRACT` full files + `15` `ADAPTED_SOURCE_DERIVED` line-bounded excerpts; `1` `CONFIRMED_MIGRATION`, `12` `POSSIBLE_BREAKING`, `7` `CONFIRMED_NON_BREAKING`, `2` `UNCERTAIN`, `0` Level-C `CONFIRMED_BREAKING`).
- **`[Verified fact]`** Including these `22` real OSS cases in `TraceBench v1.2` (`66` total, `62` evaluated, `4` remote Twilio spec-only excluded) exposed real baseline AST/normalization failures absent from `v1.1`: `consumer_impact_recall` dropped to **`0.5714` (`4/7`)** in the unseen `test_quarantined` `real_source_static` cohort due to OpenAPI `server`/basePath prefixes (`/api/v10` in Discord clients) and helper-wrapped/f-string URL construction (`andrewyng/openworker`, `WPLEVY/dottiedeeds`).
- **`[Engineering recommendation]`** Maintain `NO-GO` for SFT launch due to `N < 30` sample size per real OSS cohort (`16` test, `22` real mined vs. `1,000`-row SFT floor), `0` Level-C observed breakage cases, and unresolved Gate G-1 Adaption credentials, while advancing deterministic AST/basePath normalization as concrete M003.3/M004 engineering targets.
