# M003.4 Model Training & Adaption Readiness Decision (`NO-GO`)

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Product Owner:** Mahit | **Principal Architect:** ChatGPT  
**Inference Policy During M003.4:** `DeterministicOnlyProvider` (`₹0` spend, `0` Adaption credits consumed)  
**Model Training Decision:** **REMAINS `NO-GO / FROZEN`**

---

## 1. Decision Summary

Although M003.4 substantially improved TRACEGUARD's deterministic compatibility reasoning (`39` new unit/adversarial/compatibility tests passing, `v1.3 -> v1.4` common-record breaking recall improved from `34/36` to `35/36` by solving `case_13_false_negative_optional_prop_py`, zero false positives `0/70`, and full evidence-graph integrity), **supervised fine-tuning or LoRA training (e.g., on `Qwen/Qwen3.5-4B` or via Adaption) MUST REMAIN `NO-GO / FROZEN`.**

---

## 2. Evidence-Based Readiness Scorecard

| Readiness Criterion | Current Verified State (`v1.4`) | Threshold / Requirement for Training `GO` | Verdict |
|---|---|---|---|
| **Real-source observed breakages** (`Level C`) | **`0`** (`0/0` -> `UNDEFINED_ZERO_DENOMINATOR`) | Meaningful real runtime breakage cohort (`>= 100` independent test + diverse dev pairs) | **BLOCKING GAP** |
| **Real-source observed migrations** (`Level D`) | **`0`** (`0/1` real candidate confirmed; `11` unverified candidates) | Verified Level-D before/after operation transitions across multiple repos | **BLOCKING GAP** |
| **Overall verified real-source static cases** | **`30`** evaluated static + **`4`** uncertain (`38` total real-derived incl. spec-only) | `>= 1,000` dev + `>= 100` quarantined real-source examples | **INSUFFICIENT SCALE** |
| **API family diversity** | Real-source families concentrated in Stripe, GitHub, Twilio, Figma, Discord, Resend (`n=72` total incl. synthetic) | Multi-ecosystem verified real pairs across distinct API families | **PARTIAL** |
| **Consumer language coverage** | `Python (27)`, `TypeScript (31)`, `JavaScript (12)` across `v1.4` | Balanced real-world paired examples per language | **ADEQUATE ON SYNTHETIC / SMALL ON REAL** |
| **Leakage isolation (`v1.4`)** | **`PASS`** across all `13` dimensions (`0` overlaps across `dev_train=31`, `dev_val=28`, `test_quarantined=17`) | Zero family/repo/hash leakage | **MET** |
| **Quarantined test performance (`test`, `n=17`)** | Structural `15/15`, Consumer `14/14`, Abstention `17/17`, Evidence Precision `70/70`, Pointer Recall `31/31` | Deterministic baseline already achieves `100%` on quarantined `n=17` fixtures | **SUFFICIENTLY SOLVED DETERMINISTICALLY ON AVAILABLE DATA** |
| **Evidence graph verification** | `328/328` unique verified citations (`0` orphans, `14,495` duplicates deduplicated) | Strict grounded citation enforcement | **MET** |

---

## 3. Why Training Now Would Violate TRACEGUARD Research Principles

1. **Zero Empirical Runtime / Migration Labels:** A fine-tuned model trained on static synthetic/real-derived patterns with **`0` verified real-world breakages** and **`0` confirmed real migrations** cannot learn genuine real-world API migration behavior—it could only overfit to small authored templates (`38` synthetic records) and heuristics already handled deterministically.
2. **Small Quarantined Test Power (`n = 17`):** Every quarantined semantic metric with `n = 12–17` is marked `inconclusive: true` by Wilson 95% confidence bounds (e.g., `14/14` CI is `[0.7847, 1.0]`). Comparing an adapted neural model against the deterministic engine on `n = 17` lacks statistical power.
3. **Deterministic Engine Already Handles Static Cases Precisely:** With M003.4 request resolution, response property tracking, schema compatibility rules, and `EvidenceGraph` verification, deterministic analysis achieves `59/59` operation consumer impact precision and `0/70` false positives—leaving no statistical headroom on current `v1.4` fixtures where a `4B` LLM could demonstrate provable utility over rules.

---

## 4. Recommended Next Milestone (Without Spending Credits)

**Next Milestone Recommendation:** **M003.5 — Real-World Observed Breakage (`Level C`) & Verified Level-D Migration Dataset Expansion**

Scope strictly focused on:
1. Automated mining of genuine open-source migration commits where AST extraction verifies both **old `(METHOD, normalized_path)` removed** and **replacement `(METHOD, normalized_path)` introduced** (converting `real_source_observed_migration` from `0` to `>= 50`+ verified examples across multiple APIs).
2. Collecting verifiable Level-C CI/issue/test breakage links (`real_source_observed_breakage > 0`) and SDK-method-to-OpenAPI-operation bindings (solving SDK wrappers like `andrewyng/openworker` and `wplevy/dottiedeeds` cleanly).
3. Expanding the quarantined test set beyond `n = 17` toward the research gate target (`n >= 100` independent held-out real cases) before any Model Experiment (`AutoScientist` / `Qwen/Qwen3.5-4B`) is reconsidered.

**Decision:** Keep model training **FROZEN (`NO-GO`)**. Spend **₹0** / **0 Adaption credits**.
