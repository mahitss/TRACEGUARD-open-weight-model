# TRACEGUARD — M003 Go / No-Go Recommendation

**Milestone:** M003 Readiness & Research Validation  
**Branch:** `research/m003-readiness-validation` (`main` @ `dd7d1ec`)  
**Decision Date:** 2026-12-08

---

## Verdict: `NO-GO` for Immediate Training Launch / `CONDITIONAL GO` Subject to M003-Prep Gates

**TRACEGUARD's deterministic core (`oasdiff`, Tree-sitter AST, security hardening, leakage auditor, evidence metric engine) IS ready, but launching an Adaption AutoScientist fine-tuning experiment right now is `NO-GO`.**  
Launching training today would fail technical requirements (below AutoScientist's `1,000`-row SFT floor), lack verified Adaption account credits/registration confirmation, and produce statistically inconclusive evaluation metrics on `n = 3` quarantined test fixtures.

Training MAY proceed (**`CONDITIONAL GO`**) **only after all four concrete gates below are satisfied and verified**:

---

## 1. Mandatory Pre-Training Gates

| Gate | Requirement | Current State | Owner |
| --- | --- | --- | --- |
| **Gate G-1 (PO Account & Challenge Check)** | Verify HackCulture `Adaptive Intelligence Challenge` registration (`https://hackculture.io/hackathons/adaptive-intelligence-challenge`), exact submission cutoff (`Dec 17` vs `Dec 21`), confirmed credit/bonus balance, runtime `client.autoscientist.list_models()` showing `Qwen/Qwen3.5-4B`, and Step 5 Web UI cost quote for `max_iterations=1` SFT. | Unverified locally (`0` API keys, no `.env`, `adaption` SDK absent, no active browser session). | **Mahit (PO)** |
| **Gate G-2 (SFT Training Volume >= 1,000 Effective Rows)** | Expand `TraceBench-Dev` from `10` toy fixtures + `3` unpaired Twilio records to `>= 1,000` deduplicated, secret-redacted, citation-validated rows combining permissive `stripe`/`github`/`twilio`/`digitalocean`/filtered `APIs-guru` pairs + sandbox execution fixtures + verified changelog/prose slices, with `audit_no_leakage == "PASS"`. | Failed (`10` dev fixtures + `3` unpaired Twilio specs, `2` NO-OPs). | **Engineering (M003 Data Prep)** |
| **Gate G-3 (Statistically Powered Held-Out Test & Oracles)** | Expand `test_quarantined` from `3` paired toy fixtures (+ `1` NO-OP Twilio spec) to **`>= 100` consumer-paired, human/execution-verified examples** (`v1 PASS -> v2 FAIL -> patched PASS` test transcripts archived, `case_02` disambiguated, provenance taxonomy corrected). | Failed (`n=3` yields `[0.4385, 1.000]` Wilson CI; `0/13` fixtures store execution test logs). | **Engineering (M003 Data Prep)** |
| **Gate G-4 (Unadapted Control Run on Free GPU)** | Evaluate stock `Qwen/Qwen3.5-4B` (Arm 1) cleanly on the updated `TraceBench-Test` via free Colab T4 / Kaggle GPU so post-training lift over **both** deterministic baseline (Arm 0) and base model (Arm 1) is measurable. | Unrun locally (`UNAVAILABLE_IN_ZERO_COST_CPU_ENV`). | **Engineering (Pre-SFT Control)** |

---

## 2. Recommended Next Sequence Upon Gate Approval

1. **Mahit (PO)** executes Gate **G-1** checks on HackCulture and `adaptionlabs.ai/app` and reports confirmed credit balance, final deadline, and Step 5 AutoScientist SFT estimate.
2. **Principal Architect (ChatGPT)** + **Product Owner (Mahit)** approve an **M003 Data Expansion & Stock Control Sub-Milestone** (no Adaption credits spent until `>= 1,000` `dev` + `>= 100` execution-oracle `test` rows pass `audit_no_leakage` and Arm 1 base metrics are recorded).
3. Only after Gates **G-1`–`G-4** are signed off in writing does M003 launch the single-iteration `processing_mode="raw"` `Qwen/Qwen3.5-4B` SFT pilot (`max_iterations=1`) and independently score the exported `.tgz` LoRA checkpoint against held-out `TraceBench-Test`.
