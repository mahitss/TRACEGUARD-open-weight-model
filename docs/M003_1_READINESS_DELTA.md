# TRACEGUARD M003.1 — Readiness Delta vs M003 Go/No-Go Decision

**Document ID:** TG-M003.1-07  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08  
**Baseline Reference:** `main` M003 `NO-GO` (`f6532df`)

---

## 1. What M003.1 Resolved

| M003 Defect / Blocker | Status After M003.1 | Evidence |
|---|---|---|
| **Collapsed `"human_reviewed_execution_verified"` with `0` transcripts** | **RESOLVED** | Multi-attribute `ProvenanceAttribute` schema + fail-closed Pydantic check rejecting execution claims without 64-hex archived `.oracle.json` SHA-256 (`15` verified execution transcripts vs `29` explicitly `execution_unverified`) |
| **`case_02_removed_required_param_py` label dispute** | **RESOLVED** | Corrected to `UNCERTAIN`, `expected_abstain=True`, `expected_breaking=False`, `human_review_status="DISPUTED_RESOLVED"`; abstention accuracy moves from `12/13 (0.9231)` to `40/40 (1.0000)` |
| **Too few consumer-paired cases (`13` fixtures, `4` spec-only Twilio rows)** | **RESOLVED (Evaluation Floor)** | Expanded to **`38` distinct consumer-paired cases** across Python (`16`), TypeScript (`13`), and JavaScript (`9`) — exceeding the `>= 30` evaluation expansion goal without conflating `6` spec-only rows |
| **No real historical breaking API+consumer pairs** | **RESOLVED** | Added **`12` real-source-derived consumer-paired cases** tracing actual `twilio/twilio-oai` (`2.0.0->2.12.0`), `stripe/openapi` (`v1800->v2603`), and `github/rest-api-description` (`v1.1.4->v2.1.0`) deltas (`brk=1..300`, `unc=3`) |
| **Weak ecosystem holdout in `test_quarantined`** | **RESOLVED** | Entire `github/rest-api-description` + `octokit/rest.js` API ecosystem (`4` cases) plus `4` multi-language oracle fixtures quarantined strictly in `test_quarantined` (`12` total, `11` paired) |

---

## 2. What Still Blocks SFT Training Launch (`NO-GO` Still Applies Until Next Phase)

M003.1 was scoped strictly to **benchmark quality, ground-truth integrity, execution oracles, and consumer-paired evaluation coverage**. It did **not** authorize or execute model training. Three gates remain open before launching M003 SFT:

1. **SFT Training Corpus Volume (`~1,000` Row Floor)**: `TraceBench v1.1` provides `44` curated/verified evaluation and dev records (`24 dev_train`), whereas Adaption AutoScientist SFT requires `~1,000+` instruction/reasoning rows. An automated, license-clean SFT dataset mining/generation pipeline (preserving strict zero overlap against `dev_val` and `test_quarantined`) is required next.
2. **Quarantined Test Statistical Power (`N = 11 < 30`)**: Although `all` (`N=40`) clears `N >= 30` on core metrics (`CI` half-widths tighter cleanly), `test_quarantined` (`11` evaluated paired cases) remains flagged `inconclusive: true`. Scaling quarantined real-source consumer pairs toward `>= 30–100` will tighten test-split CIs before final model comparison.
3. **Adaption Live Platform Verification (`Gate G-1`)**: Requires PO account authentication (`ADAPTION_API_KEY`), live model ACL verification for `Qwen/Qwen3.5-4B`, confirmed bonus credits, and Step 5 SFT credit quote before committing credits.

---

## 3. Recommended Next Step (Strictly Post-M003.1 PR Approval)

1. Build **M003.2 — License-Clean SFT Corpus Builder & Stock Model Control Evaluation**: mine `>= 1,000` `dev_train`-isolated OpenAPI evolution + static consumer reasoning traces (strictly checked against `audit_no_leakage()` so `dev_val` and `test_quarantined` stay untouched), and benchmark the unadapted stock `Qwen/Qwen3.5-4B` baseline on **TraceBench v1.1** (`>= 38` consumer-paired cases) on zero-cost Colab/GGUF/PO-authorized runtime before spending AutoScientist credits.
