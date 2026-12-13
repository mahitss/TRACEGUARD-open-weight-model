# M003.6 Go / No-Go Readiness Decision & Future Model Evaluation Protocol

**Decision:** **`NO-GO / FROZEN`**  
**Active Provider:** `DeterministicOnlyProvider`  
**Adaption Credits / External Spend:** `₹0`  
**Readiness artifact:** [`data/manifests/m003_6_readiness_report.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/m003_6_readiness_report.json)

## 1. Go / No-Go Verdict & Evidence Basis

Model training, fine-tuning, AutoScientist runs, and checkpoint downloads remain **strictly `NO-GO / FROZEN`** after M003.6 independent cross-provider validation:

1. **Sample sizes remain under statistical power thresholds (`N < 30` per real provider):** Every real provider in `v1.6` has `n <= 10` consumer records in `dev_train` (`stripe=10`, `resend=6`), `dev_val` (`twilio=9 paired / 4 spec-only`, `figma=6`, `openai=1`), and `test_quarantined` (`github=10`, `slack=8`, `discord=3`, `cloudflare=3`).
2. **Held-out Level-D non-Stripe migrations are `1 / 9` (`0.1111`):** Only `m036_mig_cloudflare_cfmobile_ts` passed strict Level-D v2 verification in `test_quarantined`; 6 Slack and OpenAI candidates remained `UNCERTAIN` and 3 GitHub candidates stayed rejected/uncertain. Training a model against `6` `dev_train` Stripe migrations would risk overfitting to Stripe SDK patterns without cross-provider signal.
3. **Production Level-C observed breakages remain `0 / 5`:** Zero trusted production capture signers exist under `DEFAULT_PRODUCTION_TRUST_POLICY` (`trusted_signers=[]`).
4. **High deterministic precision baseline (`1.0000` consumer impact precision `47/47`):** Existing deterministic gaps (`slack-machine`, `botkit`, `openai` wrappers, `160 KB` TS parse latency, OpenAPI spec lag vs runtime `410`) are primarily **static resolver / SDK binding / OpenAPI freshness engineering gaps**, not tasks that require spending credits to fine-tune weights prematurely.

## 2. Explicit Prerequisites to Revisit Training

Training shall remain frozen until ALL of the following are satisfied on `main`:
- At least `N >= 30` verified Level-D or authenticated Level-C consumer examples per split across **multiple providers** (`stripe`-disjoint).
- An operational CI capture-signer trust root (`docs/M003_6_LEVEL_C_TRUST_GOVERNANCE.md`) authenticating non-synthetic Level-C archives.
- Documented deterministic baseline saturation showing specific semantic tasks (e.g., ambiguous parameter-removal classification when AST resolution hits its bound) where an adapted small model measurably outperforms `DeterministicOnlyProvider`.

## 3. Future Blind Model vs Deterministic Control Protocol (Workstream F)

When training eligibility is eventually satisfied in a future milestone, any candidate model (e.g., `Qwen/Qwen3.5-4B` LoRA adapter) MUST be evaluated against `DeterministicOnlyProvider` on frozen `test_quarantined` without rule or threshold tuning after viewing held-out outputs:

| Protocol Axis | Requirement |
|---|---|
| Control group | `DeterministicOnlyProvider` evaluated on the identical frozen `test_quarantined` split |
| Leakage gate | Mandatory `verify_heldout_freeze()` + 24-dim `audit_no_leakage_v1_6()` PASS (`provider_disjoint_across_splits=True`) |
| Mandatory metrics | Structural breaking P/R/F1, consumer impact P/R/F1, abstention accuracy, Level-D/Level-C rates (`numerator/denominator`, `0/0 -> UNDEFINED`), evidence citation precision & recall (pointer-verified against SHA-pinned files), JSON/schema validity, unsupported-claim/hallucination rate (0 fabricated citations allowed), p50/p95 CPU latency, peak RSS |
| Stratum reporting | Synthetic (`authored`, `controlled_oracle`), `authored_pattern_real_spec`, `real_source_derived_static`, `real_source_observed_migration`, and `real_source_observed_breakage` reported separately — NEVER combined into one score |
| Acceptance bar | Strict outperformance on semantic ambiguity / recall over deterministic control **without** regressing evidence precision (`1.0000`) or breaking `DEFAULT_PRODUCTION_TRUST_POLICY` fail-closed guards |
