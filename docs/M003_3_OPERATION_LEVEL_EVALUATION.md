# TRACEGUARD — M003.3 Operation-Level Evaluation (`H-04`, `H-06`, `H-07`)

**Evaluation Engine:** `evaluate_operation_level_pipeline()` in [eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py#L1035-L1855)  
**Reproducible Entrypoint:** [scripts/run_m003_3_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_3_eval.py)  
**Versioned Artifacts:**  
- [operation_level_eval_report_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/operation_level_eval_report_v1_3.json) (`all`, `dev`, `test` splits)  
- [operation_matching_audit_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/operation_matching_audit_v1_3.json)  
- [evaluation_eligibility_v1_3.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/evaluation_eligibility_v1_3.json)

---

## 1. Old Path-Level Baseline vs. Operation-Level `TraceBench v1.3` (`all`, N=62 Evaluated, 4 Remote Excluded)

The `v1.3` evaluation computes **both** legacy path-only ablation metrics and canonical `(HTTP method, normalized_path)` metrics side-by-side without altering historical `v1.0`, `v1.1`, `v1.2`, or `v1.2.1` artifacts.

| Metric | Path-Only Baseline (`v1.3` ablation) | Operation-Level `v1.3` | Delta & Root Explanation |
| --- | ---: | ---: | --- |
| **Breaking Precision** | `43/45 = 0.9556` | `43/44 = 0.9773` | `tinbase` (`POST` additive only) uncoupled from `GET` breakage |
| **Breaking Recall** | `43/44 = 0.9773` | `43/44 = 0.9773` | `case_13` optional-prop FN intentionally preserved |
| **Breaking F1** | — | `86/88 = 0.9773` | Structural detector limitation (`case_12` + `case_13`) unchanged |
| **Op Consumer Impact Precision** | `47/47 = 1.0000` | `50/50 = 1.0000` | Zero false-positive operation links |
| **Op Consumer Impact Recall** | `47/51 = 0.9216` | `50/51 = 0.9804` | `+0.0588` via OpenAPI `servers[].url` (`/api/v10`) resolution on 3 Discord cases; `andrewyng` remains honest FN (`1/51`) |
| **Op Breaking Impact Precision** | `31/32 = 0.9688` | `34/34 = 1.0000` | `tinbase` cross-method FP eliminated (`+0.0312`) |
| **Op Breaking Impact Recall** | `31/36 = 0.8611` | `34/36 = 0.9444` | Discord `test` split recovered (`8/11 -> 11/11`); `case_13` & `andrewyng` remain FN |
| **FP Method Mismatch Count / Rate** | `1` (`tinbase`) | `0` (`0/60 = 0.0000`) | `21` same-path different-method refs safely excluded (`method_mismatch_exclusions_count`) |
| **False Negative Consumer Count / Rate** | — | `1` (`1/51 = 0.0196`) | `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a` (dynamic/unrooted URL) |
| **Abstention Accuracy** | — | `60/62 = 0.9677` | Accurately abstains on dynamic/SDK/uncertain cases |
| **Ambiguous Reference Count / Rate** | — | `13/76 = 0.1711` | Quantifies unresolved/dynamic/SDK client calls |
| **Evidence Precision / Recall / Validity** | — | `1.0000` (`14787/14787`) / `0.9915` (`116/117`) / `0.9999` (`14903/14904`) | JSON validity: `62/62 = 1.0000` |

---

## 2. Per-Split Breakdown (`dev` N=46, `test` N=16)

| Split | Evaluated / Skipped | Breaking P / R | Op Impact P / R | Op Breaking P / R | Abstention | Path-Only Test Recall Ablation |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `dev` | `46` / `4` | `29/30 = 0.9667` / `0.9667` | `37/37 = 1.0` / `37/38 = 0.9737` | `23/23 = 1.0` / `23/25 = 0.9200` | `44/46 = 0.9565` | `path_only` `breaking_precision=0.9355`, `op_brk_prec=0.9583` (`1` FP on `tinbase`) |
| `test` | `16` / `0` | `14/14 = 1.0000` / `1.0000` | `13/13 = 1.0` / `13/13 = 1.0000` | `11/11 = 1.0` / `11/11 = 1.0000` | `16/16 = 1.0000` | `path_only` `consumer_impact_recall=0.7692` (`10/13`), `op_brk_rec=0.7273` (`8/11`) |

---

## 3. Twilio Multi-Method Case Resolution Audit

- **`m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa` (`sms.ts`):** Calls **only** `POST /2010-04-01/Accounts/{AccountSid}/Messages.json` (L13, additive `NON_BREAKING`). Path-only baseline previously coupled sibling `GET` breakage onto `POST`; `v1.3` excludes `GET` via method mismatch and reclassifies `tinbase` to `CONFIRMED_NON_BREAKING` (`expected_breaking=False`).
- **`m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076` (`twilio.ts`):** Calls **both** `POST` (L13, `NON_BREAKING`) and `GET` (L51, `BREAKING` `request-parameter-type-changed`). Retains `POSSIBLE_BREAKING` because L51 invokes the breaking `GET` operation, with both `GET` and `POST` recorded explicitly in `target_operations`.
