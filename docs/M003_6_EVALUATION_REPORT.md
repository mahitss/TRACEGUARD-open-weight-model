# M003.6 TraceBench `v1.6` Evaluation Report (Held-Out Generalization)

**Freeze SHA-256:** `5e7937bc1156ce5cc409e3757348857b0efae08170160d5855cd3ddf67b59c98` (`freeze_verified = True`)  
**Inference Mode:** `DeterministicOnlyProvider` (`₹0` budget)  
**Reports:** [`eval_report_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6.json), [`eval_report_v1_6_test_quarantined.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6_test_quarantined.json), [`eval_report_v1_6_dev_train.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6_dev_train.json), [`eval_report_v1_6_dev_val.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6_dev_val.json)

## 1. Split-Scoped Metrics (Cross-Split Bug Remediated)

`eval_v1_5.py` mistakenly emitted global `dev_train` Level-D rates (`6/10`) inside the quarantined test report. `eval_v1_6.py` enforces strict split scoping (`level_d_split_map` / `level_c_split_map`) and reports `0/0` metrics explicitly as `UNDEFINED_ZERO_DENOMINATOR` (`value: null`):

| Metric | `all` (`n=94`, 4 Twilio spec-only excl.) | `dev_train` (`n=37`) | `dev_val` (`n=25`) | `test_quarantined` (`n=32`) |
|---|---:|---:|---:|---:|
| Structural Breaking Precision | `66/68` (`0.9706`) | `25/26` (`0.9615`) | `17/17` (`1.0000`) | `24/25` (`0.9600`) |
| Structural Breaking Recall | `66/68` (`0.9706`) | `25/27` (`0.9259`) | `17/17` (`1.0000`) | `24/24` (`1.0000`) |
| Structural Breaking F1 | `132/136` (`0.9706`) | `50/53` (`0.9434`) | `34/34` (`1.0000`) | `48/49` (`0.9796`) |
| Consumer Impact Precision | `47/47` (`1.0000`) | `23/23` (`1.0000`) | `8/8` (`1.0000`) | `16/16` (`1.0000`) |
| Consumer Impact Recall* | `47/74` (`0.6351`) | `23/33` (`0.6970`) | `8/20` (`0.4000`) | `16/21` (`0.7619`) |
| Abstention Accuracy | `83/92` (`0.9022`) | `33/35` (`0.9429`) | `24/25` (`0.9600`) | `26/32` (`0.8125`) |
| Evidence Precision | `548/548` (`1.0000`) | `215/215` (`1.0000`) | `109/109` (`1.0000`) | `224/224` (`1.0000`) |
| Evidence Recall | `162/169` (`0.9586`) | `70/72` (`0.9722`) | `46/48` (`0.9583`) | `46/49` (`0.9388`) |
| JSON Validity | `94/94` (`1.0000`) | `37/37` (`1.0000`) | `25/25` (`1.0000`) | `32/32` (`1.0000`) |
| **Split Level-D Confirmed Rate** | `7/17` (`0.4118`) | `6/7` (`0.8571`) | `0/1` (`0.0000`) | **`1/9` (`0.1111`)** |
| **Split Level-D Precision** | `7/7` (`1.0000`) | `6/6` (`1.0000`) | `0/0` (`UNDEFINED`) | `1/1` (`1.0000`) |
| **Split Level-C Verified Rate** | `0/5` (`0.0000`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/5` (`0.0000`) |
| **Split Level-C Precision** | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) |

*\*Convention note:* Following `eval_v1_5.py`, `consumer_impact_recall` compares breaking consumer predictions (`ChangeCategory.BREAKING` + `CONFIRMED_REFERENCE`) against `expected_consumer_impact == CONFIRMED_REFERENCE`, which includes non-breaking `resend` consumers (`n=6`, `expected_breaking=False`, `0/6`) in the denominator.

## 2. Held-Out (`test_quarantined`, `N=32`) Provenance Stratum Separation

Synthetic, authored-pattern, and real-source strata remain strictly separated:

| Stratum (`test_quarantined`) | `N` | Structural F1 | Consumer Impact Prec | Consumer Impact Rec | Abstention Acc | Evidence Prec | Evidence Rec |
|---|---:|---|---|---|---|---|---|
| `real_source_observed_migration` | 1 | `2/2` (`1.0000`) | `1/1` (`1.0000`) | `1/1` (`1.0000`) | `0/1` (`0.0000`) | `27/27` (`1.0000`) | `2/2` (`1.0000`) |
| `real_source_observed_breakage` | 0 | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) |
| `real_source_derived_static` | 12 | `22/23` (`0.9565`) | `7/7` (`1.0000`) | `7/9` (`0.7778`) | `9/12` (`0.7500`) | `127/127` (`1.0000`) | `19/22` (`0.8636`) |
| `authored_pattern_real_spec` | 3 | `6/6` (`1.0000`) | `2/2` (`1.0000`) | `2/2` (`1.0000`) | `3/3` (`1.0000`) | `8/8` (`1.0000`) | `5/5` (`1.0000`) |
| `synthetic_controlled_oracle` | 4 | `6/6` (`1.0000`) | `2/2` (`1.0000`) | `2/3` (`0.6667`) | `4/4` (`1.0000`) | `7/7` (`1.0000`) | `7/7` (`1.0000`) |
| `synthetic_authored` | 4 | `8/8` (`1.0000`) | `3/3` (`1.0000`) | `3/3` (`1.0000`) | `4/4` (`1.0000`) | `17/17` (`1.0000`) | `7/7` (`1.0000`) |
| `uncertain_and_unverified` | 8 | `4/4` (`1.0000`) | `1/1` (`1.0000`) | `1/3` (`0.3333`) | `6/8` (`0.7500`) | `38/38` (`1.0000`) | `6/6` (`1.0000`) |
| `spec_only` | 0 | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) | `0/0` (`UNDEFINED`) |

All 94 evaluated overall (`cohort_breakdown` in `eval_report_v1_6.json`): `real_source_derived_static` (`n=27`) achieved `11/23` (`0.4783`) consumer impact recall vs `8/8` (`1.0000`) on `authored_pattern_real_spec` (`n=11`) — showing clearly that authored consumer snippets overestimate real-world static recall.

## 3. Held-Out Provider Breakdown & Honest Error Analysis

- **`github` (`n=10`):** Structural F1 `10/10`, consumer precision `4/4`, consumer recall `4/5` (`0.8000`), abstention `9/10` (`m035_iss_zaproxy_github_perm_ts` flagged abstention `True` vs `expected_abstain=False`).
- **`slack` (`n=8`):** Structural F1 `14/14`, consumer precision `2/2`, consumer recall `2/5` (`0.4000`), abstention `6/8`.
  - `m036_mig_slack_bobbit_py` matched `GET /channels.list` impact (`True`).
  - `m036_mig_slack_machine_py` (`self._sc.api_call`) and `m036_mig_slack_botkit_ts` (`bot.api.im.open`) missed consumer impact (wrapper patterns not matched statically).
  - `m036_mig_slack_greetingslack_py` had `expected_abstain=True`, `predicted_abstain=False` when target op mismatch left empty findings/no uncertainty flag.
- **`discord` (`n=3`):** `6/6` structural F1, `3/3` consumer precision/recall, `3/3` abstention.
- **`cloudflare` (`n=3`):** Structural F1 `4/5` (`0.8000`, `m036_static_cloudflare_serverkit_py` flagged a spec-level breaking diff not marked breaking in metadata), consumer precision `2/2`, consumer recall `2/2`, abstention `0/3` (multi-endpoint `160 KB` `cloudflare.ts` contains additional unresolved endpoints causing `pred_abstain=True` alongside confirmed `GET /zones/{zone_identifier}/firewall/rules` impact).
- **`dev_val` (`openai`, `n=1`):** `m036_mig_openai_creador_js` caught structural diff (`2/2`) and abstained conservatively (`cRec=0/1`, `abs=0/1`) because the OpenAI Assistants -> Responses wrapper pattern is not statically resolved.
- **CPU latency note:** Scanning `imtaqin/CFMobile`'s monolithic `160 KB` `cloudflare.ts` with wrapper resolution takes `~72s` per pass on CPU; keeping focused fixture unit tests avoids CI timeouts.
