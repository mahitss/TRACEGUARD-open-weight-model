# TRACEGUARD M003.1 — TraceBench v1.1 Expansion Report

**Document ID:** TG-M003.1-04  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08  
**Manifest:** [tracebench_v1_1_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_1_manifest.json) | [dataset_quality_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_1.json)

---

## 1. Strictly Separated 10-Category Dataset Composition (`N = 44`)

TraceBench v1.1 never conflates synthetic fixtures, spec-only diffs, or unexecuted fixtures with real-derived or execution-verified rows:

| Quality / Composition Category | Count (`v1.1`) | Exact Definition & Notes |
|---|---|---|
| **1. Total records** | **`44`** | `24 dev_train` + `8 dev_val` + `12 test_quarantined` (`0` duplicates removed) |
| **2. Synthetic records** | **`28`** | `13` M002 curated fixtures (`case_01`–`case_13`) + `15` new oracle suites (`ora_01`–`ora_15`) |
| **3. Real-source-derived records** | **`16`** | `12` consumer-paired extracts (`real_01`–`real_12` from Twilio, Stripe, GitHub) + `4` Twilio M002 spec-only rows |
| **4. Spec-only records (`is_spec_only=True`)** | **`6`** | `case_09`, `case_10` (`consumer_dir=null`) + `4` `tb-oss-twilio_*` (`consumer_repo_id="none"`) |
| **5. Consumer-paired records (`is_spec_only=False`)** | **`38`** | Exceeds M003.1 target (`>= 30`): `11` (`case_*`) + `15` (`ora_*`) + `12` (`real_*`) across Python, TS, and JS |
| **6. Human-reviewed records** | **`40`** | All `40` non-rule-generated local/real-derived cases (`4` `tb-oss-*` remain `rule_generated` / `UNREVIEWED`) |
| **7. Execution-verified records** | **`15`** | `ora_01`–`ora_15` backed by immutable SHA-256 archived 3-stage `.oracle.json` transcripts (`29` remain `execution_unverified`) |
| **8. Abstain / uncertain records** | **`6`** | `case_02`, `case_12`, `ora_10`, `ora_15`, `real_04`, `real_06` |
| **9. `dev_train` records** | **`24`** | `20` consumer-paired + `4` spec-only |
| **10. `dev_val` / `test_quarantined` records** | **`8` / `12`** | `dev_val`: `7` paired + `1` spec-only; `test_quarantined`: `11` paired + `1` spec-only |

---

## 2. Language & Evolution Category Coverage

### Programming Language Breakdown (`44` Total)
- **Python (`16`)**: `7` (`case_*`) + `5` (`ora_*`) + `4` (`real_*`: Twilio Verify v2, Twilio Conversations v1, Stripe Credit Balance v1800->v2603, GitHub OAuth Grants)
- **TypeScript (`13`)**: `3` (`case_*`) + `5` (`ora_*`) + `5` (`real_*`: Twilio Video v1, Twilio Chat v2, Twilio Voice v1, GitHub Audit Log, GitHub Org Creds/Zen)
- **JavaScript (`9`)**: `1` (`case_11`) + `5` (`ora_*`) + `3` (`real_*`: Twilio Messaging Vettings, Twilio Messaging Usa2p, GitHub Codespaces)
- **None (`6`)**: Spec-only records (`case_09`, `case_10`, `4` `tb-oss-twilio_*`)

### Evolution Taxonomy Covered (`14+` Distinct Evolution & Abstention Classes)
- Endpoint removal without deprecation (`case_01`, `ora_01`, `ora_12`, `real_09`) vs deprecated removal (`real_11` NON_BREAKING)
- Unused breaking endpoint / FP defense (`case_11`, `ora_09`, `ora_14`, `real_08`, `real_12`)
- Optional -> required query parameter (`case_03`, `ora_02`)
- Required/legacy parameter removed -> `UNCERTAIN` abstention (`case_02`, `ora_10`, `ora_15`, `real_04` mixed)
- Response required property removed (`case_04`, `ora_03`) & optional response property FN (`case_13`)
- Property type change (`case_05`, `ora_04`, `real_01`)
- Request enum narrowing (`case_06`, `ora_05`, `ora_13`, `real_03`) & response enum expansion (`real_10`)
- Auth / security tightening (`case_07`, `ora_06`)
- Response success HTTP status removal `201 -> 200` (`real_02`)
- `$ref` / `oneOf` / `anyOf` schema restructuring (`case_08`, `ora_07`, `real_05`, `real_07`)
- Non-breaking additive extensions (`ora_08`, `ora_11`, `tb-oss-*`)
- Dynamic URL / high-level SDK wrapper abstention (`case_12`, `real_06`)
- Description-only & semantic NO-OP (`case_09`, `case_10`, `tb-oss-*`)

---

## 3. Consumer-Paired Real vs Synthetic Separation

- **15 Execution-Oracle Suites (`ora_01`–`ora_15`)**: Authored using Python `urllib.request` and JS/TS native `fetch` with zero external HTTP libraries so both AST scanning and local loopback runtime execution run deterministically on Windows and Ubuntu CI.
- **12 Real-Source-Derived Cases (`real_01`–`real_12`)**: Directly trace real historical breaks in `twilio/twilio-oai` (`2.0.0->2.12.0`), `stripe/openapi` (`v1800->v2603`), and `github/rest-api-description` (`v1.1.4->v2.1.0`) paired with direct REST client adaptations modeled after official `twilio-python`, `twilio-node`, `stripe-python`, and `octokit/rest.js` requests. Because static AST confirmation resolves REST paths (`requests`/`httpx`/`fetch`/`axios`/`octokit.request`) cleanly while wrapper SDK methods (`twilio.chat.v2.services.list`) intentionally trigger safe `POSSIBLE_REFERENCE` abstention (`real_06`), normalization notes document this exact boundary in every fixture.
