# TRACEGUARD — M003.2 Ground-Truth Protocol

**Document ID:** TG-M003.2-05  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Four-Level Evidentiary Separation (`[Verified fact]`)

TRACEGUARD strictly prohibits upgrading static hypotheses to observed runtime breakage or migration without explicit artifact proof. Every `RealConsumerBenchmarkRecord` encodes structured `GroundTruthEvidence` in [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py):

| Evidence Level | Meaning | Concrete Proof Required | Enforced Validator Check |
|---|---|---|---|
| **Level A** (`level_a_structural_change`) | Upstream API structural evolution | Pinned `old -> new` OpenAPI spec diff via `oasdiff v1.42.0` (`rule_id`, severity, counts). | Non-empty whenever spec diff is claimed. |
| **Level B** (`level_b_consumer_impact`) | Static consumer reference | Tree-sitter AST call/endpoint match or verified negative absence against consumer file at pinned commit. | Required non-empty for all `POSSIBLE_BREAKING`, `CONFIRMED_NON_BREAKING`, `CONFIRMED_BREAKING`, `CONFIRMED_MIGRATION`. |
| **Level C** (`level_c_observed_breakage`) | Observed runtime/build failure | Recorded CI/issue/runtime stacktrace or failing execution log on new contract. | `CONFIRMED_BREAKING` fails validation unless Level C text is non-empty (**`0`** fabricated in M003.2). |
| **Level D** (`level_d_observed_migration`) | Observed downstream migration | Pinned 40-hex `migration_commit`, verified parent commit (`before_migration_commit`), touched consumer file, commit message referencing evolved API, and reachable GitHub URL (`migration_evidence_url`). | `CONFIRMED_MIGRATION` fails validation without 40-hex commit, URL, and Level D summary. |

---

## 2. Fail-Closed Label Distribution Observed in M003.2 (`[Verified fact]`)

| `ground_truth_status` | Evidence Achieved | Confidence | Count (`N = 22`) | Observed Records & Basis |
|---|---|---|---|---|
| `CONFIRMED_MIGRATION` | `A_B_D_MIGRATION` | `HIGH` | **`1`** | `WPLEVY/dottiedeeds` (`bd673c2365` -> `c69299f6be`): parent used removed `/v1/subscription_items/{subscription_item}/usage_records`; migration commit switches to `/v1/billing/meter_events` with explicit commit message verified via GitHub commit API. |
| `CONFIRMED_BREAKING` | `A_B_C_BREAKAGE` | `HIGH` | **`0`** | Strictly `0` because static mining did not invent Level-C CI breakage logs; **honest gap explicitly preserved** instead of upgrading `POSSIBLE_BREAKING`. |
| `POSSIBLE_BREAKING` | `A_PLUS_B_STATIC` | `MEDIUM` | **`12`** | Stripe (`2`), Twilio (`2`), Figma Variables (`3`), GitHub Audit Log (`2`), Discord Messages (`3`) where Level A shows breaking contract diff and Level B shows consumer usage without Level C/D proof. |
| `CONFIRMED_NON_BREAKING` | `A_PLUS_B_STATIC` | `HIGH` | **`7`** | Resend `/emails` non-breaking additive evolution (`6` Python/TS consumers) + `primer/react` unused-endpoint negative control (`figma-connect-icons.ts` calls `/components`, not breaking `/variables/local`). |
| `UNCERTAIN` | `A_PLUS_B_STATIC` | `MEDIUM` | **`2`** | `B3nnyL/figgo` (TS) & `Axorax/tkforge` (Python) calling Figma `/v1/files/{file_key}` where `oasdiff` emits `WARN` severity rules requiring human/model abstention (`expected_abstain = True`). |

---

## 3. Methodological Limitation Discovered: Multi-Operation Path Coupling (`[Verified fact]` / `[Engineering recommendation]`)

- **`[Verified fact]`** In `twilio_core_messages_v2010` (`tinbase/tinbase`, `Oolab-labs/patchwork-os`), Twilio `2.0.0 -> 2.12.0` modified `/2010-04-01/Accounts/{AccountSid}/Messages.json` with breaking parameter changes on **`GET`** alongside additive non-breaking properties on **`POST`**. Because TRACEGUARD's binary case label `expected_breaking` and `eval_harness.py` operate at the case/spec level while `required_evidence_pointers` now aligns to the consumer's matched HTTP method (`POST /.../Messages.json`), a consumer calling `POST` only sees breaking `GET` siblings flagged in the same file diff.
- **`[Engineering recommendation]`** Upgrade TraceBench v1.3 schema and evaluation to score compatibility **per `(HTTP method, normalized path)` operation pair** (`affected_operation_breaking`), eliminating multi-method ambiguity on shared REST resources.
