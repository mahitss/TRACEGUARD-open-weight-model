# TRACEGUARD — M003.7.1 `ServerKit` Label Adjudication Report (R4)

**Artifact:** [serverkit_adjudication_v1_6_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/serverkit_adjudication_v1_6_1.json) (`sha256`: `209c4eea14a36b876bed5497e8ffdddf33695518d2b83325cf6b80764a9725bb`)  
**Target Record:** `m036_static_cloudflare_serverkit_py` (`split = test_quarantined`)  
**Frozen Record Preserved:** YES (`tracebench_test_quarantined_v1_6.jsonl` SHA-256 unchanged: `7304a8addc6b5af4e4c64c6a824a4a01c7751b66f8b3976273830bee8385dec2`)

---

## 1. Source Evidence Inspection

Inspection of [v1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_6/m036_static_cloudflare_serverkit_py/v1.json), [v2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_6/m036_static_cloudflare_serverkit_py/v2.json), and [cloudflare_service.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_6/m036_static_cloudflare_serverkit_py/consumer/cloudflare_service.py) establishes:

1. **Target Operation Rename & Schema Diff:**
   - `v1.json` path: `GET /zones/{zone_identifier}/firewall/rules`
   - `v2.json` path: `GET /zones/{zone_id}/firewall/rules` (path parameter identifier renamed; normalized path `/zones/{param_1}/firewall/rules` matches `EXACT`).
2. **Authentication Requirement Tightening (`OR` to `AND`):**
   - `v1.json` `security`: `[{"api_email": [], "api_key": []}, {"api_token": []}]` (accepts *either* email+key *or* bearer token).
   - `v2.json` `security`: `[{"api_email": [], "api_key": [], "api_token": []}]` (requires *all three* simultaneously).
   - Deterministic `oasdiff` output across the normalized `GET` operation yields **14 total changes**:
     - **2 `BREAKING` (`api-security-removed`):** removal of `api_email AND api_key` scheme and removal of `api_token` standalone scheme.
     - **6 `UNCERTAIN`:** `response-body-all-of-removed`, `response-property-all-of-removed`, and 4 `response-property-became-optional` diffs (`action`, `filter`, `id`, `paused`).
     - **6 `NON_BREAKING`:** `api-security-added`, `endpoint-deprecated`, `response-body-all-of-added`, `response-optional-property-added`, `response-property-all-of-added`, `response-property-type-specialized`.
3. **Consumer Usage Verification:**
   - `cloudflare_service.py` exclusively interacts with Cloudflare Rulesets API (`WAF_PHASE = "http_request_firewall_custom"`, `/zones/.../rulesets/phases/.../entrypoint`) and contains **zero references** to `/firewall/rules`.
4. **Sibling Unused-Operation Control Precedent:**
   - All 6 sibling unused-operation negative controls (`case_11`, `ora_09`, `ora_14`, `real_08`, `real_12`, `m032_figma_unused_icons_control_ts`) label `expected_breaking = True`, `expected_consumer_impact = NO_REFERENCE_FOUND`, `expected_abstain = False`.

---

## 2. Field-Level Adjudication Verdict

| Field | Original `v1.6` Value | Adjudication Verdict | Proposed Value (`v1.6.1`) | Evidence Rationale |
|---|---|---|---|---|
| `expected_breaking` | `False` | **`INCORRECT`** | `True` | `oasdiff` emits 2 deterministic `BREAKING` `api-security-removed` diffs on the target `GET` operation (`OR -> AND` auth tightening), consistent with all 6 sibling unused-operation controls. |
| `expected_consumer_impact` | `NO_REFERENCE_FOUND` | **`CORRECT`** | `NO_REFERENCE_FOUND` | `cloudflare_service.py` never references `/firewall/rules`. |
| `expected_abstain` | `False` | **`AMBIGUOUS`** | Unresolved (`None`) | The target operation carries 6 `UNCERTAIN` response-schema diffs alongside 2 `BREAKING` auth diffs while being unreferenced by the consumer; `abstain` depends on whether unused-op controls require abstention over spec-level `UNCERTAIN` diffs. |

---

## 3. Non-Mutating Post-Hoc Sensitivity Analysis

Historical `v1.6` labels remain preserved verbatim. Applying `expected_breaking = True` only as a post-hoc sensitivity toggle changes structural breaking metrics solely by reclassifying `ServerKit` (`TP` increases by 1, `FP` decreases by 1):

| Scope | View | Confusion (`TP, FP, FN, TN`) | Breaking Precision | Breaking Recall | Breaking F1 |
|---|---|---|---|---|---|
| **All** (`N=94`) | Original `v1.6` Labels | `(66, 2, 2, 24)` | `66/68 = 0.9706` | `66/68 = 0.9706` | `0.9706` |
| **All** (`N=94`) | Post-Hoc Sensitivity | `(67, 1, 2, 24)` | `67/68 = 0.9853` | `67/69 = 0.9710` | `0.9781` |
| **Test** (`N=32`) | Original `v1.6` Labels | `(24, 1, 0, 7)` | `24/25 = 0.9600` (`N<30`) | `24/24 = 1.0000` (`N<30`) | `0.9796` |
| **Test** (`N=32`) | Post-Hoc Sensitivity | `(25, 0, 0, 7)` | `25/25 = 1.0000` (`N<30`) | `25/25 = 1.0000` (`N<30`) | `1.0000` |

> **Governance note:** These sensitivity bounds confirm the sole held-out structural false positive in `v1.6` resulted from the mislabeled `ServerKit` fixture rather than a breaking-rule bug; per M003.7.1 rules, zero detector rules were modified.
