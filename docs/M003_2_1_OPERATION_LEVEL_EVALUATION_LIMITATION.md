# TRACEGUARD — M003.2.1 Operation-Level Evaluation Limitation (`H-06`)

**Document ID:** TG-M003.2.1-05  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Statement of Known Architectural Limitation (`[Known limitation]`)

**M003.2.1 intentionally does NOT modify the core TraceBench evaluation architecture to fix operation-level path coupling.** Path-level breaking evaluation on multi-method REST resources remains a documented limitation deferred to M003.3 (`TraceBench v1.3`).

---

## 2. Observed Multi-Method Path Coupling (`tinbase` & `Oolab-labs`) (`[Verified fact]`)

In `twilio/twilio-oai` (`2.0.0` `1e8e397de6ca` -> `2.12.0` `67eef840d693`), `/2010-04-01/Accounts/{AccountSid}/Messages.json` undergoes different evolution per HTTP method:

| HTTP Method | Path | `oasdiff` Evolution | Classification |
|---|---|---|---|
| `GET` | `/2010-04-01/Accounts/{AccountSid}/Messages.json` | `request-parameter-type-changed` | **`BREAKING`** |
| `POST` | `/2010-04-01/Accounts/{AccountSid}/Messages.json` | `new-optional-request-property` (`3` rules) | **`NON_BREAKING`** |

Two accepted M003.2 consumer fixtures call `POST` (sending SMS), not `GET` (listing messages):
1. **`m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa`** — `tinbase/tinbase` (`src/auth/sms.ts`, `ast_matched_http_method = "POST"`, `required_evidence_pointers = ["POST /2010-04-01/Accounts/{AccountSid}/Messages.json", "sms.ts"]`).
2. **`m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076`** — `Oolab-labs/patchwork-os` (`src/connectors/twilio.ts`, `ast_matched_http_method = "POST"`, `required_evidence_pointers = ["POST /2010-04-01/Accounts/{AccountSid}/Messages.json", "twilio.ts"]`).

---

## 3. Why Path-Level Labels Are Insufficient & Proposed v1.3 Direction (`[Engineering recommendation]`)

1. **Why Current Labels Over-Flag `POST` Callers:** [eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py) currently computes `predicted_breaking` across the entire spec diff (`any(c.category == BREAKING for c in diff.changes)` -> `True`) while checking `predicted_consumer_impact` across *all* findings (including non-breaking `POST` references). Consequently, a breaking `GET` rule couples onto a consumer calling additive `POST` on the same resource path, setting `expected_breaking = True` (`POSSIBLE_BREAKING`) even though the invoked `POST` operation is additive.
2. **Required Evaluation Fix (`TraceBench v1.3` / M003.3):** Evaluate consumer impact and contract compatibility jointly on `(HTTP_method.upper(), normalized_path_template)` pairs (`affected_operation_breaking` and `operation_scoped_findings`), treating sibling uncalled methods on the same path as `NO_REFERENCE_FOUND` (`CONFIRMED_NON_BREAKING` when only additive rules hit the called method).
3. **Why M003.2.1 Preserved Path Labels Unchanged:** Per Section 8 & Section 12, altering evaluation semantics mid-remediation would conflate ground-truth integrity remediation with benchmark scoring changes.
