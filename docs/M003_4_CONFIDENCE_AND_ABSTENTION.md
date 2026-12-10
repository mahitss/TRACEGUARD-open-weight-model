# M003.4 Evidence-Grounded Confidence & Abstention Policy (`H-06`)

**Implementation Module:** `packages/evidence/confidence.py`  
**Enum:** `packages/domain/models.py::SemanticConfidenceLevel`

---

## 1. Decision Vocabulary

TRACEGUARD computes `SemanticConfidenceLevel` exclusively through deterministic rules (`CONFIDENCE_DECISION_TABLE`)—never via arbitrary numerical confidence thresholds:

- `CONFIRMED`: Exact operation/property/parameter resolution backed by verified specification and consumer source citations.
- `POSSIBLE`: Plausible target operation or partial prefix match where URL, method, or SDK mapping remains incomplete/ambiguous.
- `UNCERTAIN`: Conflicting or cyclic schema evidence, WARN-level `oasdiff` rules, dynamic property keys/containers, or missing/unverified citations.
- `UNSUPPORTED`: Unsupported consumer language, HTTP client library, or dynamic metaprogramming construct (`eval`, `exec`, `getattr`, `Function`).
- `NO_IMPACT`: Evidence establishes that consumer either omits the operation, uses non-consumed comments/strings/type declarations, or safely guards missing/nullable fields.

---

## 2. Deterministic Precedence Decision Table

| Order | Rule ID | Evaluated Condition | Output Status | Downgrade? |
|---|---|---|---|---|
| 1 | `POL-01-UNSUPPORTED-SYNTAX` | `reference_status == ANALYSIS_UNSUPPORTED` OR `schema_assessment == UNSUPPORTED` | `UNSUPPORTED` | Explicit unsupported |
| 2 | `POL-02-CONFLICTING-SCHEMA` | `change_category == UNCERTAIN` OR `schema_assessment.direction == CONFLICTING` | `UNCERTAIN` | Conflicting/WARN abstention |
| 3 | `POL-06-DYNAMIC-PROPERTY-KEY` | `schema_assessment.consumer_impact_status == UNCERTAIN` | `UNCERTAIN` | Dynamic key/container abstention |
| 4 | `POL-04-DYNAMIC-OR-PARTIAL-REF` | `reference_status == POSSIBLE_REFERENCE` | `POSSIBLE` | Dynamic/partial URL abstention |
| 5 | `POL-05-NO-CONSUMER-DEPENDENCY` | `NO_REFERENCE_FOUND`, non-breaking/unconsumed mention, or safe guarded handling | `NO_IMPACT` | Safe non-impact |
| 6 | `POL-03-MISSING-VERIFIED-EVIDENCE` | Missing or failed `validate_citation` on required consumer or spec citation | `UNCERTAIN` | `downgrade_applied=True` |
| 7 | `POL-07-CONFIRMED-SEMANTIC-IMPACT` | Exact operation match AND verified spec & consumer citations | `CONFIRMED` | Verified |

Rule precedence is enforced identically in `build_findings` and re-verified in `validate_report_citations` and `build_and_verify_evidence_graph`.
