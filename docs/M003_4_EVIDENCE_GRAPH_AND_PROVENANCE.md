# M003.4 Cross-Layer Evidence Graph & Non-Inflating Provenance Audit (`H-05`)

**Implementation Modules:** `packages/evidence/graph.py`, `packages/evidence/builder.py`, `packages/evidence/validator.py`  
**Domain Models:** `EvidenceNode`, `EvidenceEdge`, `EvidenceGraph`, `ConfidenceDecisionRecord`

---

## 1. Cross-Layer Derivation Chain

`build_and_verify_evidence_graph` constructs a connected provenance DAG per analysis report:

```
ContractChange ──CHANGES_OPERATION──► OperationIdentity ──CONSUMES_OPERATION──► ConsumerUse
                                                                                    │
                                                                          EVALUATED_BY_RULE
                                                                                    ▼
                                                              Finding ◄──SUPPORTS_FINDING── CompatibilityRule
```

Every `EvidenceNode` and `EvidenceEdge` records `source_reference`, `file_path` or `json_path`, `start_line`/`end_line`, `source_sha256`, `evidence_type`, `verified`, `confidence`, and `derivation_rule_id`.

---

## 2. Non-Inflating Evidence Audit (Exposing Raw Citation Inflation)

During M003.3, `m032_stripe_payments_core_v1_*` emitted `12,174` citation objects across `6,084` spec changes, inflating raw citation denominators (`14,823` total raw citations across v1.4). In M003.4, `build_and_verify_evidence_graph` re-validates every citation against source bytes via `validate_citation` (ignoring client-supplied `verified=True`) and deduplicates by `(source_type, file_path, json_path, start_line, end_line, content_sha256, excerpt)`:

| Metric (`evidence_graph_audit_v1_4.json`, `n=72`) | Measured Value |
|---|---|
| Raw citation objects generated | `14,823` verified / `14,823` total |
| **Unique verified citations (`evidence_graph_unique_precision`)** | **`328 / 328` (`1.0000`, CI `[0.9884, 1.0000]`)** |
| **Duplicate citations deduplicated** | **`14,495`** |
| Unique source files cited | `186` |
| Unique SHA-256 source digests | `185` |
| Unique OpenAPI JSON pointers | `170` |
| Orphan graph nodes | `0` |
| Findings downgraded for insufficient backing evidence | `1` (`fnd-0002-chg-0002-f57333a2fd66` in `m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076`, automatically caught and prevented from claiming `CONFIRMED`) |

`audit_evidence_graph_integrity` explicitly checks and surfaces `duplicate_node_ids`, `orphan_nodes`, `broken_edges`, and per-category / per-cohort evidence coverage.
