# TRACEGUARD M003.5.1 — Causal Evidence & Exact Operation Model (`H-02`)

**Milestone:** M003.5.1  
**Status:** Implemented in `packages/dataset/level_c_verifier.py` and `packages/domain/models.py`

---

## 1. Objective (`H-02`)

M003.5 used permissive substring matching to associate issue or CI log text with OpenAPI operations. Under M003.5.1, Level-C verification replaces substring heuristics with structured `CausalEvidenceReference` nodes backed by exact `(HTTP method, normalized path)` matching, contract schema-property transition checks, consumer AST verification, temporal ordering, and unrelated-cause exclusion.

---

## 2. `CausalEvidenceReference` Node Kinds

Every `LevelCBreakageVerificationResult` emits structured `causal_evidence_refs` across:
- `HTTP_OPERATION_MATCH`: exact `(METHOD, normalized_path)` or exact path / single-segment RPC dot identifier match (e.g., `/channels.list` <-> `channels.list` in `slack.channels.list()`).
- `SCHEMA_PROPERTY_TRANSITION`: emitted when `claimed_changed_schema_property` is set; requires both `old_spec_dict` and `new_spec_dict`, verifies the affected operation exists in `old_spec_dict`, and verifies the property was removed or had its `(type, required)` tuple altered in `new_spec_dict`.
- `CONSUMER_CALL_MATCH`: emitted when `consumer_source_text` is provided; runs bounded Tree-sitter AST extraction via `extract_references_from_source(..., resolve_wrappers=True)`.
- `UNRELATED_CAUSE_EXCLUSION`: checks for explicit `unrelated_cause_detected` or known non-API markers (`fixed by bumping`, `unrelated dependency update`, `http 403`, `403 forbidden`, `resource not accessible by integration`, etc.).
- `ARTIFACT_CAUSAL_EXCERPT`: links the authenticated artifact excerpt location (`issue_body`, `comment:<id>`, or `run:<id>:job:<id>`) to causal linkage.

---

## 3. Hard Rejection & Abstention Rules

`verify_level_c_breakage()` fails closed (`verification_outcome` of `DOWNGRADED_UNCERTAIN` or `REJECTED`, `causally_linked=False`) when:
1. **Conflicting HTTP Method**: if an artifact explicitly cites `POST /v1/legacy_users` when the changed operation is `GET /v1/legacy_users`, `_evaluate_exact_operation_linkage()` rejects with `"conflicting HTTP method"` (unless an explicit matching `GET` reference also appears).
2. **Similar / Unrelated Endpoints**: `_STANDALONE_PATH_RE` requires exact equality or server-prefix equality via `paths_match_ignoring_method()`; `/v1/legacy_users_v2` does not match `/v1/legacy_users`. Similarly, single-segment RPC dot matching uses `(?<![A-Za-z0-9_])<rpc>(?![A-Za-z0-9_.])` so `slack.channels.list()` matches `/channels.list` while `channels.list_v2` does not.
3. **Bare Field Names Without Schema Proof**: mentioning a field name such as `currency` without citing the affected operation or proving a schema change between `old_spec_dict` and `new_spec_dict` fails linkage.
4. **Generic Failure Messages**: `_GENERIC_FAILURE_ONLY_RE` rejects non-specific messages such as `"API integration is broken"`.
5. **Permission / Dependency / Temporal Gaps**: HTTP 403 permission failures, unrelated dependency upgrades, missing `api_release_timestamp`, `failure_artifact_timestamp < api_release_timestamp` (OpenAPI spec lag), provider self-tests, or synthetic records never verify as Level C.
6. **Unauthenticated Artifacts**: local bytes/hash alone without `ArtifactAuthenticityStatus.AUTHENTICATED` never set `causally_linked=True`.
