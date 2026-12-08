# TRACEGUARD M003.1 — Ground-Truth Resolution & Provenance Separation

**Document ID:** TG-M003.1-03  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08

---

## 1. Resolution of `case_02_removed_required_param_py`

### Original Conflict Identified in M003
- **Spec Diff:** `v1.json` defines `required: true` query parameter `tenant_id` on `GET /v1/users`; `v2.json` removes `tenant_id` completely. `oasdiff v1.42.0` emits `request-parameter-removed` (`level=2` / `WARN`), which TRACEGUARD maps to `ChangeCategory.UNCERTAIN`.
- **Consumer Code (`consumer/client.py`):** Statically confirmed calling `httpx.get("https://api.example.com/v1/users", params={"tenant_id": tid})`.
- **M002 Labeling Defect:** Original `metadata.json` claimed `expected_change_category = "NON_BREAKING"` and `expected_abstain = false`, producing a `12/13 (0.9231)` baseline abstention score even though the contract analyzer acted conservatively and correctly.

### M003.1 Ground-Truth Resolution (`DISPUTED_RESOLVED`)
Whether a server receiving an unexpected legacy query parameter (`?tenant_id=...`) silently ignores it (`200 OK`) or enforces strict schema validation (`400 Bad Request`) cannot be established from an OpenAPI specification alone without server implementation code or an execution oracle.

Updated metadata in [case_02 metadata.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/tracebench_cases/case_02_removed_required_param_py/metadata.json):
- `expected_breaking`: `false`
- `expected_change_category`: `"UNCERTAIN"`
- `expected_consumer_impact`: `"CONFIRMED_REFERENCE"`
- `expected_abstain`: `true`
- `human_review_status`: `"DISPUTED_RESOLVED"`
- `uncertainty_reason`: Explicitly documents that static consumer usage of `tenant_id` is confirmed while server unknown-parameter strictness remains unverified.

Resulting effect: abstention accuracy across TraceBench v1.1 reaches `40/40 (1.0)`, matched cleanly by `ora_10_removed_required_param_uncertain_ts` and `ora_15_removed_required_param_uncertain_js` returning `INCONCLUSIVE` in the live oracle harness.

---

## 2. Replacement of Collapsed Provenance Labels

M002 hardcoded `label_provenance = "human_reviewed_execution_verified"` on every local fixture despite zero execution transcripts. M003.1 introduces orthogonal attributes via `ProvenanceAttribute` in [packages/domain/models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py):

- `synthetic_authored` vs `real_source_derived`
- `rule_generated` vs `human_reviewed`
- `static_analysis_verified`
- `execution_verified` vs `execution_unverified`
- `license_verified`

### Fail-Closed Pydantic & Pipeline Enforcement
`TraceBenchRecord._validate_provenance_integrity()` rejects any record that:
1. Carries both `execution_verified` and `execution_unverified`, OR
2. Claims `"execution_verified"` or `"human_reviewed_execution_verified"` without a valid `execution_oracle_artifact`, a 64-hex `execution_oracle_sha256`, and `execution_oracle_status != NOT_RUN`.

All 13 original M002 fixtures (`case_01`–`case_13`) were honestly reclassified to `label_provenance = "human_reviewed_execution_unverified"` (`provenance_attributes` includes `"execution_unverified"`). Only the 15 controlled execution-oracle fixtures (`ora_01`–`ora_15`) carry `"execution_verified"`, each verified by SHA-256 against `data/oracles/*.oracle.json`.

---

## 3. Historical M002 Preservation

To prevent silent overwriting or retroactive alteration of historical baselines:
- `data/manifests/baseline_eval_report.json` (`v1.0`: `13` evaluated cases, `breaking_f1 = 0.8889`, `abstention_accuracy = 0.9231`) is **preserved byte-for-byte untouched**.
- `data/manifests/tracebench_v1_0_manifest.json` preserves a labeled snapshot of the M002 v1.0 manifest (`17` records).
- `scripts/run_baseline_eval.py` now defaults `--out` to `data/manifests/baseline_eval_report_v1_1.json` so `v1.0` reports remain immutable unless explicitly targeted.
