# TRACEGUARD — M003.1.1 Security & Benchmark Integrity Remediation Report

**Milestone:** M003.1.1 (Oracle Security & Benchmark Integrity Remediation)  
**Branch:** `fix/m003-1-1-oracle-security-integrity` (branched from merged `main` at `edcf4d3a2cd3a19809cf1fa6f323928b1a31bc90`)  
**Scope:** Narrowly scoped security, trust-boundary, denominator-reconciliation, and provenance remediation with zero model training, zero Adaption credit spend, and zero unverified claims.

---

## 1. Epistemic Classification Notice

- **`[Verified fact]`**: Observed directly in source files, test outputs, fixture metadata, and generated manifests inside the repository during M003.1.1.
- **`[Implementation assumption]`**: Engineering design invariant enforced by code/validators whose generality relies on test coverage and code review.
- **`[Known limitation]`**: Explicit security, statistical, or provenance boundary documented here and enforced against overclaiming.
- **`[Unresolved risk]`**: Open engineering or readiness risk deferred cleanly to M003.2 or Product Owner review.

---

## 2. Executive Summary of Remediations (`H-01` – `H-05`)

| Finding | Original Issue on `main` (`edcf4d3`) | M003.1.1 Remediation Implemented | Verification Evidence |
|---|---|---|---|
| **H-01** | `run_execution_oracle_fixture(..., allowlist_root=...)` permitted callers to override the approved fixture root; entrypoints/spec paths lacked traversal, symlink, drive, and regular-file checks. | **`[Verified fact]`** Removed `allowlist_root` from `run_execution_oracle_fixture`; locked `APPROVED_ORACLE_FIXTURES_ROOT`; rejected `..`, `.`, absolute, Windows-drive, null-byte, symlink, and non-regular paths across fixture dir, `oracle_spec.json`, `consumer_entrypoint`, and `migrated_entrypoint`; switched copy to regular-file byte read/write. | [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py), [test_execution_oracle.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_execution_oracle.py) |
| **H-02** | Oracle `ISOLATION_MODE` and prose risked overstating process-level `socket`/`fetch` hooks relative to an OS/container sandbox and left API static isolation unproven by an explicit test. | **`[Verified fact]`** Renamed `ISOLATION_MODE` to `temp_workspace_scrubbed_env_cooperative_host_guard_not_sandbox`; explicitly enumerated non-sandbox bypasses in `ISOLATION_LIMITATIONS`; added AST import-isolation check plus hostile ZIP integration test proving `/v1/analyze` never executes or invokes oracle code. | [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py), [test_api_and_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/integration/test_api_and_eval.py), [M003_1_1_EXECUTION_TRUST_BOUNDARY.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_1_1_EXECUTION_TRUST_BOUNDARY.md) |
| **H-03** | Synthetic controlled mock oracle transcripts (`ora_01`–`ora_15`) could be conflated with real-world API validation in summary prose. | **`[Verified fact]`** Added explicit `execution_evidence_scope` (`none`, `synthetic_controlled_mock`, `real_upstream_or_verified_mock`), fail-closed `TraceBenchRecord._validate_provenance_integrity()` cross-checks, and separate `DatasetQualitySummary` counters showing `15` synthetic execution-oracle records vs `0` real-source-derived execution-verified records. | [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py), [leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py), [dataset_quality_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_1.json) |
| **H-04** | Dataset quality reported `6` spec-only records while `eval_harness` evaluated `40` (`38` paired + `2` local spec-only `case_09`, `case_10`) and excluded `4` (`tb-oss-twilio_*`), lacking duplicate `record_id` rejection and full denominator accounting. | **`[Verified fact]`** Added fail-closed duplicate `record_id` rejection via `LeakageDetectedError`; added `EvaluationEligibilityReport` with exact partition (`evaluated + excluded == input`), explicit local vs remote spec-only classification, `paired_only_static_consumer_metrics` (`N=38`/`27`/`11`), and per-metric numerator/denominator accounting; preserved M002 `baseline_eval_report.json`. | [eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py), [evaluation_eligibility_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/evaluation_eligibility_v1_1.json), [M003_1_1_BENCHMARK_DENOMINATOR_AUDIT.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_1_1_BENCHMARK_DENOMINATOR_AUDIT.md) |
| **H-05** | `real_01`–`real_12` metadata claimed `"consumer code derived from ..."` even though consumer snippets were authored on the repo's client shape, and `real_11` cited the OpenAPI spec repo `github/rest-api-description@b92256ce46b5` as consumer source. | **`[Verified fact]`** Classified all `40` local fixtures (`SpecOriginClassification`, `ConsumerOriginClassification`): all `16` real-derived specs are `DIRECT_SOURCE_EXTRACT`; `real_01`–`real_10` and `real_12` consumers are `AUTHORED_PATTERN_MODELED_ON_SOURCE`; `real_11` is conservatively downgraded to `UNVERIFIED_ORIGIN` with miscited consumer URL/commit cleared. | [test_dataset_and_leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_dataset_and_leakage.py), [M003_1_1_REAL_SOURCE_PROVENANCE_AUDIT.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_1_1_REAL_SOURCE_PROVENANCE_AUDIT.md) |

---

## 3. Code & Artifact Changes Made

### 3.1 Execution Oracle Hardening (`H-01`, `H-02`)
- **[runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py)**:
  - **`[Verified fact]`** Removed `allowlist_root` from `run_execution_oracle_fixture(fixture_dir: Path, *, timeout_seconds: int = 15)`. Any caller passing `allowlist_root=...` now raises `TypeError`.
  - **`[Verified fact]`** Introduced `_resolve_approved_fixture_dir()` rejecting null bytes, symlinks on `fixture_dir` or ancestor components up to `APPROVED_ORACLE_FIXTURES_ROOT`, paths outside `APPROVED_ORACLE_FIXTURES_ROOT.parents`, the root directory itself, and missing directories.
  - **`[Verified fact]`** Introduced `_resolve_fixture_member()` enforcing relative-only, traversal-free (`..`, `.`), drive-free, non-symlink, regular-file (`stat.S_ISREG`) validation on `oracle_spec.json`, `consumer_entrypoint`, and `migrated_entrypoint`.
  - **`[Verified fact]`** Updated `_run_stage_subprocess()` copy logic to `target_script.write_bytes(src_script.read_bytes())` instead of `shutil.copyfile()`.
  - **`[Verified fact]`** Updated `ISOLATION_MODE` and `ISOLATION_LIMITATIONS`, and re-executed all `15` `ora_01`–`ora_15` fixtures to refresh [data/oracles/*.oracle.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/oracles/ora_01_removed_endpoint_py.oracle.json) and SHA-256 hashes.

### 3.2 Provenance, Eligibility & Evaluation Accounting (`H-03`, `H-04`, `H-05`)
- **[models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py)**: Added `SpecOriginClassification`, `ConsumerOriginClassification`, `MetricEligibilitySummary`, `EvaluationEligibilityReport`, fail-closed `_validate_provenance_integrity()`, and expanded `DatasetQualitySummary` + `EvalMetricsReport.eligibility`.
- **[leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py)**: Updated `compute_dataset_quality_summary()` with distinct counters for `synthetic_authored_static_records` (`13`), `synthetic_execution_oracle_records` (`15`), `real_source_derived_static_records` (`12`), `real_source_spec_only_records` (`4`), `real_source_derived_execution_verified_records` (`0`), `execution_unverified_records` (`29`), `inconclusive_oracle_records` (`2`), `by_spec_origin`, `by_consumer_origin`, and `execution_evidence_artifacts`.
- **[pipeline.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline.py)**: Populated origin and scope classifications during ingestion, rejected duplicate `record_id` values via `LeakageDetectedError`, and separated local vs remote spec-only labels in `excluded_or_skipped_records`.
- **[eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py) & [run_baseline_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_baseline_eval.py)**: Enforced duplicate `record_id` rejection, attached full `EvaluationEligibilityReport` across `all`/`dev`/`test`, preserved `paired_only_static_consumer_metrics`, wrote [evaluation_eligibility_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/evaluation_eligibility_v1_1.json), and left historical M002 [baseline_eval_report.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report.json) untouched.

---

## 4. Known Limitations & Unresolved Risks

- **`[Known limitation]`** The execution oracle remains a cooperative host-subprocess guard on Windows/Linux (NOT an OS container, VM, or syscall sandbox). Untrusted code must never be added to `tests/fixtures/execution_oracles/`.
- **`[Known limitation]`** Real-source-derived execution-oracle evidence remains `0` across all `16` real-derived records (`12` paired static + `4` remote spec-only).
- **`[Unresolved risk]`** `TraceBench` v1.1 volume (`24` `dev_train`, `8` `dev_val`, `11` evaluated `test_quarantined`) remains too small and synthetic/pattern-heavy for AutoScientist SFT training (see [M003_1_1_GO_NO_GO.md](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/docs/M003_1_1_GO_NO_GO.md)).
