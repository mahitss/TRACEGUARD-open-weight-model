# TRACEGUARD — M003.1.1 Verification Report

**Milestone:** M003.1.1 (Oracle Security & Benchmark Integrity Remediation)  
**Branch:** `fix/m003-1-1-oracle-security-integrity` (from `main` `edcf4d3a2cd3a19809cf1fa6f323928b1a31bc90`)

---

## 1. Automated Code, Lint, Type, and Test Verification (`[Verified fact]`)

All checks below ran directly in the repository workspace (`Python 3.14.4`, `Node.js v24.11.0`, `oasdiff v1.42.0`) after final code and test edits:

| Check | Exact Command | Observed Result | Scope |
|---|---|---|---|
| **Baseline `main` Smoke Check** | `uv run pytest -q` (on `main` `edcf4d3`) | `53 passed` | Pre-remediation baseline verification |
| **Linter** | `uv run ruff check .` | `All checks passed!` (`0` errors) | Full workspace (`apps`, `packages`, `scripts`, `tests`) |
| **Strict Static Type Check** | `uv run mypy apps packages scripts` | `Success: no issues found in 40 source files` | All runtime, CLI, and benchmark modules (`strict = true`) |
| **Full Test Suite** | `uv run pytest -v` | **`59 passed` (`0` failed, `0` skipped)** (`62.57s`) | `6` integration (`test_api_and_eval`), `3` consumer analyzer, `10` contracts, `9` dataset & leakage, `5` diff engine, `7` eval harness, `2` evidence, `5` execution oracle, `12` security |
| **Corpus & Eligibility Rebuild** | `uv run python scripts/build_tracebench.py` + `run_baseline_eval.py` (`all`, `dev`, `test`) | Exit `0`; `leakage_status = PASS` (`44` total records, `0` duplicates removed, `4` upstream pairs fetched, `0` errors) | Rebuilt `data/tracebench/*.jsonl` & `data/manifests/*.json` |
| **15 Live Oracle Re-Runs** | Executed `run_execution_oracle_fixture()` on `ora_01`–`ora_15` | `15/15` verified transcripts refreshed in `data/oracles/*.oracle.json` (`MIGRATED_PASS`: `9`, `PASS_COMPATIBLE`: `4`, `INCONCLUSIVE`: `2`) | Strengthened `ISOLATION_MODE` & `ISOLATION_LIMITATIONS` stamped & SHA-256 verified |
| **Historical Baseline Preservation** | `git diff -- data/manifests/baseline_eval_report.json` | Empty diff (untouched) | Preserves M002 `v1.0` (`13` records, `breaking_f1 = 0.8889`) |
| **Secret Regex Scan** | Regex scan across `apps`, `packages`, `scripts`, `tests`, `docs`, `data` (`ghp_`, `github_pat_`, `AKIA`, `AC[0-9a-f]{32}`, private keys) | Only synthetic test string in `tests/unit/test_security.py` and Twilio doc placeholder `ACaaaa...` in cached `data/raw/*.json` | Zero real credential exposure |

---

## 2. Targeted Security & Integrity Coverage Added in M003.1.1 (`[Verified fact]`)

1. **`H-01` Path & Boundary Enforcement ([test_execution_oracle.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_execution_oracle.py)):**
   - Rejects directories outside `APPROVED_ORACLE_FIXTURES_ROOT`, `APPROVED_ORACLE_FIXTURES_ROOT` itself, parent traversal to `tracebench_cases`, and missing fixture directories.
   - Verifies public `run_execution_oracle_fixture(..., allowlist_root=...)` raises `TypeError` (override capability eliminated).
   - Verifies `_resolve_fixture_member()` rejects `../` traversal in `consumer_entrypoint` and `migrated_entrypoint`, `/etc/passwd` absolute paths, `C:\...` and `C:...` drive prefixes, symlink components, missing files, and directory entrypoints.
2. **`H-02` Static-Only API Boundary & Oracle Transcript Mode ([test_api_and_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/integration/test_api_and_eval.py)):**
   - AST check proves `apps/api/main.py` never imports `packages.execution_oracle`.
   - Integration test uploads hostile executable `.py`/`.js` payloads in `/v1/analyze` ZIP and confirms HTTP `200`, zero file side effects, and zero execution-oracle calls.
   - Archived `.oracle.json` verification confirms `len(files) == 15` and asserts `ISOLATION_MODE` + non-sandbox `ISOLATION_LIMITATIONS`.
3. **`H-03` & `H-05` Provenance Separation ([test_dataset_and_leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_dataset_and_leakage.py)):**
   - Fail-closed model validator rejects synthetic records claiming `REAL_SOURCE_DERIVED`, `DIRECT_SOURCE_EXTRACT`, or `real_upstream_or_verified_mock`, rejects `spec_only` claiming `EXECUTION_VERIFIED`, and rejects `EXECUTION_VERIFIED` with `execution_evidence_scope="none"`.
   - Disk verification asserts conservative provenance across all `12` `real_derived_cases` fixtures (`11` `AUTHORED_PATTERN_MODELED_ON_SOURCE`, `real_11` `UNVERIFIED_ORIGIN` with cleared spec-repo consumer URL/commit).
4. **`H-04` Denominator Partition & Duplicate Rejection ([test_eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_eval_harness.py)):**
   - Rejects duplicate `record_id` inputs via `LeakageDetectedError`.
   - Verifies strict `evaluated + excluded == total_input`, paired vs local spec-only reconciliation, and exact denominator separation in `paired_only_static_consumer_metrics`.

---

## 3. Known Limitations & Unresolved Risks Carried Forward

- **`[Known limitation]`** Local pytest ran on Windows 11 (`Python 3.14.4`, `Node.js v24.11.0`); Linux execution is verified on GitHub Actions CI (`ubuntu-latest`, Python `3.12`, Node `24`) upon PR submission.
- **`[Unresolved risk]`** Local oracle subprocesses remain governed by a cooperative host guard (NOT a container/VM sandbox), and TraceBench v1.1 (`N=44`, `11` evaluated `test_quarantined`) remains **`NO-GO`** for Adaption SFT training until M003.2 OSS mining and container sandboxing complete.
