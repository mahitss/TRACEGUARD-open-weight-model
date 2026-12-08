# TRACEGUARD — M003.2.1 Verification Report

**Document ID:** TG-M003.2.1-07  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Automated Code, Lint, Type & Test Verification (`[Verified fact]`)

All checks executed cleanly after the final code and test edits (`Python 3.14.4`, `Node.js v24.11.0`, `oasdiff v1.42.0`):

| Check | Exact Command | Observed Result | Scope |
|---|---|---|---|
| **Linter (`ruff`)** | `uv run ruff check .` | `All checks passed!` (`0` errors) | Full codebase (`apps`, `packages`, `scripts`, `tests`) |
| **Strict Static Type Check (`mypy`)** | `uv run mypy apps packages scripts` | `Success: no issues found in 46 source files` | All runtime, domain, miner, audit, pipeline, eval, CLI modules |
| **Full Automated Test Suite (`pytest`)** | `uv run pytest -v` | **`69 passed` (`0` failed, `0` skipped)** (`193.10s`) | `6` integration, `3` analyzer, `11` contracts, `9` dataset & leakage, `5` diff engine, `7` eval harness, `2` evidence, `5` execution oracle, `6` M003.2 mining/corpus, **`3` M003.2.1 adversarial schema/verifier/audit/reproducibility** ([test_m003_2_1_ground_truth_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_1_ground_truth_integrity.py)), `12` security |
| **Remediation & Recomputation Script** | `uv run python scripts/run_m003_2_1_remediation.py` | `exit 0`; `confirmed=0`, `downgraded=1`, `rejected=10`, `uncertain=1` | Emitted `tracebench_*_v1_2_1.jsonl`, `migration_evidence_audit_v1_2_1.json`, `baseline_eval_report_v1_2_1*.json`, `leakage_audit_v1_2_1.json`, `dataset_quality_v1_2_1.json` |
| **Historical Immutability Verification** | `git diff --exit-code` on `v1.0`, `v1.1`, `v1.2` source & baseline artifacts | `exit 0` (`0` bytes changed) | Confirmed in shell and SHA-256 assertions inside [test_m003_2_1_ground_truth_integrity.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_1_ground_truth_integrity.py) |
| **Offline Reproducibility Verification** | `test_m003_2_1_migration_audit_immutability_and_reproducibility` | `PASS` | Offline `build_tracebench_v1_2_1_corpus` + `evaluate_v1_2_1_pipeline` matches committed `baseline_eval_report_v1_2_1.json` metrics and cohort totals (`62` eval / `4` skipped = `66`) identically |
| **Secret & PII Scan** | Regex scan across `packages`, `scripts`, `apps`, tests, `data/tracebench/real_oss_consumers_v1_2` | `0` leaked credentials or personal PII | Matches only pattern definitions in [secrets.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/secrets.py) and test literal in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py) |
