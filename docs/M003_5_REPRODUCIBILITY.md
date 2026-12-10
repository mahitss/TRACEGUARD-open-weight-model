# M003.5 Offline & Online Reproducibility Guide

All verification, corpus construction, SDK extraction, and evaluation run cleanly on Windows or Linux CPUs at **`₹0`** cost under `DeterministicOnlyProvider`.

## 1. Environment Requirements

- Python `3.12+` managed via `uv` (`uv sync --dev --frozen`)
- Pinned `oasdiff v1.42.0` (`uv run python scripts/install_oasdiff.py`)
- Node.js `24` (for existing JS/TS execution-oracle unit regression fixtures)
- Zero external API keys or paid credits required for offline verification (`data/tracebench/real_oss_evidence_v1_5/` stores pinned, hash-verified external bundles locally).

## 2. Exact Verification & Build Commands

1. **Linting & Strict Static Type Checking**:
   ```bash
   uv run ruff check .
   uv run mypy apps packages scripts
   ```
2. **Full Regression & M003.5 Security/Evidence Suite**:
   ```bash
   uv run pytest -v
   ```
3. **Deterministic Offline TraceBench v1.5 Build & Evaluation**:
   ```bash
   uv run python scripts/run_m003_5_eval.py
   ```
   Outputs:
   - `data/tracebench/tracebench_dev_v1_5.jsonl` (`65` records: `37 dev_train`, `28 dev_val`)
   - `data/tracebench/tracebench_test_quarantined_v1_5.jsonl` (`24` records)
   - `data/manifests/sdk_operation_mappings_v1_5.json` (`1,227` mappings)
   - `data/manifests/level_d_v2_audit_report_v1_5.json` (`10` audited, `6` confirmed)
   - `data/manifests/level_c_audit_report_v1_5.json` (`4` audited, `0` verified)
   - `data/manifests/leakage_audit_v1_5.json` (`20` dimensions, `PASS`)
   - `data/manifests/dataset_quality_v1_5.json`, `evaluation_eligibility_v1_5.json`, `tracebench_v1_5_manifest.json`
   - `data/manifests/semantic_impact_eval_report_v1_5.json`, `_dev.json`, `_test.json`
4. **Historical v1.3 & v1.4 Reproducibility Checks**:
   ```bash
   uv run python scripts/run_m003_3_eval.py
   uv run python scripts/run_m003_4_eval.py
   uv run python scripts/build_tracebench.py --offline
   ```
5. **Optional Bounded Online Candidate Discovery** *(token-optional; never mutates historical data)*:
   ```bash
   uv run python scripts/mine_m003_5_evidence.py --online --max-candidates 35
   ```
