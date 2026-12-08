# TRACEGUARD — M003.3 Verification Report

**Branch:** `feat/m003-3-operation-level-evaluation`  
**Verified Base `main` SHA:** `94a8fc2d1a32e164070ceb3f1f628f48ead02a09` (PR #7 & PR #8 both merged)

---

## 1. Automated Verification Summary

| Check | Exact Command | Observed Outcome |
| --- | --- | --- |
| Linter | `uv run ruff check .` | **PASS** (`All checks passed!`) |
| Type Checker | `uv run mypy apps packages scripts` | **PASS** (`Success: no issues found in 47 source files`) |
| Full Test Suite | `uv run pytest -v` | **PASS** (**`91 passed, 0 failed, 0 skipped`** in `194.50s`), including all 14 M003.2.1.1 H-08 parity tests, 3 M003.2.1 integrity/immutability tests, and all 8 comprehensive M003.3 operation-level test functions (covering all 20 H-09 cases + 8 H-04 matrix rows + H-10 API compat + v1.3 reproducibility) |
| Offline `v1.3` Build & Eval | `uv run python scripts/run_m003_3_eval.py` | **PASS** (exit `0`; generated `tracebench_dev_v1_3.jsonl`, `tracebench_test_quarantined_v1_3.jsonl`, `tracebench_v1_3_manifest.json`, `dataset_quality_v1_3.json`, `evaluation_eligibility_v1_3.json`, `operation_matching_audit_v1_3.json`, `operation_level_eval_report_v1_3*.json`, and `leakage_audit_v1_3.json`) |
| Secret & PII Scan | `scan_and_redact_secrets` across code, manifests, JSONL records | **PASS** (`0` findings) |
| Historical File Diff Check | `git diff --exit-code` on `v1.0`–`v1.2.1` manifests & JSONLs | **PASS** (exit `0`) |
| `v1.3` Reproducibility Check | `test_v1_3_reproducibility_matches_committed_manifests` | **PASS** (re-built `v1.3` outputs in `tmp_path` match committed `v1.3` metrics and matching-audit totals bit-for-bit) |

---

## 2. Modified & Added Files

- Core code: [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py), [normalizer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/normalizer.py), [parser.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/parser.py), [mapper.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/diff_engine/mapper.py), [ast_extractor.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/consumer_analyzer/ast_extractor.py), [analyzer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/consumer_analyzer/analyzer.py), [builder.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/evidence/builder.py), [leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py), [pipeline.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline.py), [eval_harness.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_harness.py), [apps/api/main.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/main.py), [scripts/run_m003_3_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_3_eval.py)
- Tests: [tests/unit/test_m003_3_operation_level_evaluation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_3_operation_level_evaluation.py)
- TraceBench `v1.3` datasets & manifests: `data/tracebench/tracebench_*_v1_3.jsonl`, `data/manifests/*_v1_3*.json`
- Documentation: 9 `docs/M003_3_*.md` deliverables
