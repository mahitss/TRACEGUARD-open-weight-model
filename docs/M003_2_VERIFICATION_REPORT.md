# TRACEGUARD — M003.2 Verification Report

**Document ID:** TG-M003.2-10  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion  
**Branch:** `research/m003-2-real-consumer-dataset` (branched from `main` `22ebde66ea3ba281ad795a29ec17dc9a5223991b`)

---

## 1. Automated Code, Lint, Type, and Test Verification (`[Verified fact]`)

All checks ran directly inside `c:\Users\pc\OneDrive\Desktop\TRACEGUARD` (`Python 3.14.4`, `Node.js v24.11.0`, `oasdiff v1.42.0`):

| Verification Check | Exact Command | Observed Output | Coverage / Scope |
|---|---|---|---|
| **Baseline `main` Smoke Check** | `uv run pytest -q` (on `main` `22ebde66`) | `59 passed` (`exit 0`) | Pre-M003.2 baseline verification |
| **Linter (`ruff`)** | `uv run ruff check .` | `All checks passed!` (`0` errors) | Full workspace (`apps`, `packages`, `scripts`, `tests`; excludes verbatim third-party excerpts under `data/tracebench/real_oss_consumers_v1_2` and `tests/fixtures` via [pyproject.toml](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/pyproject.toml)) |
| **Static Type Check (`mypy`)** | `uv run mypy apps packages scripts` | `Success: no issues found in 44 source files` (`strict = true`) | All application, domain, mining, leakage, evaluation, and CLI modules |
| **Full Automated Test Suite** | `uv run pytest -v` | **`66 passed` (`0` failed, `0` skipped)** (`156.14s`) | `6` integration ([test_api_and_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/integration/test_api_and_eval.py)), `3` analyzer, `11` contracts (incl. YAML `date`/`datetime` normalization), `9` dataset & leakage, `5` diff engine, `7` eval harness, `2` evidence, `5` execution oracle, **`6` M003.2 mining/provenance/leakage/corpus integrity ([test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py))**, `12` security |
| **Live Real Consumer Miner** | `uv run python scripts/mine_real_consumers.py --per-query 6 --max-per-family 6` | `exit 0`; `discovered_total=165`, `accepted=22`, `rejected_or_quarantined=143` | Persisted 22 verified cases under `data/tracebench/real_oss_consumers_v1_2/` matching [real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) 1-for-1 |
| **Reproducible `v1.2` Corpus Build** | `uv run python scripts/build_tracebench_v1_2.py` | `exit 0`; `total_records=66`, `leakage_status=PASS`, `duplicates_removed=0`, `upstream_pairs_fetched=4` | Generated `*_v1_2.*` JSONLs and manifests with `live_github_api_verified` license status; also verified `--offline` mode (`62` records, `0` upstream errors) |
| **Reproducible `v1.2` Eval Runs** | `uv run python scripts/run_baseline_eval_v1_2.py --split {all,dev,test}` | `exit 0` across all 3 splits (`62` eval / `4` skipped all; `46` eval / `4` skipped dev; `16` eval / `0` skipped test) | Emitted separated cohort metrics into `baseline_eval_report_v1_2*.json` & `evaluation_eligibility_v1_2.json` |
| **Historical Baseline Preservation** | `git diff --exit-code -- data/manifests/ data/tracebench/ data/oracles/` | `exit 0` (`0` diff on tracked historical files) | Verifies zero modification to M002 `v1.0` (`baseline_eval_report.json`) and M003.1.1 `v1.1` (`*_v1_1*`, `data/oracles/*`) |
| **Secret & Credential Scan** | Regex scan across `packages`, `scripts`, `apps`, `tests/unit/test_m003_2_real_consumer_mining.py`, and `data/tracebench/real_oss_consumers_v1_2/` | `0` leaked credentials or PII in mined corpus (`SECRET_HITS` only detector definitions in [secrets.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/secrets.py) and test string in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py)) | Enforced at ingest by `has_secrets_or_pii` (`7` candidates rejected) and verified post-build |

---

## 2. Targeted M003.2 Test Assertions (`[Verified fact]`)

[test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py) verifies all M003.2 invariants completely offline without network access:

1. **Fail-Closed Provenance Model Validation:** Rejects non-40-hex commits, invalid SHA-256 hashes, `NOASSERTION`/`GPL-3.0`/empty licenses, unsubstantiated `CONFIRMED_BREAKING` without Level C text, incomplete `CONFIRMED_MIGRATION` without commit + URL + Level D proof, and non-real `consumer_origin_classification`.
2. **License, Fork, Secret, Vendored & External `$ref` Controls:** Confirms MIT acceptance, fork rejection with recorded `consumer_fork_parent`, secret/personal email blocking, detector/vendored exclusion (`Yelp/detect-secrets`, `vendor/`), and `ExternalRefForbiddenError` when slicing specs containing remote `$ref` URLs.
3. **Offline End-to-End Mining & Migration Verification:** Exercises mocked GitHub REST commit parent verification, self-contained spec slicing, server route decorator rejection (`@app.post`), and method-matched `required_evidence_pointers`.
4. **Nine-Dimension Leakage & Union-Find Quarantine:** Confirms fail-closed `LeakageDetectedError` on cross-split `spec_repo`, `consumer_fork_parent`, near-duplicate snippets, `migration_commit`, and synthetic-vs-real contamination, plus union-find co-assignment.
5. **Offline `v1.2` Build & Cohort Reporting + Committed Corpus Integrity:** Confirms offline corpus assembly passes `audit_no_leakage_v1_2`, evaluates separated cohorts cleanly, verifies 22 on-disk mined bundles (`excerpt_sha256` + `NOTICE.txt` + SPDX), and verifies `v1.0` (`13` records) & `v1.1` (`40` evaluated) preservation.

*(Note: During intermediate CI test execution under heavy Windows CPU load, one isolated run of synthetic Python execution oracle `ora_01` hit the 15s subprocess timeout; subsequent targeted re-run and full clean `uv run pytest -v` passed `66 / 66` cleanly without modifying timeout bounds.)*
