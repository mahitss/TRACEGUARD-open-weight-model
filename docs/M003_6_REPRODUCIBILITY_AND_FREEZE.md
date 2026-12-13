# M003.6 Held-Out Freeze Procedure, Reproducibility & Leakage Isolation

## 1. Pre-Evaluation Freeze Protocol (Workstream B)

Prior to running final M003.6 evaluation, `build_tracebench_v1_6()` generated and verified [`data/manifests/tracebench_v1_6_freeze_manifest.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_6_freeze_manifest.json):

- **Freeze timestamp:** `2026-12-13T05:59:12.567029+00:00`
- **Freeze manifest SHA-256:** `5e7937bc1156ce5cc409e3757348857b0efae08170160d5855cd3ddf67b59c98`
- **Dev split JSONL SHA-256 (`dev_train` + `dev_val`, 66 records):** `3bb7b362b5e7ef29cdd94fcec90b2ee178f3ada3753c8f0a61f6f0bc6611c268`
- **Quarantined test split JSONL SHA-256 (`test_quarantined`, 32 records):** `7304a8addc6b5af4e4c64c6a824a4a01c7751b66f8b3976273830bee8385dec2`
- **Frozen bundle & split artifacts pinned:** `181`
- **Governance flags enforced at evaluation entry (`verify_heldout_freeze`):**
  - `analyzer_code_frozen = True`
  - `rule_tuning_prohibited = True`
  - `packages/consumer_analyzer/`, `packages/diff_engine/`, `packages/evidence/`, and held-out labels were kept completely frozen once `scripts/run_m003_6_eval.py` ran.

Any 1-byte mutation to `tracebench_dev_v1_6.jsonl`, `tracebench_test_quarantined_v1_6.jsonl`, any frozen evidence file, any historical file, or setting `analyzer_code_frozen = False` causes `verify_heldout_freeze()` and `evaluate_v1_6_pipeline()` to fail closed with `LeakageDetectedError` / `SecurityViolationError`.

## 2. 24-Dimension Pairwise Leakage Audit (`PASS`)

Verified by [`data/manifests/leakage_audit_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_6.json) across `dev_train` (37), `dev_val` (29), and `test_quarantined` (32):

- All 3 pairwise split checks (`dev_train_vs_dev_val`, `dev_train_vs_test_quarantined`, `dev_val_vs_test_quarantined`) reported `[]` (zero overlap) across all **24 dimensions**, including the 4 new M003.6 dimensions:
  - `cross_provider_family_isolation`
  - `consumer_author_or_org_overlap`
  - `issue_and_pr_identity_overlap`
  - `heldout_post_freeze_tamper_check`

## 3. Historical Immutability (`v1.0`–`v1.5.2`) & Windows/Linux Line-Ending Fix

- All **51 historical files** spanning `v1.0`, `v1.1`, `v1.2`, `v1.2.1`, `v1.3`, `v1.4`, `v1.5`, `v1.5.1`, and `v1.5.2` matched their exact SHA-256 digests (`compute_all_historical_digests()` == `tracebench_v1_6_manifest.json` `historical_v1_0_to_v1_5_2_hashes`) with zero diffs against `origin/main`.
- **Cross-platform reproducibility fix (`.gitattributes`):** Checkouts on Windows hosts with `core.autocrlf=true` previously converted committed LF files under `data/` and `fixtures/` into CRLF, breaking `load_and_verify_bundled_sdk_registry` (`Stripe SubscriptionItems.ts` hash mismatch). Adding `data/** -text` and `fixtures/** -text` in [`.gitattributes`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/.gitattributes) ensures byte-identical checkouts across Windows and Ubuntu CI without altering any historical Git objects.

## 4. Reproducibility Commands

```bash
uv run ruff check .
uv run mypy apps packages scripts tests/unit/test_m003_6_heldout_generalization.py
uv run pytest -v
uv run python scripts/run_m003_6_eval.py
```
