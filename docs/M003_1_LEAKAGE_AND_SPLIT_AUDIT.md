# TRACEGUARD M003.1 — Leakage & Split Audit Report

**Document ID:** TG-M003.1-05  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08  
**Audit Output:** [leakage_audit_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_1.json) | [packages/dataset/leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py)

---

## 1. Split Partition Summary (`N = 44`)

| Split | Records | Consumer-Paired | Spec-Only | Provenance Breakdown |
|---|---:|---:|---:|---|
| **`dev_train`** | `24` | `20` | `4` | `8` M002 synthetic (`case_*`), `8` oracle-verified (`ora_01`–`ora_08`), `6` real-derived (`twilio` verify/video/conversations/chat/messaging + `stripe` credit_balance), `2` Twilio spec-only (`accounts_v1`, `lookups_v2`) |
| **`dev_val`** | `8` | `7` | `1` | `2` M002 synthetic (`case_02`, `case_05`), `3` oracle-verified (`ora_09`–`ora_11`), `2` real-derived (`twilio` messaging_usa2p, voice_v1), `1` Twilio spec-only (`events_v1`) |
| **`test_quarantined`** | `12` | `11` | `1` | `3` M002 synthetic (`case_03`, `case_07`, `case_11`), `4` oracle-verified (`ora_12`–`ora_15`), `4` real-derived **GitHub REST API** cases (`real_09`–`real_12`), `1` Twilio spec-only (`monitor_v1`) |

---

## 2. Five-Dimensional Pairwise Leakage Audit (`PASS`)

`audit_no_leakage()` checks all three partition pairs (`dev_train_vs_dev_val`, `dev_train_vs_test_quarantined`, `dev_val_vs_test_quarantined`) and raises `LeakageDetectedError` on any violation across:

| Leakage Check Dimension | `dev_train` vs `dev_val` | `dev_train` vs `test_quarantined` | `dev_val` vs `test_quarantined` |
|---|---:|---:|---:|
| **`api_family_overlap`** | `0` (`[]`) | `0` (`[]`) | `0` (`[]`) |
| **`spec_pair_overlap` (`old:new`)** | `0` (`[]`) | `0` (`[]`) | `0` (`[]`) |
| **`spec_hash_overlap` (individual canonical SHA-256)** | `0` (`[]`) | `0` (`[]`) | `0` (`[]`) |
| **`consumer_overlap` (normalized `consumer_repo_id`)** | `0` (`[]`) | `0` (`[]`) | `0` (`[]`) |
| **`template_overlap` (normalized category + endpoint pointers)** | `0` (`[]`) | `0` (`[]`) | `0` (`[]`) |

Overall leakage audit verdict: **`PASS`** (`0` deduplication drops, `0` cross-split overlaps).

---

## 3. Quarantine & Provider-Ecosystem Isolation Guarantees

1. **Historical M002 Test Families Preserved in Quarantine**: `orders_api_v1`, `auth_gateway_v1`, `billing_sdk_v1`, and `twilio_monitor_v1` remain quarantined in `test_quarantined`. No historical test case was promoted into `dev_train` or `dev_val`.
2. **Whole Unseen Ecosystem in `test_quarantined`**: The entire `github/rest-api-description` (`v1.1.4 -> v2.1.0`) + `octokit/rest.js` ecosystem (`github_org_audit_v1`, `github_codespaces_v1`, `github_oauth_grants_v1`, `github_org_creds_v1`) exists **exclusively in `test_quarantined`** (`0` GitHub REST cases in `dev_train` or `dev_val`).
3. **Zero Training / Prompt-Tuning Exposure**: `test_quarantined` data was not used to train, fine-tune, or tune prompts during M003.1 (zero model runs executed).
4. **Placeholder Consumer Normalization**: Spec-only records using `none`, `NONE`, `null`, `n/a`, `unknown` are ignored by `normalize_consumer_repo_id()` so legitimate spec-only splits never raise spurious placeholder collisions, while explicitly reporting `spec_only_records = 6`.
