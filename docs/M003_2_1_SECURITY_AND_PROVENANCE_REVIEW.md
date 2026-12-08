# TRACEGUARD — M003.2.1 Security, Provenance & Immutability Review (`H-07`)

**Document ID:** TG-M003.2.1-06  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Historical Baseline & `v1.2` Source Artifact Immutability (`[Verified fact]`)

All pre-existing `v1.0`, `v1.1`, `v1.2` source fixtures, and `v1.2` baseline reports remain **100% bit-for-bit preserved** (`git diff --exit-code` = `0`):

| Artifact | Canonical LF SHA-256 Digest | Status |
|---|---|---|
| [baseline_eval_report.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report.json) (`v1.0`) | `f0f45c6e2c83a4de33621b2ad7519cba958345e3ee707e21189561c663ae92b1` | Unmodified (`13` records) |
| [baseline_eval_report_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_1.json) (`v1.1`) | `4e825961b9e8805f588a240e5cf289c2e938dadc7d532f707b0ad581b7f59e30` | Unmodified (`40` evaluated) |
| [baseline_eval_report_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2.json) (`v1.2`) | `ef0d7f9ab7ddc7ee363246ca9aeed09b7d16e5e184bcb1866a059c433bd531b7` | Unmodified historical snapshot |
| [real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) (`v1.2` source) | `5c6a5326acdb2a85798e787d3b8e3315ae92a9a13d36ab00e98baea7e29c82ce` | Unmodified source record log (`22` rows) |
| [tracebench_dev_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_dev_v1_2.jsonl) | `c6e490e9ae8a729046fc5df09b850a0d057f3cdd1fe2de688b9d733cabb1df60` | Unmodified (`50` rows) |
| [tracebench_test_quarantined_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_test_quarantined_v1_2.jsonl) | `16dab5eee0a9112bdaa5a23358cd4f1a92f74a83bc4083ad711258a39c38de81` | Unmodified (`16` rows) |

---

## 2. Provenance, Execution Isolation, Leakage & Secret Controls (`[Verified fact]`)

1. **Pinned Immutable Commit & Hash Enforcement (`H-07`):** Mutable branch references are rejected; `before_migration_commit`, `migration_commit`, `consumer_commit`, `api_spec_commit_old/new` require exact 40-hex SHAs, and file/excerpt SHA-256 digests (`72d4558b...` -> `d61bb622...` for `WPLEVY/dottiedeeds`) require 64-hex hashes. Zero mutable latest-commit lookups substitute for pinned migration proof.
2. **Zero Execution of Third-Party Code:** No downloaded OSS repository or test suite was executed (`real_source_derived_execution_verified_records = 0`). Existing `APPROVED_ORACLE_FIXTURES_ROOT` trust boundary in [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py) was not altered.
3. **Permissive License & Attribution Preservation:** Zero new repositories or files were copied; [source_licenses_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/source_licenses_v1_2_1.json) and `NOTICE.txt` attributions remain intact (`63 MIT`, `3 Apache-2.0`).
4. **Nine-Dimension Leakage Audit (`v1.2.1`):** [leakage_audit_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_2_1.json) reports **`PASS`** with `0` overlaps across `dev_train` (`26`), `dev_val` (`24`), `test_quarantined` (`16`), and synthetic vs. real boundaries.
5. **Secret & PII Scan:** Regex verification across `packages/`, `scripts/`, `apps/`, tests, and `data/tracebench/real_oss_consumers_v1_2/` confirmed **`0` real credential or PII leaks** (only detector signatures in [secrets.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/secrets.py) and intentional test string in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py)).
