# TRACEGUARD — M003.2.1 Security, Provenance & Immutability Review (`H-07`)

**Document ID:** TG-M003.2.1-06  
**Milestone:** M003.2.1 — Ground-Truth Integrity, Migration Evidence & Benchmark Claim Remediation

---

## 1. Historical Baseline & `v1.2` Source Artifact Immutability (`[Verified fact]`)

All pre-existing `v1.0`, `v1.1`, `v1.2` source fixtures, and `v1.2` baseline reports remain **100% bit-for-bit preserved** (`git diff --exit-code` = `0`):

| Artifact | Preserved SHA-256 Digest | Status |
|---|---|---|
| [baseline_eval_report.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report.json) (`v1.0`) | `4502f616025d3ba854a112667f90b7e44bf4aef52611dc048302ee41599df33f` | Unmodified (`13` records) |
| [baseline_eval_report_v1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_1.json) (`v1.1`) | `587b20bfaec3eb17b6238209f1d8b1fcde77d27d43f2155e29bb7eb1ad651210` | Unmodified (`40` evaluated) |
| [baseline_eval_report_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2.json) (`v1.2`) | `51e798e417aea481b81cecc6dbc00e8940e7853379e376a8bca8e80d9fcf8e08` | Unmodified historical snapshot |
| [real_oss_consumers_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2.jsonl) (`v1.2` source) | `1299ed3fa6bb49f6cccee352e748ef6e8f741f4701e5816efb7b282c38389371` | Unmodified source record log (`22` rows) |
| [tracebench_dev_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_dev_v1_2.jsonl) | `5f6bffd0b72cffeef5a8b0c1220f0e372a933c01737b331053998cddb7b76539` | Unmodified (`50` rows) |
| [tracebench_test_quarantined_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_test_quarantined_v1_2.jsonl) | `3cd2dbbe5fd38e7d1cfc1c10af3e6f085c1a37f15018f2fe2696d1270a9f9a5b` | Unmodified (`16` rows) |

---

## 2. Provenance, Execution Isolation, Leakage & Secret Controls (`[Verified fact]`)

1. **Pinned Immutable Commit & Hash Enforcement (`H-07`):** Mutable branch references are rejected; `before_migration_commit`, `migration_commit`, `consumer_commit`, `api_spec_commit_old/new` require exact 40-hex SHAs, and file/excerpt SHA-256 digests (`72d4558b...` -> `d61bb622...` for `WPLEVY/dottiedeeds`) require 64-hex hashes. Zero mutable latest-commit lookups substitute for pinned migration proof.
2. **Zero Execution of Third-Party Code:** No downloaded OSS repository or test suite was executed (`real_source_derived_execution_verified_records = 0`). Existing `APPROVED_ORACLE_FIXTURES_ROOT` trust boundary in [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py) was not altered.
3. **Permissive License & Attribution Preservation:** Zero new repositories or files were copied; [source_licenses_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/source_licenses_v1_2_1.json) and `NOTICE.txt` attributions remain intact (`63 MIT`, `3 Apache-2.0`).
4. **Nine-Dimension Leakage Audit (`v1.2.1`):** [leakage_audit_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_2_1.json) reports **`PASS`** with `0` overlaps across `dev_train` (`26`), `dev_val` (`24`), `test_quarantined` (`16`), and synthetic vs. real boundaries.
5. **Secret & PII Scan:** Regex verification across `packages/`, `scripts/`, `apps/`, tests, and `data/tracebench/real_oss_consumers_v1_2/` confirmed **`0` real credential or PII leaks** (only detector signatures in [secrets.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/secrets.py) and intentional test string in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py)).
