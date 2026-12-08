# TRACEGUARD — M003.2.1.1 Benchmark Recomputation (`TraceBench v1.2.1`)

**Command Executed:** `uv run python scripts/run_m003_2_1_remediation.py` (100% offline reproducible)  
**Outputs Recomputed:**
- [data/manifests/tracebench_v1_2_1_manifest.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_2_1_manifest.json)
- [data/manifests/dataset_quality_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_2_1.json)
- [data/manifests/leakage_audit_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_2_1.json)
- [data/manifests/evaluation_eligibility_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/evaluation_eligibility_v1_2_1.json)
- [data/manifests/baseline_eval_report_v1_2_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2_1.json)
- [data/manifests/baseline_eval_report_v1_2_1_dev.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2_1_dev.json)
- [data/manifests/baseline_eval_report_v1_2_1_test.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/baseline_eval_report_v1_2_1_test.json)

---

## 1. Corpus Composition (`DatasetQualitySummary v1.2.1`)

| Metric | Value | Notes |
| --- | ---: | --- |
| Total records (`dev_train` + `dev_val` + `test_quarantined`) | **66** | `26` dev_train / `24` dev_val / `16` test_quarantined |
| Real-source-derived records | **38** | `34` static + `4` spec-only + `0` execution-verified |
| `real_source_observed_migration_records` | **0** | Confirmed migrations (`CONFIRMED_MIGRATION`) |
| `real_source_possible_migration_records` | **0** | Candidate migrations (`possible_migrations_count=0`) |
| `real_source_observed_breakage_records` | **0** | Zero Level-C observed breakage labels |
| `real_source_possible_breaking_records` | **12** | Static AST + contract diff (`MEDIUM`) |
| `real_source_uncertain_or_unverified_records` | **3** | Includes downgraded `WPLEVY` + 2 uncertain Figma cases |
| Leakage Audit Status (`leakage_audit_v1_2_1.json`) | **PASS** | 9 dimensions checked; `0` pairwise or synthetic/real overlaps |

---

## 2. Eligibility & Deterministic Baseline Metrics (`v1.2.1`)

- **Eligibility (`all`):** `62` evaluated (`60` paired consumers + `2` local spec-only controls), `4` remote spec-only excluded (`tb-oss-twilio_*`). Same rule enforced across dev and test (`same_eligibility_rule_across_dev_and_test: true`).
- **Pretrained Model Status:** `UNAVAILABLE_IN_ZERO_COST_CPU_ENV` (`DeterministicOnlyProvider`, ₹0 spent).

| Split | Evaluated | Skipped | Breaking P / R / F1 | Consumer Impact P / R / Abstain | Evidence P / R / JSON |
| --- | ---: | ---: | --- | --- | --- |
| `all` | 62 | 4 | 0.9778 / 0.9778 / 0.9778 | 1.0000 / 0.9216 / 0.9677 | 1.0000 / 0.9655 / 1.0000 |
| `dev` | 46 | 4 | 0.9677 / 0.9677 / 0.9677 | 1.0000 / 0.9737 / 0.9565 | 1.0000 / 0.9885 / 1.0000 |
| `test` | 16 | 0 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 0.7692 / 1.0000 | 1.0000 / 0.8966 / 1.0000 |

### Explicit Evaluation Limitation Reminder
`Baseline Eval v1.2.1` evaluates contract breaking detection, AST consumer matching, abstention, and citation grounding. Direct **end-to-end operation-pair migration prediction evaluation** cannot yet yield positive support metrics because **`real_source_observed_migration_records == 0`** until future vetted real-world migrations pass strict Level-D verification.
