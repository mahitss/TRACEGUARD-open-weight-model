# TRACEGUARD — TraceBench v1 Dataset Research & Rigorous Audit

**Milestone:** M003 Readiness & Research Validation  
**Date:** 2026-12-08  
**Audited Artifacts:** `data/tracebench/tracebench_dev.jsonl`, `data/tracebench/tracebench_test_quarantined.jsonl`, `data/manifests/{tracebench_manifest,source_licenses,leakage_audit}.json`, `tests/fixtures/tracebench_cases/case_01`–`case_13`, cached `data/raw/twilio_*.json`.

---

## 1. Corpus Composition & Partition Summary

From direct inspection of `data/tracebench/*.jsonl` (`17` total records) and `data/manifests/leakage_audit.json`:

| Split | Records | Human-Reviewed Fixtures | Rule-Generated Upstream (`twilio/twilio-oai`) | Distinct API Families |
| --- | --- | --- | --- | --- |
| `dev_train` | `10` | `8` (`case_01`, `04`, `06`, `08`, `09`, `10`, `12`, `13`) | `2` (`twilio_accounts_v1`, `twilio_lookups_v2`) | `10` |
| `dev_val` | `3` | `2` (`case_02`, `case_05`) | `1` (`twilio_events_v1`) | `3` |
| `test_quarantined` | `4` | `3` (`case_03`, `07`, `11`) | `1` (`twilio_monitor_v1`) | `4` |
| **Total** | **`17`** | **`13`** | **`4`** | **`17`** |

- **Leakage Audit (`audit_no_leakage`):** **`PASS`** across all three pairwise combinations (`dev_train_vs_dev_val`, `dev_train_vs_test_quarantined`, `dev_val_vs_test_quarantined`) for `api_family_id`, `(old_spec_sha256, new_spec_sha256)`, and normalized `consumer_repo_id`.
- **Source License Audit (`source_licenses.json`):** All `7` registered candidate repos (`stripe/openapi`, `stripe/stripe-python`, `github/rest-api-description`, `octokit/octokit.js`, `twilio/twilio-oai`, `twilio/twilio-python`, `digitalocean/openapi`) hold verified permissive licenses (`MIT` or `Apache-2.0`).

---

## 2. Granular Audit of All `13` Fixtures (`tests/fixtures/tracebench_cases/`)

| Record ID | Split | OAS Version & Bytes (`v1`/`v2`) | Consumer File & Lines | AST Refs | Ground-Truth Verdict (`cat`, `imp`, `abs`) | Critical Audit Finding |
| --- | --- | --- | --- | --- | --- | --- |
| `case_01_removed_endpoint_py` | `dev_train` | `3.0.3` (`271B`/`111B`) | `src/payments.py` (`5` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid syntactic break (`POST /v1/charges`); synthetic unit, no execution test log |
| `case_02_removed_required_param_py` | `dev_val` | `3.0.3` (`493B`/`265B`) | `client.py` (`5` lines) | `1` | `NON_BREAKING`, `CONFIRMED_REFERENCE`, `False` | **Label ambiguity:** `oasdiff` warns `request-parameter-removed` (`UNCERTAIN`), consumer sends `tenant_id`, yet label assumes non-breaking server behavior with no oracle |
| `case_03_optional_to_required_ts` | `test_quarantined` | `3.0.3` (`493B`/`492B`) | `src/orders.ts` (`4` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid TS syntactic case; quarantined |
| `case_04_response_field_removed_py` | `dev_train` | `3.0.3` (`934B`/`845B`) | `billing/invoices.py` (`6` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid Python field removal; minimal toy snippet |
| `case_05_type_change_ts` | `dev_val` | `3.0.3` (`833B`/`832B`) | `web/inventory.ts` (`7` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid TS type shift; minimal toy snippet |
| `case_06_enum_narrowing_py` | `dev_train` | `3.0.3` (`774B`/`738B`) | `shipper.py` (`4` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid Python enum narrowing; minimal toy snippet |
| `case_07_auth_change_ts` | `test_quarantined` | `3.0.3` (`413B`/`504B`) | `src/audit.ts` (`3` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid auth security break; quarantined |
| `case_08_schema_ref_change_py` | `dev_train` | `3.0.3` (`898B`/`898B`) | `profile_client.py` (`5` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Valid `$ref` schema break; minimal toy snippet |
| `case_09_description_only` | `dev_train` | `3.0.3` (`317B`/`326B`) | `None` (`0` lines) | `0` | `DESCRIPTION_ONLY`, `NO_REFERENCE_FOUND`, `False` | Doc/description diff only; zero consumer context |
| `case_10_exact_noop` | `dev_train` | `3.0.3` (`264B`/`264B`) | `None` (`0` lines) | `0` | `NO_OP`, `NO_REFERENCE_FOUND`, `False` | Identical hashes after key sorting; zero consumer context |
| `case_11_false_positive_unused_endpoint` | `test_quarantined` | `3.0.3` (`433B`/`270B`) | `src/billing.js` (`3` lines) | `1` | `BREAKING`, `NO_REFERENCE_FOUND`, `False` | Spec breaks `/v1/admin/purge`; JS calls `/v1/invoices`; quarantined |
| `case_12_ambiguous_dynamic_abstention` | `dev_train` | `3.0.3` (`663B`/`663B`) | `hooks.py` (`4` lines) | `1` | `UNCERTAIN`, `POSSIBLE_REFERENCE`, `True` | Tests dynamic URL abstention; `oasdiff` marks max-length narrowing `BREAKING` |
| `case_13_false_negative_optional_prop_py` | `dev_train` | `3.0.3` (`711B`/`608B`) | `rates_client.py` (`5` lines) | `1` | `BREAKING`, `CONFIRMED_REFERENCE`, `False` | Consumer indexes optional removed `carrier_code`; structural rule misses (`NON_BREAKING`) |

**Key Observations on All `13` Fixtures:**
- Every fixture uses small synthetic OpenAPI `3.0.3` specs (`111`–`934` B); **none** exercise Swagger `2.0`, OpenAPI `3.1`, multi-endpoint real specs, multi-file consumer repos, or semantic unit/currency prose breaks (`cents` -> `dollars`) where consumer usage breaks.
- **Provenance Calibration Finding:** `pipeline.py` stamps all `13` fixtures as `"human_reviewed_execution_verified"`, yet `has_exec_oracle = False` for every fixture — **zero** `v1/v2` executable test scripts or `gold_migration_patch_diff` diffs are archived on disk.

---

## 3. Granular Audit of All `4` Upstream `twilio/twilio-oai` (`2.10.0 -> 2.12.0`) Records

| Record ID | Split | Endpoints | Bytes (`v1` -> `v2`) | Structural Diff (`oasdiff v1.42.0`) | Consumer Context | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| `tb-oss-twilio_accounts_v1-2.10.0-to-2.12.0` | `dev_train` | `20 -> 23` | `90,784 -> 112,688` | `0` breaking, `3` `NON_BREAKING` (`endpoint-added`), `0` uncertain | `none` | Useful only as raw negative spec delta; unpaired |
| `tb-oss-twilio_lookups_v2-2.10.0-to-2.12.0` | `dev_train` | `10 -> 10` | `111,570 -> 120,685` | `0` breaking, `1` `NON_BREAKING` (`request-property-max-length-unset`) | `none` | Useful only as structural negative; unpaired |
| `tb-oss-twilio_events_v1-2.10.0-to-2.12.0` | `dev_val` | `22 -> 22` | `133,065 -> 133,065` | **`NO_OP`** (identical hashes `aa6667a22c...`) | `none` | **Zero evolution signal; exclude from SFT or cap strictly** |
| `tb-oss-twilio_monitor_v1-2.10.0-to-2.12.0` | `test_quarantined` | `4 -> 4` | `45,501 -> 45,501` | **`NO_OP`** (identical hashes `1490a40c9c...`) | `none` | **Provides zero breaking/semantic test coverage** |

---

## 4. Direct Answers to Research Questions 1–6

1. **How many usable supervised examples genuinely exist?**
   At most **`10` labeled dev fixtures** (`8` `dev_train` + `2` `dev_val`, all synthetic/curated units), plus **`2` non-trivial structural Twilio deltas** lacking consumer context. That is ~**`100×` below** AutoScientist's `1,000`-row SFT minimum.
2. **How many examples contain BOTH API evolution and meaningful consumer context?**
   **`11` total** (`8` in `dev`, `3` in `test_quarantined`), all minimal `3`–`7`-line synthetic code snippets. `case_09`, `case_10`, and all `4` upstream Twilio pairs have zero consumer context.
3. **How many have independently verifiable ground truth?**
   Structural diff and AST citation verification is deterministic across all `17` records (`54/54` citation validity, `23/23` exact pointer match). However, **zero records currently archive an independent execution oracle (`pytest`/`tsc` pass/fail diff between v1 and v2) or dual-annotator log**, and `case_02` shows unresolved semantic ambiguity.
4. **Which examples can train a model without leakage?**
   The `8` `dev_train` + `2` `dev_val` fixtures and `twilio_accounts_v1`/`twilio_lookups_v2` pass pairwise leakage checks (`PASS`), yet are far too few (and synthetic/toy in scale) to fine-tune a `4.66B`-parameter model meaningfully without violating anti-duplication rules.
5. **Which examples should be excluded?**
   - **Strictly Excluded From Any Training/Tuning:** All `4` `test_quarantined` records (`case_03`, `case_07`, `case_11`, `twilio_monitor_v1`).
   - **Excluded From Consumer-Impact SFT:** All `4` unpaired Twilio records (`consumer_repo_id = "none"`, especially the two `NO_OP`s `twilio_events_v1` & `twilio_monitor_v1`) and `case_02` until execution-oracle disambiguation.
6. **What additional data is necessary for a credible experiment?**
   - **Training (`TraceBench-Dev` expansion):** `>= 1,000` deduplicated effective SFT rows (`~700–900` curated domain examples spanning permissive `stripe`, `github`, `twilio`, `digitalocean`, license-filtered `APIs-guru` structural/semantic pairs, execution-verified sandbox consumer repositories, and abstention negatives + `200–300` `general_rows` replay if `Expand` budget allows).
   - **Held-out Evaluation (`TraceBench-Test` expansion):** At least **`100–200` quarantined consumer-paired examples** across unseen API families covering syntactic breaks, semantic/behavioral breaks, unused-endpoint false positives, abstention challenges, and executable migration patches (`v1 PASS -> v2 FAIL -> patched PASS`).
