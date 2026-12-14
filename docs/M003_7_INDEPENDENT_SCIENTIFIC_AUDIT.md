# TRACEGUARD — M003.7 Independent Scientific Audit & Benchmark Validity Report

**Milestone:** M003.7 (`research/m003-7-independent-scientific-audit`)  
**Repository:** `mahitss/TRACEGUARD-open-weight-model`  
**Audit Date:** 2026-12-14 UTC  
**Policy Constraints Preserved:** ₹0 spend, `DeterministicOnlyProvider`, **M003.8 & model training BLOCKED (`NO-GO / FROZEN`)**, zero frozen `v1.6` or historical `v1.0`–`v1.5.2` files modified.

---

## 1. Executive Verdict

**Final Scientific Verdict:** **`VERIFIED WITH LIMITATIONS`**

**Status Matrix Across Audit Pillars:**

| Audit Pillar | Status | Summary Finding |
|---|---|---|
| GitHub PR #14 & ancestry | **VERIFIED** | `main` (`618f7c85`) merges PR #14 (`1b6cdf99`) over `36e31da8`; PR & push CI succeeded |
| Benchmark build & metric reproduction | **VERIFIED** | Temp-dir clean rebuild matches `dev/test` JSONLs byte-for-byte; `metric_diffs=[]` across all 4 splits (`N=94`, `N=32`, `N=37`, `N=25`) |
| 181-artifact freeze integrity vs disk | **VERIFIED WITH LIMITATIONS** | 181 listed files verify cleanly, **but** omits all `packages/**/*.py`, 222 `tests/fixtures/`, 110 `real_oss_consumers_v1_2/`, `sdk_operation_mappings_v1_6.json`, & 253 `data/raw/` files; CRLF raw (`58131d50...`) vs LF text (`5e7937bc...`) hash mismatch |
| 24-dim leakage & held-out isolation | **VERIFIED WITH LIMITATIONS** | Cross-split real provider/repo/org/spec-pair overlap = 0 (`PASS`), **but** single-commit freeze (`1b6cdf99`), `17/32` pre-existing test cases, and duplicate `imtaqin/CFMobile` within `test_quarantined` restrict independence claims |
| Real-source generalization (`11/23` vs `8/8`) | **VERIFIED WITH LIMITATIONS** | Arithmetic is exact, **but** comparison is methodologically unfair (`7/12` `real_source_derived_static` misses are `expected_breaking=False`; breaking-only recall is `11/16 = 0.6875`) |
| Level-D migration evidence (`7/17`, `1/9` held-out) | **VERIFIED WITH LIMITATIONS** | `CFMobile` blobs/parent/migration verified (`L252`, `L590-598` -> `after L252`), though other `rulesets` endpoints existed pre-migration; `1/9` is insufficient for cross-provider migration generalization |
| Level-C provenance (`0/5`) | **VERIFIED** | Zero production trusted signers (`trusted_signers=[]`); unsigned/forged/test/expired/revoked signers fail closed |
| SDK registry (`1,966` raw / `1,835` dedup) | **VERIFIED WITH LIMITATIONS** | All 1,966 commit/blob/SHA-256/excerpts verified (`0` conflicts, `7` pkgs), **but** `1,069/1,966` carry legacy `"HEAD"` `sdk_version` strings (`NOT` migration observations) |
| Historical immutability (`v1.0`–`v1.5.2`) | **VERIFIED** | All 51 historical files match pinned SHA-256 digests (`build_tracebench.py --offline` on Windows overwrites `v1.1` CRLF/timestamps if not reverted) |

---

## 2. Starting and Ending Git SHAs

- **Expected starting `main` SHA:** `618f7c85f29e8dbaa13a0670879b4a9725451bf7`
- **Observed `origin/main` SHA:** `618f7c85f29e8dbaa13a0670879b4a9725451bf7` (**EXACT MATCH**)
- **Merge parents of `618f7c85`:** `36e31da8bd7391039e6a500bc1a35c85d448bf47` (M003.5.1.1 PR #13) and `1b6cdf99f491e7769c6df9daa6acc3686c8a38e1` (PR #14 head)
- **M003.7 branch base:** `research/m003-7-independent-scientific-audit` branched cleanly from `618f7c85f29e8dbaa13a0670879b4a9725451bf7`
- **Runtime environment observed:** Windows (`win32`), `uv 0.12.15`, `Python 3.14.4`, `Node v24.11.0`, `oasdiff version 1.42.0` ([`bin/oasdiff.exe`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/bin/oasdiff.exe)), `uv lock --check` clean (`Resolved 44 packages`).

---

## 3. GitHub PR #14 & CI Verification

- **PR #14 URL:** https://github.com/mahitss/TRACEGUARD-open-weight-model/pull/14
- **Base -> Head:** `main` <- `research/m003-6-heldout-generalization` (`1b6cdf99f491e7769c6df9daa6acc3686c8a38e1`)
- **Merge state:** `MERGED` at `2026-12-13T06:37:43Z` into `618f7c85f29e8dbaa13a0670879b4a9725451bf7`
- **PR #14 CI run:** `49077344540` (`verify` job `150964279920`) — `COMPLETED / SUCCESS` (`2026-12-13T06:34:41Z` -> `06:36:32Z`)
- **Post-merge `main` CI run:** `49077609351` (`push` on `618f7c85`) — `COMPLETED / SUCCESS`
- **Review metadata (`gh pr view 14`):** `reviews: []`, `comments: []` (no written GitHub review thread recorded prior to merge)
- **Diff audit (`36e31da8..618f7c85`):** Zero lines changed under `packages/consumer_analyzer/`, `packages/diff_engine/`, `packages/evidence/`, or `apps/`.
- **Build/eval entrypoints verified:** [`scripts/run_m003_6_eval.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/run_m003_6_eval.py), [`packages/dataset/pipeline_v1_6.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline_v1_6.py), [`packages/dataset/eval_v1_6.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_v1_6.py).

---

## 4. Independent Reproduction Methodology

1. Added read-only audit module [`packages/dataset/audit_v1_6.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/audit_v1_6.py) and CLI [`scripts/audit_m003_7.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/audit_m003_7.py) (never mutating `data/`).
2. Executed an end-to-end clean-room rebuild via `build_tracebench_v1_6()` + `evaluate_v1_6_pipeline()` strictly inside a disposable OS `TemporaryDirectory`:
   - `REPRO BUILD`: `total=98`, `dev_train=37`, `dev_val=29`, `test=32`, `sdk_raw=1966`, `sdk_dedup=1835`, `level_d=7/17`, `level_c=0/5`, `leak_status=PASS`, `dev_jsonl_sha_match=True`, `test_jsonl_sha_match=True`.
   - `REPRO EVAL all`: `total=94`, `excluded=4`, `metric_diffs=[]`.
   - `REPRO EVAL test_quarantined`: `total=32`, `excluded=0`, `metric_diffs=[]`.
   - `REPRO EVAL dev_train`: `total=37`, `excluded=0`, `metric_diffs=[]`.
   - `REPRO EVAL dev_val`: `total=25`, `excluded=4`, `metric_diffs=[]`.
3. Recomputed every metric numerator/denominator directly from `case_diagnostics` and audited individual consumer/spec blobs on disk.

---

## 5. Dataset Inventory Reconciliation

| Partition / Subset | Committed Count | Unique IDs | Spec-Only Count | Evaluated Count | Excluded Count |
|---|---:|---:|---:|---:|---:|
| `dev_train` ([`tracebench_dev_v1_6.jsonl`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_dev_v1_6.jsonl)) | 37 | 37 | 2 (`case_09`, `case_10`) | 37 | 0 |
| `dev_val` ([`tracebench_dev_v1_6.jsonl`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_dev_v1_6.jsonl)) | 29 | 29 | 4 (Twilio upstream spec-only) | 25 | 4 |
| `test_quarantined` ([`tracebench_test_quarantined_v1_6.jsonl`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/tracebench_test_quarantined_v1_6.jsonl)) | 32 | 32 | 0 | 32 | 0 |
| **Total (`v1.6`)** | **98** | **98** | **6** | **94** | **4** |

- **Excluded records (`4`):** `tb-oss-twilio_accounts_v1-2.10.0-to-2.12.0`, `tb-oss-twilio_events_v1-2.10.0-to-2.12.0`, `tb-oss-twilio_lookups_v2-2.10.0-to-2.12.0`, `tb-oss-twilio_monitor_v1-2.10.0-to-2.12.0` (`is_spec_only=True`, no local consumer directory).
- **Provenance composition across 98 records:** `60` real-source-derived (`0` execution-verified), `38` synthetic (`15` synthetic execution-oracle, `23` synthetic authored static).
- **Per-record provenance gaps (`VERIFIED WITH LIMITATIONS`):** All 98 records carry `license_spdx` and 64-hex `old_spec_sha256`/`new_spec_sha256`, and `0` real records use mutable `HEAD` commit pins; however, `12` legacy v1.1 records (`real_01`–`real_12`) lack `consumer_file_sha256`, and `4` Twilio spec-only records lack upstream commit SHAs.

---

## 6. Freeze Manifest Verification (`tracebench_v1_6_freeze_manifest.json`)

- **Text-mode hash (`verify_heldout_freeze`):** `5e7937bc1156ce5cc409e3757348857b0efae08170160d5855cd3ddf67b59c98` (`PASS`, 181 artifacts verified, `0` mismatches)
- **Raw disk bytes hash (`sha256` on CRLF bytes):** `58131d50d9b60a084da257bdc25d2716c6df6e236834835c98250d853a8030eb` (`!= 5e7937bc...` because [`freeze.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py) wrote CRLF on Windows while hashing `read_text().encode("utf-8")`)
- **Timestamp / Git chronology:** `frozen_at = 2026-12-13T05:59:12.567029+00:00` preceded evaluation reports (`06:04:55Z`–`06:04:56Z`), **both executed inside one script invocation and committed together in `1b6cdf99` (`06:31:51Z`)**.
- **Material omissions from the freeze manifest (`VERIFIED WITH LIMITATIONS`):**
  - `packages/**/*.py` (`0` of `57` M003.6 files hashed; `analyzer_code_frozen=True` is an un-hashed boolean, verified only by `git diff`)
  - [`tests/fixtures/tracebench_cases`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/tracebench_cases) (`50` unfrozen files), [`tests/fixtures/execution_oracles`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/execution_oracles) (`84` unfrozen), [`tests/fixtures/real_derived_cases`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/real_derived_cases) (`48` unfrozen), [`tests/fixtures/tracebench_cases_v1_4`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/fixtures/tracebench_cases_v1_4) (`40` unfrozen)
  - [`data/tracebench/real_oss_consumers_v1_2`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_consumers_v1_2) (`110` unfrozen files)
  - [`data/manifests/sdk_operation_mappings_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/sdk_operation_mappings_v1_6.json) (not hashed in freeze) and `data/raw/*` (`253` files)

---

## 7. Leakage & Test-Isolation Findings

- **All 24 dimensions enforced (`PASS`):** Zero cross-split overlap on real `provider_id` (`provider_disjoint_across_splits=True`), `api_family_id`, `consumer_repo_id`, consumer owner/org, `old_spec_sha256`/`new_spec_sha256`, `migration_commit`, `consumer_file_sha256`, issue/PR URLs, or SDK IDs.
- **What the 24 checks establish vs cannot establish:**
  - *Established:* No real API provider, repo, org, or spec hash crosses `dev_train`/`dev_val`/`test_quarantined`.
  - *NOT established:*
    1. **Within-split duplication (`test_quarantined`):** `imtaqin/CFMobile` (`consumer_repo_id`) appears **twice** in `test_quarantined` (`m036_mig_cloudflare_cfmobile_ts` + `m036_iss_cfmobile_firewall_ts`) with identical `160 KB` source hash `1b3a08143de6...` and identical `v1.json`/`v2.json` specs (`66a429006fcf -> 2a1696ffbef3`).
    2. **Shared spec-pair clustering:** E.g., `6` `resend` (`dev_train`), `5` `stripe` (`dev_train`), `4` `figma` (`dev_val`), `4` `github` NO-OP (`test_quarantined`), `3` `discord` (`test`), `3` `slack` Level-C (`test`), `3` `slack` Level-D (`test`), `3` `cloudflare` (`test`) share identical spec pairs within splits, violating Wilson CI independence assumptions.
    3. **Iterative test exposure:** `17/32` test records predated M003.6, and the implementing agent observed M003.6 failure modes while writing audit/test/doc artifacts in the same PR cycle.

---

## 8. Independent Metric Calculations (`test_quarantined` N=32 & `all` N=94)

| Metric | Unit of Analysis & Averaging | `test_quarantined` (`N=32`) Recomputed == Reported | `all` (`N=94`, paired `N=92`) Recomputed == Reported | Notes |
|---|---|---:|---:|---|
| Breaking precision | Record-level (`expected_breaking`) | `24/25` (`0.9600`) | `66/68` (`0.9706`) | Sole held-out FP: `m036_static_cloudflare_serverkit_py` |
| Breaking recall | Record-level | `24/24` (`1.0000`) | `66/68` (`0.9706`) | All 2 misses in `dev_train` (`case_13`, `v14_case_04`) |
| Breaking F1 | Harmonic ratio `2TP/(2TP+FP+FN)` | `48/49` (`0.9796`) | `132/136` (`0.9706`) | Matches M003.6 report |
| Consumer precision | Consumer-paired records | `16/16` (`1.0000`) | `47/47` (`1.0000`) | Zero false-positive breaking impacts |
| Consumer recall | Record-level (*see schema defect*) | `16/21` (`0.7619`) | `47/74` (`0.6351`) | Includes `exp_breaking=False` items (`2` in test; `17` in all)! Breaking-only = `16/19` (`test`), `47/57` (`all`) |
| Abstention accuracy | Consumer-paired records | `26/32` (`0.8125`) | `83/92` (`0.9022`) | Test misses: `CFMobile` x2, `ServerKit`, `greetingslack`, `zaproxy`, `slack_cli` |
| Evidence precision | **Micro-averaged per citation** | `224/224` (`1.0000`) | `548/548` (`1.0000`) | **Disproportionate weight:** `CFMobile` x2 = `54/224` (`24.1%`); top 8/32 = `130/224` (`58.0%`) |
| Evidence recall | Micro-averaged per req pointer | `46/49` (`0.9388`) | `162/169` (`0.9586`) | Exact normalized pointer match |
| JSON validity | Record-level schema check | `32/32` (`1.0000`) | `94/94` (`1.0000`) | Local deterministic pipeline outputs valid Pydantic JSON |
| Zero-denom behavior | `0/0` metrics (e.g., `level_c_precision`) | `0/0` -> `null` (`UNDEFINED_ZERO_DENOMINATOR`) | `0/0` -> `null` | Confirmed non-collapsing behavior |

---

## 9. Provider & Provenance-Stratified Results

**All Evaluated (`N=94`, [eval_report_v1_6.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/eval_report_v1_6.json)):**

| Stratum / Origin (`N`) | Breaking F1 | Consumer Prec | Consumer Rec (Breaking-Only) | Abstention | Evidence Prec | Evidence Rec |
|---|---:|---:|---:|---:|---:|---:|
| `real_source_observed_migration` (`7`) | `14/14` (`1.0`) | `7/7` (`1.0`) | `7/7` (`1.0`) (`7/7`) | `6/7` (`0.8571`) | `74/74` (`1.0`) | `14/14` (`1.0`) |
| `real_source_observed_breakage` (`0`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) |
| `real_source_derived_static` (`27`) | `38/39` (`0.9744`) | `11/11` (`1.0`) | `11/23` (`0.4783`) (**`11/16 = 0.6875`**) | `22/27` (`0.8148`) | `250/250` (`1.0`) | `48/52` (`0.9231`) |
| `authored_pattern_real_spec` (`11`) | `22/22` (`1.0`) | `8/8` (`1.0`) | `8/8` (`1.0`) (`8/8`) | `11/11` (`1.0`) | `40/40` (`1.0`) | `20/20` (`1.0`) |
| `synthetic_controlled_oracle` (`15`) | `22/22` (`1.0`) | `9/9` (`1.0`) | `9/13` (`0.6923`) (`9/9`) | `15/15` (`1.0`) | `34/34` (`1.0`) | `28/28` (`1.0`) |
| `synthetic_authored` (`21`) | `30/33` (`0.9091`) | `11/11` (`1.0`) | `11/18` (`0.6111`) (`11/14`) | `20/21` (`0.9524`) | `88/88` (`1.0`) | `38/41` (`0.9268`) |
| `uncertain_and_unverified` (`11`) | `6/6` (`1.0`) | `1/1` (`1.0`) | `1/5` (`0.2000`) | `9/11` (`0.8182`) | `58/58` (`1.0`) | `12/12` (`1.0`) |
| `spec_only` (`2`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `0/0` (`UNDEF`) | `4/4` (`1.0`) | `2/2` (`1.0`) |

**Unfairness Proof (`11/23` vs `8/8`):** Comparing `real_source_derived_static` (`11/23 = 0.4783`) directly against `authored_pattern_real_spec` (`8/8 = 1.0000`) is **methodologically invalid**: `7/23` misses in `real_source_derived_static` are non-breaking controls (`6 resend` + `m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa`, `expected_breaking=False`, `expected_consumer_impact=CONFIRMED_REFERENCE`) where `pred_consumer_impact` (which requires `ChangeCategory.BREAKING`) is capped at `15/23 = 0.6522` even for an oracle predictor. On actual breaking items (`expected_breaking=True`), `real_source_derived_static` is **`11/16` (`0.6875`)**, failing on 5 genuine wrapper/dynamic consumers:
1. `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a` (dynamic/unrooted URL)
2. `m032_figma_variables_rest_v1_heygen_com_hyperfra_72f34b` (Figma TS helper)
3. `m036_mig_openai_creador_js` (`openaiclient.beta.threads.runs.create` -> `openaiclient.responses.create`, `Route.js` `L31`->`L75`, `dev_val`)
4. `m036_mig_slack_machine_py` (`LowLevelSlackClient.get_instance().web_client.im_open(...)`, `before/slack.py` `L78`, `test_quarantined`)
5. `m036_mig_slack_botkit_ts` (`await this.api.im.open(...)` on injected `this.api`, `before/botworker.ts` `L103`, `test_quarantined`)

- **`m036_mig_slack_greetingslack_py` (`test`):** Uses `requests.get("https://slack.com/api/im.open?token="+TOKEN+...)` (`before/bot.py` `L59`) -> resolved as `GET <dynamic>` (`POSSIBLE_REFERENCE`) + HTTP `GET` conflicts with `POST /im.open`, yielding `NO_REFERENCE_FOUND` (`abs: True -> False`).
- **`m036_mig_slack_bobbit_py` (`test`):** Matched literal `/api/channels.list` (`c=True`), while `Level-D` remained `UNCERTAIN`.
- **`m036_mig_slack_irslackd_js` (`test`):** Dynamic wrapper `apiCallOrThrow('channels.history', ...)` (`before/irslackd.js` `L528`) conservatively abstained (`abs=True`).
- **`cloudflare` (`n=3` in `test`):** `ServerKit` (`m036_static_cloudflare_serverkit_py`) has an incorrect label (`expected_breaking=False`, [`pipeline_v1_6.py#L1098`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline_v1_6.py#L1098)) despite `CF_2023 -> CF_2026` emitting `api-security-removed` breaking diffs on its `target_operations` (`GET /zones/{param_1}/firewall/rules`). Multi-finding `UNCERTAIN` entries on `cloudflare.ts` also forced `abs=True` across all 3 Cloudflare cases (`0/3` abstention accuracy).

---

## 10. Level-D Migration Evidence Audit (`7/17`, Held-Out `1/9`)

- **Cloudflare `m036_mig_cloudflare_cfmobile_ts` forensic verification:**
  - Parent commit `06970ba8dadaeb59b70e1d024da291ba7c0d2539` -> `7abf004b53f42c8b3b7127d0b863bc8ba63fb63e` verified in [`commit_info.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_6/m036_mig_cloudflare_cfmobile_ts/commit_info.json).
  - Before blob SHA-1 `920447cb3f31136e1de36b3e9e6393c3225db8bb` (`sha256: 1b3a08143de6...`) and after blob SHA-1 `cf8e95f4ebd13b8eb62094da2134d113c44f6d6b` (`sha256: e26bacb1ef1b...`) match disk bytes cleanly; license `MIT` verified.
  - Before `L252` (`get('/zones/${zoneId}/firewall/rules', ...)`), `L590`, `L594`, `L598` are replaced/removed in `after L252` (`get('/zones/${zoneId}/rulesets/phases/http_request_firewall_custom/entrypoint')`) and `after L588` comment, leaving 0 executable `/firewall/rules` calls after migration.
  - **Qualification:** Other `rulesets/phases/.../entrypoint` helpers already existed at `before L660, L757, L761, L765` (so total post-migration `new_op` match count `5` includes pre-existing ruleset calls alongside migrated `L252`), and `v2.json` renamed `{zone_identifier}` to `{zone_id}` while setting `deprecated: true` on `/zones/{zone_id}/firewall/rules`.
- **All 17 candidates ([level_d_v2_audit_report_v1_6.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/level_d_v2_audit_report_v1_6.json)):** `6/7` `dev_train` (`6` Stripe confirmed, `nemoguardian` `UNCERTAIN`), `0/1` `dev_val` (`creador` `UNCERTAIN`), `1/9` `test_quarantined` (`cfmobile` confirmed, `austenstone` `REJECTED` non-ancestor, `ziku` & `woocommerce` `UNCERTAIN`, all `5` Slack migrations `UNCERTAIN`). **One held-out migration does not establish cross-provider migration generalization.**

---

## 11. Level-C Provenance Audit (`0/5` Authenticated)

Verified against [`DEFAULT_PRODUCTION_TRUST_POLICY`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/attestation.py#L42-L49) (`trusted_signers=[]`, `allow_self_asserted_signer=False`, `allow_test_trust_roots=False`):
- All **5** Level-C candidates ([level_c_audit_report_v1_6.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/level_c_audit_report_v1_6.json)) are `UNAUTHENTICATED` (`0/5` `VERIFIED_LEVEL_C`): `4 DOWNGRADED_UNCERTAIN` (`slack-export`, `slack-cli`, `superset`, `CFMobile #9`), `1 REJECTED` (`zaproxy`).
- Independently tested `verify_capture_attestation()` against untrusted (`UNTRUSTED_SIGNER`), test-only (`TEST_KEY_REJECTED_BY_POLICY`), expired (`TRUST_ANCHOR_EXPIRED`), and revoked (`SIGNER_REVOKED`) signers — all fail closed.

---

## 12. SDK Registry Provenance Audit

Reproduced directly from [`sdk_sources_manifest.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_5/_sdk_sources/sdk_sources_manifest.json) + [`sdk_sources_manifest_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/tracebench/real_oss_evidence_v1_6/_sdk_sources/sdk_sources_manifest_v1_6.json):
- **1,966 raw mappings -> 1,835 unique canonical entries** (`129` duplicate groups collapsed, `159` multi-symbol aliases, `0` conflicting symbols, `7` packages across Python/TS).
- **By mapping method (raw):** `1,083` `generated_openapi_operation_def`, `883` `sdk_source_implementation`.
- **By status (deduped):** `1,077` `VERIFIED_GENERATED`, `517` `VERIFIED_DIRECT`, `235` `DOCUMENTED_UNVERIFIED`, `6` `AMBIGUOUS`, `0` `UNSUPPORTED`.
- **Immutable provenance:** All `1,966/1,966` entries pass 40-hex commit SHA, SHA-256, Git blob SHA-1, and source-line excerpt checks. **However**, **`1,069/1,966` raw (`1,066` deduped)** entries (`octokit=1,033`, `stripe=24`, `resend=12`) still carry `"HEAD"` as their human-readable `sdk_version` metadata label.

---

## 13. Historical Artifact Integrity (`v1.0`–`v1.5.2`)

All **51** historical artifacts listed in `ALL_HISTORICAL_IMMUTABLE_FILES` matched their pinned SHA-256 digests (`compute_all_historical_digests()` == [`tracebench_v1_6_manifest.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/tracebench_v1_6_manifest.json) `historical_v1_0_to_v1_5_2_hashes`) with zero discrepancies.

---

## 14. Reproducibility Commands and Observed Results

| Check | Exact Command | Exit Code | Observed Result |
|---|---|---:|---|
| Lockfile | `uv lock --check` | 0 | `Resolved 44 packages` |
| Lint | `uv run ruff check .` | 0 | `All checks passed!` |
| Strict typecheck | `uv run mypy apps packages scripts tests/unit/test_m003_7_scientific_audit.py` | 0 | `Success: no issues found in 79 source files` |
| Full test suite | `uv run pytest -v` | 0 | `195 passed, 1 warning in 410.18s` (incl. 3 new M003.7 tests) |
| Offline CI build & smoke | `uv run python scripts/build_tracebench.py --offline` + `run_baseline_eval.py` | 0 | `N=40`, `PASS` (reverted 11 Windows CRLF-touched `v1.1` files after check) |
| Clean-room temp `v1.6` repro | `build_tracebench_v1_6()` + `evaluate_v1_6_pipeline()` into `TemporaryDirectory` | 0 | `98/94/32` byte-matched JSONLs; `metric_diffs=[]` across all 4 splits (`~9m05s`) |
| M003.7 audit script | `uv run python scripts/audit_m003_7.py` | 0 | Full non-mutating JSON audit output |

---

## 15. Confirmed Defects and Limitations

1. **Un-hashed code & partial freeze coverage ([`freeze.py`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/freeze.py)):** Only 181 files hashed; `57+` Python source files (`packages/`), `222` fixture files, `110` `v1.2` consumer files, and `sdk_operation_mappings_v1_6.json` are un-hashed. Raw CRLF manifest hash (`58131d50...`) differs from LF text hash (`5e7937bc...`).
2. **Non-breaking ceiling confound in `consumer_impact_recall` ([`eval_v1_6.py#L503`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/eval_v1_6.py#L503)):** Scoring `expected_breaking=False` items as `CONFIRMED_REFERENCE` misses artificially depresses `real_source_derived_static` (`11/23 = 0.4783` vs `11/16 = 0.6875`) and `all` (`47/74` vs `47/57`).
3. **Within-split `imtaqin/CFMobile` duplication:** 2 identical source/spec records inflate `test_quarantined` Cloudflare counts and drive `54/224` (`24.1%`) of held-out `evidence_precision`.
4. **`m036_static_cloudflare_serverkit_py` label inconsistency ([`pipeline_v1_6.py#L1098`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/pipeline_v1_6.py#L1098)):** Tagged `expected_breaking=False` despite `api-security-removed` breaking diff on target operation `GET /zones/{param_1}/firewall/rules`.
5. **Single-commit freeze & historical test exposure:** `17/32` held-out records predated M003.6; freeze/eval/code shared one PR (`1b6cdf99`).
6. **`build_tracebench.py --offline` Windows CRLF mutation:** Re-running `v1.1` build on Windows overwrites 11 tracked LF files with CRLF + new timestamps.

---

## 16. Claims That Must Be Withdrawn or Qualified

- **Withdraw / Do Not Claim:** Unqualified `"11/23 (0.4783) vs 8/8 (1.0000) proves real-source static recall drops 52 points"` -> must qualify with the `7` non-breaking `exp_breaking=False` misses (`11/16 = 0.6875` breaking-only).
- **Withdraw / Do Not Claim:** `"Frozen code hash guarantees analyzer immutability"` -> must qualify that `analyzer_code_frozen=True` was un-hashed and only verified via Git history (`36e31da8..618f7c85`).
- **Qualify:** `"100% (224/224) held-out evidence precision"` -> micro-averaged per citation with `54/224` (`24.1%`) from duplicate `CFMobile` source; macro-robustness across independent repos is unestablished.
- **Qualify:** `"Cross-provider Level-D generalization demonstrated"` -> `1/9` held-out non-Stripe migrations (`CFMobile` only) cannot support cross-provider generalization; training remains **`NO-GO / FROZEN`**.
- **Qualify:** `"True blind held-out isolation"` -> cross-split leakage isolation is verified across real providers/repos/orgs, **not** blind temporal holdout isolation.

---

## 17. Recommended Next Research Gate

Before **M003.8** or any model training/Adaption spend is reconsidered:
1. Extend `freeze.py` to hash `packages/**/*.py`, `tests/fixtures/`, `data/tracebench/real_oss_consumers_v1_2/`, `sdk_operation_mappings_v1_6.json`, and `data/raw/`, using LF writes (`newline="\n"`) so raw and text SHA-256 match identically across OSes.
2. Separate `consumer_impact_recall` cleanly from non-breaking `expected_breaking=False` controls, deduplicate within-split repo repeats (`CFMobile` issue vs migration), and align `ServerKit`'s `expected_breaking` contract label in a future benchmark revision (`v1.7`).
3. Close deterministic Python/TS wrapper gaps (`LowLevelSlackClient.get_instance().web_client.*`, `this.api.*`, Stainless multi-line calls) and stand up the ₹0 CI capture-signer workflow before reconsidering `NO-GO / FROZEN`.

**Final Decision:** **`VERIFIED WITH LIMITATIONS`** — **M003.8 and all model training remain BLOCKED pending owner review of M003.7.**
