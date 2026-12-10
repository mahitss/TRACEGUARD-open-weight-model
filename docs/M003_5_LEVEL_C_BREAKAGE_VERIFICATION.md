# M003.5 Level-C Observed Consumer Breakage Verification

Implemented in `packages/dataset/level_c_verifier.py` via `verify_level_c_breakage`.

## 1. Mandatory Causal Verification Gates

Every candidate submitted as `LevelCBreakageCandidate` must pass all 11 deterministic checks:

1. **Non-synthetic (`not is_synthetic`)**: Synthetic fixtures are immediately rejected (`REJECTED`).
2. **Non-provider self-test (`not is_provider_self_test`)**: Upstream SDK/provider test suites are disqualified from counting as downstream consumer breakages.
3. **Pinned contract commits & SHA-256 (`old_pin`, `new_pin`)**: Distinct 40-hex commit SHAs and 64-hex SHA-256 contract hashes must be supplied.
4. **Pinned consumer revision (`cons_pin`)**: 40-hex `consumer_commit`, non-empty `consumer_file_path`, and 64-hex `consumer_file_sha256`.
5. **Exact target operation (`affected_operation`)**: Canonical `(HTTP method, normalized_path)` identity must be present.
6. **Artifact accessibility & SHA-256 integrity (`art_accessible`)**: HTTPS URL, non-empty sanitized excerpt, matching `failure_artifact_sha256` against actual artifact bytes, and non-`UNVERIFIED_FAILURE_REPORT` kind.
7. **Repository ownership (`failure_artifact_repo == consumer_repository`)**: Prevents cross-repo attribution confusion for CI logs and runtime issues.
8. **Temporal consistency (`failure_artifact_timestamp >= api_release_timestamp`)**: Both ISO-8601 timestamps must parse and prove the failure did not occur before the pinned OpenAPI contract evolution.
9. **Operation linkage (`concerns_changed_operation`)**: Failure title/excerpt cannot be a generic `"API broken"` string; it must reference affected path segments or contract field tokens.
10. **Exclusion of unrelated causes (`unrelated_causes_excluded`)**: Rejects lockfile/dependency bumps, DNS/network outages, HTTP 403 permission failures, and explicit `unrelated_cause_detected` flags.
11. **Explicit causal explanation & DAG construction**: Emits a 4-edge DAG (`old_contract -> new_contract`, `new_contract -> operation`, `consumer -> failure`, `failure -> label`).

Secret/PII scanning (`sanitize_failure_artifact_excerpt`) redacts tokens and non-benign emails before any excerpt or hash is written to disk.

## 2. Real OSS Level-C Audit Results (`data/manifests/level_c_audit_report_v1_5.json`)

All `4` curated real OSS incident/CI candidates were audited offline:

| Record ID | Repository & Artifact | Affected Operation | Outcome | Ground-Truth Status | Audited Cause / Failure Mode |
|---|---|---|---|---|---|
| `m035_iss_slack_export_channels_py` | `zach-snell/slack-export#37` (`MIT`) | `GET /channels.list` | `DOWNGRADED_UNCERTAIN` | `UNCERTAIN` | **Spec-publication lag**: consumer failed `2020-06-22` with `slacker.Error: method_deprecated`, before `slackapi/slack-api-specs` commit `dfea73e0` (`2020-10-06T21:27:48Z`). Static Level-B consumer impact (`sdk://slacker.channels.list`) is confirmed. |
| `m035_iss_slack_cli_channels_py` | `regisb/slack-cli#40` (`MIT`) | `GET /channels.list` | `DOWNGRADED_UNCERTAIN` | `UNCERTAIN` | **Spec-publication lag** (`2020-06-10` vs `2020-10-06` spec commit). Cross-module `slack.client().channels.list()` intentionally remains abstained in static consumer analysis. |
| `m035_iss_superset_slack_files_py` | `apache/superset#29480` (`Apache-2.0`) | `POST /files.upload` | `DOWNGRADED_UNCERTAIN` | `UNCERTAIN` | **Missing post-removal OpenAPI commit**: `slackapi/slack-api-specs` was archived `2021-09-07`, leaving no pinned 2024 OpenAPI spec commit corresponding to the July 2024 `files.upload` sunset. |
| `m035_iss_zaproxy_github_perm_ts` | `zaproxy/action-full-scan#134` (`Apache-2.0`) | `POST /repos/{owner}/{repo}/issues` | `REJECTED` | `UNCERTAIN` | **Non-contract permission error**: HTTP `403 Resource not accessible by integration` + unrelated future 2028 sunset warning. |

**Result:** `verified_level_c_count = 0 / 4`, `downgraded_uncertain_count = 3 / 4`, `rejected_count = 1 / 4`.
