# TRACEGUARD M003.5.1 — Authenticated Level-C Candidate Re-Audit (`H-03`)

**Manifest:** `data/manifests/level_c_audit_report_v1_5_1.json`  
**Authenticated Archive:** `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/`  
**Historical Preservation:** `data/manifests/level_c_audit_report_v1_5.json` remains unchanged on disk (`sha256: 5ef1529db5e40d7867101d64e3ffc978aa3262b3c0099e51b758b19e730fbfaa`).

---

## 1. Archive & Authentication Summary

The four existing external Level-C candidates were retrieved live from the GitHub REST API (`https://api.github.com/repos/.../issues/<n>`) using `authenticate_github_issue_artifact(..., offline_only=False)`, stored alongside `.comments.json` and SHA-256 `.meta.json` sidecars under `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/`, scanned with `scan_and_redact_secrets()` (0 secret findings, 0 non-noreply email exposures across all 12 archived files), and re-audited offline via `run_level_c_audit_v1_5_1()`.

All **4/4** candidates achieved `ArtifactAuthenticityStatus.AUTHENTICATED` (`http_status = 200`, verified raw API response SHA-256, verified `issue_body` excerpt containment).

---

## 2. Candidate-by-Candidate Re-Audit Results

| `record_id` | Issue | Authenticity | Raw API SHA-256 (`[:12]`) | Operation Match | Temporal | Unrelated Causes Excluded | Final Outcome |
|---|---|---|---|---|---|---|---|
| `m035_iss_slack_export_channels_py` | `zach-snell/slack-export#37` | `AUTHENTICATED` (200) | `862e695d7ea0` | `True` (`GET /channels.list`) | `False` | `True` | `DOWNGRADED_UNCERTAIN` |
| `m035_iss_slack_cli_channels_py` | `regisb/slack-cli#40` | `AUTHENTICATED` (200) | `6564863328bb` | `True` (`GET /channels.list`) | `False` | `True` | `DOWNGRADED_UNCERTAIN` |
| `m035_iss_superset_slack_files_py` | `apache/superset#29480` | `AUTHENTICATED` (200) | `0857930689fd` | `True` (`POST /files.upload`) | `False` | `True` | `DOWNGRADED_UNCERTAIN` |
| `m035_iss_zaproxy_github_perm_ts` | `zaproxy/action-full-scan#134` | `AUTHENTICATED` (200) | `d88021115a4f` | `True` (`POST /repos/{param_1}/{param_2}/issues`) | `False` | `False` | `REJECTED` |

### Summary Counts (`v1.5.1`)
- **Total Candidates Audited:** `4`
- **Authenticated Artifacts (`AUTHENTICATED`):** `4`
- **Verified Level-C Count:** `0`
- **Downgraded Uncertain Count:** `3` (`zach-snell/slack-export#37` and `regisb/slack-cli#40` due to `slackapi/slack-api-specs` commit `dfea73e0` lagging 4 months after the June 2020 failures; `apache/superset#29480` due to missing 2024 post-removal OpenAPI commit / empty `api_release_timestamp`)
- **Rejected Count:** `1` (`zaproxy/action-full-scan#134`: identical pinned `v1.json`/`v2.json` specs, future 2028 deprecation sunset, and HTTP 403 `Resource not accessible by integration` permission error)

Authenticating the GitHub issues closed the provenance trust gap without inflating Level-C counts: observed breakage verification remains **0 / 4**.
