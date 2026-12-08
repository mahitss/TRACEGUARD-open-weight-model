# TRACEGUARD M003.1 — Source Audit, Pinned Revisions & SPDX License Registry

**Document ID:** TG-M003.1-02  
**Milestone:** M003.1 — TraceBench Expansion & Ground-Truth Validation  
**Date:** 2026-12-08  
**Registry Implementation:** [packages/dataset/registry.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/registry.py)

---

## 1. Audited & Approved Sources (Live GitHub API + Raw LICENSE SHA-256 Verified)

All upstream spec repositories and companion consumer SDK repositories were audited via `git ls-remote`, GitHub `/license`, and raw LICENSE downloads on `2026-12-07` / `2026-12-08`.

| Source ID | Repo Slug | Role | Pinned Tag / Ref | Pinned Commit SHA | SPDX | License File | Raw License SHA-256 (prefix) | TraceBench v1.1 Split Usage |
|---|---|---|---|---|---|---|---|---|
| `twilio-oai` | `twilio/twilio-oai` | `spec_repo` | `2.0.0` -> `2.12.0` (`2.10.0`->`2.12.0` spec-only) | `1e8e397de6ca` -> `67eef840d693` | `MIT` | `LICENSE` (`MIT License`) | `282418d5a4ca0a6c` | `dev_train`, `dev_val` (and M002 spec-only `twilio_monitor_v1` in `test_quarantined`) |
| `twilio-python` | `twilio/twilio-python` | `consumer_sdk_repo` | `HEAD` | `249b365dd7c0` | `MIT` | `LICENSE` (`MIT License`) | `f142b5f67e4b6d50` | Real-derived Python consumer patterns (`dev_train`) |
| `twilio-node` | `twilio/twilio-node` | `consumer_sdk_repo` | `HEAD` | `7866e5e43057` | `MIT` | `LICENSE` (`MIT License`) | `f142b5f67e4b6d50` | Real-derived JS/TS consumer patterns (`dev_train`, `dev_val`) |
| `stripe-openapi` | `stripe/openapi` | `spec_repo` | `v1800` -> `v2603` | `9db020d19b15` -> `3ecf9b6dc639` | `MIT` | `LICENSE` (`The MIT License`) | `8c1ce883f4eee7b5` | Real-derived Stripe credit balance case (`dev_train`) |
| `stripe-python` | `stripe/stripe-python` | `consumer_sdk_repo` | `HEAD` | `659aa57bad2f` | `MIT` | `LICENSE` (`The MIT License`) | `8b28bcffabe88a72` | Real-derived Stripe Python pattern (`dev_train`) |
| `stripe-node` | `stripe/stripe-node` | `consumer_sdk_repo` | `HEAD` | `f4d501c787ee` | `MIT` | `LICENSE` (`Copyright...` + MIT grant) | `b36d54d51ac6f20b` | Audited companion MIT SDK |
| `github-rest-api-description` | `github/rest-api-description` | `spec_repo` | `v1.1.4` -> `v2.1.0` | `aa584423687d` -> `c8142ac6c70b` | `MIT` | `LICENSE.md` (`MIT License`) | `3243761cbac07e6d` | **Exclusively `test_quarantined`** (unseen API ecosystem!) |
| `octokit-rest-js` | `octokit/rest.js` | `consumer_sdk_repo` | `HEAD` | `8537cf478f55` | `MIT` | `LICENSE` (`The MIT License`) | `89e57da97f98de04` | **Exclusively `test_quarantined`** (`octokit.request` patterns) |
| `octokit-js` | `octokit/octokit.js` | `consumer_sdk_repo` | `HEAD` | `fa21b9e783c2` | `MIT` | `LICENSE` (`The MIT License`) | `209154c5fbc1efe9` | Audited companion MIT SDK |

Note on `stripe/stripe-node`: Line 0 of raw `LICENSE` begins with copyright notice (`Copyright (C) 2011 Ask Bjørn Hansen`); raw inspection of lines 1–6 confirmed standard MIT permission text matching GitHub's SPDX `MIT` classification.

---

## 2. Original Upstream Full-Spec SHA-256 Hashes & Normalization Notes

For self-contained offline evaluation and deterministic `< 3s` `oasdiff` execution on CI runners, monolithic upstream OpenAPI specs (`6.89 MB – 14.4 MB`) were scoped to self-contained resource slices containing target endpoint paths and transitively reachable `#/components/*` definitions, preserving original upstream SHA-256 digests and exact commit links in every `metadata.json`:

| Upstream Spec Source (`tag`, `commit_sha`) | Original Full-File SHA-256 (prefix) | Normalization Applied |
|---|---|---|
| `stripe/openapi` `v1800` (`9db020d19b15`) `openapi/spec3.json` | `2df8ec106d35` | Self-contained transitive `$ref` closure on `/v1/billing/credit_balance_summary` |
| `stripe/openapi` `v2603` (`3ecf9b6dc639`) `openapi/spec3.json` | `7cff4cc46d06` | Self-contained transitive `$ref` closure on `/v1/billing/credit_balance_summary` |
| `github/rest-api-description` `v1.1.4` (`aa584423687d`) `descriptions/api.github.com/api.github.com.json` | `369b85bcffb3` | Scoped path + transitive `$ref` extracts for `audit-log`, `codespaces/machines`, `applications/grants`, `credential-authorizations + zen` |
| `github/rest-api-description` `v2.1.0` (`c8142ac6c70b`) `descriptions/api.github.com/api.github.com.json` | `b138e9cdcf4a` | Same path-scoped transitive `$ref` extraction; all extracted specs remain standalone valid OpenAPI 3.0.3 |
| `twilio/twilio-oai` `2.0.0` (`1e8e397de6ca`) -> `2.12.0` (`67eef840d693`) | Direct per-service specs (`165 KB – 1.9 MB`) | Scoped path + transitive `$ref` closure for 6 individual Twilio services (`verify_v2`, `video_v1`, `conversations_v1`, `messaging_v1`, `chat_v2`, `voice_v1`) so offline CI validates in `< 0.3s` per case; sanitized upstream OpenAPI `examples` Account SID literals (`AC[0-9a-f]{32}`) to `AC_REDACTED_TWILIO_EXAMPLE_SID` to keep secret scanning clean without altering schema structure |

---

## 3. Excluded or Deferred Upstream Candidates (Verified Failures / Constraints)

M003.1 probed additional permissive upstream repos and explicitly excluded or deferred the following candidates based on reproducible parser/security checks rather than silent suppression:

| Repository | SPDX License | Pinned Commit | Raw Check Result / Reason Excluded |
|---|---|---|---|
| `openai/openai-openapi` | `MIT` (`bcba3de214851cce`) | `0c432eb66fd0` (`2.0.0`) | Rejected fail-closed by `SecurityViolationError: YAML aliases are forbidden in untrusted OpenAPI specifications` (`openapi.yaml` uses YAML anchors/aliases). |
| `slackapi/slack-api-specs` | `MIT` (`5fca42e1431e247c`) | `dfea73e06d` | Swagger 2.0 `slack_web_openapi_v2_without_examples.json` fails `oasdiff changelog` with `exit code 102: failed to unmarshal data`. |
| `digitalocean/openapi` + `digitalocean/pydo` | `Apache-2.0` (`c71d239df91726fc`) | `cb3daa6d1b93` / `12ec175c9af7` | Root `DigitalOcean-public.v2.yaml` references unbundled multi-file relative paths (`resources/...`), blocked by `allow_external_refs=False`, and has no GitHub release tags. |
| `cloudflare/api-schemas` | `BSD-3-Clause` (`592676dfcb02d7f0`) | `0ed6c8116035` | Monolithic `1.24 GB` repository with no paired OSS consumer client suite in TraceBench v1.1 scope. |
| `kubernetes/kubernetes` | `Apache-2.0` (`cfc7749b96f63bd3`) | `1713caffe1c7` | Massive `1.57 GB` tree / legacy Swagger schema format deferred out of M003.1 scope. |
