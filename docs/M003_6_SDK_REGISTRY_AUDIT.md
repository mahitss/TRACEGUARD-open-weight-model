# M003.6 SDK-to-Operation Registry Audit (`v1.6`)

**Registry output:** [`data/manifests/sdk_operation_mappings_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/sdk_operation_mappings_v1_6.json)  
**Audit report:** [`data/manifests/sdk_registry_audit_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/sdk_registry_audit_v1_6.json)

> **Non-Migration Claim Disclaimer:** SDK mapping entries establish static code-to-spec bindings only and MUST NOT be reported or counted as independent real-world API migration observations.

## 1. Quantitative Audit Summary (`v1.5` -> `v1.6`)

| Metric | `v1.5` Baseline | `v1.6` Audit Result |
|---|---:|---:|
| Raw entries inspected | 1,227 | 1,966 |
| Unique canonical mappings (after dedup) | — | 1,835 |
| Exact duplicate `(pkg, symbol, method, path)` groups | 4 | 129 (collapsed deterministically) |
| Conflicting same-symbol different-op mappings | 0 | 0 |
| Multi-symbol aliases for same operation | 43 | 159 |
| `VERIFIED_DIRECT` (deduped) | 148 | 517 (`521` raw) |
| `VERIFIED_GENERATED` (deduped) | 1,079 | 1,077 (`1,080` raw) |
| `DOCUMENTED_UNVERIFIED` (deduped) | 0 | 235 (`357` raw) |
| `AMBIGUOUS` (deduped) | 0 | 6 (`8` raw) |
| `UNSUPPORTED` | 0 | 0 |
| Entries with `commit_sha`, `sha256`, `git_blob_sha1`, & excerpt verified | — | `1,966 / 1,966` (`100%`, `failed_entry_ids=[]`) |

## 2. Coverage by Provider & Language (`1,966` Raw Entries)

- **By provider:** `github` (`1,033`), `slack` (`871`), `stripe` (`46`), `resend` (`12`), `cloudflare` (`4`).
- **By package:** `@octokit/plugin-rest-endpoint-methods` (`1,033`), `slack-sdk` (`373`), `@slack/web-api` (`362`), `slacker` (`136`), `stripe` (`46`), `resend` (`12`), `cloudflare` (`4`).
- **By language:** TypeScript (`1,429`), Python (`537`).

## 3. Observations & Limitations

1. **Duplicate resolution (`129` groups -> `1,835` unique):** Spanning two pinned versions of `@slack/web-api` (`572b841606fa` and `06e2a5173fb4`) plus the 4 pre-existing `v1.5` Stripe/Slacker overlaps yielded 129 duplicate canonical signatures, collapsed deterministically by `deduplicate_sdk_registry_entries()` while prioritizing higher-confidence verified statuses.
2. **Slack undocumented/ambiguous SDK methods (`DOCUMENTED_UNVERIFIED=235`, `AMBIGUOUS=6`):** Comparing `python-slack-sdk` and `@slack/web-api` symbols against `slackapi/slack-api-specs` leaves undocumented or renamed endpoints in `DOCUMENTED_UNVERIFIED` (e.g., methods absent from the archived 2021 spec) and overloaded HTTP verbs in `AMBIGUOUS` without guessing.
3. **Stainless multi-line OpenAI SDK limitation:** Both `openai/openai-python` (`249599d8c6a4`) and `openai/openai-node` (`c407729b6b24`) format `self._post(\n  "/responses", ...)` across multiple lines; the single-line Stainless matcher in `extract_stainless_sdk_entries()` conservatively yields `0` mappings for OpenAI rather than synthesizing unverified entries, while single-line `cloudflare/cloudflare-python` & `cloudflare/cloudflare-typescript` resource definitions yield `4` verified entries (`cloudflare.rulesets.*`).
4. **Historical `"HEAD"` version label carry-over (`1,069` entries):** Legacy `v1.5` entries (`octokit`, `resend`, newer `stripe`) still carry `"HEAD"` as the human-readable `sdk_version` label field while every `source_commit_sha` is strictly a 40-hex immutable Git commit (`entries_all_commit_sha_valid = True`).
