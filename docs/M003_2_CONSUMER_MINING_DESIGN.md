# TRACEGUARD — M003.2 Consumer Mining Architecture & Pipeline Design

**Document ID:** TG-M003.2-03  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Design Principles (`[Verified fact]`)

Implemented in [miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py) and driven by [mine_real_consumers.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/mine_real_consumers.py):

1. **Zero Execution:** Never execute downloaded repositories, package hooks, tests, or scripts. All verification is static (`oasdiff`, Tree-sitter AST, regex/entropy scan, Git commit parent inspection).
2. **Permissive & Non-Fork First:** Reject missing, `NOASSERTION`, or copyleft/weak-copyleft licenses (`AGPL-3.0`, `GPL-3.0`, `MPL-2.0`) and reject GitHub forks before persisting any artifact.
3. **Self-Contained OpenAPI Slicing (`extract_self_contained_spec_slice`):** Multi-megabyte specs (`stripe/openapi` ~8.5 MB, `github/rest-api-description` >10 MB) are sliced deterministically to target paths plus transitive local `#/components/...` dependencies, rejecting any external `$ref` via `find_external_refs` (`ExternalRefForbiddenError`). Also extended [normalizer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/normalizer.py) so `yaml.safe_load` `date`/`datetime` values serialize cleanly to `.isoformat()` (`resend.yaml`).
4. **Full Spec Context Cached Once per Task (`PreparedSpecContext`):** Full spec parsing, slicing, `canonicalize`, and `oasdiff` run once per spec task rather than per candidate file.

---

## 2. Seven-Stage Candidate Filtering & Verification Funnel (`[Verified fact]`)

```mermaid
flowchart LR
    A["GitHub /search/code & /search/commits (165 candidates)"] --> B["1. Path Filter: Reject vendored/generated/shim paths (-11)"]
    B --> C["2. Repo & SPDX Filter: Non-fork + Permissive Allowlist (-63)"]
    C --> D["3. Bounded Fetch & Secret/PII Filter: <=256KB + no tokens/personal emails (-7)"]
    D --> E["4. Tree-sitter AST Call Extraction & Endpoint Matching (-61)"]
    E --> F["5. Near-Duplicate / Cross-Split Quarantine (-1)"]
    F --> G["6. Minimal Excerpt Slicer, Diff Ground-Truth & Bundle Writer (22 Accepted)"]
```

---

## 3. Exact Filtering & Extraction Rules Observed (`[Verified fact]`)

| Stage | Module / Function | Verification Detail | Observed Outcome Count (`N=165`) |
|---|---|---|---|
| **Vendored / Generated Filter** | `is_vendored_or_generated_path` | Rejects `site-packages/`, `node_modules/`, `/api_resources/`, `vendor/`, `detect-secrets`, `-shim` repos. | **`11` rejected** (`REJECTED_VENDORED_OR_GENERATED`) |
| **License & Origin Gate** | `verify_consumer_repo_license_and_origin` | Queries `/repos/{owner}/{repo}` + `/license`; requires `fork=false` and SPDX in `PERMISSIVE_LICENSE_SPDX` (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`). | **`63` rejected** (`REJECTED_LICENSE`) |
| **Secret & Personal Email Gate** | `has_secrets_or_pii` | Blocks GitHub/Stripe/AWS/Google keys, PEM private keys, and non-placeholder email addresses (`gmail.com`, etc.; allows `example.com`/`test.local`). | **`7` rejected** (`REJECTED_SECRETS_OR_PII`) |
| **Server Shim & AST Gate** | `collect_and_verify_candidate` | Strips `@app.post`/`@router.` route decorators, matches `ConsumerReference` URLs/paths (plus `/api/v10` server basePath suffix normalization during collection & `matched_http_method` selection), and checks unused controls strictly against negative endpoint criteria. | **`61` rejected** (`REJECTED_NO_AST_MATCH`) |
| **Cross-Split & Snippet Dedup** | `mine_real_consumers.py` | Blocks duplicate `consumer_file_sha256` or `compute_near_duplicate_fingerprint` collisions (e.g., dual code/commit discovery of `WPLEVY/dottiedeeds`). | **`1` quarantined** (`QUARANTINED_LEAKAGE_RISK`) |
| **Accepted Bundle Persisted** | `collect_and_verify_candidate` | Writes `v1.json`, `v2.json`, `consumer/<file>`, `NOTICE.txt`, `metadata.json` under `data/tracebench/real_oss_consumers_v1_2/<record_id>/` + `real_oss_consumers_v1_2.jsonl`. | **`22` accepted** (`13.3%` acceptance yield) |

---

## 4. Notable Failure-Mode Discoveries from Mining (`[Verified fact]` / `[Engineering recommendation]`)

- **`[Verified fact]`** Real-world Resend Python/TS clients (`TommyMerlin/ANotify`, `Meliwat/spectr`, etc.) use typed SDK calls (`resend.Emails.send(...)`) where AST call-site detection or HTTP URL literals differ from raw `requests`/`fetch` synthetic patterns.
- **`[Verified fact]`** Discord consumers (`moazbuilds/claudeclaw`, `George-iam/Midjourney_api`, `wanikua/danghuangshang`) include Discord's API version prefix (`/api/v10/channels/...`), which `discord/discord-api-spec` places inside `servers[0].url` rather than `paths`. While M003.2 collection links these using OpenAPI `servers` prefix stripping so ground truth is accurate, the unmodified deterministic baseline `analyzer.py` misses `/api/v10/...` at inference time (`3/3` recall misses on held-out `test_quarantined`).
- **`[Verified fact]`** `WPLEVY/dottiedeeds` (`CONFIRMED_MIGRATION`) and `andrewyng/openworker` (`POSSIBLE_BREAKING`) construct endpoints via helper variables/f-strings (`"v1/" + path`), challenging static AST confidence without contextual reasoning.
