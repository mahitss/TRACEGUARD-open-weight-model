# TRACEGUARD — M003.2 Leakage & Split Isolation Audit

**Document ID:** TG-M003.2-07  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Nine-Dimension Leakage Engine (`[Verified fact]`)

Implemented in [leakage.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py) (`assign_splits_v1_2_conservative` and `audit_no_leakage_v1_2`), replacing family-only split heuristics with conservative union-find grouping plus pairwise & provenance-boundary audits.

### Enforced Separation Dimensions

1. **`api_family_overlap`** — Zero shared `api_family_id` across splits (`20` `dev_train`, `19` `dev_val`, `13` `test_quarantined`; `52` distinct families total).
2. **`spec_repo_overlap`** — Zero shared upstream OpenAPI repository across splits:
   - `dev_train`: `stripe/openapi`, `twilio/twilio-oai`? *(Wait: verified split table below!)*
   - Actually verified from [leakage_audit_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_2.json):
     - `dev_train`: `stripe/openapi`, `resend/resend-openapi` (+ `synthetic://*`)
     - `dev_val`: `figma/rest-api-spec`, `twilio/twilio-oai` (+ `synthetic://*`)
     - `test_quarantined`: `discord/discord-api-spec`, `github/rest-api-description` (+ `synthetic://*`)
   *(Notice how `assign_splits_v1_2_conservative` automatically pulled `twilio_core_messages_v2010` together with the rest of `twilio/twilio-oai` into `dev_val` inside `tracebench_dev_v1_2.jsonl`, preventing `twilio/twilio-oai` from spanning `dev_train` and `dev_val`!)*
3. **`consumer_repo_overlap`** — Zero shared downstream `consumer_repo_id` across splits.
4. **`consumer_fork_family_overlap`** — Zero shared `consumer_fork_parent` or canonical repository identity across splits.
5. **`migration_commit_overlap`** — Zero shared `migration_commit` SHAs across splits.
6. **`source_file_hash_overlap`** — Zero shared full-file SHA-256 or excerpt SHA-256 across splits.
7. **`near_duplicate_snippet_overlap`** — Zero normalized comment/whitespace-stripped AST/code fingerprint collisions (`compute_near_duplicate_fingerprint`) across splits (caught `1` candidate `QUARANTINED_LEAKAGE_RISK` during discovery).
8. **`shared_source_commit_overlap`** — Zero shared pinned commit SHAs across `consumer_commit_sha`, `api_spec_commit_old`, and `api_spec_commit_new` across splits.
9. **`synthetic_vs_real_provenance`** — Zero overlap in `spec_hash`, `consumer_repo`, `source_file_hash`, or `near_duplicate_snippet` between `is_synthetic=True` and real-source-derived subsets.

*(Plus inherited `spec_hash_overlap`, `spec_pair_overlap`, and `template_overlap` checks from v1.1!)*

---

## 2. Live Audit Results on `TraceBench v1.2` (`N = 66`) (`[Verified fact]`)

Executed from [leakage_audit_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/leakage_audit_v1_2.json):

| Split Pair / Boundary | Checked Dimensions | Overlap Count | Status |
|---|---|---:|---|
| `dev_train` (`26`) vs `dev_val` (`24`) | All 11 pairwise checks (families, spec repos, consumer repos, fork parents, commits, file hashes, near-dups, spec hashes/pairs, templates) | **`0`** | **PASS** |
| `dev_train` (`26`) vs `test_quarantined` (`16`) | All 11 pairwise checks | **`0`** | **PASS** |
| `dev_val` (`24`) vs `test_quarantined` (`16`) | All 11 pairwise checks | **`0`** | **PASS** |
| `synthetic` (`28`) vs `real_source_derived` (`38`) | Spec hash, consumer repo, file hash, near-duplicate snippet | **`0`** | **PASS** |

- **`audit_no_leakage_v1_2` Overall Status:** **`PASS`** (`total_records = 66`, `duplicates_removed = 0`).
- Negative fail-closed tests covering every leakage dimension (`spec_repo`, `consumer_fork_parent`, `near_duplicate`, `migration_commit`, `synthetic_vs_real`, and conservative union-find grouping) pass in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py).

---

## 3. Repository & Ecosystem Quarantine Notes (`[Verified fact]`)

- **Unseen Held-Out Ecosystems (`test_quarantined`, `N = 16`):** Uses exclusively held-out upstream API ecosystems (`github/rest-api-description`, `discord/discord-api-spec`) plus held-out synthetic/oracle APIs (`auth_gateway_v1`, `billing_sdk_v1`, `orders_api_v1`, `ora12`–`ora15`), ensuring zero training contamination on test OpenAPI specs or consumers.
- **Note on Raw Sub-Split Tags in `real_oss_consumers_v1_2.jsonl` vs Unified Split Assignment:** Individual records mined for `twilio_core_messages_v2010` carry task hint `dev_train`, and [assign_splits_v1_2_conservative](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/leakage.py) conservatively promoted them to `dev_val` during v1.2 corpus assembly because `twilio/twilio-oai` belongs to the `dev_val` spec component — proving the union-find guard prevents cross-split spec-repo leakage automatically.
