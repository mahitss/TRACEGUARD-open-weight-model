# TRACEGUARD — M003.2 Security & Privacy Review

**Document ID:** TG-M003.2-09  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Security Boundaries Enforced (`[Verified fact]`)

| Security Control | Implementation Location | Verified Behavior |
|---|---|---|
| **Zero Untrusted Code Execution** | [miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py), [mine_real_consumers.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/scripts/mine_real_consumers.py) | Never runs `pytest`, `npm test`, `setup.py`, `subprocess`, or `run_execution_oracle_fixture` on downloaded third-party repositories. Static Tree-sitter parsing & `oasdiff` only. |
| **Execution-Oracle Quarantine Preserved** | [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py), [main.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/main.py) | `APPROVED_ORACLE_FIXTURES_ROOT` remains non-overridable; `apps/api/main.py` has zero runtime or AST import path to execution oracle. |
| **External `$ref` Blocking During Slicing** | `extract_self_contained_spec_slice` ([miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py)) | Calls `find_external_refs()` on sliced OpenAPI documents and fails closed with `ExternalRefForbiddenError` if any non-local `$ref` survives. |
| **Bounded File Fetch & Size Limits** | `GhCliGitHubClient` ([miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py)), [limits.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/limits.py) | Enforces `max_consumer_file_bytes` (`256 KB` consumer files) and bounded spec parsing limits before diffing. |
| **YAML Timestamp / Alias Safety** | `_NoAliasSafeLoader` + [normalizer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/normalizer.py) | Preserves YAML alias/anchor denial (`yaml.SafeLoader` custom blocker) while safely canonicalizing scalar `date`/`datetime` values to ISO strings. |
| **Secret & Personal Email Filtering** | `has_secrets_or_pii` ([miner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/miner.py)) | Blocks GitHub tokens (`ghp_`, `github_pat_`), live Stripe keys (`sk_live_`, `rk_live_`), AWS/Google API keys, PEM keys, and non-placeholder email domains before disk persistence. |

---

## 2. Live Filtering & Post-Collection Audit Findings (`[Verified fact]`)

1. **`7 / 165` Candidates Blocked at Collection Time (`REJECTED_SECRETS_OR_PII`):** Rejected real OSS files containing hardcoded keys or personal email addresses (e.g., `Justin0504/Aegis`, `cayu-dev/cayu`, `Princeton-HCI/fairfare-public`, `imbrianj/switchBoard`).
2. **Post-Collection Secret Regex Scan Across Committed Corpus:** Scanning `packages/`, `scripts/`, `apps/`, `tests/unit/test_m003_2_real_consumer_mining.py`, and all files under `data/tracebench/real_oss_consumers_v1_2/` returned **`0` credential leaks** in mined consumer excerpts (matching only detector signatures in [secrets.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/security/secrets.py) and synthetic test fixture string in [test_m003_2_real_consumer_mining.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_2_real_consumer_mining.py)).
3. **Verbal Excerpt Exclusion From Linting/Rewriting (`pyproject.toml`):** Added `data/tracebench/real_oss_consumers_v1_2` to `[tool.ruff]` and `[tool.mypy]` `exclude` lists so external OSS code slices retain exact source bytes and SHA-256 verification without CI attempting auto-format/lint on third-party excerpts.

---

## 3. Residual Limitations (`[Known limitation]`)

- Running execution oracles directly against real third-party consumer repositories remains **strictly disabled** until container/microVM kernel isolation (`R-16`) is implemented in a future milestone.
