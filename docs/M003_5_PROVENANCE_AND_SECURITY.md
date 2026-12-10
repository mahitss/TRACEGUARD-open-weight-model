# M003.5 Provenance Integrity, Supply-Chain & Security Controls

TRACEGUARD enforces strict static-analysis-only trust boundaries and cryptographic Git-object provenance across all M003.5 acquisition, caching, and verification paths.

## 1. Zero Code Execution Boundary

- Consumer source code mined from third-party GitHub repositories (`WPLEVY`, `RevealUI`, `AnimClaw`, `AgentPayments`, `EventFlow`, `LanguageStory`, `nemoguardian`, `austenstone`, `ziku`, `woocommerce`, `slack-export`, `slack-cli`, `superset`, `zaproxy`) is **never executed**.
- `analyze_consumer_workspace` and `verify_level_d_migration_strict` rely exclusively on bounded Tree-sitter AST traversal (`max_ast_nodes`, `max_ast_depth`), intra-file constant/wrapper propagation, and pinned `oasdiff v1.42.0` OpenAPI comparison. Verified via `monkeypatch(subprocess.run)` regression check.
- Uploaded specs forbid external `$ref` resolution (`allow_external_refs=False`).

## 2. GitHub API SSRF & Blob Integrity Controls (`packages/dataset/github_client.py`)

- **SSRF / URL path validation (`validate_safe_github_api_path`)**: Rejects arbitrary schemes (`http://`, non-`api.github.com` hosts, cloud metadata IPs `169.254.169.254`), `..` traversal segments, and whitespace inside API paths with `SecurityViolationError`.
- **Unpinned ref rejection**: `fetch_file_bytes_with_provenance` rejects symbolic branch/tag refs and requires lowercase 40-hex commit SHAs (`code="UNPINNED_COMMIT"`).
- **Bounded blob reads**: Enforces `max_blob_bytes` on both live API payloads AND cached local files (`code="SOURCE_BLOB_TOO_LARGE"`).
- **Cryptographic Git-object sidecars (`authenticate_cached_blob`)**: Local cache entries pair `.bin` payloads with `.meta.json` containing canonical Git blob SHA-1 (`sha1("blob <len>\0" + raw)`) and SHA-256. Missing sidecars or mismatched hashes fail closed (`retrieval_mode="unauthenticated_cache_rejected"`, `authenticated_against_git_object=False`).

## 3. Permissive Licensing, Attribution & Secret/PII Hygiene

- Every bundled third-party file under `data/tracebench/real_oss_evidence_v1_5/` (`14` case bundles + `_sdk_sources/`) includes verified permissive SPDX metadata (`MIT` or `Apache-2.0`), upstream `NOTICE.txt` attribution, pinned commit SHAs, and cryptographic `provenance.json`.
- Verbatim external bundles preserved in `_sdk_sources/` and consumer fixtures are scanned with `scan_and_redact_secrets` (`packages/security/secrets.py`) and `sanitize_failure_artifact_excerpt` (`packages/dataset/level_c_verifier.py`) to guarantee zero tokens, credentials, private keys, or personal email PII are committed.
- Note on `pyproject.toml` exclusions: `data/tracebench/real_oss_evidence_v1_5` is excluded solely from Ruff/Mypy style linting so external upstream OSS consumer files retain exact byte-for-byte Git blob SHA-1 and SHA-256 provenance digests.
