# TRACEGUARD M003.5.1 — Security, Trust Boundaries & Provenance Controls

**Milestone:** M003.5.1  
**Budget:** ₹0  
**Execution Model:** Static analysis & controlled fixture/offline verification only

---

## 1. Network & Redirect Controls (`packages/dataset/github_client.py`)

`ResilientGitHubClient.get_raw_bytes_and_json()` enforces strict HTTP security boundaries on public GitHub REST calls:
- **Host Allowlist & Redirect Blocking:** HTTP clients initialize with `follow_redirects=False`. Any `301`, `302`, `303`, `307`, or `308` response targeting a host other than `api.github.com` or `raw.githubusercontent.com` raises `SecurityViolationError(..., code="UNTRUSTED_REDIRECT")`, which `level_c_auth.py` converts into `ArtifactAuthenticityStatus.CONTRADICTORY`.
- **Bounded Response Sizes:** Responses exceeding `max_blob_bytes` (via `Content-Length` or retrieved payload length) raise `SecurityViolationError(..., code="SOURCE_BLOB_TOO_LARGE")` and map to `CONTRADICTORY`.
- **Rate-Limit & Non-200 Fail Closed:** HTTP `403` rate-limit responses (`x-ratelimit-remaining == "0"`) raise `GitHubRateLimitError` -> `UNAVAILABLE`; HTTP `403` permission errors map to `UNAUTHENTICATED`; HTTP `404` or transport errors map to `UNAVAILABLE`; malformed JSON maps to `CONTRADICTORY`.
- **Zero-Token Public Path & Secret Hygiene:** Public GitHub REST reads succeed with `allow_gh_cli_token=False` when within unauthenticated quotas, tokens are never written to logs or cache sidecars, and all archived issue files in `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/` passed `scan_and_redact_secrets()` with `0` findings and `0` non-noreply emails.

---

## 2. Offline Archive Integrity (`packages/dataset/level_c_auth.py`)

- `write_level_c_authenticated_cache()` writes raw wire response `.raw.json`, comments `.comments.json`, and an integrity sidecar `.meta.json` containing SHA-256 digests of both payloads plus `LevelCArtifactProvenance`.
- `load_level_c_authenticated_cache()` refuses offline replay unless:
  1. `.raw.json` and `.meta.json` exist;
  2. `sha256(.raw.json)` and `sha256(.comments.json)` match sidecar hashes;
  3. sidecar `repository_identity` and `artifact_url` match the requested candidate;
  4. `retrieval_method != "local_text_only"` and `http_status == 200`.

---

## 3. Code Execution & Historical Immutability

- **No Untrusted Execution:** Consumer Python, TypeScript, and JavaScript files remain strictly analyzed via bounded Tree-sitter AST parsing (`extract_references_from_source`) and static schema/diff rules.
- **No External `$ref` Resolution:** OpenAPI local `$ref` resolution (`resolve_local_schema_ref`) stays strictly within in-memory `old_spec_dict`/`new_spec_dict` objects (`max_depth=32` default).
- **Read-Only Audits (`H-09`):** `load_and_verify_bundled_sdk_registry()` now defaults to `output_manifest_path=None` so tests and `audit_v1_5_1.py` never overwrite historical `data/manifests/sdk_operation_mappings_v1_5.json`.
