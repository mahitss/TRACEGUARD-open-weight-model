# TRACEGUARD M003.5.1.1 — Hardened Offline Cache Replay & Client Security (`H-03`)

**Modules Modified:** `packages/dataset/level_c_auth.py`, `packages/dataset/github_client.py`, `packages/dataset/level_c_verifier.py`, `packages/dataset/audit_v1_5_1.py`, `packages/domain/models.py`

---

## 1. Twelve Offline Replay Verification Checks (`load_level_c_authenticated_cache`)

During offline replay, `load_level_c_authenticated_cache()` + `authenticate_github_issue_artifact()` refuse `AUTHENTICATED` unless **every** check passes:
1. `.raw.json`, `.meta.json`, and `.attestation.json` exist cleanly; `.comments.json` (default `b"[]"`) matches recorded SHA-256.
2. DSSE `DetachedCaptureAttestation` parses cleanly (`dsse_v1`, expected `payload_type`) and uses `algorithm == "Ed25519"`.
3. `CaptureAttestationPayload` decodes strictly via validated base64 & Pydantic schema (`traceguard.level_c_capture.v1`).
4. Cryptographic Ed25519 signature passes `pub_key.verify(sig, dsse_pae(...))`.
5. `signer_identity` & `key_id` match an active, non-revoked, non-expired `CaptureTrustAnchor` in `CaptureTrustPolicy` whose actual SPKI DER SHA-256 matches `key_id` (and test-only keys are rejected unless explicitly allowed by test policy).
6. Actual `.raw.json` bytes SHA-256 equals `payload.raw_response_sha256` (and `.meta.json` `raw_issue_sha256`).
7. Actual `.comments.json` bytes SHA-256 equals `payload.comments_response_sha256` (and `.meta.json` `raw_comments_sha256`).
8. Candidate `expected_repo` matches signed `payload.repository_identity` and sidecar `repository_identity`.
9. Candidate `expected_url` issue number and canonical `https://api.github.com/repos/<repo>/issues/<n>` match `payload.canonical_api_url` and parsed `.raw.json` `number` / `html_url` / `repository_url`.
10. Sidecar `http_status == 200`, `payload.http_status == 200`, and `retrieval_method != "local_text_only"`.
11. Sidecar provenance fields (`immutable_artifact_identity`, `retrieval_timestamp`, `raw_response_sha256`, `canonical_extracted_content_sha256`, `excerpt_sha256`) match the signed `CaptureAttestationPayload` cleanly (preventing metadata or timestamp tampering in `.meta.json`).
12. Parsed `.raw.json` `issue:{node_or_id}#{number}` equals `payload.immutable_artifact_identity`, canonical matched text SHA-256 equals `payload.canonical_extracted_content_sha256`, and `sha256(claimed_excerpt)` equals `payload.verified_excerpt_sha256`.

---

## 2. Verifier & HTTP Client Hardening

- **`verify_level_c_breakage()` (`packages/dataset/level_c_verifier.py`):**
  - Never accepts stored `prov.authenticity_status` or `prov.attestation_verified` at face value.
  - Independently runs `verify_capture_attestation(prov.attestation, trust_policy=...)` and checks all bindings against `candidate`; rejects/downgrades unsigned offline provenance to `UNAUTHENTICATED`.
- **`ResilientGitHubClient.get_raw_bytes_and_json()` (`packages/dataset/github_client.py`):**
  - Passes `follow_redirects=False` explicitly on every request, verifies `resp.url.host == "api.github.com"`, blocks protocol-relative `//evil.com` locations (`UNTRUSTED_REDIRECT`), enforces `max_blob_bytes` against both declared `Content-Length` headers and buffered payload bytes (`SOURCE_BLOB_TOO_LARGE`), and raises `GitHubInvalidResponseError` (`SecurityViolationError`) on non-JSON HTTP 200 responses (`CONTRADICTORY`).
