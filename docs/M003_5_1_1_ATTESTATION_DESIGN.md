# TRACEGUARD M003.5.1.1 — Detached Capture Attestation Design (`H-02`)

**Implementation:** `packages/dataset/attestation.py`, `packages/domain/models.py`  
**Cryptographic Primitive:** Standard **RFC 8032 Ed25519** (`cryptography>=44.0.0`) over **DSSE v1 Pre-Authentication Encoding (`PAE`)**

---

## 1. Standard Cryptography & Zero Custom Protocols

TRACEGUARD does not invent a custom signing format:
- **Framing:** Standard DSSE v1 Pre-Authentication Encoding (`dsse_pae`):
  `b"DSSEv1 " + len(payload_type) + " " + payload_type + " " + len(payload_bytes) + " " + payload_bytes`
- **Payload Serialization:** Deterministic UTF-8 canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) stored base64-encoded in `DetachedCaptureAttestation.payload_base64`.
- **Signature Algorithm:** `Ed25519` ONLY (`64`-byte detached signature over `dsse_pae`, base64-encoded). Any non-`Ed25519` algorithm is rejected fail-closed.
- **Key Identifier (`key_id`):** `sha256:<hex64>` of the DER-encoded SubjectPublicKeyInfo (`SPKI`) Ed25519 public key.

---

## 2. Attestation Schema (`CaptureAttestationPayload`)

Every detached `.attestation.json` DSSE envelope cryptographically binds all 14 capture fields:
- `attestation_schema_version`: `"traceguard.level_c_capture.v1"`
- `artifact_provider`: e.g. `"github_issue"` or `"github_actions"`
- `repository_identity`: exact `owner/repo`
- `canonical_api_url`: canonical `https://api.github.com/...` URL
- `artifact_type`: `FailureArtifactKind`
- `immutable_artifact_identity`: e.g. `"issue:<node_id>#<number>"` or `"run:<run_id>:job:<job_id>"`
- `http_status`: integer HTTP response status (`200` required for acceptance)
- `retrieval_timestamp`: ISO-8601 UTC timestamp of acquisition
- `raw_response_sha256`: 64-hex SHA-256 of exact `.raw.json` (or workflow run JSON) bytes
- `comments_response_sha256`: 64-hex SHA-256 of exact `.comments.json` (or jobs JSON) bytes
- `canonical_extracted_content_sha256`: 64-hex SHA-256 of LF-normalized extracted issue/comment/job text
- `verified_excerpt_sha256`: 64-hex SHA-256 of the verified cited excerpt
- `retrieval_implementation_version`: `"traceguard.level_c_auth.v2"`
- `signer_identity` & `key_id`: public identity and SPKI fingerprint of the capture signer

*(Note: unlike M003.5.1 where `comment:<id>` combined issue+comments hashes conditionally, `v2` binds `raw_response_sha256` and `comments_response_sha256` separately on every capture.)*

---

## 3. Trust Root Governance & Zero Key Commitment (`H-08`)

- `DEFAULT_PRODUCTION_TRUST_POLICY` (`traceguard_capture_trust_policy_v1`) ships with `trusted_signers=[]`, `require_signature=True`, `allow_self_asserted_signer=False`, `allow_test_trust_roots=False`, and `require_non_expired_anchor=True`.
- **Test-Key Isolation:** Test anchors marked `is_test_only=True` or using `.test.invalid` / `.invalid` identities are rejected automatically by `DEFAULT_PRODUCTION_TRUST_POLICY` even if their mathematical Ed25519 signature is valid.
- **No Committed Private Keys:** `CaptureSigner` lives solely in memory during acquisition/testing; test suites generate ephemeral keys at runtime via `generate_ephemeral_test_signer()`. Zero private keys are committed in code, manifests, fixtures, or docs.
- **Unsigned Live Acquisition Fallback:** When online HTTP `200` capture runs without a configured `signer` (`signer=None`), `level_c_auth.py` returns `AUTHENTICATED_WITH_LIMITATIONS` rather than fabricating a self-signed or dummy key, and never emits a `.attestation.json` signature.
