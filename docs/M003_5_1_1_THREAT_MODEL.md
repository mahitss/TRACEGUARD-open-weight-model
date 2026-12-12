# TRACEGUARD M003.5.1.1 — Threat Model & Trust Boundaries (`H-01`)

**Milestone:** M003.5.1.1  
**Branch:** `fix/m003-5-1-1-offline-attestation`  
**Base (`origin/main`):** `c0243494e0035bfcfa484b311f751675159441a0`

---

## 1. Security Problem Solved

M003.5.1 stored retrieved GitHub issue JSON files alongside a plain SHA-256 sidecar (`.meta.json`). While SHA-256 detects accidental byte corruption, any actor with write access to an archive directory—or submitting a forged archive cache—could craft arbitrary JSON bytes and compute matching SHA-256 digests. Byte consistency alone does not establish independent origin authenticity.

M003.5.1.1 separates five security properties rather than collapsing them into one boolean:
1. **Byte integrity:** Cached bytes match recorded SHA-256 digests.
2. **Source identity:** Repository owner/name, canonical API URL, issue/comment number, and immutable node identity match candidate claims.
3. **Retrieval authenticity:** Upstream HTTP 200 acquisition came directly from a live allowlisted `https://api.github.com` response OR carries a valid DSSE Ed25519 capture attestation under an active, non-expired, non-revoked trust root.
4. **Archive custody & tamper evidence:** A detached cryptographic signature binds raw response bytes, comments bytes, extracted content hashes, excerpt hash, retrieval timestamp, and source identity against post-capture tampering.
5. **Causal evidence validity:** Verified contract change `(method, normalized_path)` or schema transition, consumer AST use, temporal consistency, and exclusion of unrelated causes.

---

## 2. Attacker Capabilities & Mitigations

| # | Attacker Capability | Prior Weak Behavior (`v1.5.1`) | M003.5.1.1 Defense (`v1.5.2`) |
|---|---|---|---|
| 1 | Replace archived JSON and its `.meta.json` sidecar | Plain SHA-256 comparison passed | Fails closed: `.attestation.json` Ed25519 signature check fails against pinned `.raw.json` / `.comments.json` hashes (`CONTRADICTORY`) or unsigned cache fails (`UNAUTHENTICATED`) |
| 2 | Alter issue metadata (`number`, `node_id`) or `retrieval_timestamp` | Trusted modified `.meta.json` `provenance` | Fails closed: `.meta.json` and `.raw.json` are cross-checked against signed `CaptureAttestationPayload` (`CONTRADICTORY`) |
| 3 | Construct mutually consistent SHA-256 hashes | Promoted local forgery to `AUTHENTICATED` | Fails closed: hash comparison alone can never yield `AUTHENTICATED` (`UNAUTHENTICATED` or `CONTRADICTORY`) |
| 4 | Replay a valid signed archive for a different repository or issue/candidate | Repo check existed only on unsigned sidecar | Fails closed: signed `repository_identity`, `canonical_api_url`, and `immutable_artifact_identity` + consumer repo binding reject replays (`CONTRADICTORY`/`REJECTED`) |
| 5 | Alter an in-memory `LevelCArtifactProvenance` object to claim `AUTHENTICATED` | Trusted `prov.authenticity_status` flag | `verify_level_c_breakage()` re-verifies attached `DetachedCaptureAttestation` against `CaptureTrustPolicy` and downgrades unsigned offline provenance |
| 6 | Supply valid-looking fabricated GitHub API JSON | Accepted when matching sidecar | Rejected unless signed by a trusted `CaptureTrustAnchor` in the active `CaptureTrustPolicy` |
| 7 | Modify an unsigned local cache before audit execution | Silently treated as authenticated | Re-classified as `UNAUTHENTICATED` (or `CONTRADICTORY` if claiming attested without `.attestation.json`) |

---

## 3. What This Design Explicitly Does and Does Not Defend Against

### Defends Against
- Forged local archives, self-consistent SHA-256 sidecar replacement, post-capture bit-flipping in `.raw.json` or `.comments.json`, provenance timestamp tampering, repository/issue replay confusion, stripped attestations, expired/revoked/untrusted/test-key signing, unsupported signature algorithms (`HMAC`, etc.), truncated/corrupted Ed25519 signatures, and protocol-relative/off-host API redirects.

### Does NOT Defend Against (Explicit Trust-Root Assumptions)
1. **Compromised Trusted Capture Host / Compromised Signing Key Prior to Rotation or Revocation:** If the authorized capture signer's private key is compromised while online, an attacker holding that key can sign arbitrary API payloads until the anchor is removed or marked `revoked=True` / past `valid_until`.
2. **Compromised Upstream GitHub Account / Edited Issue After Live Capture vs Before Capture:** Offline replay proves the archive has not been modified since the trusted signer captured GitHub's HTTP 200 response at `retrieval_timestamp`; if a GitHub user edited or deleted an upstream issue before capture (or if DNS/TLS on the capture machine itself is compromised by a rogue CA), a capture reflects what the capture machine received at retrieval time.
3. **Lack of Paid Third-Party Transparency Logs / Sigstore Rekor Fulfillment:** Under `₹0` offline constraints, TRACEGUARD does not rely on paid KMS/HSM infrastructure. When an operator runs without an organizational `CaptureTrustAnchor` in `CaptureTrustPolicy`, the default policy (`DEFAULT_PRODUCTION_TRUST_POLICY`) contains zero trust anchors and fails closed (offline archives -> `UNAUTHENTICATED`; unsigned live fetches -> `AUTHENTICATED_WITH_LIMITATIONS`).
4. **In-Process Mock Injection:** Calling `authenticate_github_issue_artifact(..., signer=test_signer, trust_policy=test_policy)` allows controlled unit testing cleanly only when the caller explicitly passes an opt-in `CaptureTrustPolicy(allow_test_trust_roots=True, ...)`; `DEFAULT_PRODUCTION_TRUST_POLICY` rejects test-only keys (`.test.invalid`, `.invalid`, `is_test_only=True`).
