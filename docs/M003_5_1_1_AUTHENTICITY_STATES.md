# TRACEGUARD M003.5.1.1 — Authenticity State Semantics & `v1.5.2` Downgrade (`H-04`, `H-07`)

**Default Policy:** `DEFAULT_PRODUCTION_TRUST_POLICY` (`require_signature=True`, `allow_test_trust_roots=False`, `allow_self_asserted_signer=False`)

---

## 1. Exact State Meanings (`ArtifactAuthenticityStatus`)

| State | Meaning | Separated Booleans (`byte`, `src_id`, `retrieval`, `custody`) | Can Authorize `VERIFIED_LEVEL_C`? |
|---|---|---|---|
| `AUTHENTICATED` | Live REST acquisition signed with trusted key OR offline archive passing all 12 DSSE Ed25519 + sidecar + content checks under `CaptureTrustPolicy` | `(True, True, True, True)` | **Yes** (only if causal, temporal & exclusion checks also pass) |
| `AUTHENTICATED_WITH_LIMITATIONS` | Live HTTP `200` upstream REST response verified in-memory when no capture signer key was configured | `(True, True, True, False)` | **No** (not attested for independent offline custody) |
| `UNAUTHENTICATED` | Local text/hash only, unsigned offline SHA-256 archive (e.g., `level_c_auth_cache_v1`), missing `.attestation.json`, untrusted/expired/test-only signer under production policy, HTTP `403` | `byte` may be `True` for legacy sidecar, `custody=False` | **No** |
| `UNAVAILABLE` | Cache directory/archive missing in `offline_only=True` mode, HTTP `404`, rate limit, or network failure | All `False` | **No** |
| `CONTRADICTORY` | Modified raw/comments bytes, invalid/truncated/bad-alg signature, revoked signer, sidecar metadata/timestamp tampering, repo/issue/immutable-ID/excerpt mismatch, untrusted redirect, malformed JSON, or size overflow | Fails integrity/custody | **No** (`REJECTED`) |

---

## 2. Historical Preservation (`v1.0`–`v1.5.1`) & `v1.5.2` Downgrade Results

Per H-07, all historical artifacts through `v1.5.1` (`data/manifests/*_v1_*`, `data/tracebench/tracebench_*_v1_*.jsonl`, and the 12 JSON/meta files under `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/`) remain **byte-for-byte unmodified** and have no fabricated signatures added retrospectively.

Re-auditing the four historical unsigned archives under `v1.5.2` ([level_c_audit_report_v1_5_2.json](file:///C:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/level_c_audit_report_v1_5_2.json)) produces:
- **`AUTHENTICATED`:** `4` (`v1.5.1`) -> **`0`** (`v1.5.2`)
- **`UNAUTHENTICATED`:** `0` (`v1.5.1`) -> **`4`** (`v1.5.2`), with `byte_integrity_verified=True` and `archive_custody_verified=False` explicitly separated on every entry
- **`verified_level_c_count`:** **`0 / 4`** (`DOWNGRADED_UNCERTAIN = 3`, `REJECTED = 1`)
