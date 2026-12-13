# M003.6 Level-C Trust Governance & Artifact Authenticity Design

**Policy baseline:** `DEFAULT_PRODUCTION_TRUST_POLICY` (`trusted_signers=[]`, `allow_self_asserted_signer=False`)  
**Machine-readable audit:** [`data/manifests/level_c_audit_report_v1_6.json`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/level_c_audit_report_v1_6.json)  
**Verified Level-C count in `v1.6`:** `0 / 5` (`0` `AUTHENTICATED`, `5` `UNAUTHENTICATED`)

## 1. Audit of All Five Level-C Candidates (`v1.6`)

| Candidate ID | Provider / Repo | Authenticity Status | Outcome | Observed Reason |
|---|---|---|---|---|
| `c_m035_iss_slack_export_channels_py` | `zach-snell/slack-export` | `UNAUTHENTICATED` | `DOWNGRADED_UNCERTAIN` | Unsigned offline cache lacks detached Ed25519 capture attestation under production policy; timestamp discrepancy |
| `c_m035_iss_slack_cli_channels_py` | `regisb/slack-cli` | `UNAUTHENTICATED` | `DOWNGRADED_UNCERTAIN` | Unsigned offline cache lacks detached capture attestation; operation not confirmed in static excerpt |
| `c_m035_iss_superset_slack_files_py` | `apache/superset` | `UNAUTHENTICATED` | `DOWNGRADED_UNCERTAIN` | Unsigned offline cache lacks detached capture attestation; timestamp discrepancy |
| `c_m035_iss_zaproxy_github_perm_ts` | `zaproxy/zaproxy` | `UNAUTHENTICATED` | `REJECTED` | Missing distinct new contract pin, unsigned cache, plus non-API permission marker (`RESOURCE_NOT_ACCESSIBLE`) |
| `c_m036_iss_cfmobile_firewall_ts` | `imtaqin/CFMobile` | `UNAUTHENTICATED` | `DOWNGRADED_UNCERTAIN` | Real Issue #9 (`410 firewallrules.api.deprecated`) vs `cloudflare/api-schemas` deprecation; offline unattested bundle and spec does not pin removal |

Consistent with M003.5.1.1 trust rules, DSSE/Ed25519 signatures prove **signer custody**, not **independent upstream GitHub origin**, and no test key or self-asserted signer is permitted in `DEFAULT_PRODUCTION_TRUST_POLICY`. Zero production-trusted signers are configured in this milestone, so **Level-C observed breakages are candidly reported as `0/5`**.

## 2. Zero-Cost (`₹0`) Capture-Signer Governance Architecture

To promote future online captures from `UNAUTHENTICATED` to `AUTHENTICATED` without introducing paid KMS/HSM infrastructure or trusting developer laptops, TRACEGUARD specifies a minimal open-source CI capture governance model:

1. **Who operates capture acquisition:** An isolated automated GitHub Actions capture workflow (`capture-attestation` job running on protected `main` / designated maintainer release tags), never local developer workstations.
2. **How upstream evidence is obtained:** The capture runner fetches raw issue/comment JSON directly from `https://api.github.com` (TLS-verified via pinned system CA bundle), verifies canonical `repository_url`, numeric/node `id`, and `http_status == 200`, and computes raw, comments, canonical-content, and excerpt SHA-256 digests prior to signing.
3. **How private keys are protected:** No static Ed25519 private key may be committed to Git. Under ₹0 open-source constraints, capture keys live solely inside hardware/platform-isolated GitHub Actions repository environment secrets (`CAPTURE_SIGNING_ED25519_KEY`, restricted to `main` protected environment reviewers) or ephemeral OIDC-bound Sigstore/Fulcio signing keys whose short-lived keypairs never persist beyond the workflow step.
4. **How trust roots are distributed:** Public `CaptureTrustAnchor` entries (`key_id`, `signer_identity`, SPKI Ed25519 PEM, `valid_from`, `valid_until`, `is_test_only=false`) are distributed via reviewed PRs in versioned repository manifests with quorum review by Product Owner + Principal Architect.
5. **How rotation and revocation work:** Each key carries explicit `valid_from`/`valid_until` bounds (e.g., 90-day rotation) and `revoked: bool`. Revoking a key publishes an updated `CaptureTrustPolicy` flagging `revoked=True` while re-auditing previously cached bundles (`verify_capture_attestation` fails closed with `SIGNER_REVOKED`).
6. **How offline verification works:** Consumers/CI run `verify_capture_attestation()` against the checked-in detached `DetachedCaptureAttestation` (DSSE v1 PAE + RFC 8032 Ed25519) + `.raw.json` + `.comments.json` + `.meta.json` — zero network access required during verification.
7. **How signer compromise is handled:** Immediately set `revoked=True` on the compromised `key_id`, rotate the CI environment secret, re-run offline Level-C audit downgrading all captures signed in the compromise window to `UNAUTHENTICATED`, and preserve the downgrade log.
