# TRACEGUARD M003.5.1.1 — Adversarial Test Matrix (`H-05`)

**Primary Suite:** `tests/unit/test_m003_5_1_1_offline_attestation.py`  
**Regression Suites Updated:** `tests/unit/test_m003_5_1_authenticity_and_governance.py`, `tests/unit/test_m003_5_real_world_evidence.py`

All cryptographic tests generate runtime-only Ed25519 keys in memory via `generate_ephemeral_test_signer()` (`*.test.invalid`) and never commit or embed private keys on disk.

| Case | Scenario | Expected Status / Outcome | Verified Test Function |
|---|---|---|---|
| **A** | Valid signed capture & valid offline replay | `AUTHENTICATED` + `VERIFIED_LEVEL_C` (`5/5` booleans `True`) | `test_case_a_valid_signed_capture_and_valid_replay_verifies_all_five_properties` |
| **B** | 1-byte change in `.raw.json` | `CONTRADICTORY` | `test_cases_b_c_d_e_archive_and_sidecar_forgeries_fail_closed` |
| **C** | Modified sidecar provenance field (`immutable_artifact_identity`) | `CONTRADICTORY` | `test_cases_b_c_d_e_archive_and_sidecar_forgeries_fail_closed` |
| **D** | Fabricated response with freshly matching SHA-256 hashes, no signature | `UNAUTHENTICATED` | `test_cases_b_c_d_e_archive_and_sidecar_forgeries_fail_closed` |
| **E** | Fabricated sidecar falsely claiming `attestation_verified=True` without `.attestation.json` | `CONTRADICTORY` | `test_cases_b_c_d_e_archive_and_sidecar_forgeries_fail_closed` |
| **F** | Untrusted Ed25519 key / test-only key under `DEFAULT_PRODUCTION_TRUST_POLICY` / header mismatch | `UNAUTHENTICATED` / `CONTRADICTORY` | `test_cases_f_g_r_signature_algorithm_and_trust_policy_attacks` |
| **G** | Unsupported algorithm (`HMAC-SHA256`) | `CONTRADICTORY` | `test_cases_f_g_r_signature_algorithm_and_trust_policy_attacks` |
| **H** | Wrong repository identity | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **I** | Wrong issue number (`#42` archive replayed as `#99`) | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **J** | Wrong `immutable_artifact_identity` | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **K** | Wrong / tampered `.comments.json` archive | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **L** | Excerpt absent from retrieved issue payload | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **M** | Excerpt modified after capture | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **N** | Provenance `retrieval_timestamp` modified in sidecar or provenance model | `CONTRADICTORY` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **O** | HTTP `403` / non-200 archived status | `UNAUTHENTICATED` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **P** | Deleted `.attestation.json` (attested vs unattested sidecar) | `CONTRADICTORY` / `UNAUTHENTICATED` | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **Q** | Valid signed archive rebound to a different consumer repo | `REJECTED` (`causally_linked=False`) | `test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering` |
| **R** | Bit-flipped, 32-byte truncated, invalid base64, expired, or revoked signatures | `CONTRADICTORY` / `UNAUTHENTICATED` | `test_cases_f_g_r_signature_algorithm_and_trust_policy_attacks` |
| **S** | Historical unsigned `v1.5.1` archives (`run_level_c_audit_v1_5_2`) | `UNAUTHENTICATED` (`byte_integrity_verified=True`, `custody=False`) | `test_cases_s_and_t_historical_unsigned_downgrade_and_causal_separation` |
| **T** | Valid `AUTHENTICATED` attestation + conflicting HTTP method (`POST` vs `GET`) | `artifact_authenticity_verified=True`, `causal_evidence_verified=False` | `test_cases_s_and_t_historical_unsigned_downgrade_and_causal_separation` |
