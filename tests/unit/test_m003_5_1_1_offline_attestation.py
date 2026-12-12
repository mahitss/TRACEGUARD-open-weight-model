"""Adversarial M003.5.1.1 tests (Cases A-T): offline DSSE Ed25519 capture attestation,
archive forgery resistance, separated provenance properties, and v1.5.2 immutability (H-05/H-07).
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from packages.dataset.attestation import (
    DEFAULT_PRODUCTION_TRUST_POLICY,
    CaptureSigner,
    generate_ephemeral_test_signer,
    sign_capture_attestation,
    verify_capture_attestation,
)
from packages.dataset.audit_v1_5_1 import (
    DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    run_all_m003_5_1_1_audits,
    run_level_c_audit_v1_5_2,
)
from packages.dataset.github_client import ResilientGitHubClient, sha256_hex
from packages.dataset.level_c_auth import authenticate_github_issue_artifact
from packages.dataset.level_c_verifier import verify_level_c_breakage
from packages.dataset.pipeline_v1_5 import DEFAULT_V1_5_REAL_EVIDENCE_ROOT
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    CaptureTrustAnchor,
    CaptureTrustPolicy,
    DetachedCaptureAttestation,
    FailureArtifactKind,
    LevelCBreakageCandidate,
    OperationIdentity,
)


def _mock_client(handler: Any) -> ResilientGitHubClient:
    http = httpx.Client(
        base_url="https://api.github.com",
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    return ResilientGitHubClient(allow_gh_cli_token=False, http_client=http, max_retries=0)


def _seed_signed_issue_cache(
    cache_dir: Path,
    *,
    cache_key: str = "signed_case",
    repo: str = "downstream/app",
    issue_num: int = 42,
    node_id: str = "I_kwDOTest0042",
    title: str = "GET /v1/legacy_users failure",
    body: str = "HTTP 410 Gone calling GET /v1/legacy_users in client.py",
    comments: list[dict[str, Any]] | None = None,
    signer: CaptureSigner | None = None,
    policy: CaptureTrustPolicy | None = None,
) -> tuple[CaptureSigner, CaptureTrustPolicy, str, str]:
    if signer is None or policy is None:
        signer, policy = generate_ephemeral_test_signer()
    cm_list = (
        comments
        if comments is not None
        else [{"id": 901, "body": "Confirmed failure", "user": {"login": "dev"}}]
    )
    url = f"https://github.com/{repo}/issues/{issue_num}"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/comments"):
            return httpx.Response(200, json=cm_list)
        return httpx.Response(
            200,
            json={
                "id": 4200,
                "node_id": node_id,
                "number": issue_num,
                "html_url": url,
                "repository_url": f"https://api.github.com/repos/{repo}",
                "title": title,
                "body": body,
                "comments": len(cm_list),
                "user": {"login": "reporter"},
            },
        )

    client = _mock_client(handler)
    try:
        prov = authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo=repo,
            claimed_excerpt=body,
            client=client,
            cache_dir=cache_dir,
            cache_key=cache_key,
            offline_only=False,
            signer=signer,
            trust_policy=policy,
        )
        assert prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    finally:
        client.close()
    return signer, policy, url, body


def _make_candidate(
    url: str,
    repo: str,
    excerpt: str,
    prov: Any,
    *,
    title: str = "GET /v1/legacy_users failure",
    causal_explanation: str = (
        "Consumer GET /v1/legacy_users call failed with HTTP 410 after removal"
    ),
    failure_ts: str = "2024-06-05T12:00:00Z",
    release_ts: str = "2024-06-01T00:00:00Z",
    consumer_repo: str | None = None,
) -> LevelCBreakageCandidate:
    return LevelCBreakageCandidate(
        candidate_id="m03511_cand",
        record_id="m03511_rec",
        api_family_id="users_v1",
        old_api_spec_repository="example/openapi",
        old_api_spec_commit="1" * 40,
        old_spec_sha256="a" * 64,
        new_api_spec_commit="2" * 40,
        new_spec_sha256="b" * 64,
        consumer_repository=consumer_repo or repo,
        consumer_commit="3" * 40,
        consumer_file_path="client.py",
        consumer_file_sha256="c" * 64,
        consumer_language="python",
        affected_operation=OperationIdentity(method="GET", path="/v1/legacy_users"),
        failure_artifact_kind=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        failure_artifact_url=url,
        failure_artifact_repo=repo,
        failure_artifact_title=title,
        failure_artifact_excerpt=excerpt,
        failure_artifact_sha256=sha256_hex(excerpt.encode("utf-8")),
        failure_artifact_timestamp=failure_ts,
        api_release_timestamp=release_ts,
        contract_change_evidence="Removed GET /v1/legacy_users in v2 spec",
        causal_explanation=causal_explanation,
        resolution_commit="4" * 40,
        artifact_provenance=prov,
    )


# ===========================================================================
# H-05 Matrix Cases A through T
# ===========================================================================


def test_case_a_valid_signed_capture_and_valid_replay_verifies_all_five_properties(
    tmp_path: Path,
) -> None:
    _, policy, url, body = _seed_signed_issue_cache(tmp_path)
    prov = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=tmp_path,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy,
    )
    assert prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    assert prov.byte_integrity_verified is True
    assert prov.source_identity_verified is True
    assert prov.retrieval_authenticity_verified is True
    assert prov.archive_custody_verified is True
    assert prov.attestation_verified is True

    res = verify_level_c_breakage(
        _make_candidate(url, "downstream/app", body, prov), trust_policy=policy
    )
    assert res.verification_outcome == "VERIFIED_LEVEL_C"
    assert res.byte_integrity_verified is True
    assert res.source_identity_verified is True
    assert res.retrieval_authenticity_verified is True
    assert res.archive_custody_verified is True
    assert res.causal_evidence_verified is True
    assert res.causally_linked is True


def test_cases_b_c_d_e_archive_and_sidecar_forgeries_fail_closed(tmp_path: Path) -> None:
    # Case B: Valid capture with one byte changed in raw response
    dir_b = tmp_path / "b"
    _, policy_b, url, body = _seed_signed_issue_cache(dir_b)
    raw_b = bytearray((dir_b / "signed_case.raw.json").read_bytes())
    raw_b[-2] = ord(" ") if raw_b[-2] != ord(" ") else ord("X")
    (dir_b / "signed_case.raw.json").write_bytes(bytes(raw_b))
    res_b = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_b,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy_b,
    )
    assert res_b.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # Case C: Valid capture with modified sidecar field (even while keeping valid raw bytes!)
    dir_c = tmp_path / "c"
    _, policy_c, _, _ = _seed_signed_issue_cache(dir_c)
    meta_c = json.loads((dir_c / "signed_case.meta.json").read_text(encoding="utf-8"))
    meta_c["provenance"]["immutable_artifact_identity"] = "issue:FORGED#42"
    (dir_c / "signed_case.meta.json").write_text(json.dumps(meta_c), encoding="utf-8")
    res_c = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_c,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy_c,
    )
    assert res_c.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # Case D: Fabricated response + freshly calculated matching hash in sidecar, no attestation
    dir_d = tmp_path / "d"
    dir_d.mkdir(parents=True)
    fab_raw = json.dumps(
        {
            "id": 1,
            "node_id": "I_fab1",
            "number": 42,
            "html_url": url,
            "body": body,
        }
    ).encode("utf-8")
    fab_com = b"[]"
    (dir_d / "fab.raw.json").write_bytes(fab_raw)
    (dir_d / "fab.comments.json").write_bytes(fab_com)
    ex_sha = sha256_hex(body.encode("utf-8"))
    fab_sidecar = {
        "schema_version": "level_c_auth_cache_v2",
        "raw_issue_sha256": sha256_hex(fab_raw),
        "raw_comments_sha256": sha256_hex(fab_com),
        "provenance": {
            "artifact_provider": "github_issue",
            "repository_identity": "downstream/app",
            "artifact_type": "RUNTIME_ERROR_ISSUE",
            "artifact_url": url,
            "canonical_api_url": "https://api.github.com/repos/downstream/app/issues/42",
            "immutable_artifact_identity": "issue:I_fab1#42",
            "retrieval_method": "offline_signed_attestation_cache",
            "retrieval_timestamp": "2024-06-05T12:00:00Z",
            "raw_response_sha256": sha256_hex(fab_raw),
            "canonical_extracted_content_sha256": ex_sha,
            "excerpt_sha256": ex_sha,
            "content_range_or_comment_id": "issue_body",
            "http_status": 200,
            "excerpt_verified_in_retrieved_bytes": True,
            "authenticity_status": "AUTHENTICATED",
        },
    }
    (dir_d / "fab.meta.json").write_text(json.dumps(fab_sidecar), encoding="utf-8")
    res_d = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_d,
        cache_key="fab",
        offline_only=True,
        trust_policy=policy_b,
    )
    assert res_d.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED
    assert res_d.archive_custody_verified is False

    # Case E: Fabricated response + sidecar claiming attestation_verified=True without file
    fab_sidecar["provenance"]["attestation_verified"] = True
    (dir_d / "fab.meta.json").write_text(json.dumps(fab_sidecar), encoding="utf-8")
    res_e = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_d,
        cache_key="fab",
        offline_only=True,
        trust_policy=policy_b,
    )
    assert res_e.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY


def test_cases_f_g_r_signature_algorithm_and_trust_policy_attacks(tmp_path: Path) -> None:
    # Seed valid signed capture under signer_1 / policy_1
    dir_sig = tmp_path / "sig"
    _, policy_1, url, body = _seed_signed_issue_cache(dir_sig)
    att_p = dir_sig / "signed_case.attestation.json"
    orig_att = DetachedCaptureAttestation.model_validate_json(att_p.read_text(encoding="utf-8"))

    # Case F1: Signed cleanly by untrusted attacker key -> UNAUTHENTICATED under policy_1
    evil_signer, _ = generate_ephemeral_test_signer("evil@attacker.test.invalid")
    orig_pl = verify_capture_attestation(orig_att, trust_policy=policy_1).payload
    assert isinstance(orig_pl, CaptureAttestationPayload)
    evil_pl = orig_pl.model_copy(
        update={
            "signer_identity": evil_signer.signer_identity,
            "key_id": evil_signer.key_id,
        }
    )
    evil_att = sign_capture_attestation(evil_pl, evil_signer)
    res_f1 = verify_capture_attestation(evil_att, trust_policy=policy_1)
    assert res_f1.valid is False
    assert res_f1.recommended_status == ArtifactAuthenticityStatus.UNAUTHENTICATED

    # Envelope vs payload signer mismatch -> CONTRADICTORY
    mismatch_att = orig_att.model_copy(
        update={
            "signer_identity": evil_signer.signer_identity,
            "key_id": evil_signer.key_id,
        }
    )
    assert (
        verify_capture_attestation(mismatch_att, trust_policy=policy_1).recommended_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case F2: Test-only signer must fail under DEFAULT_PRODUCTION_TRUST_POLICY
    res_f2 = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_sig,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=DEFAULT_PRODUCTION_TRUST_POLICY,
    )
    assert res_f2.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED

    # Case G: Unsupported signature algorithm (HMAC-SHA256)
    att_alg = orig_att.model_copy(update={"algorithm": "HMAC-SHA256"})
    res_g = verify_capture_attestation(att_alg, trust_policy=policy_1)
    assert res_g.valid is False
    assert res_g.recommended_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # Case R: Truncated / bit-flipped / invalid base64 signature
    raw_sig = bytearray(base64.b64decode(orig_att.signature_base64))
    raw_sig[0] ^= 0x01
    att_bitflip = orig_att.model_copy(
        update={"signature_base64": base64.b64encode(bytes(raw_sig)).decode("ascii")}
    )
    assert (
        verify_capture_attestation(att_bitflip, trust_policy=policy_1).recommended_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    att_trunc = orig_att.model_copy(
        update={"signature_base64": base64.b64encode(bytes(raw_sig[:32])).decode("ascii")}
    )
    assert (
        verify_capture_attestation(att_trunc, trust_policy=policy_1).recommended_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    att_bad_b64 = orig_att.model_copy(update={"signature_base64": "!!!not-base64!!!"})
    assert (
        verify_capture_attestation(att_bad_b64, trust_policy=policy_1).recommended_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Expired & revoked trust anchors rejected
    expired_anchor = CaptureTrustAnchor(
        key_id=policy_1.trusted_signers[0].key_id,
        signer_identity=policy_1.trusted_signers[0].signer_identity,
        public_key_pem=policy_1.trusted_signers[0].public_key_pem,
        valid_until=(datetime.now(UTC) - timedelta(days=1)).isoformat(),
        is_test_only=True,
    )
    expired_pol = CaptureTrustPolicy(trusted_signers=[expired_anchor], allow_test_trust_roots=True)
    assert (
        verify_capture_attestation(orig_att, trust_policy=expired_pol).recommended_status
        == ArtifactAuthenticityStatus.UNAUTHENTICATED
    )

    revoked_pol = CaptureTrustPolicy(
        trusted_signers=[policy_1.trusted_signers[0].model_copy(update={"revoked": True})],
        allow_test_trust_roots=True,
    )
    assert (
        verify_capture_attestation(orig_att, trust_policy=revoked_pol).recommended_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )


def test_cases_h_i_j_k_l_m_n_o_p_q_replay_and_metadata_tampering(tmp_path: Path) -> None:
    # Cases H, I, L, M, Q on valid signed cache
    dir_base = tmp_path / "base"
    _, policy, url, body = _seed_signed_issue_cache(dir_base)

    # Case H: Wrong repository identity
    assert (
        authenticate_github_issue_artifact(
            artifact_url="https://github.com/other/repo/issues/42",
            expected_repo="other/repo",
            claimed_excerpt=body,
            cache_dir=dir_base,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case I: Wrong issue number (42 signed archive replayed for issue #99)
    assert (
        authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/99",
            expected_repo="downstream/app",
            claimed_excerpt=body,
            cache_dir=dir_base,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case J: Wrong immutable issue identity (altered node_id / provenance identity mismatch)
    # Also simulate candidate provenance node mismatch at verifier layer cleanly:
    valid_prov = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_base,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy,
    )
    wrong_im = valid_prov.model_copy(update={"immutable_artifact_identity": "issue:TAMPERED#42"})
    assert (
        verify_level_c_breakage(
            _make_candidate(url, "downstream/app", body, wrong_im), trust_policy=policy
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case K: Wrong/altered comments archive
    dir_k = tmp_path / "k"
    _, policy_k, _, _ = _seed_signed_issue_cache(dir_k)
    com_tampered = json.dumps(
        [{"id": 901, "body": "Tampered comment", "user": {"login": "x"}}]
    ).encode("utf-8")
    (dir_k / "signed_case.comments.json").write_bytes(com_tampered)
    assert (
        authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt=body,
            cache_dir=dir_k,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy_k,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case L: Excerpt absent from source
    assert (
        authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt="Completely fabricated stack trace never posted",
            cache_dir=dir_base,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case M: Excerpt modified after capture (even substring of original body!)
    truncated_body = "HTTP 410 Gone calling GET /v1/legacy_users"
    assert (
        authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt=truncated_body,
            cache_dir=dir_base,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case N: Provenance timestamp modified in sidecar OR provenance object
    dir_n = tmp_path / "n"
    _, policy_n, _, _ = _seed_signed_issue_cache(dir_n)
    meta_n = json.loads((dir_n / "signed_case.meta.json").read_text(encoding="utf-8"))
    meta_n["provenance"]["retrieval_timestamp"] = "2099-01-01T00:00:00Z"
    (dir_n / "signed_case.meta.json").write_text(json.dumps(meta_n), encoding="utf-8")
    assert (
        authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt=body,
            cache_dir=dir_n,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy_n,
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )
    prov_ts_tamper = valid_prov.model_copy(update={"retrieval_timestamp": "2099-01-01T00:00:00Z"})
    assert (
        verify_level_c_breakage(
            _make_candidate(url, "downstream/app", body, prov_ts_tamper), trust_policy=policy
        ).authenticity_status
        == ArtifactAuthenticityStatus.CONTRADICTORY
    )

    # Case O: HTTP 403 or 404 archived status
    dir_o = tmp_path / "o"
    _, policy_o, _, _ = _seed_signed_issue_cache(dir_o)
    meta_o = json.loads((dir_o / "signed_case.meta.json").read_text(encoding="utf-8"))
    meta_o["provenance"]["http_status"] = 403
    (dir_o / "signed_case.meta.json").write_text(json.dumps(meta_o), encoding="utf-8")
    assert (
        authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt=body,
            cache_dir=dir_o,
            cache_key="signed_case",
            offline_only=True,
            trust_policy=policy_o,
        ).authenticity_status
        == ArtifactAuthenticityStatus.UNAUTHENTICATED
    )

    # Case P: Missing detached attestation file (tampered/deleted vs unattested cache)
    dir_p = tmp_path / "p"
    _, policy_p, _, _ = _seed_signed_issue_cache(dir_p)
    (dir_p / "signed_case.attestation.json").unlink()
    res_p_tamper = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_p,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy_p,
    )
    assert res_p_tamper.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    assert res_p_tamper.archive_custody_verified is False

    meta_p = json.loads((dir_p / "signed_case.meta.json").read_text(encoding="utf-8"))
    meta_p["provenance"]["attestation_verified"] = False
    (dir_p / "signed_case.meta.json").write_text(json.dumps(meta_p), encoding="utf-8")
    res_p_unatt = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=dir_p,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy_p,
    )
    assert res_p_unatt.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED
    assert res_p_unatt.archive_custody_verified is False

    # Case Q: Replayed valid signed archive bound to a different consumer candidate
    rebound_cand = _make_candidate(
        url, "downstream/app", body, valid_prov, consumer_repo="unrelated/consumer-victim"
    )
    res_q = verify_level_c_breakage(rebound_cand, trust_policy=policy)
    assert res_q.verification_outcome == "REJECTED"
    assert res_q.causally_linked is False


def test_cases_s_and_t_historical_unsigned_downgrade_and_causal_separation(
    tmp_path: Path,
) -> None:
    # Case S: v1.5.2 audit downgrades all 4 legacy unsigned archives cleanly; zero fabricated sigs
    rep, matrix = run_level_c_audit_v1_5_2(
        bundle_root=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        auth_cache_dir=DEFAULT_V1_5_1_AUTH_CACHE_DIR,
        output_path=tmp_path / "level_c_v1_5_2.json",
    )
    assert rep.audit_version == "v1.5.2"
    assert rep.verified_level_c_count == 0
    assert rep.counts_by_authenticity_status["AUTHENTICATED"] == 0
    assert rep.counts_by_authenticity_status["UNAUTHENTICATED"] == 4
    assert all(m.byte_integrity_verified is True for m in matrix)
    assert all(m.archive_custody_verified is False for m in matrix)
    assert all(m.attestation_verified is False for m in matrix)

    # Case T: Valid signed attestation does NOT promote weak/contradictory causal evidence
    dir_t = tmp_path / "t"
    title_t = "Client HTTP 405 failure on POST endpoint"
    body_bad_method = "HTTP 405 Method Not Allowed on POST /v1/legacy_users"
    _, policy_t, url_t, _ = _seed_signed_issue_cache(
        dir_t, title=title_t, body=body_bad_method
    )
    prov_t = authenticate_github_issue_artifact(
        artifact_url=url_t,
        expected_repo="downstream/app",
        claimed_excerpt=body_bad_method,
        cache_dir=dir_t,
        cache_key="signed_case",
        offline_only=True,
        trust_policy=policy_t,
    )
    assert prov_t.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    res_t = verify_level_c_breakage(
        _make_candidate(url_t, "downstream/app", body_bad_method, prov_t, title=title_t),
        trust_policy=policy_t,
    )
    assert res_t.artifact_authenticity_verified is True
    assert res_t.archive_custody_verified is True
    assert res_t.causal_evidence_verified is False
    assert res_t.causally_linked is False
    assert res_t.verification_outcome != "VERIFIED_LEVEL_C"


def test_h07_h08_readiness_v1_5_2_and_zero_committed_private_keys() -> None:
    rep = json.loads(
        Path("data/manifests/m003_5_1_1_readiness_report.json").read_text(encoding="utf-8")
    )
    assert rep["report_version"] == "v1.5.2"
    assert rep["model_training_gate"] == "NO-GO / FROZEN"
    assert rep["confirmed_level_c_total"] == 0
    assert rep["confirmed_level_d_total"] == 6
    assert rep["held_out_test_quarantined_confirmed_level_c_count"] == 0
    assert rep["held_out_test_quarantined_confirmed_level_d_count"] == 0
    assert len(rep["v1_5_1_sha256_digests"]) == 17
    for rel in (
        list(rep["historical_sha256_digests"])
        + list(rep["v1_5_sha256_digests"])
        + list(rep["v1_5_1_sha256_digests"])
    ):
        assert Path(rel).exists(), f"Missing preserved historical artifact: {rel}"

    # Verify zero private keys exist under packages/, scripts/, data/, docs/, or tests/
    priv_markers = tuple(
        "-----BEGIN " + kind + "-----"
        for kind in ("PRIVATE KEY", "OPENSSH PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY")
    )
    for root_dir in ("packages", "scripts", "data", "docs", "tests"):
        for f in Path(root_dir).rglob("*"):
            if not f.is_file() or f.suffix in (".pyc", ".bin") or "__pycache__" in str(f):
                continue
            txt = f.read_text(encoding="utf-8", errors="ignore")
            for marker in priv_markers:
                assert marker not in txt, f"Unexpected private key marker in {f}"

    # Verify protocol-relative //evil.com redirect is rejected cleanly by ResilientGitHubClient
    evil_redir = _mock_client(
        lambda _r: httpx.Response(302, headers={"location": "//evil.example.com/steal"})
    )
    try:
        p_proto_rel = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/42",
            expected_repo="downstream/app",
            claimed_excerpt="HTTP 410 Gone calling GET /v1/legacy_users",
            client=evil_redir,
            offline_only=False,
        )
        assert p_proto_rel.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        evil_redir.close()


def test_offline_v1_5_2_reproducibility_deterministic(tmp_path: Path) -> None:
    """Two independent offline audit runs must match identically modulo timestamps."""
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    run_all_m003_5_1_1_audits(output_manifests_dir=out1)
    run_all_m003_5_1_1_audits(output_manifests_dir=out2)

    for fname in (
        "level_c_audit_report_v1_5_2.json",
        "level_d_v2_audit_report_v1_5_2.json",
        "sdk_registry_audit_v1_5_2.json",
        "leakage_audit_v1_5_2.json",
        "m003_5_1_1_readiness_report.json",
    ):
        d1 = json.loads((out1 / fname).read_text(encoding="utf-8"))
        d2 = json.loads((out2 / fname).read_text(encoding="utf-8"))
        d1.pop("generated_at", None)
        d2.pop("generated_at", None)
        assert d1 == d2, f"Non-deterministic output detected in {fname}"
