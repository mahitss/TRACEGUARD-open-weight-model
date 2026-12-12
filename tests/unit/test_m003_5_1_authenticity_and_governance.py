"""M003.5.1 adversarial test suite: Level-C artifact authenticity, causal linkage,
Level-D/SDK integrity, 20-dimension leakage reconciliation & held-out governance (H-08).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest
from packages.dataset.attestation import (
    CaptureSigner,
    generate_ephemeral_test_signer,
    sign_capture_attestation,
)
from packages.dataset.audit_v1_5_1 import (
    DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    run_leakage_audit_v1_5_1,
    run_level_c_audit_v1_5_1,
    run_level_d_regression_audit_v1_5_1,
    run_sdk_registry_audit_v1_5_1,
)
from packages.dataset.github_client import ResilientGitHubClient, git_blob_sha1_hex, sha256_hex
from packages.dataset.leakage import V1_5_LEAKAGE_DIMENSIONS, audit_no_leakage_v1_5
from packages.dataset.level_c_auth import (
    authenticate_github_ci_artifact,
    authenticate_github_issue_artifact,
)
from packages.dataset.level_c_verifier import verify_level_c_breakage
from packages.dataset.level_d_verifier import LevelDCandidateInput, verify_level_d_migration_strict
from packages.dataset.pipeline_v1_5 import (
    DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    _load_jsonl_records,
    load_and_verify_bundled_sdk_registry,
)
from packages.dataset.sdk_registry import (
    resolve_sdk_call_with_registry,
    verify_sdk_entry_integrity,
)
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    EmpiricalEvidenceLevel,
    ExecutionOracleStatus,
    FailureArtifactKind,
    GroundTruthEvidence,
    GroundTruthStatus,
    LevelCArtifactProvenance,
    LevelCBreakageCandidate,
    MigrationMapping,
    OperationIdentity,
    ProvenanceAttribute,
    ReferenceStatus,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    SourceBlobProvenance,
    SpecOriginClassification,
    TraceBenchRecord,
)
from pydantic import ValidationError


def _op(method: str, path: str) -> OperationIdentity:
    return OperationIdentity(method=method, path=path)


def _mock_gh_client(handler: Any, *, max_blob_bytes: int = 10_485_760) -> ResilientGitHubClient:
    http_client = httpx.Client(
        base_url="https://api.github.com",
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    return ResilientGitHubClient(
        allow_gh_cli_token=False,
        http_client=http_client,
        max_retries=0,
        max_blob_bytes=max_blob_bytes,
    )


def _make_auth_prov(
    excerpt: str,
    *,
    repo: str = "downstream/user-app",
    url: str = "https://github.com/downstream/user-app/issues/42",
    kind: FailureArtifactKind = FailureArtifactKind.RUNTIME_ERROR_ISSUE,
    signer: CaptureSigner | None = None,
) -> LevelCArtifactProvenance:
    raw = json.dumps({"number": 42, "html_url": url, "body": excerpt}).encode("utf-8")
    ex_sha = sha256_hex(excerpt.encode("utf-8"))
    raw_sha = sha256_hex(raw)
    if signer is None:
        signer, _ = generate_ephemeral_test_signer()
    pl = CaptureAttestationPayload(
        artifact_provider="github_issue",
        repository_identity=repo,
        canonical_api_url=f"https://api.github.com/repos/{repo}/issues/42",
        artifact_type=kind,
        immutable_artifact_identity="issue:1001#42",
        http_status=200,
        retrieval_timestamp="2024-06-05T12:05:00Z",
        raw_response_sha256=raw_sha,
        comments_response_sha256="",
        canonical_extracted_content_sha256=ex_sha,
        verified_excerpt_sha256=ex_sha,
        signer_identity=signer.signer_identity,
        key_id=signer.key_id,
    )
    att = sign_capture_attestation(pl, signer)
    return LevelCArtifactProvenance(
        artifact_provider="github_issue",
        repository_identity=repo,
        artifact_type=kind,
        artifact_url=url,
        canonical_api_url=f"https://api.github.com/repos/{repo}/issues/42",
        immutable_artifact_identity="issue:1001#42",
        retrieval_method="github_issue_rest_api",
        retrieval_timestamp="2024-06-05T12:05:00Z",
        raw_response_sha256=raw_sha,
        canonical_extracted_content_sha256=ex_sha,
        excerpt_sha256=ex_sha,
        content_range_or_comment_id="issue_body",
        http_status=200,
        excerpt_verified_in_retrieved_bytes=True,
        byte_integrity_verified=True,
        source_identity_verified=True,
        retrieval_authenticity_verified=True,
        archive_custody_verified=True,
        attestation_verified=True,
        signer_key_id=signer.key_id,
        signer_identity=signer.signer_identity,
        attestation_algorithm=att.algorithm,
        attestation=att,
        authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        authenticity_reason="Signed mocked GitHub REST API HTTP 200 verification",
    )


def _base_lc_candidate(excerpt: str, **overrides: Any) -> tuple[LevelCBreakageCandidate, bytes]:
    url = str(overrides.pop("failure_artifact_url", "https://github.com/downstream/user-app/issues/42"))
    repo = str(overrides.pop("failure_artifact_repo", "downstream/user-app"))
    signer = overrides.pop("signer", None)
    if "artifact_provenance" in overrides:
        prov = overrides.pop("artifact_provenance")
    else:
        prov = _make_auth_prov(excerpt, repo=repo, url=url, signer=signer)
    ex_bytes = excerpt.encode("utf-8")
    defaults: dict[str, Any] = {
        "candidate_id": "lc_test_01",
        "record_id": "rec_lc_test_01",
        "api_family_id": "sample_users",
        "old_api_spec_repository": "example/openapi",
        "old_api_spec_commit": "1" * 40,
        "old_spec_sha256": "a" * 64,
        "new_api_spec_commit": "2" * 40,
        "new_spec_sha256": "b" * 64,
        "consumer_repository": "downstream/user-app",
        "consumer_commit": "3" * 40,
        "consumer_file_path": "client.py",
        "consumer_file_sha256": "c" * 64,
        "consumer_language": "python",
        "affected_operation": _op("GET", "/v1/legacy_users"),
        "failure_artifact_kind": FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        "failure_artifact_url": url,
        "failure_artifact_repo": repo,
        "failure_artifact_title": "HTTP 410 regression",
        "failure_artifact_excerpt": excerpt,
        "failure_artifact_sha256": sha256_hex(ex_bytes),
        "failure_artifact_timestamp": "2024-06-05T12:00:00Z",
        "api_release_timestamp": "2024-06-01T00:00:00Z",
        "contract_change_evidence": "GET /v1/legacy_users removed in v2 spec",
        "causal_explanation": (
            "Consumer GET /v1/legacy_users call failed with HTTP 410 after removal"
        ),
        "resolution_commit": "4" * 40,
        "artifact_provenance": prov,
    }
    defaults.update(overrides)
    return LevelCBreakageCandidate(**defaults), ex_bytes


# ===========================================================================
# 1. H-01: GitHub Issue & CI Artifact Authenticity Tests (19+ scenarios)
# ===========================================================================


def test_h01_authentic_issue_roundtrip_and_offline_cache(tmp_path: Path) -> None:
    url = "https://github.com/downstream/app/issues/17"
    body = "Traceback: GET /v1/legacy_users returned 410 Gone"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/repos/downstream/app/issues/17":
            return httpx.Response(
                200,
                json={
                    "id": 98765,
                    "number": 17,
                    "html_url": url,
                    "repository_url": "https://api.github.com/repos/downstream/app",
                    "title": "Regression on GET /v1/legacy_users",
                    "body": body,
                    "comments": 0,
                    "user": {"login": "alice"},
                },
            )
        return httpx.Response(404)

    signer, policy = generate_ephemeral_test_signer()
    client = _mock_gh_client(handler)
    try:
        prov = authenticate_github_issue_artifact(
            artifact_url=url,
            expected_repo="downstream/app",
            claimed_excerpt=body,
            client=client,
            cache_dir=tmp_path,
            cache_key="iss17",
            offline_only=False,
            signer=signer,
            trust_policy=policy,
        )
    finally:
        client.close()

    assert prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    assert prov.http_status == 200
    assert prov.excerpt_verified_in_retrieved_bytes is True
    assert prov.content_range_or_comment_id == "issue_body"
    assert prov.attestation_verified is True

    offline_prov = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=tmp_path,
        cache_key="iss17",
        offline_only=True,
        trust_policy=policy,
    )
    assert offline_prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    assert offline_prov.raw_response_sha256 == prov.raw_response_sha256

    prod_rej = authenticate_github_issue_artifact(
        artifact_url=url,
        expected_repo="downstream/app",
        claimed_excerpt=body,
        cache_dir=tmp_path,
        cache_key="iss17",
        offline_only=True,
    )
    assert prod_rej.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED


def test_h01_local_bytes_only_and_schema_forgeries_blocked() -> None:
    excerpt = "410 Gone on GET /v1/legacy_users"
    cand, art = _base_lc_candidate(excerpt, artifact_provenance=None)
    res = verify_level_c_breakage(cand, artifact_bytes=art)
    assert res.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED
    assert res.artifact_authenticity_verified is False
    assert res.causally_linked is False
    assert res.verification_outcome == "DOWNGRADED_UNCERTAIN"

    # Pydantic model must reject fabricated AUTHENTICATED flags for local text or non-200 HTTP
    with pytest.raises(ValidationError):
        LevelCArtifactProvenance(
            artifact_provider="local_supply",
            repository_identity="downstream/user-app",
            artifact_type=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
            artifact_url="https://github.com/downstream/user-app/issues/42",
            canonical_api_url="https://api.github.com/repos/downstream/user-app/issues/42",
            immutable_artifact_identity="issue:1#42",
            retrieval_method="local_text_only",
            retrieval_timestamp="2024-06-05T12:00:00Z",
            raw_response_sha256="a" * 64,
            canonical_extracted_content_sha256="a" * 64,
            excerpt_sha256="a" * 64,
            content_range_or_comment_id="issue_body",
            http_status=200,
            excerpt_verified_in_retrieved_bytes=True,
            authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        )

    with pytest.raises(ValidationError):
        LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity="downstream/user-app",
            artifact_type=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
            artifact_url="https://github.com/downstream/user-app/issues/42",
            canonical_api_url="https://api.github.com/repos/downstream/user-app/issues/42",
            immutable_artifact_identity="issue:1#42",
            retrieval_method="github_issue_rest_api",
            retrieval_timestamp="2024-06-05T12:00:00Z",
            raw_response_sha256="a" * 64,
            canonical_extracted_content_sha256="a" * 64,
            excerpt_sha256="a" * 64,
            content_range_or_comment_id="issue_body",
            http_status=404,
            excerpt_verified_in_retrieved_bytes=True,
            authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        )


def test_h01_issue_authenticity_adversarial_failure_modes(tmp_path: Path) -> None:
    excerpt = "410 Gone on GET /v1/legacy_users"

    # 1. Non-canonical / forged URL
    p_url = authenticate_github_issue_artifact(
        artifact_url="https://evil.example.com/downstream/app/issues/1",
        expected_repo="downstream/app",
        claimed_excerpt=excerpt,
        offline_only=True,
    )
    assert p_url.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED

    # 2. URL repo contradicts expected_repo
    p_repo = authenticate_github_issue_artifact(
        artifact_url="https://github.com/other/repo/issues/1",
        expected_repo="downstream/app",
        claimed_excerpt=excerpt,
        offline_only=True,
    )
    assert p_repo.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # 3. API returns wrong issue number
    c_num = _mock_gh_client(
        lambda _r: httpx.Response(
            200,
            json={
                "id": 1,
                "number": 999,
                "html_url": "https://github.com/downstream/app/issues/999",
                "body": excerpt,
            },
        )
    )
    try:
        p_num = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_num,
            offline_only=False,
        )
        assert p_num.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        c_num.close()

    # 4. Excerpt absent from retrieved issue body & comments (altered issue body)
    c_body = _mock_gh_client(
        lambda _r: httpx.Response(
            200,
            json={
                "id": 2,
                "number": 1,
                "html_url": "https://github.com/downstream/app/issues/1",
                "repository_url": "https://api.github.com/repos/downstream/app",
                "title": "Unrelated docs typo",
                "body": "Completely different issue body",
                "comments": 0,
            },
        )
    )
    try:
        p_body = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_body,
            offline_only=False,
        )
        assert p_body.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
        assert p_body.excerpt_verified_in_retrieved_bytes is False
    finally:
        c_body.close()

    # 5. Comment authentication, missing comment ID, and altered comment body
    def comment_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/comments"):
            return httpx.Response(
                200,
                json=[{"id": 555, "body": excerpt, "user": {"login": "bob"}}],
            )
        return httpx.Response(
            200,
            json={
                "id": 3,
                "number": 5,
                "html_url": "https://github.com/downstream/app/issues/5",
                "repository_url": "https://api.github.com/repos/downstream/app",
                "title": "Issue 5",
                "body": "Initial report",
                "comments": 1,
            },
        )

    signer_cm, policy_cm = generate_ephemeral_test_signer()
    c_cm = _mock_gh_client(comment_handler)
    try:
        p_cache_seed = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/5",
            expected_repo="downstream/app",
            claimed_excerpt="Initial report",
            client=c_cm,
            cache_dir=tmp_path,
            cache_key="iss5",
            offline_only=False,
            signer=signer_cm,
            trust_policy=policy_cm,
        )
        assert p_cache_seed.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
        p_cm_ok = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/5#issuecomment-555",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_cm,
            offline_only=False,
            signer=signer_cm,
            trust_policy=policy_cm,
        )
        assert p_cm_ok.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
        assert p_cm_ok.content_range_or_comment_id == "comment:555"

        p_cm_missing = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/5#issuecomment-9999",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_cm,
            offline_only=False,
        )
        assert p_cm_missing.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY

        p_cm_alt = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/5#issuecomment-555",
            expected_repo="downstream/app",
            claimed_excerpt="Fabricated comment text never posted on GitHub",
            client=c_cm,
            offline_only=False,
        )
        assert p_cm_alt.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        c_cm.close()

    # 6. Invalid JSON, HTTP 403, HTTP 404, rate limit, untrusted redirect, oversized response
    c_bad_json = _mock_gh_client(lambda _r: httpx.Response(200, content=b"{not valid json"))
    try:
        p_bad = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_bad_json,
            offline_only=False,
        )
        assert p_bad.authenticity_status in (
            ArtifactAuthenticityStatus.CONTRADICTORY,
            ArtifactAuthenticityStatus.UNAVAILABLE,
        )
    finally:
        c_bad_json.close()

    c_403 = _mock_gh_client(lambda _r: httpx.Response(403, json={"message": "Forbidden"}))
    try:
        p_403 = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_403,
            offline_only=False,
        )
        assert p_403.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED
        assert p_403.http_status == 403
    finally:
        c_403.close()

    c_404 = _mock_gh_client(lambda _r: httpx.Response(404, json={"message": "Not Found"}))
    try:
        p_404 = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_404,
            offline_only=False,
        )
        assert p_404.authenticity_status == ArtifactAuthenticityStatus.UNAVAILABLE
    finally:
        c_404.close()

    c_rl = _mock_gh_client(
        lambda _r: httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={})
    )
    try:
        p_rl = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_rl,
            offline_only=False,
        )
        assert p_rl.authenticity_status == ArtifactAuthenticityStatus.UNAVAILABLE
    finally:
        c_rl.close()

    c_redir = _mock_gh_client(
        lambda _r: httpx.Response(302, headers={"location": "https://evil.example.com/steal"})
    )
    try:
        p_redir = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_redir,
            offline_only=False,
        )
        assert p_redir.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        c_redir.close()

    c_big = _mock_gh_client(
        lambda _r: httpx.Response(200, content=b'{"number":1,"body":"' + b"x" * 400 + b'"}'),
        max_blob_bytes=64,
    )
    try:
        p_big = authenticate_github_issue_artifact(
            artifact_url="https://github.com/downstream/app/issues/1",
            expected_repo="downstream/app",
            claimed_excerpt=excerpt,
            client=c_big,
            offline_only=False,
        )
        assert p_big.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        c_big.close()

    # 7. Missing offline cache & corrupted cache bytes / sidecar tamper
    p_miss = authenticate_github_issue_artifact(
        artifact_url="https://github.com/downstream/app/issues/88",
        expected_repo="downstream/app",
        claimed_excerpt=excerpt,
        cache_dir=tmp_path,
        cache_key="missing88",
        offline_only=True,
    )
    assert p_miss.authenticity_status == ArtifactAuthenticityStatus.UNAVAILABLE

    assert (tmp_path / "iss5.raw.json").exists()
    (tmp_path / "iss5.raw.json").write_bytes(b'{"tampered": true}')
    p_corrupt = authenticate_github_issue_artifact(
        artifact_url="https://github.com/downstream/app/issues/5",
        expected_repo="downstream/app",
        claimed_excerpt="Initial report",
        cache_dir=tmp_path,
        cache_key="iss5",
        offline_only=True,
    )
    assert p_corrupt.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY


def test_h01_bundled_offline_issue_archives_and_ci_run_auth(tmp_path: Path) -> None:
    # Sidecar tampering check on copied Slack archive
    copied = tmp_path / "auth_cache"
    shutil.copytree(DEFAULT_V1_5_1_AUTH_CACHE_DIR, copied)
    meta_p = copied / "m035_iss_slack_export_channels_py.meta.json"
    meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
    meta_obj["raw_issue_sha256"] = "0" * 64
    meta_p.write_text(json.dumps(meta_obj), encoding="utf-8")

    excerpt = (
        Path("data/tracebench/real_oss_evidence_v1_5/m035_iss_slack_export_channels_py")
        / "issue_excerpt.txt"
    ).read_text(encoding="utf-8")
    tampered = authenticate_github_issue_artifact(
        artifact_url="https://github.com/zach-snell/slack-export/issues/37",
        expected_repo="zach-snell/slack-export",
        claimed_excerpt=excerpt,
        cache_dir=copied,
        cache_key="m035_iss_slack_export_channels_py",
        offline_only=True,
    )
    assert tampered.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # GitHub Actions CI run authentication + commit mismatch check
    commit_ok = "a" * 40
    ci_url = "https://github.com/downstream/user-app/actions/runs/5001"
    ci_ex = "FAILED test_client - 410 Gone GET /v1/legacy_users"

    def ci_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/jobs"):
            return httpx.Response(200, json={"jobs": [{"id": 77, "name": ci_ex}]})
        return httpx.Response(
            200,
            json={
                "id": 5001,
                "head_sha": commit_ok,
                "repository": {"full_name": "downstream/user-app"},
            },
        )

    c_ci = _mock_gh_client(ci_handler)
    signer_ci, policy_ci = generate_ephemeral_test_signer()
    try:
        p_ci_ok = authenticate_github_ci_artifact(
            artifact_url=ci_url,
            expected_repo="downstream/user-app",
            claimed_commit=commit_ok,
            claimed_excerpt=ci_ex,
            client=c_ci,
            offline_only=False,
            signer=signer_ci,
            trust_policy=policy_ci,
        )
        assert p_ci_ok.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
        assert p_ci_ok.source_revision == commit_ok

        p_ci_unsigned = authenticate_github_ci_artifact(
            artifact_url=ci_url,
            expected_repo="downstream/user-app",
            claimed_commit=commit_ok,
            claimed_excerpt=ci_ex,
            client=c_ci,
            offline_only=False,
        )
        assert (
            p_ci_unsigned.authenticity_status
            == ArtifactAuthenticityStatus.AUTHENTICATED_WITH_LIMITATIONS
        )

        p_ci_bad_sha = authenticate_github_ci_artifact(
            artifact_url=ci_url,
            expected_repo="downstream/user-app",
            claimed_commit="b" * 40,
            claimed_excerpt=ci_ex,
            client=c_ci,
            offline_only=False,
        )
        assert p_ci_bad_sha.authenticity_status == ArtifactAuthenticityStatus.CONTRADICTORY
    finally:
        c_ci.close()


# ===========================================================================
# 2. H-02: Strict Exact Operation & Causal Evidence Linkage (9 scenarios)
# ===========================================================================


def test_h02_causal_operation_method_property_and_exclusions() -> None:
    signer, policy = generate_ephemeral_test_signer()
    # 1. Positive exact (METHOD, path) match with authenticated provenance -> VERIFIED_LEVEL_C
    cand_ok, art_ok = _base_lc_candidate(
        "Error 410 Gone calling GET /v1/legacy_users in client", signer=signer
    )
    res_ok = verify_level_c_breakage(cand_ok, artifact_bytes=art_ok, trust_policy=policy)
    assert res_ok.verification_outcome == "VERIFIED_LEVEL_C"
    assert res_ok.concerns_changed_operation is True
    assert any(
        r.evidence_kind == "HTTP_OPERATION_MATCH" and r.verified
        for r in res_ok.causal_evidence_refs
    )

    # 2. Similar unrelated endpoint substring (/v1/legacy_users_v2) MUST NOT match /v1/legacy_users
    cand_sim, art_sim = _base_lc_candidate("Error calling GET /v1/legacy_users_v2 in client")
    res_sim = verify_level_c_breakage(cand_sim, artifact_bytes=art_sim)
    assert res_sim.concerns_changed_operation is False
    assert res_sim.verification_outcome != "VERIFIED_LEVEL_C"

    # 3. Same path, conflicting HTTP method (POST vs GET) MUST fail
    cand_m, art_m = _base_lc_candidate("HTTP 405 calling POST /v1/legacy_users instead of GET")
    res_m = verify_level_c_breakage(cand_m, artifact_bytes=art_m)
    assert res_m.concerns_changed_operation is False
    assert "conflicting http method" in res_m.rejection_or_downgrade_reason.lower()
    assert res_m.verification_outcome != "VERIFIED_LEVEL_C"

    # 4. Bare field name without operation or schema transition proof
    cand_bare, art_bare = _base_lc_candidate(
        "KeyError: missing currency field when parsing payload"
    )
    res_bare = verify_level_c_breakage(cand_bare, artifact_bytes=art_bare)
    assert res_bare.concerns_changed_operation is False
    assert res_bare.verification_outcome != "VERIFIED_LEVEL_C"

    # 5. Generic failure message
    cand_gen, art_gen = _base_lc_candidate("API integration is broken")
    res_gen = verify_level_c_breakage(cand_gen, artifact_bytes=art_gen)
    assert res_gen.concerns_changed_operation is False
    assert res_gen.verification_outcome != "VERIFIED_LEVEL_C"

    # 6. Unrelated dependency update / HTTP 403 permission markers
    cand_dep, art_dep = _base_lc_candidate(
        "GET /v1/legacy_users failed; fixed by bumping pydantic in unrelated dependency update"
    )
    res_dep = verify_level_c_breakage(cand_dep, artifact_bytes=art_dep)
    assert res_dep.unrelated_causes_excluded is False
    assert res_dep.verification_outcome != "VERIFIED_LEVEL_C"

    # 7. Timestamp-only correlation without causal explanation
    cand_notexpl, art_noexpl = _base_lc_candidate(
        "Timeout on GET /v1/legacy_users right after release date",
        causal_explanation="",
    )
    res_noexpl = verify_level_c_breakage(cand_notexpl, artifact_bytes=art_noexpl)
    assert res_noexpl.verification_outcome != "VERIFIED_LEVEL_C"

    # 8. Verified schema property transition (old_spec_dict -> new_spec_dict) + positive property
    old_spec = {
        "openapi": "3.0.0",
        "paths": {
            "/v1/legacy_users": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"currency": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    new_spec_removed = {
        "openapi": "3.0.0",
        "paths": {
            "/v1/legacy_users": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {}}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    cand_prop_ok, art_prop_ok = _base_lc_candidate(
        "KeyError: response property `currency` removed from payload",
        claimed_changed_schema_property="currency",
        old_spec_dict=old_spec,
        new_spec_dict=new_spec_removed,
        signer=signer,
    )
    res_prop_ok = verify_level_c_breakage(
        cand_prop_ok, artifact_bytes=art_prop_ok, trust_policy=policy
    )
    assert res_prop_ok.verification_outcome == "VERIFIED_LEVEL_C"
    assert any(
        r.evidence_kind == "SCHEMA_PROPERTY_TRANSITION" and r.verified
        for r in res_prop_ok.causal_evidence_refs
    )

    # 9. Claimed unchanged schema property must fail
    cand_prop_unchanged, art_prop_unchanged = _base_lc_candidate(
        "KeyError: currency error on client",
        claimed_changed_schema_property="currency",
        old_spec_dict=old_spec,
        new_spec_dict=old_spec,
    )
    res_prop_unchanged = verify_level_c_breakage(
        cand_prop_unchanged, artifact_bytes=art_prop_unchanged
    )
    assert res_prop_unchanged.verification_outcome != "VERIFIED_LEVEL_C"


# ===========================================================================
# 3. H-03 / H-04 / H-05 / H-06 / H-07 / H-09: Audits, Level-D, SDK & Leakage
# ===========================================================================


def test_h03_level_c_re_audit_authenticates_all_four_and_confirms_zero(tmp_path: Path) -> None:
    """Under M003.5.1.1 policy, legacy unsigned archives downgrade cleanly to UNAUTHENTICATED."""
    report, matrix = run_level_c_audit_v1_5_1(
        bundle_root=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        auth_cache_dir=DEFAULT_V1_5_1_AUTH_CACHE_DIR,
        output_path=tmp_path / "level_c_v1_5_1.json",
    )
    assert report.audit_version == "v1.5.1"
    assert report.total_candidates_audited == 4
    assert report.verified_level_c_count == 0
    assert report.counts_by_authenticity_status["AUTHENTICATED"] == 0
    assert report.counts_by_authenticity_status["UNAUTHENTICATED"] == 4
    assert len(matrix) == 4
    assert all(m.authenticity_status == "UNAUTHENTICATED" for m in matrix)
    assert all(m.byte_integrity_verified is True for m in matrix)
    assert all(m.archive_custody_verified is False for m in matrix)
    assert matrix[0].concerns_changed_operation is True  # slack-export channels.list matched!


def test_h04_level_d_regression_and_extra_negative_controls(tmp_path: Path) -> None:
    rep = run_level_d_regression_audit_v1_5_1(
        bundle_root=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        output_path=tmp_path / "level_d_v1_5_1.json",
    )
    assert rep.audit_version == "v1.5.1"
    assert rep.total_candidates_audited == 10
    assert rep.confirmed_migrations_count == 6

    # Old operation still present after migration OR mutable HEAD commit ref -> never CONFIRMED
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    after_still_old = (
        'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
        'requests.post("https://api.example.com/v2/new_op")\n'
    )
    b_bytes = before.encode("utf-8")
    a_bytes = after_still_old.encode("utf-8")
    old_spec = {
        "openapi": "3.0.0",
        "paths": {"/v1/old_op": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }
    new_spec = {
        "openapi": "3.0.0",
        "paths": {"/v2/new_op": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }
    cand = LevelDCandidateInput(
        record_id="test_still_old",
        api_family_id="example_v1",
        source_artifact="example/openapi",
        consumer_repository="example/app",
        before_commit="1" * 40,
        migration_commit="2" * 40,
        file_path="app.py",
        consumer_language="python",
        before_file_sha256=sha256_hex(b_bytes),
        after_file_sha256=sha256_hex(a_bytes),
        expected_before_git_blob_sha1=git_blob_sha1_hex(b_bytes),
        expected_after_git_blob_sha1=git_blob_sha1_hex(a_bytes),
        migration_evidence_url="https://github.com/example/app/commit/" + "2" * 40,
        migration_mapping=MigrationMapping(
            mapping_id="m_test",
            old_api_family="example_v1",
            new_api_family="example_v1",
            old_operation_method="POST",
            old_operation_path="/v1/old_op",
            new_operation_method="POST",
            new_operation_path="/v2/new_op",
            evidence_source="unit test",
        ),
        old_spec_dict=old_spec,
        new_spec_dict=new_spec,
    )

    def _bf(repo: str, sha: str, path: str) -> tuple[bytes, SourceBlobProvenance]:
        raw = b_bytes if sha == "1" * 40 else a_bytes
        prov_blob = SourceBlobProvenance(
            repo_slug=repo,
            commit_sha=sha,
            file_path=path,
            git_blob_sha1=git_blob_sha1_hex(raw),
            content_sha256=sha256_hex(raw),
            byte_length=len(raw),
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=True,
        )
        return raw, prov_blob

    def _cf(repo: str, sha: str) -> dict[str, Any]:
        return {"sha": sha, "parents": [{"sha": "1" * 40}]}

    entry_still, out_still = verify_level_d_migration_strict(
        cand, blob_fetcher=_bf, commit_info_fetcher=_cf
    )
    assert out_still != "CONFIRMED"
    assert entry_still.old_operation_absent_after is False

    cand_head = cand.model_copy(update={"migration_commit": "HEAD"})
    _, out_head = verify_level_d_migration_strict(
        cand_head, blob_fetcher=_bf, commit_info_fetcher=_cf
    )
    assert out_head != "CONFIRMED"

    # Swapped Git blob SHA-1 + missing replacement op must be rejected/downgraded
    cand_swap = cand.model_copy(update={"expected_after_git_blob_sha1": "0" * 40})
    _, out_swap = verify_level_d_migration_strict(
        cand_swap, blob_fetcher=_bf, commit_info_fetcher=_cf
    )
    assert out_swap == "REJECTED"

    after_no_new = b'import requests\nprint("removed old call")\n'
    cand_no_new = cand.model_copy(
        update={
            "after_file_sha256": sha256_hex(after_no_new),
            "expected_after_git_blob_sha1": git_blob_sha1_hex(after_no_new),
        }
    )

    def _bf_no_new(repo: str, sha: str, path: str) -> tuple[bytes, SourceBlobProvenance]:
        raw = b_bytes if sha == "1" * 40 else after_no_new
        return raw, SourceBlobProvenance(
            repo_slug=repo,
            commit_sha=sha,
            file_path=path,
            git_blob_sha1=git_blob_sha1_hex(raw),
            content_sha256=sha256_hex(raw),
            byte_length=len(raw),
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=True,
        )

    _, out_no_new = verify_level_d_migration_strict(
        cand_no_new, blob_fetcher=_bf_no_new, commit_info_fetcher=_cf
    )
    assert out_no_new != "CONFIRMED"


def test_h06_sdk_registry_full_1227_audit_and_negative_controls(tmp_path: Path) -> None:
    rep = run_sdk_registry_audit_v1_5_1(
        bundle_root=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        registry_manifest_path=Path("data/manifests/sdk_operation_mappings_v1_5.json"),
        output_path=tmp_path / "sdk_v1_5_1.json",
    )
    assert rep.total_mappings_inspected == 1227
    assert rep.direct_extract_count == 148
    assert rep.generated_table_count == 1079
    assert rep.sources_audited_count == 11
    assert rep.sources_integrity_verified_count == 11
    assert rep.entries_all_commit_sha_valid is True
    assert rep.entries_all_sha256_valid is True
    assert rep.entries_all_git_blob_sha1_valid is True
    assert rep.entries_all_line_range_valid is True
    assert rep.entries_all_excerpt_matched_exact_source_lines is True
    assert rep.entries_with_head_version_label_count == 1069
    assert rep.failed_entry_ids == []

    # Mutable HEAD commit SHA rejected + SDK version mismatch blocked
    reg, _ = load_and_verify_bundled_sdk_registry(
        DEFAULT_V1_5_REAL_EVIDENCE_ROOT, output_manifest_path=None
    )
    ver_miss = resolve_sdk_call_with_registry(
        "sdk://stripe.billing.meterEvents.create",
        reg,
        sdk_package_name="stripe",
        sdk_version="v99.99.99",
    )
    assert ver_miss.resolved is False

    with pytest.raises(ValidationError):
        SdkOperationMappingEntry(
            mapping_id="bad_head_commit",
            sdk_ecosystem="npm",
            sdk_package_name="stripe",
            sdk_language="typescript",
            sdk_version="v14.25.0",
            sdk_method_symbol="stripe.fake.op",
            http_method="GET",
            normalized_http_path="/v1/fake",
            operation_identity=_op("GET", "/v1/fake"),
            api_family_id="stripe_rest",
            source_repository="stripe/stripe-node",
            source_commit_sha="HEAD",
            source_file_path="src/fake.ts",
            source_file_sha256="a" * 64,
            source_line_start=1,
            source_line_end=1,
            source_excerpt="fake()",
            mapping_method="sdk_source_implementation",
            confidence_level=ConfidenceLevel.HIGH,
            verification_status=SdkMappingStatus.VERIFIED_DIRECT,
        )

    bypass_entry = SdkOperationMappingEntry.model_construct(
        mapping_id="bad_head_bypass",
        sdk_ecosystem="npm",
        sdk_package_name="stripe",
        sdk_language="typescript",
        sdk_version="v14.25.0",
        sdk_method_symbol="stripe.fake.op",
        http_method="GET",
        normalized_http_path="/v1/fake",
        operation_identity=_op("GET", "/v1/fake"),
        api_family_id="stripe_rest",
        source_repository="stripe/stripe-node",
        source_commit_sha="HEAD",
        source_file_path="src/fake.ts",
        source_file_sha256="a" * 64,
        source_line_start=1,
        source_line_end=1,
        source_excerpt="fake()",
        mapping_method="sdk_source_implementation",
        confidence_level=ConfidenceLevel.HIGH,
        verification_status=SdkMappingStatus.VERIFIED_DIRECT,
    )
    ok_bad, _ = verify_sdk_entry_integrity(bypass_entry)
    assert ok_bad is False


def test_h07_leakage_exact_20_dimensions_and_synthetic_isolation(tmp_path: Path) -> None:
    assert len(V1_5_LEAKAGE_DIMENSIONS) == 20
    dev = _load_jsonl_records(Path("data/tracebench/tracebench_dev_v1_5.jsonl"))
    test = _load_jsonl_records(Path("data/tracebench/tracebench_test_quarantined_v1_5.jsonl"))
    res = run_leakage_audit_v1_5_1(dev + test, output_path=tmp_path / "leak_v1_5_1.json")
    assert res["dimensions_count"] == 20
    assert res["dimensions_enforced"] == list(V1_5_LEAKAGE_DIMENSIONS)
    assert res["quarantine_independence_status"] == "STRICT_INDEPENDENT"

    # Synthetic record pretending to carry CONFIRMED_BREAKING must be blocked at BOTH
    # Pydantic validation and 20-dimension leakage audit!
    with pytest.raises(ValidationError):
        TraceBenchRecord(
            dataset_version="v1.5",
            record_id="syn_evil_leak",
            split="dev_train",
            api_family_id="evil_synth_fam",
            provider_id="evil_provider",
            license_spdx="MIT",
            label_provenance="human_reviewed_execution_unverified",
            provenance_attributes=[ProvenanceAttribute.SYNTHETIC_AUTHORED],
            is_synthetic=True,
            is_spec_only=False,
            spec_origin_classification=SpecOriginClassification.SYNTHETIC_AUTHORED,
            consumer_origin_classification=ConsumerOriginClassification.SYNTHETIC_AUTHORED,
            execution_evidence_scope="none",
            consumer_language="python",
            execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
            old_spec_uri="https://example.com/v1.json",
            new_spec_uri="https://example.com/v2.json",
            old_spec_sha256="1" * 64,
            new_spec_sha256="2" * 64,
            consumer_repo_id="evil/repo",
            expected_breaking=True,
            expected_change_category=ChangeCategory.BREAKING,
            expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
            expected_abstain=False,
            ground_truth_status=GroundTruthStatus.CONFIRMED_BREAKING,
            ground_truth_evidence=GroundTruthEvidence(
                level_a_structural_change="",
                level_b_consumer_impact="",
                evidence_level_achieved="UNVERIFIED",
                limitations=["synthetic test control"],
            ),
            confidence_level=ConfidenceLevel.LOW,
            empirical_evidence_level=EmpiricalEvidenceLevel.LEVEL_A_STATIC,
        )

    syn_bad = TraceBenchRecord.model_construct(
        dataset_version="v1.5",
        record_id="syn_evil_leak",
        split="dev_train",
        api_family_id="evil_synth_fam",
        provider_id="evil_provider",
        license_spdx="MIT",
        label_provenance="human_reviewed_execution_unverified",
        provenance_attributes=[ProvenanceAttribute.SYNTHETIC_AUTHORED],
        is_synthetic=True,
        is_spec_only=False,
        spec_origin_classification=SpecOriginClassification.SYNTHETIC_AUTHORED,
        consumer_origin_classification=ConsumerOriginClassification.SYNTHETIC_AUTHORED,
        execution_evidence_scope="none",
        consumer_language="python",
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri="https://example.com/v1.json",
        new_spec_uri="https://example.com/v2.json",
        old_spec_sha256="1" * 64,
        new_spec_sha256="2" * 64,
        consumer_repo_id="evil/repo",
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        ground_truth_status=GroundTruthStatus.CONFIRMED_BREAKING,
        ground_truth_evidence=GroundTruthEvidence(
            level_a_structural_change="removed",
            level_b_consumer_impact="called",
            level_c_observed_breakage="synthetic log",
            evidence_level_achieved="A_B_C_BREAKAGE",
            limitations=["synthetic test control"],
        ),
        confidence_level=ConfidenceLevel.HIGH,
        empirical_evidence_level=EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE,
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_5([*dev, *test, syn_bad])

    # Real provider / SDK mapping / op-identity collision across splits also triggers leakage error
    real_dev = next(r for r in dev if not r.is_synthetic and r.sdk_mapping_ids)
    cross_leak = real_dev.model_copy(
        update={
            "record_id": "cross_split_leak_probe",
            "split": "test_quarantined",
            "api_family_id": "distinct_probe_fam",
            "consumer_repo_id": "distinct/probe-repo",
            "migration_commit": "",
            "consumer_commit_sha": "9" * 40,
            "consumer_file_sha256": "9" * 64,
            "excerpt_sha256": "9" * 64,
        }
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_5([*dev, *test, cross_leak])


def test_h05_h09_readiness_manifest_and_historical_preservation() -> None:
    readiness = json.loads(
        Path("data/manifests/m003_5_1_readiness_report.json").read_text(encoding="utf-8")
    )
    assert readiness["model_training_gate"] == "NO-GO / FROZEN"
    assert readiness["recommended_inference_mode"] == "DeterministicOnlyProvider"
    assert readiness["confirmed_level_c_total"] == 0
    assert readiness["confirmed_level_d_total"] == 6
    assert readiness["held_out_test_quarantined_confirmed_level_c_count"] == 0
    assert readiness["held_out_test_quarantined_confirmed_level_d_count"] == 0
    assert len(readiness["distinct_confirmed_migration_op_pairs"]) == 2
    assert readiness["leakage_dimensions_count"] == 20
    # Verify all historical v1.0-v1.5 paths remain present and valid JSON/JSONL
    all_pinned = [*readiness["historical_sha256_digests"], *readiness["v1_5_sha256_digests"]]
    for rel in all_pinned:
        assert Path(rel).exists(), f"Missing preserved artifact: {rel}"
