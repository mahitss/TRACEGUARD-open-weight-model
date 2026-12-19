"""Comprehensive M003.5 tests: Level-D v2, Level-C, SDK mappings, leakage, security & v1.5."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from apps.api.storage import RunRepository
from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.normalizer import normalize_exact_path, normalize_path_template
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.attestation import (
    generate_ephemeral_test_signer,
    sign_capture_attestation,
)
from packages.dataset.candidate_discovery import (
    DiscoveryTaskSpec,
    run_bounded_candidate_discovery,
)
from packages.dataset.eval_v1_5 import evaluate_v1_5_pipeline
from packages.dataset.github_client import (
    GitHubRateLimitError,
    ResilientGitHubClient,
    authenticate_cached_blob,
    git_blob_sha1_hex,
    sha256_hex,
    validate_safe_github_api_path,
    write_authenticated_cache,
)
from packages.dataset.leakage import audit_no_leakage_v1_5
from packages.dataset.level_c_verifier import (
    LevelCBreakageCandidate,
    sanitize_failure_artifact_excerpt,
    verify_level_c_breakage,
)
from packages.dataset.level_d_verifier import (
    LevelDCandidateInput,
    verify_level_d_migration_strict,
)
from packages.dataset.pipeline_v1_5 import (
    DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    _build_level_d_candidates,
    _make_bundle_fetchers,
    build_tracebench_v1_5,
    load_and_verify_bundled_sdk_registry,
)
from packages.dataset.registry import verify_consumer_repo_license_and_origin
from packages.dataset.sdk_registry import (
    build_sdk_mapping_registry,
    extract_octokit_endpoints_ts,
    extract_resend_python_emails_py,
    extract_slacker_python_py,
    extract_stripe_node_resource_ts,
    extract_stripe_python_service_py,
    resolve_sdk_call_with_registry,
)
from packages.diff_engine.engine import diff_specs
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import (
    AnalysisReport,
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    EmpiricalEvidenceLevel,
    FailureArtifactKind,
    GroundTruthStatus,
    LevelCArtifactProvenance,
    MigrationMapping,
    OperationIdentity,
    ReferenceStatus,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    SourceBlobProvenance,
    SpecOriginClassification,
    TraceBenchRecord,
    parse_report_forward_compatible,
    parse_tracebench_record_forward_compatible,
)
from packages.evidence.builder import build_findings
from packages.security.secrets import scan_and_redact_secrets
from pydantic import ValidationError


def _op(method: str, path: str) -> OperationIdentity:
    m = method.upper()
    np = normalize_path_template(normalize_exact_path(path))
    return OperationIdentity(method=m, path=path, normalized_path=np, canonical_key=f"{m} {np}")


def _mini_spec(ops: list[tuple[str, str]], *, ver: str = "1.0.0") -> dict[str, Any]:
    paths: dict[str, Any] = {}
    for m, p in ops:
        paths.setdefault(p, {})[m.lower()] = {"responses": {"200": {"description": "OK"}}}
    return {"openapi": "3.0.3", "info": {"title": "TestAPI", "version": ver}, "paths": paths}


def _make_mig_candidate(
    tmp_path: Path,
    before_src: str,
    after_src: str,
    *,
    language: str = "python",
    ext: str = ".py",
    old_op: tuple[str, str] = ("POST", "/v1/old_op"),
    new_op: tuple[str, str] = ("POST", "/v2/new_op"),
    old_spec_ops: list[tuple[str, str]] | None = None,
    new_spec_ops: list[tuple[str, str]] | None = None,
    forged_mapping_status: str = "UNVERIFIED",
    parent_override: list[str] | None = None,
    file_diff_status: str = "modified",
    swap_blob_sha1: bool = False,
    altered_sha256: bool = False,
    altered_excerpt: str = "",
) -> tuple[LevelDCandidateInput, Any, Any]:
    repo = "example-org/sample-consumer"
    b_commit = "a" * 40
    m_commit = "b" * 40
    fpath = f"src/client{ext}"
    b_bytes = before_src.encode("utf-8")
    a_bytes = after_src.encode("utf-8")
    b_git = git_blob_sha1_hex(b_bytes)
    a_git = git_blob_sha1_hex(a_bytes)
    b_sha = sha256_hex(b_bytes)
    a_sha = sha256_hex(a_bytes)

    store: dict[tuple[str, str, str], tuple[bytes, SourceBlobProvenance]] = {
        (repo, b_commit, fpath): (
            b_bytes,
            SourceBlobProvenance(
                repo_slug=repo,
                commit_sha=b_commit,
                file_path=fpath,
                git_blob_sha1=b_git,
                content_sha256=b_sha,
                byte_length=len(b_bytes),
                retrieval_mode="git_blob_api",
                authenticated_against_git_object=True,
            ),
        ),
        (repo, m_commit, fpath): (
            a_bytes,
            SourceBlobProvenance(
                repo_slug=repo,
                commit_sha=m_commit,
                file_path=fpath,
                git_blob_sha1=a_git,
                content_sha256=a_sha,
                byte_length=len(a_bytes),
                retrieval_mode="git_blob_api",
                authenticated_against_git_object=True,
            ),
        ),
    }

    def _blob_fetcher(r: str, c: str, fp: str) -> tuple[bytes, SourceBlobProvenance] | None:
        return store.get((r, c, fp))

    parents = (
        [{"sha": b_commit}]
        if parent_override is None
        else [{"sha": p} for p in parent_override]
    )

    def _commit_fetcher(r: str, c: str) -> dict[str, Any] | None:
        if (r, c) != (repo, m_commit):
            return None
        return {
            "sha": m_commit,
            "parents": parents,
            "files": [{"filename": fpath, "status": file_diff_status, "sha": a_git}],
        }

    cand = LevelDCandidateInput(
        record_id="unit_mig_case",
        source_artifact="example/openapi",
        api_family_id="sample_api",
        consumer_repository=repo,
        before_commit=b_commit,
        migration_commit=m_commit,
        file_path=fpath,
        consumer_language=language,  # type: ignore[arg-type]
        before_file_sha256=("0" * 64 if altered_sha256 else b_sha),
        after_file_sha256=a_sha,
        expected_before_git_blob_sha1=("f" * 40 if swap_blob_sha1 else b_git),
        expected_after_git_blob_sha1=a_git,
        before_excerpt=altered_excerpt,
        migration_evidence_url=f"https://github.com/{repo}/commit/{m_commit}",
        migration_mapping=MigrationMapping(
            mapping_id="map_unit",
            old_api_family="sample_api",
            new_api_family="sample_api",
            old_operation_method=old_op[0],
            old_operation_path=old_op[1],
            new_operation_method=new_op[0],
            new_operation_path=new_op[1],
            evidence_source="unit_spec",
            verification_status=forged_mapping_status,  # type: ignore[arg-type]
        ),
        old_spec_dict=_mini_spec(old_spec_ops or [old_op, new_op], ver="1.0"),
        new_spec_dict=_mini_spec(new_spec_ops or [new_op], ver="2.0"),
    )
    return cand, _blob_fetcher, _commit_fetcher


# ===========================================================================
# 1. Level-D Strict Migration Verification v2 (Positive, Real OSS, Adversarial)
# ===========================================================================


@pytest.mark.parametrize(
    "record_id",
    [
        "m032_mig_stripe_wplevy_dottiedeeds_js",
        "m035_mig_stripe_revealui_ts",
        "m035_mig_stripe_animclaw_ts",
        "m035_mig_stripe_agentpayments_js",
        "m035_mig_stripe_eventflow_js",
        "m035_mig_stripe_languagestory_ts",
    ],
)
def test_level_d_real_oss_stripe_migrations_confirmed(record_id: str) -> None:
    """All 6 curated real OSS Stripe migrations pass strict Level-D v2 verification offline."""
    sdk_registry, _ = load_and_verify_bundled_sdk_registry(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    blob_fetcher, commit_fetcher = _make_bundle_fetchers(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    cands = {c.record_id: c for c in _build_level_d_candidates(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)}
    cand = cands[record_id]

    entry, outcome = verify_level_d_migration_strict(
        cand,
        blob_fetcher=blob_fetcher,
        commit_info_fetcher=commit_fetcher,
        sdk_registry=sdk_registry,
    )
    assert outcome == "CONFIRMED", f"{record_id} failed: {entry.reason}"
    assert entry.final_ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert entry.old_operation_absent_after is True
    assert entry.operation_mapping is not None
    assert entry.operation_mapping.verification_status == "VALIDATED"
    assert entry.before_blob_provenance is not None
    assert entry.before_blob_provenance.authenticated_against_git_object is True
    assert entry.after_blob_provenance is not None
    assert entry.after_blob_provenance.authenticated_against_git_object is True


@pytest.mark.parametrize(
    ("record_id", "expected_outcomes"),
    [
        ("m035_mig_stripe_nemoguardian_partial_py", {"DOWNGRADED", "UNCERTAIN"}),
        ("m035_mig_github_austenstone_action_ts", {"REJECTED"}),
        ("m035_mig_github_ziku_refactor_ts", {"DOWNGRADED", "UNCERTAIN"}),
        ("m035_mig_github_woocommerce_automations_js", {"DOWNGRADED", "UNCERTAIN"}),
    ],
)
def test_level_d_real_oss_negative_controls_downgraded_or_rejected(
    record_id: str, expected_outcomes: set[str]
) -> None:
    """Partial/unmerged/non-breaking/test-mock real controls never inflate confirmed count."""
    sdk_registry, _ = load_and_verify_bundled_sdk_registry(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    blob_fetcher, commit_fetcher = _make_bundle_fetchers(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    cands = {c.record_id: c for c in _build_level_d_candidates(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)}

    entry, outcome = verify_level_d_migration_strict(
        cands[record_id],
        blob_fetcher=blob_fetcher,
        commit_info_fetcher=commit_fetcher,
        sdk_registry=sdk_registry,
    )
    assert outcome in expected_outcomes
    assert entry.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_level_d_clean_valid_http_migration(tmp_path: Path) -> None:
    """Clean HTTP before/after migration with pinned Git blobs and spec ops confirms."""
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op", json={})\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op", json={})\n'
    cand, bf, cf = _make_mig_candidate(tmp_path, before, after)
    entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome == "CONFIRMED"
    assert entry.final_ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert entry.old_operation_absent_after is True


def test_level_d_rejects_partial_migration_with_old_op_remaining(tmp_path: Path) -> None:
    """Keeping old operation in post-migration file fails Level-D old_operation_absent_after."""
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op", json={})\n'
    after = (
        'import requests\n'
        'requests.post("https://api.example.com/v2/new_op", json={})\n'
        'requests.post("https://api.example.com/v1/old_op", json={})\n'
    )
    cand, bf, cf = _make_mig_candidate(tmp_path, before, after)
    entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome in {"DOWNGRADED", "REJECTED", "UNCERTAIN"}
    assert entry.old_operation_absent_after is False
    assert entry.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_level_d_rejects_unrelated_commits_without_parent_ancestry(tmp_path: Path) -> None:
    """Two unrelated commits lacking parent linkage cannot verify as Level-D."""
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op")\n'
    cand, bf, cf = _make_mig_candidate(tmp_path, before, after, parent_override=["9" * 40])
    entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome == "REJECTED"
    assert "parent" in entry.reason.lower() or "ancestry" in entry.reason.lower()


def test_level_d_rejects_merge_commit_without_explicit_parent_disambiguation(
    tmp_path: Path,
) -> None:
    """Multi-parent merge commits fail closed unless parent role is explicitly resolved."""
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op")\n'
    cand, bf, cf = _make_mig_candidate(
        tmp_path, before, after, parent_override=["a" * 40, "c" * 40]
    )
    entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome in {"REJECTED", "DOWNGRADED"}
    assert "merge" in entry.reason.lower() or "parent" in entry.reason.lower()


def test_level_d_rejects_identical_old_and_new_operations(tmp_path: Path) -> None:
    """Same operation on both sides is rejected by MigrationMapping & verifier."""
    with pytest.raises(ValidationError):
        MigrationMapping(
            mapping_id="map_ident",
            old_api_family="sample_api",
            new_api_family="sample_api",
            old_operation_method="POST",
            old_operation_path="/v1/old_op",
            new_operation_method="POST",
            new_operation_path="/v1/old_op",
            evidence_source="unit_spec",
            verification_status="UNVERIFIED",
        )

    src = 'import requests\nrequests.post("https://api.example.com/v1/old_op", json={"v": 1})\n'
    src2 = 'import requests\nrequests.post("https://api.example.com/v1/old_op", json={"v": 2})\n'
    cand, bf, cf = _make_mig_candidate(
        tmp_path, src, src2, old_spec_ops=[("POST", "/v1/old_op")]
    )
    cand_ident = cand.model_copy(
        update={
            "migration_mapping": MigrationMapping.model_construct(
                mapping_id="map_ident",
                old_api_family="sample_api",
                new_api_family="sample_api",
                old_operation_method="POST",
                old_operation_path="/v1/old_op",
                new_operation_method="POST",
                new_operation_path="/v1/old_op",
                evidence_source="unit_spec",
                verification_status="VALIDATED",
            )
        }
    )
    entry, outcome = verify_level_d_migration_strict(
        cand_ident, blob_fetcher=bf, commit_info_fetcher=cf
    )
    assert outcome != "CONFIRMED"
    assert entry.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_level_d_rejects_identical_before_and_after_file_hashes(tmp_path: Path) -> None:
    src = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    cand, bf, cf = _make_mig_candidate(tmp_path, src, src)
    _entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome in {"REJECTED", "DOWNGRADED"}


def test_level_d_rejects_tampered_git_blob_sha1_and_file_sha256(tmp_path: Path) -> None:
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op")\n'
    c1, bf1, cf1 = _make_mig_candidate(tmp_path, before, after, swap_blob_sha1=True)
    _, out1 = verify_level_d_migration_strict(c1, blob_fetcher=bf1, commit_info_fetcher=cf1)
    assert out1 == "REJECTED"

    c2, bf2, cf2 = _make_mig_candidate(tmp_path, before, after, altered_sha256=True)
    _, out2 = verify_level_d_migration_strict(c2, blob_fetcher=bf2, commit_info_fetcher=cf2)
    assert out2 == "REJECTED"


def test_level_d_ignores_forged_validated_mapping_status_when_evidence_invalid(
    tmp_path: Path,
) -> None:
    """Stored VALIDATED status must never bypass strict Level-D operation verification."""
    before = 'import requests\nrequests.get("https://api.example.com/v1/unrelated")\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op")\n'
    cand, bf, cf = _make_mig_candidate(
        tmp_path, before, after, forged_mapping_status="VALIDATED"
    )
    entry, outcome = verify_level_d_migration_strict(cand, blob_fetcher=bf, commit_info_fetcher=cf)
    assert outcome != "CONFIRMED"
    assert entry.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_level_d_rejects_altered_excerpt_and_secrets_in_source(tmp_path: Path) -> None:
    before = 'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    after = 'import requests\nrequests.post("https://api.example.com/v2/new_op")\n'
    c1, bf1, cf1 = _make_mig_candidate(
        tmp_path, before, after, altered_excerpt="def fabricated_call(): pass"
    )
    _, out1 = verify_level_d_migration_strict(c1, blob_fetcher=bf1, commit_info_fetcher=cf1)
    assert out1 == "REJECTED"

    fake_stripe_key = "sk_" + "live_" + "51TestSecretValueForAuditOnly123456"
    before_sec = (
        f'KEY = "{fake_stripe_key}"\n'
        'import requests\nrequests.post("https://api.example.com/v1/old_op")\n'
    )
    c2, bf2, cf2 = _make_mig_candidate(tmp_path, before_sec, after)
    entry2, out2 = verify_level_d_migration_strict(c2, blob_fetcher=bf2, commit_info_fetcher=cf2)
    assert out2 == "REJECTED"
    assert "secret" in entry2.reason.lower() or "pii" in entry2.reason.lower()


# ===========================================================================
# 2. Level-C Strict Observed Breakage Verification
# ===========================================================================


def _make_level_c_candidate(**overrides: Any) -> tuple[LevelCBreakageCandidate, bytes]:
    artifact = (
        b"Traceback (most recent call last):\n"
        b"  File 'client.py', line 12, in fetch_users\n"
        b"    raise RuntimeError('410 Gone: GET /v1/legacy_users removed')\n"
    )
    defaults: dict[str, Any] = {
        "candidate_id": "lc_unit_01",
        "record_id": "rec_lc_unit_01",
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
        "failure_artifact_kind": FailureArtifactKind.CI_FAILURE,
        "failure_artifact_url": "https://github.com/downstream/user-app/actions/runs/99",
        "failure_artifact_repo": "downstream/user-app",
        "failure_artifact_sha256": sha256_hex(artifact),
        "failure_artifact_timestamp": "2024-06-05T12:00:00Z",
        "failure_artifact_excerpt": artifact.decode("utf-8"),
        "api_release_timestamp": "2024-06-01T00:00:00Z",
        "contract_change_evidence": "GET /v1/legacy_users removed in v2 spec",
        "causal_explanation": (
            "Consumer GET /v1/legacy_users call failed with HTTP 410 after removal"
        ),
        "resolution_commit": "4" * 40,
        "unrelated_cause_detected": "",
        "is_provider_self_test": False,
        "is_synthetic": False,
    }
    defaults.update(overrides)
    return LevelCBreakageCandidate(**defaults), artifact


def test_level_c_positive_causal_verification_unit_mock() -> None:
    cand_local, art = _make_level_c_candidate()
    # H-01: local bytes/hash alone without authenticated upstream provenance must NOT verify
    res_local = verify_level_c_breakage(cand_local, artifact_bytes=art)
    assert res_local.verification_outcome == "DOWNGRADED_UNCERTAIN"
    assert res_local.authenticity_status == ArtifactAuthenticityStatus.UNAUTHENTICATED
    assert res_local.artifact_authenticity_verified is False
    assert res_local.causally_linked is False

    signer, policy = generate_ephemeral_test_signer()
    art_sha = sha256_hex(art)
    pl = CaptureAttestationPayload(
        artifact_provider="github_actions",
        repository_identity="downstream/user-app",
        canonical_api_url="https://api.github.com/repos/downstream/user-app/actions/runs/99",
        artifact_type=FailureArtifactKind.CI_FAILURE,
        immutable_artifact_identity="run:99:job:summary",
        http_status=200,
        retrieval_timestamp="2024-06-05T12:05:00Z",
        raw_response_sha256=art_sha,
        comments_response_sha256="",
        canonical_extracted_content_sha256=art_sha,
        verified_excerpt_sha256=art_sha,
        signer_identity=signer.signer_identity,
        key_id=signer.key_id,
    )
    att = sign_capture_attestation(pl, signer)
    prov = LevelCArtifactProvenance(
        artifact_provider="github_actions",
        repository_identity="downstream/user-app",
        artifact_type=FailureArtifactKind.CI_FAILURE,
        artifact_url="https://github.com/downstream/user-app/actions/runs/99",
        canonical_api_url="https://api.github.com/repos/downstream/user-app/actions/runs/99",
        immutable_artifact_identity="run:99:job:summary",
        retrieval_method="github_actions_rest_api",
        retrieval_timestamp="2024-06-05T12:05:00Z",
        raw_response_sha256=art_sha,
        canonical_extracted_content_sha256=art_sha,
        excerpt_sha256=art_sha,
        content_range_or_comment_id="run:99:job:summary",
        http_status=200,
        source_revision="3" * 40,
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
        authenticity_reason="Authenticated via signed mocked GitHub Actions API response",
    )
    cand_auth, _ = _make_level_c_candidate(artifact_provenance=prov)
    # Production trust policy rejects test-only signer key!
    res_prod_reject = verify_level_c_breakage(cand_auth, artifact_bytes=art)
    assert res_prod_reject.verification_outcome != "VERIFIED_LEVEL_C"
    assert res_prod_reject.causally_linked is False

    res = verify_level_c_breakage(cand_auth, artifact_bytes=art, trust_policy=policy)
    assert res.verification_outcome == "VERIFIED_LEVEL_C"
    assert res.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
    assert res.artifact_authenticity_verified is True
    assert res.causal_evidence_verified is True
    assert res.final_level == EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE
    assert res.final_ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING
    assert len(res.evidence_graph_edges) == 4


def test_level_c_rejects_synthetic_and_provider_self_test() -> None:
    c_syn, art = _make_level_c_candidate(is_synthetic=True)
    assert verify_level_c_breakage(c_syn, artifact_bytes=art).verification_outcome == "REJECTED"

    c_prov, art2 = _make_level_c_candidate(is_provider_self_test=True)
    res_prov = verify_level_c_breakage(c_prov, artifact_bytes=art2)
    assert res_prov.verification_outcome in {"REJECTED", "DOWNGRADED_UNCERTAIN"}
    assert res_prov.causally_linked is False


def test_level_c_downgrades_spec_lag_or_missing_timestamp() -> None:
    """Reproduces Zach-Snell Slack spec lag: failure before spec commit cannot be Level C."""
    cand_lag, art = _make_level_c_candidate(
        failure_artifact_timestamp="2020-06-22T15:00:00Z",
        api_release_timestamp="2020-10-06T21:27:48Z",
    )
    res_lag = verify_level_c_breakage(cand_lag, artifact_bytes=art)
    assert res_lag.verification_outcome == "DOWNGRADED_UNCERTAIN"
    assert res_lag.temporally_consistent is False

    cand_no_ts, art2 = _make_level_c_candidate(api_release_timestamp="")
    res_no_ts = verify_level_c_breakage(cand_no_ts, artifact_bytes=art2)
    assert res_no_ts.verification_outcome == "DOWNGRADED_UNCERTAIN"


def test_level_c_downgrades_generic_message_and_unrelated_cause() -> None:
    """Generic error messages or HTTP 403/auth permission issues never verify as Level C."""
    generic_bytes = b"Something went wrong in CI build #123"
    cand_gen, _ = _make_level_c_candidate(
        failure_artifact_sha256=sha256_hex(generic_bytes),
        failure_artifact_excerpt=generic_bytes.decode("utf-8"),
        causal_explanation="API broken",
    )
    res_gen = verify_level_c_breakage(cand_gen, artifact_bytes=generic_bytes)
    assert res_gen.verification_outcome != "VERIFIED_LEVEL_C"
    assert res_gen.concerns_changed_operation is False

    perm_bytes = b"Error: HttpError: Resource not accessible by integration (403)"
    cand_perm, _ = _make_level_c_candidate(
        failure_artifact_sha256=sha256_hex(perm_bytes),
        failure_artifact_excerpt=perm_bytes.decode("utf-8"),
        causal_explanation="GitHub Actions workflow failed due to missing write permissions",
        unrelated_cause_detected="Missing GitHub Actions write permissions (HTTP 403)",
    )
    res_perm = verify_level_c_breakage(cand_perm, artifact_bytes=perm_bytes)
    assert res_perm.verification_outcome != "VERIFIED_LEVEL_C"
    assert res_perm.unrelated_causes_excluded is False


def test_level_c_rejects_mismatched_repo_and_tampered_artifact_sha() -> None:
    cand_repo, art = _make_level_c_candidate(failure_artifact_repo="someone/else")
    assert verify_level_c_breakage(cand_repo, artifact_bytes=art).verification_outcome == "REJECTED"

    cand_sha, _ = _make_level_c_candidate()
    res_sha = verify_level_c_breakage(cand_sha, artifact_bytes=b"tampered bytes")
    assert res_sha.verification_outcome == "REJECTED"


def test_level_c_artifact_sanitization_redacts_secrets_and_pii() -> None:
    fake_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    noisy = (
        f"Authorization: Bearer {fake_tok}\n"
        "Contact: maintainer@realcorp.io hit GET /channels.list failure\n"
    )
    sanitized, count = sanitize_failure_artifact_excerpt(noisy)
    assert count >= 2
    assert fake_tok[:12] not in sanitized
    assert "maintainer@realcorp.io" not in sanitized


def test_level_c_real_oss_issue_audit_reports_zero_verified() -> None:
    report_path = Path("data/manifests/level_c_audit_report_v1_5.json")
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    assert raw["total_candidates_audited"] == 4
    assert raw["verified_level_c_count"] == 0
    assert raw["downgraded_uncertain_count"] == 3
    assert raw["rejected_count"] == 1


# ===========================================================================
# 3. Official Pinned SDK-to-Operation Registry
# ===========================================================================


def test_sdk_registry_real_pinned_sources_verified() -> None:
    registry, counts = load_and_verify_bundled_sdk_registry(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    assert len(registry) == 1227
    assert counts["VERIFIED_DIRECT"] + counts["VERIFIED_GENERATED"] == 1227
    assert counts["DOCUMENTED_UNVERIFIED"] == 0
    assert counts["AMBIGUOUS"] == 0
    assert counts["UNSUPPORTED"] == 0

    for sym, expected in (
        (
            "stripe.subscriptionItems.createUsageRecord",
            "POST /v1/subscription_items/{subscription_item}/usage_records",
        ),
        ("stripe.billing.meterEvents.create", "POST /v1/billing/meter_events"),
        ("octokit.rest.issues.listForRepo", "GET /repos/{owner}/{repo}/issues"),
        ("slacker.channels.list", "GET /channels.list"),
        ("resend.Emails.send", "POST /emails"),
    ):
        res = resolve_sdk_call_with_registry(f"sdk://{sym}", registry)
        assert res.resolved is True, f"Expected {sym} to resolve"
        assert res.operation_identity is not None
        assert f"{res.operation_identity.method} {res.operation_identity.path}" == expected


def test_sdk_extractors_unit_parse_all_four_families() -> None:
    octo_ts = (
        b"const Endpoints = {\n"
        b"  issues: {\n"
        b'    listForRepo: ["GET /repos/{owner}/{repo}/issues"],\n'
        b"  },\n"
        b"};\n"
    )
    assert extract_octokit_endpoints_ts(octo_ts, source_commit_sha="a" * 40)[0].http_method == "GET"

    stripe_ts = b"""
export const MeterEvents = StripeResource.extend({
  create: stripeMethod({method: 'POST', fullPath: '/v1/billing/meter_events'}),
});
"""
    s_entries = extract_stripe_node_resource_ts(
        stripe_ts,
        resource_namespace="Billing.MeterEvents",
        source_commit_sha="a" * 40,
        source_file_path="src/resources/Billing/MeterEvents.ts",
    )
    assert s_entries[0].sdk_method_symbol == "stripe.billing.meterEvents.create"

    stripe_py = b'''
class CustomerService(StripeService):
    def create(self):
        return self._request("post", "/v1/customers")
'''
    p_entries = extract_stripe_python_service_py(
        stripe_py,
        resource_namespace="customer",
        source_commit_sha="a" * 40,
        source_file_path="stripe/_customer_service.py",
    )
    assert p_entries[0].http_method == "POST"

    resend_py = b"""
class Emails:
    @classmethod
    def send(cls):
        return request.Request(path="/emails", params={}, verb="POST").perform_with_content()
"""
    r_entries = extract_resend_python_emails_py(resend_py, source_commit_sha="a" * 40)
    assert r_entries[0].http_method == "POST"
    assert r_entries[0].sdk_method_symbol == "resend.Emails.send"

    slacker_py = b"""
class Channels(BaseAPI):
    def list(self):
        return self.get('channels.list')
"""
    sl_entries = extract_slacker_python_py(slacker_py, source_commit_sha="a" * 40)
    assert sl_entries[0].normalized_http_path == "/channels.list"


def test_sdk_registry_demotes_ambiguous_overload_and_rejects_unverified() -> None:
    e1 = SdkOperationMappingEntry(
        mapping_id="m1",
        sdk_ecosystem="npm",
        sdk_package_name="demo",
        sdk_language="typescript",
        sdk_version="1.0.0",
        sdk_method_symbol="demo.items.get",
        http_method="GET",
        normalized_http_path="/v1/items",
        operation_identity=_op("GET", "/v1/items"),
        api_family_id="demo",
        source_repository="org/sdk",
        source_commit_sha="a" * 40,
        source_file_path="sdk.ts",
        source_file_sha256="b" * 64,
        git_blob_sha1="c" * 40,
        source_line_start=1,
        source_line_end=1,
        source_excerpt="get",
        mapping_method="generated_openapi_operation_def",
        confidence_level=ConfidenceLevel.HIGH,
        verification_status=SdkMappingStatus.VERIFIED_DIRECT,
    )
    e2 = e1.model_copy(
        update={
            "mapping_id": "m2",
            "http_method": "POST",
            "normalized_http_path": "/v2/items",
            "operation_identity": _op("POST", "/v2/items"),
        }
    )
    e_doc_only = e1.model_copy(
        update={
            "mapping_id": "m3",
            "sdk_method_symbol": "demo.items.doconly",
            "mapping_method": "documentation_example_only",
            "confidence_level": ConfidenceLevel.LOW,
            "verification_status": SdkMappingStatus.DOCUMENTED_UNVERIFIED,
        }
    )
    reg, counts = build_sdk_mapping_registry([e1, e2, e_doc_only])
    assert counts["AMBIGUOUS"] == 2
    assert resolve_sdk_call_with_registry("sdk://demo.items.get", reg).resolved is False
    assert resolve_sdk_call_with_registry("sdk://demo.items.doconly", reg).resolved is False

    # Stale symbol absent from pinned spec must fail closed when spec_dict is passed
    clean_reg, _ = build_sdk_mapping_registry([e1])
    res_missing = resolve_sdk_call_with_registry(
        "sdk://demo.items.get",
        clean_reg,
        spec_dict=_mini_spec([("GET", "/v1/other")]),
    )
    assert res_missing.resolved is False


def test_sdk_ctor_alias_and_slacker_wrapper_resolve_into_findings(tmp_path: Path) -> None:
    """Slacker constructor alias + pinned registry resolves consumer impact."""
    sdk_registry, _ = load_and_verify_bundled_sdk_registry(DEFAULT_V1_5_REAL_EVIDENCE_ROOT)
    cdir = DEFAULT_V1_5_REAL_EVIDENCE_ROOT / "m035_iss_slack_export_channels_py"
    old_doc = parse_openapi_bytes((cdir / "v1.json").read_bytes(), spec_id="old")
    new_doc = parse_openapi_bytes((cdir / "v2.json").read_bytes(), spec_id="new")
    diff_res = diff_specs(old_doc, new_doc)
    scan, files = analyze_consumer_workspace(
        DEFAULT_V1_5_REAL_EVIDENCE_ROOT / "m035_iss_slack_export_channels_py" / "consumer",
        consumer_repo_id="slack-export",
        resolve_wrappers=True,
    )
    assert any(r.endpoint_candidate == "sdk://slacker.channels.list" for r in scan.references)
    findings = build_findings(
        diff_res, scan, files, old_spec=old_doc, new_spec=new_doc, sdk_registry=sdk_registry
    )
    assert any(
        f.operation_identity is not None
        and f.operation_identity.canonical_key == "GET /channels.list"
        and f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
        for f in findings
    )


# ===========================================================================
# 4. Workstream F 20-Dimension Leakage Audit & Security Controls
# ===========================================================================


def _make_leakage_rec(
    rid: str,
    split: str,
    *,
    fam: str,
    repo: str,
    provider: str,
    sha1: str,
    commit: str,
    op_path: str,
    sdk_id: str = "",
    is_synthetic: bool = False,
) -> TraceBenchRecord:
    lbl = (
        "real_source_static_verified"
        if not is_synthetic
        else "human_reviewed_execution_unverified"
    )
    gt_stat = (
        GroundTruthStatus.CONFIRMED_BREAKING
        if is_synthetic
        else GroundTruthStatus.POSSIBLE_BREAKING
    )
    return TraceBenchRecord(
        dataset_version="v1.5",
        record_id=rid,
        split=split,  # type: ignore[arg-type]
        api_family_id=fam,
        provider_id=provider,
        license_spdx="MIT",
        label_provenance=lbl,
        is_synthetic=is_synthetic,
        consumer_language="python",
        old_spec_uri=f"https://github.com/org/{fam}-spec/blob/old/spec.json",
        new_spec_uri=f"https://github.com/org/{fam}-spec/blob/new/spec.json",
        old_spec_sha256=hashlib.sha256(f"{fam}:v1".encode()).hexdigest(),
        new_spec_sha256=hashlib.sha256(f"{fam}:v2".encode()).hexdigest(),
        source_url=f"https://github.com/org/{fam}-spec",
        source_commit_sha=commit,
        source_retrieved_at="2026-12-10T00:00:00Z",
        consumer_repo_id=repo,
        consumer_file_sha256=hashlib.sha256(f"{rid}:f".encode()).hexdigest(),
        excerpt_sha256=sha1,
        consumer_commit_sha=commit,
        api_spec_commit_old=hashlib.sha256(f"{fam}:c1".encode()).hexdigest()[:40],
        api_spec_commit_new=hashlib.sha256(f"{fam}:c2".encode()).hexdigest()[:40],
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        target_operations=[_op("GET", op_path)],
        sdk_mapping_ids=[sdk_id] if sdk_id else [],
        ground_truth_status=gt_stat,
        consumer_origin_classification=(
            ConsumerOriginClassification.SYNTHETIC_AUTHORED
            if is_synthetic
            else ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT
        ),
        spec_origin_classification=(
            SpecOriginClassification.SYNTHETIC_AUTHORED
            if is_synthetic
            else SpecOriginClassification.DIRECT_SOURCE_EXTRACT
        ),
    )


def test_leakage_audit_v1_5_catches_all_new_dimensions() -> None:
    base_train = _make_leakage_rec(
        "r_train",
        "dev_train",
        fam="fam_a",
        repo="org/repo-a",
        provider="prov_a",
        sha1="h_a",
        commit="c_a",
        op_path="/v1/a",
        sdk_id="sdk_a",
    )
    clean_test = _make_leakage_rec(
        "r_test",
        "test_quarantined",
        fam="fam_b",
        repo="org/repo-b",
        provider="prov_b",
        sha1="h_b",
        commit="c_b",
        op_path="/v1/b",
        sdk_id="sdk_b",
    )
    res = audit_no_leakage_v1_5([base_train, clean_test])
    assert res["status"] == "PASS"

    # Cross-split provider overlap
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_5(
            [
                base_train,
                _make_leakage_rec(
                    "r_t2",
                    "test_quarantined",
                    fam="fam_b",
                    repo="org/b",
                    provider="prov_a",
                    sha1="h_b",
                    commit="c_b",
                    op_path="/b",
                ),
            ]
        )

    # Content hash / commit / SDK overlap (distinct spec repos)
    for kwargs in (
        {"sha1": "h_a"},
        {"commit": "c_a"},
        {"sdk_id": "sdk_a"},
    ):
        bad = _make_leakage_rec(
            "r_t_bad",
            "test_quarantined",
            fam="fam_b",
            repo="org/b",
            provider="prov_b",
            sha1=str(kwargs.get("sha1", "h_b")),
            commit=str(kwargs.get("commit", "c_b")),
            op_path=str(kwargs.get("op_path", "/v1/b")),
            sdk_id=str(kwargs.get("sdk_id", "sdk_b")),
        )
        with pytest.raises(LeakageDetectedError):
            audit_no_leakage_v1_5([base_train, bad])

    # Shared spec repo + target operation across splits triggers operation_identity_overlap
    bad_op = _make_leakage_rec(
        "r_t_op",
        "test_quarantined",
        fam="fam_b",
        repo="org/b",
        provider="prov_b",
        sha1="h_b",
        commit="c_b",
        op_path="/v1/a",
        sdk_id="sdk_b",
    ).model_copy(update={"source_url": "https://github.com/org/fam_a-spec"})
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_5([base_train, bad_op])

    # Synthetic record marked CONFIRMED_BREAKING is rejected by TraceBenchRecord AND leakage audit
    with pytest.raises(ValidationError):
        _make_leakage_rec(
            "r_syn",
            "dev_train",
            fam="fam_s",
            repo="syn/r",
            provider="syn_p",
            sha1="h_s",
            commit="c_s",
            op_path="/v1/s",
            is_synthetic=True,
        )
    syn_bypass = _make_leakage_rec(
        "r_syn",
        "dev_train",
        fam="fam_s",
        repo="syn/r",
        provider="syn_p",
        sha1="h_s",
        commit="c_s",
        op_path="/v1/s",
        is_synthetic=False,
    ).model_copy(
        update={
            "is_synthetic": True,
            "ground_truth_status": GroundTruthStatus.CONFIRMED_BREAKING,
        }
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_5([syn_bypass])


def test_github_client_security_ssrf_cache_integrity_and_redaction(tmp_path: Path) -> None:
    """SSRF URLs, traversal, unauthenticated cache, oversized blobs & leaks fail closed."""
    for unsafe in (
        "https://evil.example.com/repos/a/b",
        "http://169.254.169.254/latest/meta-data",
        "repos/owner/../secret/blobs",
        "repos/owner/repo/with space",
    ):
        with pytest.raises(SecurityViolationError):
            validate_safe_github_api_path(unsafe)

    safe_rel = validate_safe_github_api_path("https://api.github.com/repos/a/b/commits/c")
    assert safe_rel == "repos/a/b/commits/c"

    raw = b"console.log('ok');\n"
    g_sha1 = git_blob_sha1_hex(raw)
    prov = write_authenticated_cache(
        tmp_path,
        repo_slug="org/repo",
        commit_sha="a" * 40,
        file_path="src/index.js",
        raw=raw,
        git_blob_sha1=g_sha1,
    )
    assert prov.authenticated_against_git_object is True
    loaded, prov_ok = authenticate_cached_blob(
        tmp_path, repo_slug="org/repo", commit_sha="a" * 40, file_path="src/index.js"
    )
    assert loaded == raw and prov_ok.authenticated_against_git_object is True

    # Tamper .bin bytes on disk -> rejected cleanly
    bin_files = list(tmp_path.glob("*.bin"))
    assert len(bin_files) == 1
    bin_files[0].write_bytes(b"console.log('tampered');\n")
    tampered, prov_bad = authenticate_cached_blob(
        tmp_path, repo_slug="org/repo", commit_sha="a" * 40, file_path="src/index.js"
    )
    assert tampered is None
    assert prov_bad.authenticated_against_git_object is False
    assert prov_bad.retrieval_mode == "unauthenticated_cache_rejected"

    # Missing .meta.json sidecar -> rejected in strict mode
    meta_files = list(tmp_path.glob("*.meta.json"))
    meta_files[0].unlink()
    no_meta, prov_nm = authenticate_cached_blob(
        tmp_path, repo_slug="org/repo", commit_sha="a" * 40, file_path="src/index.js"
    )
    assert no_meta is None and prov_nm.authenticated_against_git_object is False

    # Oversized cached blob rejected in ResilientGitHubClient
    client = ResilientGitHubClient(
        cache_dir=tmp_path / "c2", max_blob_bytes=10, allow_gh_cli_token=False
    )
    try:
        big = b"x" * 100
        write_authenticated_cache(
            tmp_path / "c2",
            repo_slug="org/r",
            commit_sha="b" * 40,
            file_path="a.py",
            raw=big,
            git_blob_sha1=git_blob_sha1_hex(big),
        )
        with pytest.raises(SecurityViolationError):
            client.fetch_file_bytes_with_provenance("org/r", "b" * 40, "a.py")
    finally:
        client.close()

    # Token redaction never exposes token in discovery logs/messages
    fake_tok2 = "ghp_" + "secretToken123456789012345"
    scan = scan_and_redact_secrets(f"Authorization: Bearer {fake_tok2}")
    assert fake_tok2[:12] not in scan.redacted_text
    assert scan.findings_count >= 1


def test_bounded_candidate_discovery_stops_cleanly_on_quota_and_max_limit(tmp_path: Path) -> None:
    """Bounded discovery handles quota exhaustion cleanly without crashing or looping."""

    class _FakeQuotaClient(ResilientGitHubClient):
        def get_json(self, api_path: str) -> Any:
            raise GitHubRateLimitError("API rate limit exceeded", remaining=0, reset_epoch=999999)

    c = _FakeQuotaClient(cache_dir=tmp_path / "disc_c", allow_gh_cli_token=False)
    try:
        report = run_bounded_candidate_discovery(
            c,
            tasks=[
                DiscoveryTaskSpec(
                    api_family_id="stripe_billing",
                    api_spec_repository="stripe/openapi",
                    sdk_source_repository="stripe/stripe-node",
                    commit_queries=["createUsageRecord"],
                )
            ],
            max_candidates_total=5,
            pause_seconds_between_search=0.0,
        )
        assert report.rate_limited_stopped is True
        assert report.total_candidates_discovered == 0
    finally:
        c.close()


def test_discovery_gates_and_static_only_analysis(monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery rejects forks/bad licenses & analyzer executes zero subprocesses."""
    ok_lic, spdx, *_ = verify_consumer_repo_license_and_origin(
        {"full_name": "org/app", "fork": False},
        {"license": {"spdx_id": "MIT"}, "html_url": "https://github.com/org/app/blob/main/LICENSE"},
    )
    assert ok_lic is True and spdx == "MIT"

    for bad_lic in ("MISSING", "NOASSERTION", "GPL-3.0-only", "AGPL-3.0"):
        bad_ok, _, _, _, _, _, reason = verify_consumer_repo_license_and_origin(
            {"full_name": "org/app", "fork": False},
            {"license": {"spdx_id": bad_lic}},
        )
        assert bad_ok is False and reason

    fork_ok, _, _, _, is_fork, _, _ = verify_consumer_repo_license_and_origin(
        {"full_name": "fork/app", "fork": True, "parent": {"full_name": "up/app"}},
        {"license": {"spdx_id": "MIT"}},
    )
    assert fork_ok is False and is_fork is True

    calls: list[object] = []

    def _forbid_exec(*args: object, **kwargs: object) -> object:
        calls.append(args)
        raise AssertionError("Subprocess execution of consumer code is strictly forbidden")

    monkeypatch.setattr(subprocess, "run", _forbid_exec)
    ws = DEFAULT_V1_5_REAL_EVIDENCE_ROOT / "m032_mig_stripe_wplevy_dottiedeeds_js" / "before"
    scan, _ = analyze_consumer_workspace(ws, consumer_repo_id="wplevy", resolve_wrappers=True)
    assert len(scan.references) > 0
    assert calls == []


# ===========================================================================
# 5. Compatibility, Historical Immutability & TraceBench v1.5 Reproducibility
# ===========================================================================


def test_forward_compatibility_and_sqlite_roundtrip(tmp_path: Path) -> None:
    """Unknown future keys are ignored gracefully while strict provenance remains active."""
    future_rec = {
        "record_id": "fut_01",
        "split": "dev_val",
        "api_family_id": "fam",
        "provider_id": "demo_prov",
        "license_spdx": "MIT",
        "label_provenance": "real_source_static_verified",
        "consumer_language": "python",
        "old_spec_uri": "v1",
        "new_spec_uri": "v2",
        "old_spec_sha256": "a" * 64,
        "new_spec_sha256": "b" * 64,
        "source_url": "https://example.com",
        "source_commit_sha": "c" * 40,
        "source_retrieved_at": "2026-12-10T00:00:00Z",
        "consumer_repo_id": "org/app",
        "expected_breaking": False,
        "expected_change_category": "NON_BREAKING",
        "expected_consumer_impact": "NO_REFERENCE_FOUND",
        "expected_abstain": False,
        "unknown_v2_future_field": {"nested": True},
    }
    parsed = parse_tracebench_record_forward_compatible(future_rec)
    assert parsed.record_id == "fut_01"

    db_path = tmp_path / "tg.db"
    repo = RunRepository(db_path)
    rpt = AnalysisReport(
        run_id="run-v15-compat",
        created_at=datetime.now(UTC),
        old_spec_sha256="a" * 64,
        new_spec_sha256="b" * 64,
        consumer_repo_id="org/app",
        oasdiff_version="1.42.0",
        inference_mode="deterministic_only",
        findings=[],
        unsupported_files=[],
        warnings=[],
    )
    repo.save_report(rpt, tenant_id="tenant-m0035-compat")
    raw_rpt = json.loads(rpt.model_dump_json())
    raw_rpt["future_m004_field"] = "compatible"
    compat_loaded = parse_report_forward_compatible(raw_rpt)
    assert compat_loaded.run_id == "run-v15-compat"
    assert repo.get_report("run-v15-compat", tenant_id="tenant-m0035-compat") is not None
    repo.dispose()


def test_historical_v1_0_to_v1_4_artifacts_intact_and_v1_5_reproducible(tmp_path: Path) -> None:
    """Historical manifests remain intact and offline build_tracebench_v1_5 reproduces counts."""
    for rel in (
        "data/manifests/tracebench_v1_0_manifest.json",
        "data/manifests/tracebench_v1_1_manifest.json",
        "data/manifests/tracebench_v1_2_manifest.json",
        "data/manifests/tracebench_v1_2_1_manifest.json",
        "data/manifests/tracebench_v1_3_manifest.json",
        "data/manifests/tracebench_v1_4_manifest.json",
        "data/manifests/semantic_impact_eval_report_v1_4.json",
        "data/manifests/semantic_impact_eval_report_v1_5.json",
        "data/manifests/semantic_impact_eval_report_v1_5_dev.json",
        "data/manifests/semantic_impact_eval_report_v1_5_test.json",
        "data/manifests/leakage_audit_v1_5.json",
    ):
        assert Path(rel).exists(), f"Missing artifact {rel}"

    # Offline v1.5 build deterministically produces exact split and verification counts
    tmp_tb = tmp_path / "tb"
    tmp_mf = tmp_path / "mf"
    tmp_tb.mkdir(parents=True, exist_ok=True)
    for fn in ("tracebench_dev_v1_4.jsonl", "tracebench_test_quarantined_v1_4.jsonl"):
        shutil.copy2(Path("data/tracebench") / fn, tmp_tb / fn)

    built = build_tracebench_v1_5(
        bundle_root=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        output_tracebench_dir=tmp_tb,
        output_manifests_dir=tmp_mf,
    )
    assert len(built["dev_records"]) + len(built["test_records"]) == 89
    assert len(built["test_records"]) == 24
    assert built["level_d_report"].confirmed_migrations_count == 6
    assert built["level_c_report"].verified_level_c_count == 0
    assert len(built["sdk_registry"]) == 1227
    assert built["leakage_report"]["status"] == "PASS"

    # Quick micro-eval check on test_quarantined subset exercises evaluate_v1_5_pipeline cleanly
    subset = [
        r
        for r in built["test_records"]
        if r.record_id.startswith(("m035_iss_zaproxy", "m035_mig_github_austenstone"))
    ]
    res = evaluate_v1_5_pipeline(
        subset,
        sdk_registry=built["sdk_registry"],
        sdk_counts=built["sdk_counts"],
        level_d_report=built["level_d_report"],
        level_c_report=built["level_c_report"],
        split_name="test_quarantined_smoke",
    )
    assert res["eval_report"].total_records == len(subset)
    assert res["eligibility_report"].total_input_records == len(subset)
