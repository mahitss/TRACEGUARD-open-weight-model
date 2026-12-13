"""M003.6 Independent Held-Out Evidence, Freeze, Trust Governance & Generalization Tests.

Covers:
1. Forged source evidence and altered SHA-256 / Git blob SHA-1 hashes.
2. Invalid / untrusted / revoked DSSE Ed25519 signers under Level-C trust policy.
3. Cross-provider, consumer author/org, and issue/PR identity leakage across splits.
4. Duplicate migration pair / mapping / commit overlap detection.
5. Incorrect operation identities (HTTP GET vs POST) and partial migrations.
6. Conflicting / duplicate SDK mappings, integrity tampering & non-migration disclaimers.
7. Held-out post-freeze tampering failing closed before evaluation.
8. Missing evidence downgrades & undefined zero-denominator metrics (0/0 -> null).
9. Split-scoped Level-C/D evaluation metrics (zero cross-split dev_train->test leakage).
10. Historical v1.0-v1.5.2 immutability & verified v1.6 artifact reconciliation.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.attestation import (
    DEFAULT_PRODUCTION_TRUST_POLICY,
    generate_ephemeral_test_signer,
    sign_capture_attestation,
    verify_capture_attestation,
)
from packages.dataset.eval_harness import metric_count
from packages.dataset.eval_v1_6 import evaluate_v1_6_pipeline
from packages.dataset.freeze import (
    ALL_HISTORICAL_IMMUTABLE_FILES,
    build_heldout_freeze_manifest,
    compute_all_historical_digests,
    verify_heldout_freeze,
)
from packages.dataset.github_client import git_blob_sha1_hex, sha256_hex
from packages.dataset.leakage import (
    V1_6_LEAKAGE_DIMENSIONS,
    audit_no_leakage_v1_6,
)
from packages.dataset.level_c_verifier import LevelCAuditReport, verify_level_c_breakage
from packages.dataset.level_d_verifier import (
    LevelDAuditV2Report,
    LevelDCandidateInput,
    verify_level_d_migration_strict,
)
from packages.dataset.pipeline_v1_6 import load_and_verify_v1_6_sdk_registry
from packages.dataset.sdk_registry import (
    audit_sdk_registry_v1_6,
    build_sdk_mapping_registry,
    deduplicate_sdk_registry_entries,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    CaptureTrustPolicy,
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    EmpiricalEvidenceLevel,
    FailureArtifactKind,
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


def _sample_record(
    *,
    record_id: str,
    split: str,
    provider_id: str,
    api_family_id: str,
    consumer_repo_id: str,
    migration_commit: str = "",
    migration_evidence_url: str = "",
    mapping_id: str = "",
    old_op: str = "GET /v1/legacy",
    new_op: str = "GET /v1/modern",
    is_synthetic: bool = False,
) -> TraceBenchRecord:
    mig_map: MigrationMapping | None = None
    if migration_commit:
        old_m, old_p = old_op.split(" ", 1)
        new_m, new_p = new_op.split(" ", 1)
        mig_map = MigrationMapping(
            mapping_id=mapping_id or f"map_{record_id}",
            old_api_family=api_family_id,
            new_api_family=api_family_id,
            old_operation_method=old_m,
            old_operation_path=old_p,
            new_operation_method=new_m,
            new_operation_path=new_p,
            evidence_source=migration_evidence_url or f"commit:{migration_commit}",
            verification_status="VALIDATED",
        )
    return TraceBenchRecord(
        record_id=record_id,
        dataset_version="v1.6",
        split=split,  # type: ignore[arg-type]
        provider_id=provider_id,
        api_family_id=api_family_id,
        old_spec_uri=f"fixtures/{api_family_id}/v1.json",
        new_spec_uri=f"fixtures/{api_family_id}/v2.json",
        old_spec_sha256=hashlib.sha256(f"{api_family_id}-v1".encode()).hexdigest(),
        new_spec_sha256=hashlib.sha256(f"{api_family_id}-v2".encode()).hexdigest(),
        consumer_repo_id=consumer_repo_id,
        consumer_language="python",
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        label_provenance=(
            "human_reviewed_execution_unverified"
            if is_synthetic
            else "real_source_static_verified"
        ),
        is_synthetic=is_synthetic,
        spec_origin_classification=(
            SpecOriginClassification.SYNTHETIC_AUTHORED
            if is_synthetic
            else SpecOriginClassification.DIRECT_SOURCE_EXTRACT
        ),
        consumer_origin_classification=(
            ConsumerOriginClassification.SYNTHETIC_AUTHORED
            if is_synthetic
            else ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT
        ),
        migration_commit=migration_commit,
        migration_evidence_url=migration_evidence_url,
        migration_mapping_id=mapping_id,
        migration_mapping=mig_map,
        license_spdx="MIT",
        provenance_attributes=(
            [ProvenanceAttribute.SYNTHETIC_AUTHORED]
            if is_synthetic
            else [ProvenanceAttribute.REAL_SOURCE_DERIVED, ProvenanceAttribute.LICENSE_VERIFIED]
        ),
    )


def test_m003_6_heldout_freeze_and_post_freeze_tamper_fails_closed(tmp_path: Path) -> None:
    """Post-freeze edits to dev/held-out JSONL, evidence files, or locks must fail closed."""
    dev_p = tmp_path / "dev.jsonl"
    test_p = tmp_path / "test.jsonl"
    b16 = tmp_path / "bundle_v1_6"
    b15 = tmp_path / "bundle_v1_5"
    (b16 / "case_x").mkdir(parents=True)
    b15.mkdir(parents=True)
    dev_p.write_text('{"id":"dev1"}\n', encoding="utf-8")
    test_p.write_text('{"id":"test1"}\n', encoding="utf-8")
    ev_file = b16 / "case_x" / "consumer.py"
    ev_file.write_text("import requests\nrequests.get('https://api.test/v1')\n", encoding="utf-8")

    freeze_out = tmp_path / "freeze.json"
    fm = build_heldout_freeze_manifest(
        dev_jsonl_path=dev_p,
        test_jsonl_path=test_p,
        bundle_v1_6_root=b16,
        bundle_v1_5_root=b15,
        repo_root=tmp_path,
        output_path=freeze_out,
        include_historical_pins=False,
    )
    assert fm.analyzer_code_frozen is True
    assert fm.rule_tuning_prohibited is True
    assert fm.model_training_gate == "NO-GO / FROZEN"

    ok, _sha, _ = verify_heldout_freeze(
        freeze_out,
        dev_jsonl_path=dev_p,
        test_jsonl_path=test_p,
        repo_root=tmp_path,
        verify_historical_immutability=False,
    )
    assert ok is True

    # Mutate an individual frozen consumer source artifact -> must fail closed
    ev_file.write_text("import requests\nrequests.post('https://tampered')\n", encoding="utf-8")
    with pytest.raises(LeakageDetectedError, match=r"integrity violation"):
        verify_heldout_freeze(
            freeze_out,
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            repo_root=tmp_path,
            verify_historical_immutability=False,
        )
    ev_file.write_text("import requests\nrequests.get('https://api.test/v1')\n", encoding="utf-8")

    test_p.write_text('{"id":"test1_tampered"}\n', encoding="utf-8")
    with pytest.raises(LeakageDetectedError, match=r"held-out test_quarantined split mutated"):
        verify_heldout_freeze(
            freeze_out,
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            repo_root=tmp_path,
            verify_historical_immutability=False,
        )

    # Restore test_p, mutate dev_p
    test_p.write_text('{"id":"test1"}\n', encoding="utf-8")
    dev_p.write_text('{"id":"dev1_tampered"}\n', encoding="utf-8")
    with pytest.raises(LeakageDetectedError, match=r"dev split mutated"):
        verify_heldout_freeze(
            freeze_out,
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            repo_root=tmp_path,
            verify_historical_immutability=False,
        )

    # Restore dev_p, unlock analyzer_code_frozen flag -> must fail closed
    dev_p.write_text('{"id":"dev1"}\n', encoding="utf-8")
    unlocked = json.loads(freeze_out.read_text(encoding="utf-8"))
    unlocked["analyzer_code_frozen"] = False
    freeze_out.write_text(json.dumps(unlocked, indent=2), encoding="utf-8")
    with pytest.raises(SecurityViolationError, match=r"lock analyzer rules"):
        verify_heldout_freeze(
            freeze_out,
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            repo_root=tmp_path,
            verify_historical_immutability=False,
        )


def test_m003_6_real_freeze_manifest_and_eval_blocks_on_tamper(tmp_path: Path) -> None:
    """Real v1.6 freeze manifest verifies on disk; evaluate_v1_6_pipeline aborts on tamper."""
    real_freeze = Path("data/manifests/tracebench_v1_6_freeze_manifest.json")
    assert real_freeze.exists()
    ok, sha, _ = verify_heldout_freeze(real_freeze)
    assert ok is True
    assert len(sha) == 64

    tampered_test = tmp_path / "tampered_test.jsonl"
    tampered_test.write_text('{"tampered":true}\n', encoding="utf-8")

    dummy_d = LevelDAuditV2Report(
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=0,
        confirmed_migrations_count=0,
        downgraded_count=0,
        rejected_count=0,
        uncertain_count=0,
        incomplete_count=0,
        source_retrieval_failures_count=0,
        partial_migration_count=0,
        entries=[],
    )
    dummy_c = LevelCAuditReport(
        audit_version="v1.6",
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=0,
        verified_level_c_count=0,
        downgraded_uncertain_count=0,
        rejected_count=0,
        counts_by_artifact_kind={},
        counts_by_authenticity_status={},
        entries=[],
    )
    with pytest.raises(LeakageDetectedError):
        evaluate_v1_6_pipeline(
            [],
            sdk_registry=[],
            sdk_counts={},
            level_d_report=dummy_d,
            level_d_split_map={},
            level_c_report=dummy_c,
            level_c_split_map={},
            freeze_manifest_path=real_freeze,
            dev_jsonl_path=Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
            test_jsonl_path=tampered_test,
        )


def test_m003_6_24_dimension_leakage_isolation_and_adversarial_overlaps() -> None:
    """24-dim audit enforces provider, author/org, issue/PR, duplicate migration, and freeze."""
    assert len(V1_6_LEAKAGE_DIMENSIONS) == 24

    clean = [
        _sample_record(
            record_id="r_train",
            split="dev_train",
            provider_id="stripe",
            api_family_id="stripe_f1",
            consumer_repo_id="org-alpha/app-1",
            migration_commit="a" * 40,
            migration_evidence_url="https://github.com/org-alpha/app-1/commit/" + "a" * 40,
            mapping_id="map_1",
            old_op="POST /v1/old_a",
            new_op="POST /v1/new_a",
        ),
        _sample_record(
            record_id="r_val",
            split="dev_val",
            provider_id="openai",
            api_family_id="openai_f1",
            consumer_repo_id="org-beta/app-2",
        ),
        _sample_record(
            record_id="r_test",
            split="test_quarantined",
            provider_id="slack",
            api_family_id="slack_f1",
            consumer_repo_id="org-gamma/app-3",
        ),
    ]
    res = audit_no_leakage_v1_6(clean, freeze_verified=True, freeze_manifest_sha256="b" * 64)
    assert res["status"] == "PASS"
    assert res["dimensions_count"] == 24
    assert res["provider_disjoint_across_splits"] is True

    # Freeze bypassed -> fail closed
    with pytest.raises(LeakageDetectedError, match=r"Held-out freeze verification failed"):
        audit_no_leakage_v1_6(clean, freeze_verified=False)

    # Cross-provider leakage (dev_train vs test_quarantined)
    prov_leak = [
        clean[0],
        clean[1],
        _sample_record(
            record_id="r_test_prov",
            split="test_quarantined",
            provider_id="stripe",
            api_family_id="stripe_f_held",
            consumer_repo_id="org-gamma/app-3",
        ),
    ]
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_6(prov_leak, freeze_verified=True)

    # Consumer author/org overlap across splits (org-alpha in dev_train AND test_quarantined)
    org_leak = [
        clean[0],
        clean[1],
        _sample_record(
            record_id="r_test_org",
            split="test_quarantined",
            provider_id="slack",
            api_family_id="slack_f2",
            consumer_repo_id="org-alpha/different-repo",
        ),
    ]
    with pytest.raises(LeakageDetectedError, match=r"leakage detected across splits"):
        audit_no_leakage_v1_6(org_leak, freeze_verified=True)

    # Issue/PR identity overlap across splits
    issue_leak = [
        clean[0],
        clean[1],
        _sample_record(
            record_id="r_test_iss",
            split="test_quarantined",
            provider_id="slack",
            api_family_id="slack_f3",
            consumer_repo_id="org-delta/app-4",
            migration_commit="c" * 40,
            migration_evidence_url="https://github.com/org-alpha/app-1/commit/" + "a" * 40,
            mapping_id="map_2",
            old_op="GET /old_b",
            new_op="GET /new_b",
        ),
    ]
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_6(issue_leak, freeze_verified=True)

    # Duplicate migration pair across splits (shared mapping_id & operation-pair signature)
    r_mig_dup = _sample_record(
        record_id="r_test_mig",
        split="test_quarantined",
        provider_id="slack",
        api_family_id="slack_f4",
        consumer_repo_id="org-epsilon/app-5",
        migration_commit="d" * 40,
        migration_evidence_url="https://github.com/org-epsilon/app-5/commit/" + "d" * 40,
        mapping_id="map_unique",
        old_op="POST /v1/old_a",
        new_op="POST /v1/new_a",
    )
    assert r_mig_dup.migration_mapping is not None
    r_mig_dup = r_mig_dup.model_copy(
        update={
            "migration_mapping": r_mig_dup.migration_mapping.model_copy(
                update={"old_api_family": "stripe_f1", "new_api_family": "stripe_f1"}
            )
        }
    )
    mig_leak = [clean[0], clean[1], r_mig_dup]
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_6(mig_leak, freeze_verified=True)


def test_m003_6_level_c_forged_evidence_untrusted_and_revoked_signers() -> None:
    """Forged hashes, untrusted/revoked signers & offline Level-C archives stay UNAUTHENTICATED."""
    assert DEFAULT_PRODUCTION_TRUST_POLICY.trusted_signers == []
    assert DEFAULT_PRODUCTION_TRUST_POLICY.allow_self_asserted_signer is False

    # Sign archive with ephemeral test signer -> valid under test policy, REJECTED in production
    signer, test_policy = generate_ephemeral_test_signer("capture@example.test.invalid")
    raw_bytes = b'{"number":9,"body":"410 GET /zones/{zone_id}/firewall/rules"}'
    excerpt = "410 GET /zones/{zone_id}/firewall/rules"
    ex_sha = sha256_hex(excerpt.encode("utf-8"))
    payload = CaptureAttestationPayload(
        artifact_provider="github_issue",
        repository_identity="imtaqin/CFMobile",
        canonical_api_url="https://api.github.com/repos/imtaqin/CFMobile/issues/9",
        artifact_type=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        immutable_artifact_identity="I_kwTest9",
        http_status=200,
        retrieval_timestamp="2026-12-13T05:00:00Z",
        raw_response_sha256=sha256_hex(raw_bytes),
        comments_response_sha256=sha256_hex(b"[]"),
        canonical_extracted_content_sha256=ex_sha,
        verified_excerpt_sha256=ex_sha,
        signer_identity=signer.signer_identity,
        key_id=signer.key_id,
    )
    att = sign_capture_attestation(payload, signer)

    # 1. Production trust policy rejects untrusted/ephemeral signer fail-closed
    prod_res = verify_capture_attestation(
        att,
        trust_policy=DEFAULT_PRODUCTION_TRUST_POLICY,
    )
    assert prod_res.valid is False
    assert prod_res.recommended_status != ArtifactAuthenticityStatus.AUTHENTICATED

    # 2. Revoked anchor rejects even when key matches!
    revoked_anchor = signer.to_trust_anchor().model_copy(
        update={"revoked": True, "is_test_only": False}
    )
    rev_policy = CaptureTrustPolicy(
        policy_version="revoked-test",
        trusted_signers=[revoked_anchor],
        require_signature=True,
        allow_self_asserted_signer=False,
        allow_test_trust_roots=True,
        require_non_expired_anchor=True,
    )
    rev_res = verify_capture_attestation(att, trust_policy=rev_policy)
    assert rev_res.valid is False
    assert "revoked" in rev_res.reason.lower()

    # 3. Altered DSSE payload / signature fails verification under test trust policy
    valid_res = verify_capture_attestation(att, trust_policy=test_policy)
    assert valid_res.valid is True
    tampered_att = att.model_copy(
        update={"signature_base64": "A" * len(att.signature_base64[:-2]) + "=="}
    )
    tampered_sig_res = verify_capture_attestation(tampered_att, trust_policy=test_policy)
    assert tampered_sig_res.valid is False
    assert tampered_sig_res.recommended_status == ArtifactAuthenticityStatus.CONTRADICTORY

    # 4. Self-consistent forged SHA-256 without attestation cannot produce VERIFIED_LEVEL_C
    forged_excerpt = "HTTP 410 calling GET /v1/users on api"
    raw_forged = b'{"number":1,"body":"HTTP 410 calling GET /v1/users on api"}'
    forged_prov = LevelCArtifactProvenance(
        artifact_provider="github_issue",
        repository_identity="acme/app",
        artifact_type=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        artifact_url="https://github.com/acme/app/issues/1",
        canonical_api_url="https://api.github.com/repos/acme/app/issues/1",
        immutable_artifact_identity="I_kwForged1",
        retrieval_method="offline_unattested_bundle",
        retrieval_timestamp="2026-12-13T05:00:00Z",
        raw_response_sha256=sha256_hex(raw_forged),
        canonical_extracted_content_sha256=sha256_hex(forged_excerpt.encode("utf-8")),
        excerpt_sha256=sha256_hex(forged_excerpt.encode("utf-8")),
        content_range_or_comment_id="issue_body",
        http_status=200,
        excerpt_verified_in_retrieved_bytes=True,
        authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,  # Forged caller claim!
    )
    op = OperationIdentity(
        method="GET", path="/v1/users", normalized_path="/v1/users", canonical_key="GET /v1/users"
    )
    old_doc = {
        "openapi": "3.0.3",
        "paths": {"/v1/users": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    cand = LevelCBreakageCandidate(
        candidate_id="forged_c",
        record_id="forged_c",
        api_family_id="acme_v1",
        old_api_spec_repository="acme/spec",
        old_api_spec_commit="1" * 40,
        old_spec_sha256="2" * 64,
        new_api_spec_commit="3" * 40,
        new_spec_sha256="4" * 64,
        consumer_repository="acme/app",
        consumer_commit="5" * 40,
        consumer_file_path="app.py",
        consumer_file_sha256="6" * 64,
        consumer_language="python",
        affected_operation=op,
        failure_artifact_kind=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        failure_artifact_url="https://github.com/acme/app/issues/1",
        failure_artifact_repo="acme/app",
        failure_artifact_excerpt=forged_excerpt,
        failure_artifact_sha256=sha256_hex(forged_excerpt.encode("utf-8")),
        artifact_provenance=forged_prov,
        old_spec_dict=old_doc,
        new_spec_dict={"openapi": "3.0.3", "paths": {}},
        consumer_source_text="import requests\nrequests.get('https://api.acme.test/v1/users')\n",
    )
    res_c = verify_level_c_breakage(cand)
    assert res_c.final_level != EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE
    assert res_c.artifact_authenticity_verified is False

    # 5. Altered failure artifact bytes against claimed SHA-256 also fails fail-closed
    res_c_tamper = verify_level_c_breakage(cand, artifact_bytes=b"tampered artifact body")
    assert res_c_tamper.failure_artifact_accessible is False
    assert res_c_tamper.final_level != EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE


def test_m003_6_offline_level_c_audit_has_zero_verified() -> None:
    """All 5 offline Level-C candidates (4 Slack/GitHub + CFMobile #9) remain UNAUTHENTICATED."""
    report_p = Path("data/manifests/level_c_audit_report_v1_6.json")
    assert report_p.exists()
    data = json.loads(report_p.read_text(encoding="utf-8"))
    assert data["total_candidates_audited"] == 5
    assert data["verified_level_c_count"] == 0
    assert data["counts_by_authenticity_status"]["AUTHENTICATED"] == 0
    assert data["counts_by_authenticity_status"]["UNAUTHENTICATED"] == 5
    assert "c_m036_iss_cfmobile_firewall_ts" in {e["candidate_id"] for e in data["entries"]}


def test_m003_6_level_d_forged_hashes_wrong_op_identity_and_partial_migration() -> None:
    """Level-D rejects forged hashes, wrong GET vs POST operations, missing ops, and partials."""
    before_bytes = b"import requests\nrequests.get('https://api.example.com/channels.list')\n"
    after_bytes = b"import requests\nrequests.get('https://api.example.com/conversations.list')\n"
    partial_bytes = (
        b"import requests\n"
        b"requests.get('https://api.example.com/channels.list')\n"
        b"requests.get('https://api.example.com/conversations.list')\n"
    )
    v1_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/channels.list": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/conversations.list": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    v2_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/conversations.list": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    b_sha1, b_sha256 = git_blob_sha1_hex(before_bytes), sha256_hex(before_bytes)
    a_sha1, a_sha256 = git_blob_sha1_hex(after_bytes), sha256_hex(after_bytes)
    p_sha1, p_sha256 = git_blob_sha1_hex(partial_bytes), sha256_hex(partial_bytes)
    b_commit, a_commit = "a" * 40, "b" * 40

    def _c_fetch(_repo: str, csha: str) -> dict[str, Any]:
        return {
            "sha": a_commit if csha == a_commit else b_commit,
            "parents": [{"sha": b_commit}] if csha == a_commit else [],
            "files": [{"filename": "client.py"}],
        }

    def _make_blob_fetcher(b_raw: bytes, a_raw: bytes) -> Any:
        def _bf(_repo: str, csha: str, _fp: str) -> tuple[bytes, SourceBlobProvenance]:
            raw = b_raw if csha == b_commit else a_raw
            return (
                raw,
                SourceBlobProvenance(
                    repo_slug="org/app",
                    commit_sha=csha,
                    file_path="client.py",
                    content_sha256=sha256_hex(raw),
                    git_blob_sha1=git_blob_sha1_hex(raw),
                    byte_length=len(raw),
                    retrieval_mode="authenticated_cache",
                    authenticated_against_git_object=True,
                ),
            )

        return _bf

    valid_map = MigrationMapping(
        mapping_id="m_slack",
        old_api_family="slack_web",
        new_api_family="slack_web",
        old_operation_method="GET",
        old_operation_path="/channels.list",
        new_operation_method="GET",
        new_operation_path="/conversations.list",
        evidence_source="commit bbbb",
        verification_status="VALIDATED",  # Must be recomputed independently!
    )

    # 1. Baseline valid GET -> GET migration confirms!
    ok_cand = LevelDCandidateInput(
        record_id="valid_py_mig",
        api_family_id="slack_web",
        consumer_repository="org/app",
        before_commit=b_commit,
        migration_commit=a_commit,
        file_path="client.py",
        consumer_language="python",
        before_file_sha256=b_sha256,
        after_file_sha256=a_sha256,
        expected_before_git_blob_sha1=b_sha1,
        expected_after_git_blob_sha1=a_sha1,
        migration_evidence_url=f"https://github.com/org/app/commit/{a_commit}",
        migration_mapping=valid_map,
        old_spec_dict=v1_spec,
        new_spec_dict=v2_spec,
    )
    ent_ok, _ = verify_level_d_migration_strict(
        ok_cand,
        blob_fetcher=_make_blob_fetcher(before_bytes, after_bytes),
        commit_info_fetcher=_c_fetch,
    )
    assert ent_ok.final_ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION

    # 2. Forged SHA-256 -> REJECTED
    forged_cand = ok_cand.model_copy(update={"before_file_sha256": "0" * 64})
    ent_forged, _ = verify_level_d_migration_strict(
        forged_cand,
        blob_fetcher=_make_blob_fetcher(before_bytes, after_bytes),
        commit_info_fetcher=_c_fetch,
    )
    assert ent_forged.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION

    # 3. Wrong HTTP method (POST /conversations.list instead of GET) -> UNCERTAIN, NOT CONFIRMED
    wrong_method_map = valid_map.model_copy(update={"new_operation_method": "POST"})
    wrong_m_cand = ok_cand.model_copy(update={"migration_mapping": wrong_method_map})
    ent_wrong_m, _ = verify_level_d_migration_strict(
        wrong_m_cand,
        blob_fetcher=_make_blob_fetcher(before_bytes, after_bytes),
        commit_info_fetcher=_c_fetch,
    )
    assert ent_wrong_m.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION

    # 4. Partial migration (old endpoint still present after) -> downgraded
    partial_cand = ok_cand.model_copy(
        update={"after_file_sha256": p_sha256, "expected_after_git_blob_sha1": p_sha1}
    )
    ent_partial, bucket_p = verify_level_d_migration_strict(
        partial_cand,
        blob_fetcher=_make_blob_fetcher(before_bytes, partial_bytes),
        commit_info_fetcher=_c_fetch,
    )
    assert ent_partial.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
    assert ent_partial.is_partial_migration is True or bucket_p != "CONFIRMED"

    # 5. Missing mapping / missing evidence -> downgraded
    missing_cand = ok_cand.model_copy(update={"migration_mapping": None})
    ent_miss, _ = verify_level_d_migration_strict(
        missing_cand,
        blob_fetcher=_make_blob_fetcher(before_bytes, after_bytes),
        commit_info_fetcher=_c_fetch,
    )
    assert ent_miss.final_ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_m003_6_sdk_registry_audit_dedup_conflicts_and_tamper(tmp_path: Path) -> None:
    """Workstream D SDK registry deduplicates exact pairs, detects conflicts & tampered bytes."""
    raw_entries, deduped, audit_rep = load_and_verify_v1_6_sdk_registry(
        output_registry_path=None,
        output_audit_path=None,
    )
    assert len(raw_entries) == 1966
    assert len(deduped) == 1835
    assert audit_rep.exact_duplicate_signatures_count == 129
    assert audit_rep.conflicting_method_symbols_count == 0
    assert audit_rep.multi_symbol_same_operation_count == 159
    assert audit_rep.entries_all_commit_sha_valid is True
    assert audit_rep.entries_all_sha256_valid is True
    assert audit_rep.entries_all_git_blob_sha1_valid is True
    assert audit_rep.entries_all_excerpt_verified is True
    assert "not" in audit_rep.migration_claim_disclaimer.lower()

    # Conflicting same-symbol mapping across two distinct operations must become AMBIGUOUS
    op_a = OperationIdentity(
        method="GET", path="/v1/a", normalized_path="/v1/a", canonical_key="GET /v1/a"
    )
    op_b = OperationIdentity(
        method="POST", path="/v1/b", normalized_path="/v1/b", canonical_key="POST /v1/b"
    )
    e1 = SdkOperationMappingEntry(
        mapping_id="m1",
        sdk_ecosystem="pypi",
        sdk_package_name="demo-sdk",
        sdk_language="python",
        sdk_version="1.0.0",
        sdk_method_symbol="demo.Client.call",
        http_method="GET",
        normalized_http_path="/v1/a",
        operation_identity=op_a,
        api_family_id="demo_v1",
        source_repository="acme/demo-sdk",
        source_commit_sha="a" * 40,
        source_file_path="demo/client.py",
        source_file_sha256="b" * 64,
        git_blob_sha1="c" * 40,
        source_line_start=1,
        source_line_end=1,
        source_excerpt="def call(): pass",
        mapping_method="sdk_source_implementation",
        confidence_level=ConfidenceLevel.HIGH,
        verification_status=SdkMappingStatus.VERIFIED_DIRECT,
    )
    e2 = e1.model_copy(
        update={
            "mapping_id": "m2",
            "http_method": "POST",
            "normalized_http_path": "/v1/b",
            "operation_identity": op_b,
        }
    )
    e1_dup = e1.model_copy(update={"mapping_id": "m1_dup"})
    dedup_test, dups = deduplicate_sdk_registry_entries([e1, e1_dup])
    assert len(dedup_test) == 1 and len(dups) == 1

    built_conflict, status_counts = build_sdk_mapping_registry([e1, e2])
    assert status_counts.get(SdkMappingStatus.AMBIGUOUS.value, 0) == 2
    assert all(item.verification_status == SdkMappingStatus.AMBIGUOUS for item in built_conflict)

    # Altered source hash fails audit_sdk_registry_v1_6 fail-closed
    bad_hash_entry = raw_entries[0].model_copy(update={"source_file_sha256": "0" * 64})
    tamper_audit = audit_sdk_registry_v1_6(
        [bad_hash_entry],
        source_manifests=[
            Path("data/tracebench/real_oss_evidence_v1_5/_sdk_sources/sdk_sources_manifest.json"),
            Path(
                "data/tracebench/real_oss_evidence_v1_6/_sdk_sources/"
                "sdk_sources_manifest_v1_6.json"
            ),
        ],
        sdk_source_dirs=[
            Path("data/tracebench/real_oss_evidence_v1_5/_sdk_sources"),
            Path("data/tracebench/real_oss_evidence_v1_6/_sdk_sources"),
        ],
        registry_manifest_path=tmp_path / "reg.json",
        output_path=tmp_path / "tamper_audit.json",
    )
    assert tamper_audit.entries_all_git_blob_sha1_valid is False
    assert bad_hash_entry.mapping_id in tamper_audit.failed_entry_ids


def test_m003_6_undefined_denominators_split_scoping_and_stratum_isolation() -> None:
    """Zero-denominator metrics must stay UNDEFINED_ZERO_DENOMINATOR and test reports isolated."""
    m_undef = metric_count(0, 0)
    assert m_undef.numerator == 0
    assert m_undef.denominator == 0
    assert m_undef.value is None
    assert m_undef.status == "UNDEFINED_ZERO_DENOMINATOR"

    manifests = Path("data/manifests")
    test_rep = json.loads((manifests / "eval_report_v1_6_test_quarantined.json").read_text("utf-8"))
    train_rep = json.loads((manifests / "eval_report_v1_6_dev_train.json").read_text("utf-8"))
    val_rep = json.loads((manifests / "eval_report_v1_6_dev_val.json").read_text("utf-8"))
    readiness = json.loads((manifests / "m003_6_readiness_report.json").read_text("utf-8"))
    cross_prov = json.loads(
        (manifests / "cross_provider_evidence_audit_v1_6.json").read_text("utf-8")
    )

    # Split-scoped Level-D & Level-C isolation (replaces v1.5's cross-split 6/10 bug!)
    assert train_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["numerator"] == 6
    assert train_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["denominator"] == 7
    assert val_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["numerator"] == 0
    assert val_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["denominator"] == 1
    assert test_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["numerator"] == 1
    assert test_rep["split_scoped_level_d_metrics"]["confirmed_migration_rate"]["denominator"] == 9

    # Undefined 0/0 precision stays None + UNDEFINED_ZERO_DENOMINATOR
    assert (
        test_rep["split_scoped_level_c_metrics"]["level_c_precision"]["status"]
        == "UNDEFINED_ZERO_DENOMINATOR"
    )
    assert test_rep["split_scoped_level_c_metrics"]["level_c_precision"]["value"] is None
    assert (
        test_rep["cohort_breakdown"]["real_source_observed_breakage"]["structural_metric_counts"][
            "breaking_f1"
        ]["status"]
        == "UNDEFINED_ZERO_DENOMINATOR"
    )

    # Stratum separation & training gate
    assert set(test_rep["cohort_breakdown"].keys()) >= {
        "real_source_observed_migration",
        "real_source_observed_breakage",
        "real_source_derived_static",
        "authored_pattern_real_spec",
        "synthetic_controlled_oracle",
        "synthetic_authored",
    }
    assert readiness["model_training_gate"] == "NO-GO / FROZEN"
    assert readiness["recommended_inference_mode"] == "DeterministicOnlyProvider"
    assert readiness["budget_spent_inr"] == 0
    assert readiness["freeze_verified"] is True
    assert readiness["leakage_audit_status"] == "PASS"
    assert readiness["leakage_dimensions_count"] == 24
    assert cross_prov["provider_disjoint_across_splits"] is True
    assert cross_prov["providers_evaluated_count"] == 12
    assert all(p["mutable_head_refs_detected"] == 0 for p in cross_prov["providers"])


def test_m003_6_historical_v1_0_to_v1_5_2_artifacts_immutable() -> None:
    """All 51 historical v1.0-v1.5.2 benchmark artifacts match v1.6 pinned SHA-256 digests."""
    actual = compute_all_historical_digests()
    assert len(actual) == len(ALL_HISTORICAL_IMMUTABLE_FILES)
    v16_manifest = json.loads(
        Path("data/manifests/tracebench_v1_6_manifest.json").read_text(encoding="utf-8")
    )
    pinned = v16_manifest["historical_v1_0_to_v1_5_2_hashes"]
    assert actual == pinned
