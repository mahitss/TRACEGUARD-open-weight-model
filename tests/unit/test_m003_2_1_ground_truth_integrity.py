"""Adversarial Ground-Truth, Level-D Migration & Immutability Tests (M003.2.1)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.eval_harness import evaluate_v1_2_1_pipeline
from packages.dataset.migration_audit import (
    audit_historical_real_record_migration,
    run_migration_evidence_audit,
)
from packages.dataset.miner import (
    CandidateTarget,
    MiningTaskSpec,
    collect_and_verify_candidate,
    derive_real_consumer_ground_truth,
    verify_migration_commit_evidence,
)
from packages.dataset.pipeline import build_tracebench_v1_2_1_corpus
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    EvalMetricsReport,
    GroundTruthEvidence,
    GroundTruthStatus,
    MigrationMapping,
    RealConsumerBenchmarkRecord,
    ReferenceStatus,
    SpecOriginClassification,
    TraceBenchRecord,
)


class _MockGitHub:
    """Offline deterministic GitHub mock for migration verification adversarial cases."""

    def __init__(self, json_map: dict[str, Any], files: dict[tuple[str, str, str], bytes]) -> None:
        self._json_map = json_map
        self._files = files

    def get_json(self, path: str) -> Any:
        if path not in self._json_map:
            raise RuntimeError(f"Mock 404 GET {path}")
        return self._json_map[path]

    def fetch_file_bytes(self, repo_slug: str, commit_sha: str, file_path: str) -> bytes:
        key = (repo_slug, commit_sha.lower(), file_path)
        if key not in self._files:
            raise RuntimeError(f"Mock 404 file {key}")
        return self._files[key]


def _old_and_new_specs() -> tuple[bytes, bytes, dict[str, Any], dict[str, Any]]:
    old_d = {
        "openapi": "3.0.3",
        "info": {"title": "PayAPI", "version": "1.0.0"},
        "paths": {
            "/v1/legacy_usage": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/v1/meter_events": {"post": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    new_d = {
        "openapi": "3.0.3",
        "info": {"title": "PayAPI", "version": "2.0.0"},
        "paths": {
            "/v1/meter_events": {"post": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    return json.dumps(old_d).encode(), json.dumps(new_d).encode(), old_d, new_d


def _valid_mapping(**overrides: Any) -> MigrationMapping:
    base: dict[str, Any] = {
        "mapping_id": "map_legacy_to_meter",
        "old_api_family": "pay_v1",
        "new_api_family": "pay_v1",
        "old_operation_method": "POST",
        "old_operation_path": "/v1/legacy_usage",
        "new_operation_method": "POST",
        "new_operation_path": "/v1/meter_events",
        "evidence_source": "spec_pair_deprecation_notice",
        "verification_status": "VALIDATED",
    }
    base.update(overrides)
    return MigrationMapping(**base)


def _valid_confirmed_migration_payload() -> dict[str, Any]:
    b_sha = "3" * 64
    a_sha = "4" * 64
    parent_sha = "a" * 40
    mig_sha = "b" * 40
    return {
        "record_id": "m032_valid_mig_py",
        "api_family_id": "pay_v1",
        "api_provider": "pay",
        "api_spec_repository": "payorg/openapi",
        "api_spec_commit_old": "1" * 40,
        "api_spec_commit_new": "2" * 40,
        "api_spec_file_old": "spec.json",
        "api_spec_file_new": "spec.json",
        "api_spec_sha256_old": "5" * 64,
        "api_spec_sha256_new": "6" * 64,
        "consumer_repository": "apporg/client",
        "consumer_commit": parent_sha,
        "before_migration_commit": parent_sha,
        "migration_commit": mig_sha,
        "migration_evidence_url": f"https://github.com/apporg/client/commit/{mig_sha}",
        "migration_mapping": _valid_mapping().model_dump(),
        "consumer_file_path": "src/usage.py",
        "consumer_file_sha256": b_sha,
        "consumer_language": "python",
        "consumer_origin_classification": ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
        "spec_origin_classification": SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        "license_spdx": "MIT",
        "spec_license_spdx": "MIT",
        "consumer_license_spdx": "MIT",
        "license_evidence_url": "https://github.com/apporg/client/blob/main/LICENSE",
        "attribution_notice": "apporg/client (MIT)",
        "evolution_category": "removed_endpoint_with_migration",
        "ground_truth_status": GroundTruthStatus.CONFIRMED_MIGRATION,
        "ground_truth_evidence": GroundTruthEvidence(
            level_a_structural_change="POST /v1/legacy_usage removed",
            level_b_consumer_impact="AST matched POST /v1/legacy_usage in src/usage.py",
            level_d_observed_migration=(
                f"Commit {mig_sha[:12]} transitioned POST /v1/legacy_usage -> POST /v1/meter_events"
            ),
            evidence_level_achieved="A_B_D_MIGRATION",
            limitations=["Static AST migration verification only; zero third-party code run."],
            old_operation_method="POST",
            old_operation_path="/v1/legacy_usage",
            new_operation_method="POST",
            new_operation_path="/v1/meter_events",
            before_file_sha256=b_sha,
            after_file_sha256=a_sha,
            before_reference_line_start=4,
            before_reference_line_end=4,
            after_reference_line_start=4,
            after_reference_line_end=4,
            before_reference_excerpt="requests.post('https://api.pay.test/v1/legacy_usage')",
            after_reference_excerpt="requests.post('https://api.pay.test/v1/meter_events')",
            migration_mapping_id="map_legacy_to_meter",
            migration_verification_status="VERIFIED_STRICT_TRANSITION",
        ),
        "confidence_level": ConfidenceLevel.HIGH,
        "execution_evidence_scope": "none",
        "split": "dev_train",
        "collection_timestamp": "2026-12-08T00:00:00+00:00",
        "excerpt_file_path": "out/src/usage.py",
        "excerpt_start_line": 1,
        "excerpt_end_line": 4,
        "excerpt_sha256": b_sha,
        "scoped_old_spec_file": "v1.json",
        "scoped_new_spec_file": "v2.json",
        "scoped_old_spec_sha256": "7" * 64,
        "scoped_new_spec_sha256": "8" * 64,
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "required_evidence_pointers": ["POST /v1/legacy_usage", "usage.py"],
    }


def test_adversarial_schema_rejects_invalid_and_contradictory_migration_claims() -> None:
    # 1. Valid strict migration passes cleanly
    valid_rec = RealConsumerBenchmarkRecord(**_valid_confirmed_migration_payload())
    assert valid_rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION

    # 2. Unchanged before/after file hashes rejected
    ev_same = dict(valid_rec.ground_truth_evidence.model_dump())
    ev_same["after_file_sha256"] = "3" * 64
    with pytest.raises(ValueError, match="before_file_sha256 != after_file_sha256"):
        GroundTruthEvidence(**ev_same)

    # 3. Empty evidence excerpt rejected
    ev_empty_ex = dict(valid_rec.ground_truth_evidence.model_dump())
    ev_empty_ex["after_reference_excerpt"] = "   "
    with pytest.raises(ValueError, match="after_reference_excerpt"):
        GroundTruthEvidence(**ev_empty_ex)

    # 4. Invalid line range (end < start) rejected
    ev_bad_lines = dict(valid_rec.ground_truth_evidence.model_dump())
    ev_bad_lines["before_reference_line_start"] = 10
    ev_bad_lines["before_reference_line_end"] = 5
    with pytest.raises(ValueError, match="before_reference_line_end"):
        GroundTruthEvidence(**ev_bad_lines)

    # 5. Contradictory mapping (identical old and replacement operations) rejected
    with pytest.raises(ValueError, match="contradictory"):
        _valid_mapping(new_operation_method="POST", new_operation_path="/v1/legacy_usage")

    # 6. Contradictory mapping between record and ground_truth_evidence rejected
    p_contra = _valid_confirmed_migration_payload()
    p_contra["migration_mapping"] = _valid_mapping(new_operation_path="/v1/other").model_dump()
    with pytest.raises(ValueError, match="contradictory migration_mapping"):
        RealConsumerBenchmarkRecord(**p_contra)

    # 7. Incorrect SHA-256 (before_file_sha256 != consumer_file_sha256) rejected
    p_sha = _valid_confirmed_migration_payload()
    p_sha["consumer_file_sha256"] = "9" * 64
    with pytest.raises(ValueError, match="before_file_sha256 must match"):
        RealConsumerBenchmarkRecord(**p_sha)

    # 8. Incorrect parent commit (equal to migration commit) rejected
    p_parent = _valid_confirmed_migration_payload()
    p_parent["before_migration_commit"] = p_parent["migration_commit"]
    with pytest.raises(ValueError, match="distinct before_migration_commit"):
        RealConsumerBenchmarkRecord(**p_parent)

    # 9. Confirmed migration with only Level A and B evidence rejected
    p_ab_only = _valid_confirmed_migration_payload()
    p_ab_only["ground_truth_evidence"] = GroundTruthEvidence(
        level_a_structural_change="POST /v1/legacy_usage removed",
        level_b_consumer_impact="AST matched",
        level_d_observed_migration="Commit text only without A_B_D_MIGRATION proof",
        evidence_level_achieved="A_PLUS_B_STATIC",
        limitations=["Static only"],
    )
    with pytest.raises(ValueError, match="A_B_D_MIGRATION"):
        RealConsumerBenchmarkRecord(**p_ab_only)

    # 10. Level-D migration cannot satisfy CONFIRMED_BREAKING (H-03 conflation blocked)
    p_conflate = _valid_confirmed_migration_payload()
    p_conflate["ground_truth_status"] = GroundTruthStatus.CONFIRMED_BREAKING
    with pytest.raises(ValueError, match=r"level_c_observed_breakage|A_B_C_BREAKAGE"):
        RealConsumerBenchmarkRecord(**p_conflate)

    # 11. CONFIRMED_NON_BREAKING rejected when static analysis incomplete or unsupported
    p_nb = _valid_confirmed_migration_payload()
    p_nb.update(
        {
            "ground_truth_status": GroundTruthStatus.CONFIRMED_NON_BREAKING,
            "expected_breaking": False,
            "expected_consumer_impact": ReferenceStatus.ANALYSIS_UNSUPPORTED,
            "ground_truth_evidence": GroundTruthEvidence(
                level_a_structural_change="additive",
                level_b_consumer_impact="unsupported dynamic call",
                evidence_level_achieved="A_PLUS_B_STATIC",
                limitations=["incomplete"],
                analysis_complete=False,
            ),
        }
    )
    with pytest.raises(ValueError, match="incomplete or unsupported"):
        RealConsumerBenchmarkRecord(**p_nb)

    # 12. TraceBenchRecord also fails closed on unvalidated migration provenance
    tb_bad = valid_rec.to_tracebench_record().model_dump()
    tb_bad["migration_mapping"] = _valid_mapping(verification_status="UNVERIFIED").model_dump()
    with pytest.raises(ValueError, match="VALIDATED migration_mapping"):
        TraceBenchRecord(**tb_bad)


def test_adversarial_migration_verifier_downgrades_and_rejects_weak_evidence(
    tmp_path: Path,
) -> None:
    old_bytes, new_bytes, old_d, new_d = _old_and_new_specs()
    parent_sha = "a" * 40
    mig_sha = "b" * 40
    old_py = b'import requests\nrequests.post("https://x.test/v1/legacy_usage")\n'
    new_py = b'import requests\nrequests.post("https://x.test/v1/meter_events")\n'
    wrong_method_py = b'import requests\nrequests.get("https://x.test/v1/meter_events")\n'
    wrong_path_py = b'import requests\nrequests.post("https://x.test/v1/completely_other")\n'
    wrapper_only_py = (
        b"import requests\n"
        b"def call_api(p): return requests.post(f'https://x.test/v1/{p}')\n"
        b"# Migrate usage_records -> meter_events!\n"
    )
    wrapper_after_py = (
        b"import requests\n"
        b"def call_api(p): return requests.post(f'https://x.test/v1/{p}')\n"
        b"# Migrated cleanly to meter_events\n"
    )

    def _mk_client(
        before_content: bytes,
        after_content: bytes,
        *,
        files_list: list[str] | None = None,
        msg: str = "Migrate usage_records to meter_events",
    ) -> _MockGitHub:
        return _MockGitHub(
            json_map={
                "repos/payorg/openapi": {
                    "full_name": "payorg/openapi",
                    "fork": False,
                    "license": {"spdx_id": "MIT"},
                },
                "repos/payorg/openapi/license": {
                    "license": {"spdx_id": "MIT"},
                    "html_url": "https://u/l",
                },
                "repos/apporg/client": {
                    "full_name": "apporg/client",
                    "fork": False,
                    "license": {"spdx_id": "MIT"},
                },
                "repos/apporg/client/license": {
                    "license": {"spdx_id": "MIT"},
                    "html_url": "https://u/l2",
                },
                f"repos/apporg/client/commits/{mig_sha}": {
                    "sha": mig_sha,
                    "parents": [{"sha": parent_sha}],
                    "commit": {"message": msg},
                    "files": [{"filename": f} for f in (files_list or ["src/usage.py"])],
                },
            },
            files={
                ("apporg/client", parent_sha, "src/usage.py"): before_content,
                ("apporg/client", mig_sha, "src/usage.py"): after_content,
            },
        )

    # A. Fake commit message / wrapper-only AST (matched_refs before=0 -> after=0)
    # MUST downgrade to UNCERTAIN even if caller tries passing verification_status="VALIDATED"!
    res_fake = verify_migration_commit_evidence(
        _mk_client(wrapper_only_py, wrapper_after_py),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(verification_status="VALIDATED"),
    )
    assert res_fake.verified_migration is False
    assert res_fake.old_operation_verified is False
    assert res_fake.new_operation_verified is False
    assert res_fake.mapping is not None and res_fake.mapping.verification_status == "UNVERIFIED"
    gt_status, conf, ev_lvl, abstain = derive_real_consumer_ground_truth(
        diff_breaking_count=1,
        exp_cat=ChangeCategory.BREAKING,
        exp_impact=ReferenceStatus.POSSIBLE_REFERENCE,
        migration_res=res_fake,
    )
    assert (gt_status, conf, ev_lvl, abstain) == (
        GroundTruthStatus.UNCERTAIN,
        ConfidenceLevel.LOW,
        "A_ONLY",
        True,
    )

    # B. Unchanged before/after files -> REJECTED_INVALID_MIGRATION
    res_same = verify_migration_commit_evidence(
        _mk_client(old_py, old_py),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(),
    )
    assert res_same.git_integrity_ok is False
    assert res_same.verification_status == "REJECTED_INVALID_MIGRATION"

    # C. Wrong source file (not in commit's modified files) -> REJECTED_INVALID_MIGRATION
    res_file = verify_migration_commit_evidence(
        _mk_client(old_py, new_py, files_list=["README.md"]),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(),
    )
    assert res_file.git_integrity_ok is False

    # D. Wrong HTTP method on replacement (GET vs mapped POST) -> not confirmed
    res_method = verify_migration_commit_evidence(
        _mk_client(old_py, wrong_method_py),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(),
    )
    assert res_method.verified_migration is False
    assert res_method.old_operation_verified is True
    assert res_method.new_operation_verified is False

    # E. Wrong replacement endpoint -> not confirmed (downgraded to POSSIBLE_BREAKING)
    res_ep = verify_migration_commit_evidence(
        _mk_client(old_py, wrong_path_py),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(),
    )
    assert res_ep.verified_migration is False
    gt_ep, _, _, _ = derive_real_consumer_ground_truth(
        diff_breaking_count=1,
        exp_cat=ChangeCategory.BREAKING,
        exp_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        migration_res=res_ep,
    )
    assert gt_ep == GroundTruthStatus.POSSIBLE_BREAKING

    # F. Old reference absent at parent while new exists -> not confirmed
    res_no_old = verify_migration_commit_evidence(
        _mk_client(wrong_path_py, new_py),
        repo_slug="apporg/client",
        migration_commit=mig_sha,
        file_path="src/usage.py",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        spec_dict=old_d,
        new_spec_dict=new_d,
        language="python",
        migration_mapping=_valid_mapping(),
    )
    assert res_no_old.verified_migration is False
    assert res_no_old.old_operation_verified is False
    assert res_no_old.new_operation_verified is True

    # G. End-to-end collection on wrapper-only migration degrades cleanly to UNCERTAIN
    task = MiningTaskSpec(
        family_id="pay_v1",
        api_provider="pay",
        api_spec_repository="payorg/openapi",
        api_spec_commit_old="1" * 40,
        api_spec_commit_new="2" * 40,
        api_spec_file_old="spec.json",
        api_spec_file_new="spec.json",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        evolution_category="removed_endpoint_with_migration",
        default_split="dev_train",
        description="Migration downgrade check",
    )
    rec_d, out_d = collect_and_verify_candidate(
        _mk_client(wrapper_only_py, wrapper_after_py),
        spec_task=task,
        candidate=CandidateTarget(
            record_id="m032_mig_wrapper_downgrade",
            family_id="pay_v1",
            consumer_repository="apporg/client",
            consumer_file_path="src/usage.py",
            migration_commit=mig_sha,
            migration_mapping=_valid_mapping(verification_status="VALIDATED"),
        ),
        old_spec_full_bytes=old_bytes,
        new_spec_full_bytes=new_bytes,
        output_dir=tmp_path / "downgrade_out",
    )
    assert rec_d is not None and out_d.outcome == "ACCEPTED"
    assert rec_d.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec_d.confidence_level == ConfidenceLevel.LOW
    assert rec_d.expected_abstain is True


def test_m003_2_1_migration_audit_immutability_and_reproducibility(tmp_path: Path) -> None:
    # 1. Run independent offline migration audit
    recs, audit = run_migration_evidence_audit(cache_dir=None)
    assert len(recs) == 22
    assert audit.original_v1_2_record_count == 66
    assert audit.total_migration_candidates_audited == 11
    assert audit.confirmed_migrations_count == 0
    assert audit.downgraded_count == 1
    assert audit.rejected_count == 10
    assert audit.uncertain_count == 0
    assert (
        audit.confirmed_migrations_count
        + audit.downgraded_count
        + audit.rejected_count
        + audit.uncertain_count
        == audit.total_migration_candidates_audited
    )
    assert audit.final_ground_truth_status_counts.get("UNCERTAIN") == 1
    assert len({e.record_id for e in audit.entries}) == audit.total_migration_candidates_audited
    wplevy_entry = next(
        e for e in audit.entries if e.record_id == "m032_mig_stripe_wplevy_dottiedeeds_js"
    )
    assert wplevy_entry.verification_outcome == "DOWNGRADED"
    assert wplevy_entry.final_ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert wplevy_entry.final_confidence_level == ConfidenceLevel.LOW

    # Direct single-record historical audit also rejects CONFIRMED_MIGRATION cleanly
    raw_lines = [
        json.loads(line)
        for line in Path("data/tracebench/real_oss_consumers_v1_2.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    wplevy_raw = next(
        r for r in raw_lines if r["record_id"] == "m032_mig_stripe_wplevy_dottiedeeds_js"
    )
    clean_w, _ = audit_historical_real_record_migration(
        wplevy_raw, case_root=Path("data/tracebench/real_oss_consumers_v1_2"), cache_dir=None
    )
    assert clean_w.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert clean_w.expected_abstain is True

    # 2. Verify historical v1.0, v1.1, and v1.2 source artifacts remain untouched (OS-neutral LF)
    def _lf_sha256(path: Path) -> str:
        return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    assert (
        _lf_sha256(Path("data/manifests/baseline_eval_report.json"))
        == "f0f45c6e2c83a4de33621b2ad7519cba958345e3ee707e21189561c663ae92b1"
    )
    assert (
        _lf_sha256(Path("data/manifests/baseline_eval_report_v1_1.json"))
        == "4e825961b9e8805f588a240e5cf289c2e938dadc7d532f707b0ad581b7f59e30"
    )
    assert (
        _lf_sha256(Path("data/manifests/baseline_eval_report_v1_2.json"))
        == "ef0d7f9ab7ddc7ee363246ca9aeed09b7d16e5e184bcb1866a059c433bd531b7"
    )
    assert (
        _lf_sha256(Path("data/tracebench/real_oss_consumers_v1_2.jsonl"))
        == "5c6a5326acdb2a85798e787d3b8e3315ae92a9a13d36ab00e98baea7e29c82ce"
    )

    # 3. Verify offline reproducibility of v1.2.1 build, denominator partition, and cohort counts
    rebuilt_manifest = build_tracebench_v1_2_1_corpus(
        output_dir=tmp_path,
        fetch_upstream=False,
        verify_licenses_live=False,
    )
    assert rebuilt_manifest["leakage_status"] == "PASS"
    assert rebuilt_manifest["total_records"] == 66
    dev_recs = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_dev_v1_2_1.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    test_recs = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_test_quarantined_v1_2_1.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    rebuilt_eval = evaluate_v1_2_1_pipeline(
        dev_recs + test_recs,
        split_name="all",
        migration_audit=audit,
    )
    committed_eval = EvalMetricsReport.model_validate_json(
        Path("data/manifests/baseline_eval_report_v1_2_1.json").read_text(encoding="utf-8")
    )
    assert rebuilt_eval.total_records == 62
    assert rebuilt_eval.skipped_unpaired_records == 4
    assert rebuilt_eval.structural_rules_metrics == committed_eval.structural_rules_metrics
    assert rebuilt_eval.static_consumer_metrics == committed_eval.static_consumer_metrics
    assert rebuilt_eval.evidence_metrics == committed_eval.evidence_metrics
    assert rebuilt_eval.cohort_breakdown["real_source_observed_migration"].total_records == 0
    assert rebuilt_eval.cohort_breakdown["real_source_observed_breakage"].total_records == 0
    assert rebuilt_eval.cohort_breakdown["real_source_possible_migration"].total_records == 0
    assert rebuilt_eval.cohort_breakdown["uncertain_and_unverified"].total_records == 6
    assert (
        sum(c.total_records for c in rebuilt_eval.cohort_breakdown.values())
        == rebuilt_eval.total_records
    )
