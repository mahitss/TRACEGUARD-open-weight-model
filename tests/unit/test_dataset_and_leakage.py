"""Unit tests for TraceBench source registry, licenses, splitting, and leakage audit."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from packages.dataset.leakage import (
    audit_no_leakage,
    deduplicate_records,
    normalize_consumer_repo_id,
    split_by_api_family,
)
from packages.dataset.pipeline import build_tracebench_corpus
from packages.dataset.registry import (
    CANDIDATE_SOURCES,
    PERMISSIVE_SPDX_ALLOWLIST,
    verify_github_repo_license,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import (
    ChangeCategory,
    ProvenanceAttribute,
    ReferenceStatus,
    TraceBenchRecord,
)


def _make_record(
    rid: str, family: str, h1: str, h2: str, consumer: str, split: str = "dev_train"
) -> TraceBenchRecord:
    return TraceBenchRecord(
        record_id=rid,
        split=split,  # type: ignore[arg-type]
        api_family_id=family,
        provider_id="p1",
        license_spdx="MIT",
        label_provenance="human_reviewed_execution_unverified",
        provenance_attributes=[
            ProvenanceAttribute.SYNTHETIC_AUTHORED,
            ProvenanceAttribute.HUMAN_REVIEWED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ],
        old_spec_uri="fixture://v1.json",
        new_spec_uri="fixture://v2.json",
        old_spec_sha256=h1,
        new_spec_sha256=h2,
        consumer_repo_id=consumer,
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        required_evidence_pointers=["/v1/x"],
    )


def test_candidate_sources_are_permissive() -> None:
    assert len(CANDIDATE_SOURCES) >= 4
    for src in CANDIDATE_SOURCES:
        assert src.license_spdx in PERMISSIVE_SPDX_ALLOWLIST
        assert src.redistributable is True


def test_verify_github_license_blocks_non_permissive(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(*_args: object, **_kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={"license": {"spdx_id": "NOASSERTION"}, "path": "LICENSE"},
            request=httpx.Request("GET", "https://api.github.com/repos/org/priv/license"),
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    with pytest.raises(SecurityViolationError, match="non-allowlisted license"):
        verify_github_repo_license("org/priv")


def test_dedup_split_and_leakage_audit() -> None:
    r1 = _make_record("r1", "fam_a", "a1", "a2", "c1")
    r1_dup = _make_record("r1b", "fam_a", "a1", "a2", "c1")
    r2 = _make_record("r2", "fam_a", "a2", "a3", "c1")
    r3 = _make_record("r3", "fam_b", "b1", "b2", "c2")

    unique, dropped = deduplicate_records([r1, r1_dup, r2, r3])
    assert dropped == 1
    assert len(unique) == 3

    split_recs = split_by_api_family(unique, quarantined_families={"fam_b"}, val_families=set())
    fam_a_splits = {r.split for r in split_recs if r.api_family_id == "fam_a"}
    assert fam_a_splits == {"dev_train"}
    report = audit_no_leakage(split_recs)
    assert report["status"] == "PASS"

    leaked = [r1, r1.model_copy(update={"record_id": "r_leak", "split": "test_quarantined"})]
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage(leaked)


def test_offline_tracebench_build_reproducible(tmp_path: Path) -> None:
    manifest = build_tracebench_corpus(
        output_dir=tmp_path,
        fetch_upstream=False,
        verify_licenses_live=False,
    )
    assert manifest["leakage_status"] == "PASS"
    assert manifest["total_records"] >= 12
    assert (tmp_path / "tracebench" / "tracebench_dev.jsonl").exists()
    assert (tmp_path / "tracebench" / "tracebench_test_quarantined.jsonl").exists()
    assert (tmp_path / "manifests" / "leakage_audit.json").exists()


def test_h003_complete_pairwise_leakage_checks_and_placeholders() -> None:
    # Clean 3-way split with mixed placeholder consumer IDs passes cleanly
    clean_records = [
        _make_record("r_tr_1", "fam_train", "h1", "h2", "repo_train", split="dev_train"),
        _make_record("r_tr_p", "fam_train", "h3", "h4", "NONE", split="dev_train"),
        _make_record("r_val_1", "fam_val", "h5", "h6", "repo_val", split="dev_val"),
        _make_record("r_val_p", "fam_val", "h7", "h8", " null ", split="dev_val"),
        _make_record("r_tst_1", "fam_test", "h9", "h10", "repo_test", split="test_quarantined"),
        _make_record("r_tst_p", "fam_test", "h11", "h12", "n/a", split="test_quarantined"),
    ]
    assert normalize_consumer_repo_id("") is None
    assert normalize_consumer_repo_id("NONE") is None
    assert normalize_consumer_repo_id(" Unknown ") is None
    assert normalize_consumer_repo_id(" Client-App ") == "client-app"

    clean_audit = audit_no_leakage(clean_records)
    assert clean_audit["status"] == "PASS"
    assert clean_audit["pairs_checked"] == [
        "dev_train_vs_dev_val",
        "dev_train_vs_test_quarantined",
        "dev_val_vs_test_quarantined",
    ]

    # 1. Train/val consumer overlap (case/whitespace variant)
    tv_consumer = [
        clean_records[0],
        clean_records[2].model_copy(update={"consumer_repo_id": " Repo_Train "}),
        clean_records[4],
    ]
    with pytest.raises(LeakageDetectedError) as exc_tvc:
        audit_no_leakage(tv_consumer)
    assert exc_tvc.value.details["pairwise_overlaps"]["dev_train_vs_dev_val"][
        "consumer_overlap"
    ] == ["repo_train"]

    # 2. Train/val spec-pair overlap
    tv_pair = [
        clean_records[0],
        clean_records[2].model_copy(update={"old_spec_sha256": "h1", "new_spec_sha256": "h2"}),
        clean_records[4],
    ]
    with pytest.raises(LeakageDetectedError) as exc_tvp:
        audit_no_leakage(tv_pair)
    assert exc_tvp.value.details["pairwise_overlaps"]["dev_train_vs_dev_val"][
        "spec_pair_overlap"
    ] == ["h1:h2"]

    # 3. Dev(train)/test overlap
    dt_overlap = [
        clean_records[0],
        clean_records[2],
        clean_records[4].model_copy(update={"consumer_repo_id": "repo_train"}),
    ]
    with pytest.raises(LeakageDetectedError) as exc_dt:
        audit_no_leakage(dt_overlap)
    assert exc_dt.value.details["pairwise_overlaps"]["dev_train_vs_test_quarantined"][
        "consumer_overlap"
    ] == ["repo_train"]

    # 4. Validation/test consumer and spec-pair overlap
    vt_overlap = [
        clean_records[0],
        clean_records[2],
        clean_records[4].model_copy(
            update={
                "old_spec_sha256": "h5",
                "new_spec_sha256": "h6",
                "consumer_repo_id": "repo_val",
            }
        ),
    ]
    with pytest.raises(LeakageDetectedError) as exc_vt:
        audit_no_leakage(vt_overlap)
    vt_details = exc_vt.value.details["pairwise_overlaps"]["dev_val_vs_test_quarantined"]
    assert vt_details["spec_pair_overlap"] == ["h5:h6"]
    assert vt_details["consumer_overlap"] == ["repo_val"]

    # 5. Same family across splits (dev_train vs dev_val AND dev_val vs test)
    fam_split = [
        clean_records[0],
        clean_records[2].model_copy(update={"api_family_id": "fam_train"}),
        clean_records[4].model_copy(update={"api_family_id": "fam_train"}),
    ]
    with pytest.raises(LeakageDetectedError) as exc_fam:
        audit_no_leakage(fam_split)
    assert exc_fam.value.details["pairwise_overlaps"]["dev_train_vs_dev_val"][
        "api_family_overlap"
    ] == ["fam_train"]
    assert exc_fam.value.details["pairwise_overlaps"]["dev_val_vs_test_quarantined"][
        "api_family_overlap"
    ] == ["fam_train"]


def test_m003_1_provenance_fail_closed_without_execution_oracle_artifact() -> None:
    with pytest.raises(ValueError, match="execution_oracle_artifact"):
        TraceBenchRecord(
            record_id="bad_exec_claim",
            split="dev_train",
            api_family_id="bad_fam",
            provider_id="p1",
            license_spdx="MIT",
            label_provenance="human_reviewed_execution_verified",
            provenance_attributes=[ProvenanceAttribute.EXECUTION_VERIFIED],
            old_spec_uri="fixture://v1.json",
            new_spec_uri="fixture://v2.json",
            old_spec_sha256="x1",
            new_spec_sha256="x2",
            consumer_repo_id="c1",
            expected_breaking=True,
            expected_change_category=ChangeCategory.BREAKING,
            expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
            expected_abstain=False,
        )


def test_m003_1_spec_hash_and_template_leakage_detected() -> None:
    r_train = _make_record("r_tr", "fam_tr", "shared_hash", "tr_new", "c_tr", split="dev_train")
    r_test = _make_record(
        "r_ts", "fam_ts", "shared_hash", "ts_new", "c_ts", split="test_quarantined"
    )
    with pytest.raises(LeakageDetectedError) as exc_h:
        audit_no_leakage([r_train, r_test])
    assert exc_h.value.details["pairwise_overlaps"]["dev_train_vs_test_quarantined"][
        "spec_hash_overlap"
    ] == ["shared_hash"]

    r_tpl_tr = _make_record(
        "r_tpl1", "fam_t1", "h_t1a", "h_t1b", "c_t1", split="dev_train"
    ).model_copy(update={"required_evidence_pointers": ["GET /v1/shared_ep"]})
    r_tpl_ts = _make_record(
        "r_tpl2", "fam_t2", "h_t2a", "h_t2b", "c_t2", split="test_quarantined"
    ).model_copy(update={"required_evidence_pointers": ["GET /v1/shared_ep"]})
    with pytest.raises(LeakageDetectedError) as exc_t:
        audit_no_leakage([r_tpl_tr, r_tpl_ts])
    assert exc_t.value.details["pairwise_overlaps"]["dev_train_vs_test_quarantined"][
        "template_overlap"
    ] == ["BREAKING:get /v1/shared_ep"]

