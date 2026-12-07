"""Unit tests for TraceBench source registry, licenses, splitting, and leakage audit."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from packages.dataset.leakage import audit_no_leakage, deduplicate_records, split_by_api_family
from packages.dataset.pipeline import build_tracebench_corpus
from packages.dataset.registry import (
    CANDIDATE_SOURCES,
    PERMISSIVE_SPDX_ALLOWLIST,
    verify_github_repo_license,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import ChangeCategory, ReferenceStatus, TraceBenchRecord


def _make_record(
    rid: str, family: str, h1: str, h2: str, consumer: str, split: str = "dev_train"
) -> TraceBenchRecord:
    return TraceBenchRecord(
        record_id=rid,
        split=split,  # type: ignore[arg-type]
        api_family_id=family,
        provider_id="p1",
        license_spdx="MIT",
        label_provenance="human_reviewed_execution_verified",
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
