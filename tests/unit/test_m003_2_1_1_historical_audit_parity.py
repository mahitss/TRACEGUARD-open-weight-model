"""Adversarial parity & positive-control tests for historical Level-D auditor (M003.2.1.1 H-08)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from packages.dataset.migration_audit import (
    audit_historical_real_record_migration,
    run_migration_evidence_audit,
)
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    GroundTruthStatus,
    SpecOriginClassification,
)


def _sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _build_fixture(
    tmp_path: Path,
    *,
    record_id: str = "m032_mig_parity_case_py",
    before_source: str,
    after_source: str | None,
    excerpt_start_line: int = 5,
    excerpt_end_line: int = 9,
    excerpt_override: str | None = None,
    old_spec: dict[str, Any] | None = None,
    new_spec: dict[str, Any] | None = None,
    mapping_overrides: dict[str, Any] | None = None,
    ev_overrides: dict[str, Any] | None = None,
    record_overrides: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], Path, Any]:
    """Create a complete offline case bundle + in-memory pinned file fetcher."""
    parent_sha = "1" * 40
    mig_sha = "2" * 40
    repo_slug = "example-org/sample-consumer"
    file_path = "src/billing/client.py"

    old_spec_obj = old_spec or {
        "openapi": "3.0.3",
        "info": {"title": "SampleBilling", "version": "1.0.0"},
        "paths": {
            "/v1/legacy_usage": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/v2/billing_meters": {"post": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    new_spec_obj = new_spec or {
        "openapi": "3.0.3",
        "info": {"title": "SampleBilling", "version": "2.0.0"},
        "paths": {
            "/v2/billing_meters": {"post": {"responses": {"200": {"description": "ok"}}}},
        },
    }

    before_bytes = before_source.encode("utf-8")
    after_bytes = after_source.encode("utf-8") if after_source is not None else None
    before_sha = _sha256_hex(before_bytes)
    after_sha = _sha256_hex(after_bytes) if after_bytes is not None else ""

    case_root = tmp_path / "cases"
    cdir = case_root / record_id
    (cdir / "consumer").mkdir(parents=True, exist_ok=True)
    (cdir / "v1.json").write_bytes(json.dumps(old_spec_obj).encode("utf-8"))
    (cdir / "v2.json").write_bytes(json.dumps(new_spec_obj).encode("utf-8"))

    if excerpt_override is not None:
        excerpt_text = excerpt_override
    else:
        src_lines = before_source.splitlines()
        slice_lines = src_lines[max(excerpt_start_line - 1, 0) : excerpt_end_line]
        excerpt_text = "\n".join(slice_lines) + ("\n" if slice_lines else "")

    excerpt_file = cdir / "consumer" / Path(file_path).name
    excerpt_file.write_text(excerpt_text, encoding="utf-8")
    excerpt_sha = _sha256_hex(excerpt_text.encode("utf-8"))

    mapping_dict: dict[str, Any] = {
        "mapping_id": "map_usage_to_meters",
        "old_api_family": "sample_billing",
        "new_api_family": "sample_billing",
        "old_operation_method": "POST",
        "old_operation_path": "/v1/legacy_usage",
        "new_operation_method": "POST",
        "new_operation_path": "/v2/billing_meters",
        "evidence_source": "spec_pair_migration_guide",
        "verification_status": "UNVERIFIED",
    }
    if mapping_overrides:
        mapping_dict.update(mapping_overrides)

    ev_dict: dict[str, Any] = {
        "level_a_structural_change": "oasdiff: breaking=1; POST /v1/legacy_usage removed",
        "level_b_consumer_impact": f"Static AST scanned {file_path}",
        "level_c_observed_breakage": "",
        "level_d_observed_migration": (
            f"Commit {mig_sha[:12]} transitioned POST /v1/legacy_usage -> POST /v2/billing_meters"
        ),
        "evidence_level_achieved": "A_B_D_MIGRATION",
        "limitations": ["Static real-consumer provenance only; no third-party test run."],
        "old_operation_method": str(mapping_dict["old_operation_method"]),
        "old_operation_path": str(mapping_dict["old_operation_path"]),
        "new_operation_method": str(mapping_dict["new_operation_method"]),
        "new_operation_path": str(mapping_dict["new_operation_path"]),
        "before_file_sha256": before_sha,
        "after_file_sha256": after_sha,
        "before_reference_line_start": 7,
        "before_reference_line_end": 7,
        "after_reference_line_start": 6,
        "after_reference_line_end": 6,
        "before_reference_excerpt": "requests.post('https://api.example.com/v1/legacy_usage')",
        "after_reference_excerpt": "requests.post('https://api.example.com/v2/billing_meters')",
        "migration_mapping_id": str(mapping_dict["mapping_id"]),
        "migration_verification_status": "VERIFIED_STRICT_TRANSITION",
        "analysis_complete": True,
    }
    if ev_overrides:
        ev_dict.update(ev_overrides)

    raw_record: dict[str, Any] = {
        "record_id": record_id,
        "dataset_version": "v1.2",
        "api_family_id": "sample_billing",
        "api_provider": "sample",
        "api_spec_repository": "sample/openapi",
        "api_spec_commit_old": "a" * 40,
        "api_spec_commit_new": "b" * 40,
        "api_spec_file_old": "v1.json",
        "api_spec_file_new": "v2.json",
        "api_spec_sha256_old": _sha256_hex((cdir / "v1.json").read_bytes()),
        "api_spec_sha256_new": _sha256_hex((cdir / "v2.json").read_bytes()),
        "consumer_repository": repo_slug,
        "consumer_commit": parent_sha,
        "before_migration_commit": parent_sha,
        "migration_commit": mig_sha,
        "migration_evidence_url": f"https://github.com/{repo_slug}/commit/{mig_sha}",
        "migration_mapping": mapping_dict,
        "consumer_file_path": file_path,
        "consumer_file_sha256": before_sha,
        "consumer_language": "python",
        "consumer_origin_classification": ConsumerOriginClassification.ADAPTED_SOURCE_DERIVED.value,
        "spec_origin_classification": SpecOriginClassification.DIRECT_SOURCE_EXTRACT.value,
        "license_spdx": "MIT",
        "spec_license_spdx": "MIT",
        "consumer_license_spdx": "MIT",
        "license_evidence_url": f"https://github.com/{repo_slug}/blob/{parent_sha}/LICENSE",
        "attribution_notice": f"{repo_slug} (MIT)",
        "evolution_category": "removed_endpoint_with_migration",
        "ground_truth_status": GroundTruthStatus.CONFIRMED_MIGRATION.value,
        "ground_truth_evidence": ev_dict,
        "confidence_level": ConfidenceLevel.HIGH.value,
        "execution_evidence_scope": "none",
        "split": "dev_train",
        "collection_timestamp": "2026-12-08T00:00:00+00:00",
        "excerpt_file_path": excerpt_file.as_posix(),
        "excerpt_start_line": excerpt_start_line,
        "excerpt_end_line": excerpt_end_line,
        "excerpt_sha256": excerpt_sha,
        "scoped_old_spec_file": (cdir / "v1.json").as_posix(),
        "scoped_new_spec_file": (cdir / "v2.json").as_posix(),
        "scoped_old_spec_sha256": _sha256_hex((cdir / "v1.json").read_bytes()),
        "scoped_new_spec_sha256": _sha256_hex((cdir / "v2.json").read_bytes()),
        "ast_matched_endpoint": "/v1/legacy_usage",
        "ast_matched_http_method": "POST",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING.value,
        "expected_consumer_impact": "CONFIRMED_REFERENCE",
        "expected_abstain": False,
        "required_evidence_pointers": ["POST /v1/legacy_usage", "src/billing/client.py"],
    }
    if record_overrides:
        raw_record.update(record_overrides)

    blob_map: dict[tuple[str, str, str], bytes] = {
        (repo_slug, parent_sha, file_path): before_bytes,
    }
    if after_bytes is not None:
        blob_map[(repo_slug, mig_sha, file_path)] = after_bytes

    def _fetcher(slug: str, sha: str, fpath: str) -> bytes | None:
        return blob_map.get((slug, sha.lower(), fpath))

    return raw_record, case_root, _fetcher


def _valid_before_source_10_lines() -> str:
    return "\n".join(
        [
            "import requests",  # 1
            "import logging",  # 2
            "",  # 3
            "BASE = 'https://api.example.com'",  # 4
            "def send_usage(item_id: str, qty: int):",  # 5
            "    payload = {'item': item_id, 'qty': qty}",  # 6
            # Line 7 falls inside excerpt lines 5-9
            "    resp = requests.post(f'{BASE}/v1/legacy_usage', json=payload)",
            "    resp.raise_for_status()",  # 8
            "    return resp.json()",  # 9
            "",  # 10 (trailing helper)
        ]
    ) + "\n"


def _valid_after_source_9_lines() -> str:
    return "\n".join(
        [
            "import requests",  # 1
            "import logging",  # 2
            "",  # 3
            "BASE = 'https://api.example.com'",  # 4
            "def send_usage(event_name: str, qty: int):",  # 5
            "    resp = requests.post(f'{BASE}/v2/billing_meters', json={'qty': qty})",  # 6
            "    resp.raise_for_status()",  # 7
            "    return resp.json()",  # 8
        ]
    ) + "\n"


def test_h08_test_a_wrong_old_http_method_rejected(tmp_path: Path) -> None:
    """Test A: Pre-migration uses GET while mapping claims POST -> fail closed."""
    before_get = _valid_before_source_10_lines().replace("requests.post", "requests.get")
    raw, croot, fetcher = _build_fixture(
        tmp_path, before_source=before_get, after_source=_valid_after_source_9_lines()
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec.expected_abstain is True
    assert rec.migration_mapping is None
    assert "matched_refs before=0" in entry.reason


def test_h08_test_b_wrong_old_path_and_placeholder_rejected(tmp_path: Path) -> None:
    """Test B: Placeholder /v1/{p} or literal wrong path never validates /v1/legacy_usage."""
    before_placeholder = _valid_before_source_10_lines().replace(
        "/v1/legacy_usage", "/v1/{dynamic_endpoint}"
    )
    raw, croot, fetcher = _build_fixture(
        tmp_path / "b1",
        before_source=before_placeholder,
        after_source=_valid_after_source_9_lines(),
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec.migration_mapping is None

    before_wrong_lit = _valid_before_source_10_lines().replace(
        "/v1/legacy_usage", "/v1/other_endpoint"
    )
    raw2, croot2, fetcher2 = _build_fixture(
        tmp_path / "b2",
        before_source=before_wrong_lit,
        after_source=_valid_after_source_9_lines(),
    )
    rec2, entry2 = audit_historical_real_record_migration(
        raw2, case_root=croot2, cache_dir=None, file_fetcher=fetcher2
    )
    assert entry2 is not None and entry2.verification_outcome == "DOWNGRADED"
    assert rec2.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec2.migration_mapping is None


def test_h08_test_c_old_operation_remains_in_after_rejected(tmp_path: Path) -> None:
    """Test C: Post-migration still calls old operation alongside new op -> never CONFIRMED."""
    after_both = "\n".join(
        [
            "import requests",  # 1
            "BASE = 'https://api.example.com'",  # 2
            "def send_usage(fallback: bool):",  # 3
            "    if fallback:",  # 4
            "        return requests.post(f'{BASE}/v1/legacy_usage', json={})",  # 5
            "    return requests.post(f'{BASE}/v2/billing_meters', json={})",  # 6
        ]
    ) + "\n"
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=after_both,
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
    assert rec.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING
    assert rec.confidence_level == ConfidenceLevel.MEDIUM
    assert rec.migration_mapping is None
    assert rec.ground_truth_evidence.level_c_observed_breakage == ""
    assert entry.new_operation_evidence["old_op_refs_after_migration"] == 1
    assert "still referenced in post-migration source" in entry.reason


def test_h08_test_d_forged_validated_mapping_ignored(tmp_path: Path) -> None:
    """Test D: Stored mapping verification_status='VALIDATED' without source proof fails."""
    before_no_api = "\n".join(
        [
            "def helper(x):",
            "    return x + 1",
            "def caller():",
            "    return helper(2)",
            "def extra():",
            "    return helper(3)",
            "def run():",
            "    return caller()",
            "def end():",
            "    return True",
        ]
    ) + "\n"
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=before_no_api,
        after_source=before_no_api.replace("True", "False"),
        mapping_overrides={"verification_status": "VALIDATED"},
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec.migration_mapping is None
    assert entry.operation_mapping is None


def test_h08_test_e_wrong_replacement_http_method_rejected(tmp_path: Path) -> None:
    """Test E: Post-migration uses GET /v2/billing_meters while mapping expects POST -> fails."""
    after_get = _valid_after_source_9_lines().replace("requests.post", "requests.get")
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=after_get,
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
    assert rec.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING
    assert "matched_refs after=0" in entry.reason


def test_h08_test_f_wrong_replacement_path_rejected(tmp_path: Path) -> None:
    """Test F: Post-migration calls unrelated /v2/other_endpoint instead of /v2/billing_meters."""
    after_wrong_path = _valid_after_source_9_lines().replace(
        "/v2/billing_meters", "/v2/checkout_sessions"
    )
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=after_wrong_path,
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
    assert "matched_refs after=0" in entry.reason


def test_h08_test_g_missing_after_migration_source_rejected(tmp_path: Path) -> None:
    """Test G: Missing post-migration file bytes -> never CONFIRMED_MIGRATION."""
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=None,
        ev_overrides={"after_file_sha256": ""},
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
    assert "after-migration full source bytes absent" in entry.reason


def test_h08_test_h_identical_before_after_sha256_rejected(tmp_path: Path) -> None:
    """Test H: Identical file bytes before and after commit -> fail closed UNCERTAIN."""
    same_src = _valid_before_source_10_lines()
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=same_src,
        after_source=same_src,
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert rec.confidence_level == ConfidenceLevel.LOW
    assert "before and after file SHA-256 digests are identical" in entry.reason


def test_h08_test_i_excerpt_missing_old_ref_rejected(tmp_path: Path) -> None:
    """Test I: Full file has old op on line 7, stored excerpt covers only lines 1-3 -> UNCERTAIN."""
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        excerpt_start_line=1,
        excerpt_end_line=3,
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None and entry.verification_outcome == "DOWNGRADED"
    assert rec.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert entry.old_operation_evidence["matched_refs_full_file"] == 1
    assert entry.old_operation_evidence["matched_refs_stored_excerpt"] == 0


def test_h08_test_j_invalid_and_out_of_bounds_line_ranges_rejected(tmp_path: Path) -> None:
    """Test J: Invalid, inverted, missing, or mismatched line ranges fail closed UNCERTAIN."""
    # J1: line_end exceeds source length
    raw1, croot1, fetcher1 = _build_fixture(
        tmp_path / "j1",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        ev_overrides={"before_reference_line_start": 7, "before_reference_line_end": 999},
    )
    rec1, e1 = audit_historical_real_record_migration(
        raw1, case_root=croot1, cache_dir=None, file_fetcher=fetcher1
    )
    assert rec1.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e1 is not None and "exceeds source line count" in e1.reason

    # J2: line numbers do not correspond to verified AST ref line
    raw2, croot2, fetcher2 = _build_fixture(
        tmp_path / "j2",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        ev_overrides={"after_reference_line_start": 2, "after_reference_line_end": 2},
    )
    rec2, e2 = audit_historical_real_record_migration(
        raw2, case_root=croot2, cache_dir=None, file_fetcher=fetcher2
    )
    assert rec2.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e2 is not None and "does not match any verified AST reference" in e2.reason

    # J3: A_B_D_MIGRATION claim with empty line ranges
    raw3, croot3, fetcher3 = _build_fixture(
        tmp_path / "j3",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        ev_overrides={"before_reference_line_start": None, "before_reference_line_end": None},
    )
    rec3, e3 = audit_historical_real_record_migration(
        raw3, case_root=croot3, cache_dir=None, file_fetcher=fetcher3
    )
    assert rec3.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e3 is not None and "missing before_reference_line_start/end" in e3.reason

    # J4: empty or out-of-range excerpt bounds
    raw4, croot4, fetcher4 = _build_fixture(
        tmp_path / "j4",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        excerpt_start_line=5,
        excerpt_end_line=99,
        excerpt_override="",
    )
    rec4, e4 = audit_historical_real_record_migration(
        raw4, case_root=croot4, cache_dir=None, file_fetcher=fetcher4
    )
    assert rec4.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e4 is not None and "invalid or empty stored consumer excerpt bounds" in e4.reason


def test_h08_test_k_contradictory_mapping_and_metadata_rejected(tmp_path: Path) -> None:
    """Test K: Contradictory mapping IDs, paths, or blocking statuses fail closed UNCERTAIN."""
    # K1: conflicting migration_mapping_id
    raw1, croot1, fetcher1 = _build_fixture(
        tmp_path / "k1",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        ev_overrides={"migration_mapping_id": "different_mapping_id"},
    )
    rec1, e1 = audit_historical_real_record_migration(
        raw1, case_root=croot1, cache_dir=None, file_fetcher=fetcher1
    )
    assert rec1.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e1 is not None and "contradicts mapping" in e1.reason

    # K2: conflicting ast_matched_endpoint vs mapping.old_operation_path
    raw2, croot2, fetcher2 = _build_fixture(
        tmp_path / "k2",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        record_overrides={"ast_matched_endpoint": "/v1/completely_different"},
    )
    rec2, e2 = audit_historical_real_record_migration(
        raw2, case_root=croot2, cache_dir=None, file_fetcher=fetcher2
    )
    assert rec2.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e2 is not None and "contradicts mapping old_operation_path" in e2.reason

    # K3: blocking CONTRADICTORY status on mapping
    raw3, croot3, fetcher3 = _build_fixture(
        tmp_path / "k3",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        mapping_overrides={"verification_status": "CONTRADICTORY"},
    )
    rec3, e3 = audit_historical_real_record_migration(
        raw3, case_root=croot3, cache_dir=None, file_fetcher=fetcher3
    )
    assert rec3.ground_truth_status == GroundTruthStatus.UNCERTAIN
    assert e3 is not None and "blocking status=CONTRADICTORY" in e3.reason


def test_h08_test_l_positive_control_valid_migration_recomputed_strictly(tmp_path: Path) -> None:
    """Test L: Fully valid migration recomputes VALIDATED status & A_B_D_MIGRATION strictly."""
    raw, croot, fetcher = _build_fixture(
        tmp_path,
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
        excerpt_start_line=5,
        excerpt_end_line=9,
        # Prove verification_status='VALIDATED' is NOT required upfront; recomputation sets it!
        mapping_overrides={"verification_status": "UNVERIFIED"},
        ev_overrides={
            "evidence_level_achieved": "A_PLUS_B_STATIC",
            "before_reference_line_start": None,
            "before_reference_line_end": None,
            "after_reference_line_start": None,
            "after_reference_line_end": None,
            "before_reference_excerpt": "",
            "after_reference_excerpt": "",
            "migration_verification_status": "UNVERIFIED",
        },
        record_overrides={
            "ground_truth_status": GroundTruthStatus.POSSIBLE_BREAKING.value,
            "confidence_level": ConfidenceLevel.MEDIUM.value,
        },
    )
    rec, entry = audit_historical_real_record_migration(
        raw, case_root=croot, cache_dir=None, file_fetcher=fetcher
    )
    assert entry is not None
    assert entry.verification_outcome == "CONFIRMED_MIGRATION"
    assert rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert rec.confidence_level == ConfidenceLevel.HIGH
    assert rec.expected_abstain is False
    assert rec.migration_mapping is not None
    assert rec.migration_mapping.verification_status == "VALIDATED"
    assert rec.ground_truth_evidence.evidence_level_achieved == "A_B_D_MIGRATION"
    assert rec.ground_truth_evidence.migration_verification_status == "VERIFIED_STRICT_TRANSITION"
    assert rec.ground_truth_evidence.before_reference_line_start == 7
    assert rec.ground_truth_evidence.after_reference_line_start == 6
    assert entry.old_operation_evidence["line_start"] == 7
    assert entry.old_operation_evidence["excerpt_line_start"] == 5
    assert entry.old_operation_evidence["contract_operation_verified"] is True
    assert entry.new_operation_evidence["line_start"] == 6
    assert entry.new_operation_evidence["old_op_refs_after_migration"] == 0
    assert entry.new_operation_evidence["clean_old_operation_removed"] is True


def test_h08_audit_reconciliation_and_malformed_record_resilience(tmp_path: Path) -> None:
    """H-08.8: Malformed JSONL lines are explicitly rejected and counts reconcile strictly."""
    raw, croot, fetcher = _build_fixture(
        tmp_path / "valid",
        record_id="m032_mig_good_control",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
    )
    real_jsonl = tmp_path / "real.jsonl"
    real_jsonl.write_text(
        json.dumps(raw) + "\n{corrupted_json_line\n",
        encoding="utf-8",
    )
    cand_jsonl = tmp_path / "candidates.jsonl"
    cand_jsonl.write_text(
        json.dumps(
            {
                "candidate_id": "cand_mig_rejected_demo",
                "consumer_repository": "org/repo",
                "consumer_file_path": "a.py",
                "outcome": "REJECTED_INVALID_MIGRATION",
                "reason": "matched_refs after=0",
            }
        )
        + "\n{bad_candidate_json\n",
        encoding="utf-8",
    )
    recs, report = run_migration_evidence_audit(
        real_jsonl=real_jsonl,
        candidates_jsonl=cand_jsonl,
        dev_v1_2_jsonl=tmp_path / "missing_dev.jsonl",
        test_v1_2_jsonl=tmp_path / "missing_test.jsonl",
        case_root=croot,
        cache_dir=None,
        file_fetcher=fetcher,
    )
    assert len(recs) == 1
    assert recs[0].ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert report.confirmed_migrations_count == 1
    assert report.downgraded_count == 0
    assert report.rejected_count == 3  # 1 candidate + 2 malformed JSON lines
    assert report.uncertain_count == 0
    assert (
        report.confirmed_migrations_count
        + report.downgraded_count
        + report.rejected_count
        + report.uncertain_count
        == report.total_migration_candidates_audited
        == 4
    )
    assert any(e.record_id == "malformed__real_line_2" for e in report.entries)
    assert any(e.record_id == "malformed__candidate_line_2" for e in report.entries)


def test_h08_live_v1_2_corpus_audit_exact_reconciliation() -> None:
    """Historical v1.2 audit reconciles mutually exclusively: 0 + 1 + 10 + 0 == 11."""
    _, report = run_migration_evidence_audit(cache_dir=None)
    assert report.total_migration_candidates_audited == 11
    assert report.confirmed_migrations_count == 0
    assert report.downgraded_count == 1
    assert report.rejected_count == 10
    assert report.uncertain_count == 0
    assert (
        report.confirmed_migrations_count
        + report.downgraded_count
        + report.rejected_count
        + report.uncertain_count
        == report.total_migration_candidates_audited
    )
    assert report.final_ground_truth_status_counts == {"UNCERTAIN": 1, "UNVERIFIED": 10}
