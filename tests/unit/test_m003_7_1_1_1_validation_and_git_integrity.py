"""M003.7.1.1.1 End-to-End Validation Boundary & Git-Index Content Integrity Tests.

Verifies:
1. S1/S2 single strict validation boundary runs BEFORE any cluster computation or output write.
2. Direct calls to audit_cluster_contamination() and build_cluster_uncertainty_v1_6_1_1()
   reject coerced/malformed prediction rows with zero truthy/numeric coercions.
3. compute_cluster_bootstrap_uncertainty() rejects invalid parameters & observations (including
   when C=0 or C=1) and documents the C>=30 heuristic & independence assumption.
4. S3 reconciliation in real temporary Git repositories reads actual stage-0 index blobs via
   git cat-file --batch, detects staged-vs-WT, WT-vs-index, manifest-vs-index, missing tracked,
   untracked in-scope, and merge-conflict stages (1/2/3).
5. Preserved v1.0-v1.6.1.1 artifacts remain immutable while v1.6.1.1.1 passes cleanly.
"""

from __future__ import annotations

import json
import math
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from packages.dataset import remediation_v1_6_1
from packages.dataset.freeze import (
    ALL_PRESERVED_PRE_M003_7_1_1_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_FILES,
    HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_1_1_1_IMMUTABLE_FILES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    V1_6_1_1_IMMUTABLE_FILES,
    V1_6_1_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    audit_complete_freeze_manifest,
    build_complete_freeze_manifest_v1_6_1,
    build_heldout_freeze_manifest,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.remediation_v1_6_1 import (
    audit_cluster_contamination,
    build_cluster_uncertainty_v1_6_1_1,
    compute_cluster_bootstrap_uncertainty,
    prepare_v1_6_1_1_2_freeze_inputs,
    run_m003_7_1_1_1_hardening,
    run_m003_7_1_1_hardening,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError


def _valid_label(
    *,
    record_id: str = "case_01",
    split: str = "dev_train",
    exp_b: bool = True,
    exp_c: str = "CONFIRMED_REFERENCE",
    exp_a: bool = False,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
        "expected_breaking": exp_b,
        "expected_consumer_impact": exp_c,
        "expected_abstain": exp_a,
    }


def _valid_prediction(
    *,
    record_id: str = "case_01",
    split: str = "dev_train",
    exp_b: bool = True,
    exp_c: str = "CONFIRMED_REFERENCE",
    exp_a: bool = False,
    pred_b: bool = True,
    pred_brk_c: bool = True,
    pred_ref: bool = True,
    pred_a: bool = False,
    has_spec: bool = True,
    has_cons: bool = True,
    c_tot: int = 2,
    c_ver: int = 2,
    r_m: int = 1,
    r_t: int = 1,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
        "provider_id": "prov_a",
        "consumer_repo_id": f"org/{record_id}",
        "normalized_consumer_repo_id": f"org/{record_id}",
        "consumer_source_sha256": f"sha_{record_id}",
        "old_spec_sha256": f"old_{record_id}",
        "new_spec_sha256": f"new_{record_id}",
        "has_local_spec_pair": has_spec,
        "has_local_consumer": has_cons,
        "expected_breaking": exp_b,
        "expected_consumer_impact": exp_c,
        "expected_abstain": exp_a,
        "predicted_breaking": pred_b,
        "predicted_breaking_consumer_impact": pred_brk_c,
        "predicted_operation_reference_confirmed": pred_ref,
        "predicted_abstain": pred_a,
        "citations_total": c_tot,
        "citations_verified": c_ver,
        "matched_pointers_count": r_m,
        "required_pointers_count": r_t,
        "json_valid": True,
    }


def _setup_sandbox_pipeline_repo(
    tmp_path: Path, predictions_records: list[dict[str, Any]]
) -> Path:
    (tmp_path / "data" / "tracebench").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "manifests").mkdir(parents=True, exist_ok=True)

    dev_p = tmp_path / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_p = tmp_path / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    dev_p.write_text(
        json.dumps(_valid_label(record_id="case_01", split="dev_train")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    test_p.write_text(
        json.dumps(_valid_label(record_id="case_02", split="test_quarantined")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    build_heldout_freeze_manifest(
        dev_jsonl_path=dev_p,
        test_jsonl_path=test_p,
        bundle_v1_6_root=tmp_path / "data" / "tracebench" / "missing_v16",
        bundle_v1_5_root=tmp_path / "data" / "tracebench" / "missing_v15",
        repo_root=tmp_path,
        output_path=tmp_path / "data" / "manifests" / "tracebench_v1_6_freeze_manifest.json",
        include_historical_pins=False,
    )
    pred_p = tmp_path / "data" / "manifests" / "predictions_v1_6_1_frozen_baseline.json"
    pred_p.write_text(
        json.dumps({"records": predictions_records}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return pred_p


def _base_valid_pair() -> list[dict[str, Any]]:
    return [
        _valid_prediction(record_id="case_01", split="dev_train"),
        _valid_prediction(record_id="case_02", split="test_quarantined"),
    ]


@pytest.mark.parametrize(
    ("mutator", "expected_code"),
    [
        (
            lambda recs: recs[0].__setitem__("predicted_breaking", "false"),
            "INVALID_PREDICTION_SCHEMA",
        ),
        (lambda recs: recs[0].__setitem__("expected_breaking", 0), "INVALID_PREDICTION_SCHEMA"),
        (
            lambda recs: recs[0].__setitem__("expected_breaking", False),
            "LABEL_PREDICTION_MISMATCH",
        ),
        (lambda recs: recs[0].pop("has_local_spec_pair"), "INVALID_PREDICTION_SCHEMA"),
        (lambda recs: recs[0].pop("citations_total"), "INVALID_PREDICTION_SCHEMA"),
        (lambda recs: recs[0].__setitem__("citations_total", True), "INVALID_PREDICTION_SCHEMA"),
        (lambda recs: recs[0].__setitem__("citations_verified", 5), "INVALID_PREDICTION_SCHEMA"),
        (lambda recs: recs[0].__setitem__("predicted_abstain", None), "INVALID_PREDICTION_SCHEMA"),
        (lambda recs: recs[0].__setitem__("expected_breaking", None), "INVALID_PREDICTION_SCHEMA"),
        (
            lambda recs: recs.append(_valid_prediction(record_id="case_01", split="dev_train")),
            "DUPLICATE_RECORD_ID",
        ),
        (
            lambda recs: recs.append(_valid_prediction(record_id="unknown_99", split="dev_train")),
            "UNKNOWN_RECORD_ID",
        ),
        (lambda recs: recs.pop(1), "MISSING_PREDICTION_RECORDS"),
        (lambda recs: recs.clear(), "MISSING_PREDICTION_RECORDS"),
    ],
)
def test_pipeline_validates_before_s1_ever_executes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutator: Any,
    expected_code: str,
) -> None:
    """Section 1 & 4: Malformed predictions fail BEFORE S1 executes or writes outputs."""
    records = _base_valid_pair()
    mutator(records)
    _setup_sandbox_pipeline_repo(tmp_path, records)

    s1_calls: list[str] = []

    def _spy_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        s1_calls.append("called")
        return {}

    monkeypatch.setattr(remediation_v1_6_1, "audit_cluster_contamination", _spy_audit)

    with pytest.raises(SecurityViolationError) as exc_info:
        run_m003_7_1_1_1_hardening(
            repo_root=tmp_path,
            require_git_index_verification=False,
        )
    assert exc_info.value.code == expected_code
    assert s1_calls == []
    assert not (tmp_path / "data" / "manifests" / "cluster_uncertainty_v1_6_1_1_1.json").exists()
    assert not (tmp_path / "data" / "manifests" / "independent_eval_v1_6_1_1_1.json").exists()

    with pytest.raises(SecurityViolationError) as exc_legacy:
        run_m003_7_1_1_hardening(
            repo_root=tmp_path,
            require_git_index_verification=False,
        )
    assert exc_legacy.value.code == expected_code
    assert s1_calls == []


def test_direct_s1_calls_reject_malformed_and_corrupt_metadata() -> None:
    """Section 1B: Direct audit_cluster_contamination & build_cluster_uncertainty fail closed."""
    bad_str_breaking = _valid_prediction()
    bad_str_breaking["predicted_breaking"] = "false"
    with pytest.raises(SecurityViolationError) as exc_1:
        audit_cluster_contamination([bad_str_breaking], scope_name="direct")
    assert exc_1.value.code == "INVALID_PREDICTION_SCHEMA"

    missing_cit = _valid_prediction()
    missing_cit.pop("citations_total")
    with pytest.raises(SecurityViolationError) as exc_2:
        audit_cluster_contamination([missing_cit], scope_name="direct")
    assert exc_2.value.code == "INVALID_PREDICTION_SCHEMA"

    corrupt_opt = _valid_prediction()
    corrupt_opt["consumer_source_sha256"] = 12345
    with pytest.raises(SecurityViolationError) as exc_3:
        audit_cluster_contamination([corrupt_opt], scope_name="direct")
    assert exc_3.value.code == "INVALID_PREDICTION_SCHEMA"

    with pytest.raises(SecurityViolationError) as exc_top:
        build_cluster_uncertainty_v1_6_1_1({"records": None}, output_path=None)
    assert exc_top.value.code == "INVALID_PREDICTION_SCHEMA"


@pytest.mark.parametrize(
    "bad_conf",
    [0, 0.0, 1, 1.0, -0.05, 1.01, math.nan, math.inf, -math.inf, True, False, "0.95"],
)
def test_bootstrap_rejects_invalid_confidence_levels(bad_conf: Any) -> None:
    """Section 2 & 4: confidence_level must be finite and strictly in (0, 1)."""
    with pytest.raises(ValueError, match="confidence_level"):
        compute_cluster_bootstrap_uncertainty(
            [(0.5, 1, 2), (0.75, 3, 4)],
            resampling_unit="spec_pair",
            metric_name="acc",
            confidence_level=bad_conf,
        )
    # Also rejected for C=0 (no early bypass)
    with pytest.raises(ValueError, match="confidence_level"):
        compute_cluster_bootstrap_uncertainty(
            [],
            resampling_unit="spec_pair",
            metric_name="acc",
            confidence_level=bad_conf,
        )


@pytest.mark.parametrize(
    ("kwargs_override", "bad_obs"),
    [
        ({"n_resamples": 99}, [(0.5, 1, 2), (1.0, 1, 1)]),
        ({"n_resamples": True}, [(0.5, 1, 2), (1.0, 1, 1)]),
        ({"n_resamples": 100.0}, [(0.5, 1, 2), (1.0, 1, 1)]),
        ({"n_resamples": 10}, []),  # Bypass check on C=0
        ({"n_resamples": 10}, [(0.5, 1, 2)]),  # Bypass check on C=1
        ({"min_clusters_for_inference": 0}, [(0.5, 1, 2)]),
        ({"min_clusters_for_inference": True}, [(0.5, 1, 2)]),
        ({"seed": True}, [(0.5, 1, 2)]),
        ({"seed": "2026"}, [(0.5, 1, 2)]),
        ({}, [(math.nan, 1, 2)]),
        ({}, [(math.inf, 1, 2)]),
        ({}, [(-0.01, 0, 2)]),
        ({}, [(1.01, 1, 1)]),
        ({}, [(True, 1, 1)]),
        ({}, [(0.5, 1, 0)]),
        ({}, [(0.5, 1, True)]),
        ({}, [(0.5, -1, 2)]),
        ({}, [(0.5, True, 2)]),
        ({}, [(0.5, 3, 2)]),
    ],
)
def test_bootstrap_rejects_invalid_params_and_observations(
    kwargs_override: dict[str, Any],
    bad_obs: list[Any],
) -> None:
    """Section 2 & 4: Reject invalid counts, bools, seeds, and malformed cluster observations."""
    params: dict[str, Any] = {
        "resampling_unit": "spec_pair",
        "metric_name": "acc",
        "n_resamples": 200,
        "seed": 42,
        "min_clusters_for_inference": 30,
        "confidence_level": 0.95,
    }
    params.update(kwargs_override)
    with pytest.raises(ValueError):
        compute_cluster_bootstrap_uncertainty(bad_obs, **params)


def test_bootstrap_documents_independence_and_heuristic_limitations() -> None:
    """Section 2: Explicitly state C>=30 heuristic and independence assumption in limitations."""
    obs = [(1.0 if i % 2 == 0 else 0.0, 1 if i % 2 == 0 else 0, 1) for i in range(32)]
    res = compute_cluster_bootstrap_uncertainty(
        obs, resampling_unit="spec_pair", metric_name="acc", n_resamples=200, seed=7
    )
    lim_text = " ".join(res["inferential_cluster_bootstrap"]["limitations"]).lower()
    assert "independent sampling units" in lim_text
    assert "heuristic" in lim_text


def _git(repo: Path, *args: str) -> str:
    git_exe = shutil.which("git")
    assert git_exe is not None
    proc = subprocess.run(
        [git_exe, *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _init_real_git_freeze_repo(tmp_path: Path) -> tuple[Path, Path]:
    (tmp_path / "packages" / "core").mkdir(parents=True)
    (tmp_path / "scripts").mkdir(parents=True)
    (tmp_path / "data" / "manifests").mkdir(parents=True)
    (tmp_path / "data" / "tracebench").mkdir(parents=True)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)

    (tmp_path / "packages" / "core" / "mod.py").write_text(
        "VALUE = 1\n", encoding="utf-8", newline="\n"
    )
    (tmp_path / "scripts" / "run.py").write_text("print('ok')\n", encoding="utf-8", newline="\n")
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname='x'\n", encoding="utf-8", newline="\n"
    )
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
    (tmp_path / ".gitattributes").write_text("data/** -text\n", encoding="utf-8", newline="\n")
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\n", encoding="utf-8", newline="\n"
    )
    (tmp_path / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl").write_text(
        json.dumps(_valid_label()) + "\n", encoding="utf-8", newline="\n"
    )

    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "ci@traceguard.local")
    _git(tmp_path, "config", "user.name", "TraceGuard Test")
    _git(tmp_path, "config", "core.autocrlf", "false")

    man_path = (
        tmp_path / "data" / "manifests" / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    )
    build_complete_freeze_manifest_v1_6_1(
        repo_root=tmp_path,
        parent_freeze_path=None,
        output_path=man_path,
        include_historical_pins=False,
        freeze_version="v1.6.1.1.2.1",
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "initial frozen state")
    return (tmp_path, man_path)


def test_real_git_repo_staged_vs_wt_unstaged_manifest_missing_untracked_and_conflict(
    tmp_path: Path,
) -> None:
    """Section 3 & 4: Real Git index blob verification detects every tampering mode."""
    repo, man_path = _init_real_git_freeze_repo(tmp_path)
    mod_file = repo / "packages" / "core" / "mod.py"
    original_bytes = mod_file.read_bytes()

    # Clean committed state passes with git_index_content_verified=True
    clean = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=True,
    )
    assert clean.reconciliation_passed is True
    assert clean.git_index_content_verified is True
    assert clean.head_commit_present is True
    assert clean.git_index_blobs_hashed_count == 7
    assert clean.working_tree_files_hashed_count == 7
    assert clean.staged_not_committed_in_declared_scopes == []
    assert clean.unstaged_modifications_in_declared_scopes == []
    assert clean.merge_conflict_paths == []

    # 1. Staged Git-index blob differs from working tree (working tree matches manifest!)
    mod_file.write_bytes(b"VALUE = 999  # staged tampering\n")
    _git(repo, "add", "packages/core/mod.py")
    mod_file.write_bytes(original_bytes)  # Restore working tree to match manifest!
    rep_staged = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_staged.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_staged.git_index_vs_manifest_hash_mismatches
    assert "packages/core/mod.py" in rep_staged.git_index_vs_working_tree_content_mismatches
    assert rep_staged.working_tree_vs_manifest_hash_mismatches == []
    assert "packages/core/mod.py" in rep_staged.staged_not_committed_in_declared_scopes
    with pytest.raises(LeakageDetectedError):
        reconcile_git_index_and_freeze_manifest(
            man_path,
            repo_root=repo,
            excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
            fail_on_disagreement=True,
        )

    # Reset index to HEAD cleanly
    _git(repo, "reset", "HEAD", "--", "packages/core/mod.py")
    mod_file.write_bytes(original_bytes)

    # 2. Working tree differs from Git-index blob (unstaged modification)
    mod_file.write_bytes(b"VALUE = 222  # unstaged\n")
    rep_wt = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_wt.reconciliation_passed is False
    assert rep_wt.git_index_vs_manifest_hash_mismatches == []
    assert "packages/core/mod.py" in rep_wt.working_tree_vs_manifest_hash_mismatches
    assert "packages/core/mod.py" in rep_wt.git_index_vs_working_tree_content_mismatches
    assert "packages/core/mod.py" in rep_wt.unstaged_modifications_in_declared_scopes
    mod_file.write_bytes(original_bytes)

    # 3. Manifest differs from Git-index blob & working tree
    man_obj = json.loads(man_path.read_text(encoding="utf-8"))
    orig_man_text = man_path.read_text(encoding="utf-8")
    for a in man_obj["artifacts"]:
        if a["relative_path"] == "packages/core/mod.py":
            a["canonical_lf_sha256"] = "0" * 64
    man_path.write_text(json.dumps(man_obj, indent=2) + "\n", encoding="utf-8", newline="\n")
    rep_man = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_man.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_man.git_index_vs_manifest_hash_mismatches
    assert "packages/core/mod.py" in rep_man.working_tree_vs_manifest_hash_mismatches
    assert rep_man.git_index_vs_working_tree_content_mismatches == []
    man_path.write_text(orig_man_text, encoding="utf-8", newline="\n")

    # 4. Missing tracked file on disk
    mod_file.unlink()
    rep_miss = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_miss.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_miss.git_tracked_missing_from_filesystem
    assert "packages/core/mod.py" in rep_miss.manifest_missing_from_filesystem
    assert "packages/core/mod.py" in rep_miss.unstaged_modifications_in_declared_scopes
    mod_file.write_bytes(original_bytes)

    # 5. Untracked in-scope file
    untracked = repo / "packages" / "core" / "sneaky.py"
    untracked.write_text("X = 1\n", encoding="utf-8", newline="\n")
    rep_untr = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_untr.reconciliation_passed is False
    assert "packages/core/sneaky.py" in rep_untr.untracked_files_in_declared_scopes
    assert "packages/core/sneaky.py" in rep_untr.filesystem_unexpected_vs_manifest
    untracked.unlink()

    # 6. Merge-conflict index stages (even if working tree reverted to original!)
    _git(repo, "checkout", "-b", "branch_conflict")
    mod_file.write_bytes(b"VALUE = 100\n")
    _git(repo, "commit", "-am", "branch_conflict change")
    _git(repo, "checkout", "-")
    mod_file.write_bytes(b"VALUE = 200\n")
    _git(repo, "commit", "-am", "mainline conflicting change")
    git_exe = shutil.which("git")
    assert git_exe is not None
    merge_proc = subprocess.run(
        [git_exe, "merge", "branch_conflict"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )
    assert merge_proc.returncode != 0
    mod_file.write_bytes(original_bytes)  # Disguise working tree while stage 1/2/3 remain
    rep_conf = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_conf.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_conf.merge_conflict_paths
    assert any("merge_conflict_index_stages" in r for r in rep_conf.failure_reasons)

    # 7. Caller-supplied path list cannot claim Git-index blob content verification and fails closed
    rep_paths_only = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        git_tracked_paths=[
            "packages/core/mod.py",
            "scripts/run.py",
            "pyproject.toml",
            "uv.lock",
            ".gitattributes",
            ".github/workflows/ci.yml",
            "data/tracebench/tracebench_dev_v1_6.jsonl",
        ],
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_paths_only.reconciliation_passed is False
    assert rep_paths_only.verification_status == "NOT_VERIFIED"
    assert rep_paths_only.git_index_content_verified is False
    assert "GIT_INDEX_CONTENT_NOT_VERIFIED" in rep_paths_only.failure_reasons
    assert "unverified" in rep_paths_only.git_index_source


def test_pipeline_valid_end_to_end_order_in_temp_git_repo(tmp_path: Path) -> None:
    """Section 1C: Two-phase sealed Git repo executes 11 chronological steps cleanly."""
    repo, man_p = _init_real_git_freeze_repo(tmp_path)
    # Remove the initial dummy manifest before replacing labels/predictions and running prepare
    # (S1 forbids prepare from silently overwriting a conflicting pre-existing freeze manifest).
    man_p.unlink()
    records = _base_valid_pair()
    dev_p = repo / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_p = repo / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    dev_p.write_text(
        json.dumps(_valid_label(record_id="case_01", split="dev_train")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    test_p.write_text(
        json.dumps(_valid_label(record_id="case_02", split="test_quarantined")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    build_heldout_freeze_manifest(
        dev_jsonl_path=dev_p,
        test_jsonl_path=test_p,
        bundle_v1_6_root=repo / "data" / "tracebench" / "missing_v16",
        bundle_v1_5_root=repo / "data" / "tracebench" / "missing_v15",
        repo_root=repo,
        output_path=repo / "data" / "manifests" / "tracebench_v1_6_freeze_manifest.json",
        include_historical_pins=False,
    )
    pred_p = repo / "data" / "manifests" / "predictions_v1_6_1_frozen_baseline.json"
    pred_p.write_text(
        json.dumps({"records": records}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    prep = prepare_v1_6_1_1_2_freeze_inputs(repo_root=repo, include_historical_pins=False)
    assert prep["verification_status"] == "NOT_VERIFIED"
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "seal v1.6.1.1.2 freeze inputs")

    out = run_m003_7_1_1_1_hardening(repo_root=repo, include_historical_pins=False)
    assert out["verification_status"] == "PASS"
    assert out["reconciliation_passed"] is True
    assert out["execution_sequence"] == [
        "1_load_frozen_labels_and_predictions",
        "2_validate_prediction_structure_and_row_schemas",
        "3_verify_label_identity_completeness_and_parity",
        "4_verify_preserved_historical_snapshots",
        "5_generate_s1_cluster_statistics",
        "6_generate_s2_independent_evaluation",
        "7_stage_or_verify_versioned_data_and_freeze_manifest",
        "8_audit_current_version_manifest_completeness",
        "9_perform_current_version_git_index_reconciliation",
        "10_verify_immutable_historical_artifacts",
        "11_publish_verified_summary_and_certificates",
    ]
    assert (repo / "data" / "manifests" / "cluster_uncertainty_v1_6_1_1_2_1.json").exists()
    assert (repo / "data" / "manifests" / "independent_eval_v1_6_1_1_2_1.json").exists()
    assert (repo / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json").exists()


def test_v1_6_1_1_1_live_artifacts_execution_order_and_immutability() -> None:
    """Section 5 & 6: Verify 95 preserved artifacts & live v1.6.1.1.2.1 completeness."""
    assert len(HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES) == 68
    assert len(V1_6_1_IMMUTABLE_FILES) == 9
    assert len(V1_6_1_1_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_1_FILES) == 83
    assert len(V1_6_1_1_1_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_FILES) == 89
    assert len(V1_6_1_1_2_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES) == 95

    for protected in (
        "data/manifests/eval_report_v1_6.json",
        "data/manifests/cluster_aware_eval_v1_6_1.json",
        "data/manifests/cluster_uncertainty_v1_6_1_1.json",
        "data/manifests/git_manifest_reconciliation_v1_6_1_1.json",
        "data/manifests/tracebench_v1_6_1_1_complete_freeze_manifest.json",
    ):
        with pytest.raises(SecurityViolationError) as exc_ov:
            assert_non_historical_write_target(Path(protected), repo_root=Path("."))
        assert exc_ov.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"

    manifests = Path("data/manifests")
    summary = json.loads(
        (manifests / "m003_7_1_1_1_remediation_summary.json").read_text("utf-8")
    )
    assert summary["remediation_version"] == "v1.6.1.1.1"
    assert summary["model_training_gate"] == "NO-GO / FROZEN"
    assert summary["m003_8_status"] == "BLOCKED"
    assert summary["budget_spent_inr"] == 0
    assert summary["recommended_inference_mode"] == "DeterministicOnlyProvider"
    assert summary["execution_sequence"] == [
        "1_load_frozen_labels_and_predictions",
        "2_validate_prediction_structure_and_row_schemas",
        "3_verify_label_identity_completeness_and_parity",
        "4_generate_s1_cluster_statistics",
        "5_generate_s2_independent_evaluation",
        "6_perform_s3_git_index_blob_reconciliation",
        "7_write_versioned_outputs",
        "8_verify_immutable_historical_artifacts",
    ]
    assert summary["s2_strict_validation"]["coercion_prohibited"] is True
    assert summary["s2_reference_parity_verified"] is True

    # Preserved v1.6.1 and v1.6.1.1 digests still match files on disk byte-for-byte
    for rel, exp_sha in summary["preserved_v1_6_1_file_digests"].items():
        assert sha256_hex(Path(rel).read_bytes()) == exp_sha
    for rel, exp_sha in summary["preserved_v1_6_1_1_file_digests"].items():
        assert sha256_hex(Path(rel).read_bytes()) == exp_sha

    comp = audit_complete_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        fail_on_incomplete=True,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert comp.completeness_passed is True

    live_rec = reconcile_git_index_and_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=True,
    )
    assert live_rec.verification_status == "PASS"
    assert live_rec.reconciliation_passed is True
    assert live_rec.git_index_content_verified is True
    assert live_rec.staged_not_committed_in_declared_scopes == []
    assert live_rec.unstaged_modifications_in_declared_scopes == []
    assert live_rec.merge_conflict_paths == []
    assert live_rec.git_index_vs_manifest_hash_mismatches == []
    assert live_rec.git_index_vs_working_tree_content_mismatches == []
    assert live_rec.working_tree_vs_manifest_hash_mismatches == []
