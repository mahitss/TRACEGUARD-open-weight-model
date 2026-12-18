"""M003.7.1.1 Statistical Validity, Schema Hardening & Git-Index Reconciliation Tests.

Covers Workstreams S1-S4:
1. S1 Fractional cluster scores (zero invalid binomial Wilson rounding)
2. S1 Single-cluster (C=1), zero-cluster (C=0), small-cluster (C<30), ceiling degeneracy
3. S1 Deterministic cluster bootstrap reproducibility
4. S1 Cluster-unit resampling vs record-level resampling divergence under intra-cluster corr
5. S2 Strict rejection of missing fields, nulls, wrong types, enums, duplicates & missing recs
6. S3 Git-index vs filesystem vs manifest reconciliation (missing, untracked, outside-scope)
7. S4 Historical v1.0-v1.6.1 immutability & live v1.6.1.1 artifacts verification
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.freeze import (
    ALL_PRESERVED_PRE_M003_7_1_1_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_FILES,
    COMPLETE_FREEZE_CATEGORIES,
    HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    V1_6_1_1_IMMUTABLE_FILES,
    V1_6_1_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    audit_complete_freeze_manifest,
    build_complete_freeze_manifest_v1_6_1,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.independent_eval import (
    compute_wilson_ci,
    evaluate_prediction_subset,
    run_independent_evaluator,
    validate_prediction_row,
    validate_predictions_artifact,
    verify_predictions_against_labels,
)
from packages.dataset.remediation_v1_6_1 import (
    audit_cluster_contamination,
    compute_cluster_bootstrap_uncertainty,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError


def _valid_row(
    *,
    record_id: str = "rec_1",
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
    c_ver: int = 2,
    c_tot: int = 2,
    r_m: int = 1,
    r_t: int = 1,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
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


def _valid_label(
    *,
    record_id: str = "rec_1",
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


def test_s1_fractional_clusters_zero_one_small_and_degenerate_cases() -> None:
    """S1: Handle fractional scores without binomial rounding; flag C=0/1/small/ceiling."""
    # Fractional scores: (0.5, 1/2), (0.3333, 1/3), (0.6667, 2/3)
    obs_frac = [(0.5, 1, 2), (1 / 3, 1, 3), (2 / 3, 2, 3)]
    small_res = compute_cluster_bootstrap_uncertainty(
        obs_frac,
        resampling_unit="spec_pair",
        metric_name="structural_accuracy",
        n_resamples=500,
        seed=20261217,
    )
    desc = small_res["descriptive"]
    inf = small_res["inferential_cluster_bootstrap"]
    assert desc["cluster_count"] == 3
    assert desc["fractional_clusters_count"] == 3
    assert desc["equal_weighted_cluster_mean"] == 0.5
    assert desc["cluster_pooled_ratio"] == round(4 / 8, 4)
    assert inf["inconclusive"] is True
    assert inf["status"] == "INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30"
    assert "conservative" in " ".join(inf["limitations"]).lower()

    # Single-cluster C=1 cannot compute bootstrap CI
    one_res = compute_cluster_bootstrap_uncertainty(
        [(0.75, 3, 4)], resampling_unit="repo", metric_name="acc"
    )
    one_inf = one_res["inferential_cluster_bootstrap"]
    assert one_inf["bootstrap_applicable"] is False
    assert one_inf["ci_low"] is None
    assert one_inf["ci_high"] is None
    assert one_inf["inconclusive"] is True
    assert one_inf["status"] == "INCONCLUSIVE_SINGLE_CLUSTER_C_EQ_1"

    # Zero-cluster C=0
    zero_res = compute_cluster_bootstrap_uncertainty(
        [], resampling_unit="repo", metric_name="acc"
    )
    assert zero_res["inferential_cluster_bootstrap"]["status"] == "UNDEFINED_ZERO_CLUSTERS"
    assert zero_res["inferential_cluster_bootstrap"]["inconclusive"] is True

    # Ceiling zero-variance C=35 all 1.0 -> explicitly flagged inconclusive ceiling artifact
    ceil_res = compute_cluster_bootstrap_uncertainty(
        [(1.0, 1, 1) for _ in range(35)],
        resampling_unit="spec_pair",
        metric_name="ev_prec",
        n_resamples=500,
        seed=42,
    )
    ceil_inf = ceil_res["inferential_cluster_bootstrap"]
    assert ceil_inf["degenerate_zero_variance"] is True
    assert ceil_inf["inconclusive"] is True
    assert ceil_inf["status"] == "DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE"


def test_s1_deterministic_bootstrap_and_cluster_vs_record_resampling() -> None:
    """S1: Bootstrap is deterministic by seed & resamples clusters, not individual records."""
    # Construct 32 clusters: 30 single-record hits (1.0) + 2 50-record failed clusters (0.0)
    rows: list[dict[str, Any]] = []
    for i in range(30):
        r = _valid_row(record_id=f"c_{i}", split="dev_train", pred_b=True, exp_b=True)
        r["consumer_source_sha256"] = f"cluster_hit_{i}"
        r["old_spec_sha256"] = f"old_{i}"
        r["new_spec_sha256"] = f"new_{i}"
        rows.append(r)
    for k in range(2):
        for j in range(50):
            r = _valid_row(
                record_id=f"fail_{k}_{j}",
                split="dev_train",
                pred_b=False,
                exp_b=True,
                pred_brk_c=False,
                pred_ref=False,
            )
            r["consumer_source_sha256"] = f"cluster_fail_{k}"
            r["old_spec_sha256"] = f"old_fail_{k}"
            r["new_spec_sha256"] = f"new_fail_{k}"
            rows.append(r)

    audit_a = audit_cluster_contamination(
        rows, scope_name="synth_corr", bootstrap_resamples=1000, bootstrap_seed=777
    )
    audit_b = audit_cluster_contamination(
        rows, scope_name="synth_corr", bootstrap_resamples=1000, bootstrap_seed=777
    )
    assert audit_a == audit_b

    dim_src = audit_a["clustering_dimensions"]["consumer_source_sha256"]
    acc_metric = dim_src["cluster_weighted_structural_accuracy"]
    desc = acc_metric["descriptive"]
    inf = acc_metric["inferential_cluster_bootstrap"]

    assert desc["cluster_count"] == 32
    assert desc["total_eligible_items"] == 130
    assert desc["equal_weighted_cluster_mean"] == round(30 / 32, 4)
    assert desc["cluster_pooled_ratio"] == round(30 / 130, 4)

    # Naive record-level Wilson over 30/130 gives narrow ~[0.167, 0.310] (width ~0.143),
    # whereas cluster-resampling over pooled ratio keeps 50-record correlated failures intact!
    naive_lo, naive_hi = compute_wilson_ci(30, 130)
    naive_width = naive_hi - naive_lo
    cluster_pooled_width = inf["pooled_ratio_ci_high"] - inf["pooled_ratio_ci_low"]
    assert cluster_pooled_width > naive_width * 2.0


@pytest.mark.parametrize(
    ("mutator", "expected_code"),
    [
        (lambda r: r.pop("predicted_breaking"), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.pop("has_local_consumer"), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("predicted_breaking", None), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("expected_abstain", None), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("predicted_breaking", 1), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("predicted_breaking", "false"), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("citations_total", True), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("citations_total", "4"), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("citations_total", -1), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("citations_verified", 5), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("matched_pointers_count", 2), "INVALID_PREDICTION_SCHEMA"),
        (lambda r: r.__setitem__("split", "validation"), "INVALID_PREDICTION_SCHEMA"),
        (
            lambda r: r.__setitem__("expected_consumer_impact", "BREAKING"),
            "INVALID_PREDICTION_SCHEMA",
        ),
        (lambda r: r.__setitem__("record_id", ""), "INVALID_PREDICTION_SCHEMA"),
    ],
)
def test_s2_strict_prediction_validation_rejects_malformed_rows(
    mutator: Any, expected_code: str
) -> None:
    """S2: Independent evaluator rejects missing, null, wrong-type, or bad-enum rows."""
    bad_row = _valid_row()
    mutator(bad_row)

    with pytest.raises(SecurityViolationError) as exc_row:
        validate_prediction_row(bad_row)
    assert exc_row.value.code == expected_code

    with pytest.raises(SecurityViolationError) as exc_eval:
        evaluate_prediction_subset([bad_row], subset_name="bad")
    assert exc_eval.value.code == expected_code

    with pytest.raises(SecurityViolationError) as exc_ver:
        verify_predictions_against_labels({"rec_1": _valid_label()}, [bad_row])
    assert exc_ver.value.code == expected_code


def test_s2_rejects_top_level_null_missing_records_duplicates_and_unknown_ids(
    tmp_path: Path,
) -> None:
    """S2: Top-level malformed payload, duplicate IDs, unknown IDs & missing records fail."""
    for bad_payload in ({}, {"records": None}, {"records": "oops"}, ["bad"]):
        with pytest.raises(SecurityViolationError) as exc_top:
            validate_predictions_artifact(bad_payload)
        assert exc_top.value.code == "INVALID_PREDICTION_SCHEMA"

    r1 = _valid_row(record_id="r1")
    lbls = {"r1": _valid_label(record_id="r1"), "r2": _valid_label(record_id="r2")}

    with pytest.raises(SecurityViolationError) as exc_miss:
        verify_predictions_against_labels(lbls, [r1])
    assert exc_miss.value.code == "MISSING_PREDICTION_RECORDS"
    assert "r2" in exc_miss.value.details["missing_record_ids"]

    r_unk = _valid_row(record_id="unknown_99")
    with pytest.raises(SecurityViolationError) as exc_unk:
        verify_predictions_against_labels({"r1": _valid_label(record_id="r1")}, [r1, r_unk])
    assert exc_unk.value.code == "UNKNOWN_RECORD_ID"

    with pytest.raises(SecurityViolationError) as exc_dup:
        verify_predictions_against_labels({"r1": _valid_label(record_id="r1")}, [r1, dict(r1)])
    assert exc_dup.value.code == "DUPLICATE_RECORD_ID"

    # Full run_independent_evaluator fails on missing record in JSON payload
    dev_p = tmp_path / "dev.jsonl"
    test_p = tmp_path / "test.jsonl"
    pred_p = tmp_path / "preds.json"
    dev_p.write_text(
        json.dumps(_valid_label(record_id="r1"))
        + "\n"
        + json.dumps(_valid_label(record_id="r2"))
        + "\n",
        encoding="utf-8",
    )
    test_p.write_text("", encoding="utf-8")
    pred_p.write_text(json.dumps({"records": [r1]}), encoding="utf-8")
    with pytest.raises(SecurityViolationError) as exc_run:
        run_independent_evaluator(
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            predictions_path=pred_p,
            reference_reports={},
            output_path=None,
        )
    assert exc_run.value.code == "MISSING_PREDICTION_RECORDS"


def _build_s3_sandbox_repo(root: Path) -> list[str]:
    (root / "packages" / "core").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    (root / "tests" / "unit").mkdir(parents=True)
    (root / "docs").mkdir(parents=True)
    (root / "data" / "tracebench").mkdir(parents=True)
    (root / "data" / "manifests").mkdir(parents=True)
    (root / "data" / "raw").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)

    tracked = [
        "packages/core/mod.py",
        "scripts/run.py",
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
        ".github/workflows/ci.yml",
        "data/tracebench/tracebench_dev_v1_6.jsonl",
        "docs/DESIGN.md",
        "tests/unit/test_core.py",
    ]
    for rel in tracked:
        (root / rel).write_text(f"# {rel}\n", encoding="utf-8", newline="\n")
    # Intentional gitignored scratch file
    (root / "data" / "raw" / "cache.bin").write_bytes(b"cache")
    return tracked


def test_s3_git_index_and_filesystem_reconciliation_failures(tmp_path: Path) -> None:
    """S3: Detect missing tracked files, untracked files in scope, and outside-scope paths."""
    tracked = _build_s3_sandbox_repo(tmp_path)
    man_path = tmp_path / "data" / "manifests" / "tracebench_v1_6_1_complete_freeze_manifest.json"
    build_complete_freeze_manifest_v1_6_1(
        repo_root=tmp_path,
        parent_freeze_path=None,
        output_path=man_path,
        include_historical_pins=False,
    )

    path_only = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=tmp_path,
        git_tracked_paths=tracked,
        gitignored_paths=["data/raw/cache.bin"],
        fail_on_disagreement=False,
    )
    assert path_only.reconciliation_passed is False
    assert path_only.verification_status == "NOT_VERIFIED"
    assert path_only.path_inventory_verified is True
    assert path_only.git_index_content_verified is False
    assert path_only.working_tree_content_verified is True
    assert path_only.manifest_content_verified is True
    assert "GIT_INDEX_CONTENT_NOT_VERIFIED" in path_only.failure_reasons
    assert path_only.git_tracked_in_declared_scopes_count == 7
    assert path_only.git_tracked_outside_declared_scopes_count == 2
    assert path_only.git_tracked_outside_top_level_counts == {"docs": 1, "tests/unit": 1}
    assert path_only.intentionally_excluded_gitignored_count == 1
    assert set(path_only.category_git_vs_manifest_counts.keys()) == set(COMPLETE_FREEZE_CATEGORIES)

    with pytest.raises(LeakageDetectedError) as exc_path_only:
        reconcile_git_index_and_freeze_manifest(
            man_path,
            repo_root=tmp_path,
            git_tracked_paths=tracked,
            gitignored_paths=["data/raw/cache.bin"],
            fail_on_disagreement=True,
        )
    assert "GIT_INDEX_CONTENT_NOT_VERIFIED" in exc_path_only.value.details["failure_reasons"]

    # Scenario A: Unexpected untracked file inside declared scope
    untracked_file = tmp_path / "packages" / "core" / "untracked.py"
    untracked_file.write_text("X = 1\n", encoding="utf-8", newline="\n")
    with pytest.raises(LeakageDetectedError) as exc_untr:
        reconcile_git_index_and_freeze_manifest(
            man_path,
            repo_root=tmp_path,
            git_tracked_paths=tracked,
            fail_on_disagreement=True,
        )
    assert "packages/core/untracked.py" in exc_untr.value.details[
        "untracked_files_in_declared_scopes"
    ]
    untracked_file.unlink()

    # Scenario B: Missing Git-tracked file on filesystem
    (tmp_path / "packages" / "core" / "mod.py").unlink()
    rep_miss = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=tmp_path,
        git_tracked_paths=tracked,
        fail_on_disagreement=False,
    )
    assert rep_miss.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_miss.git_tracked_missing_from_filesystem
    assert "packages/core/mod.py" in rep_miss.manifest_missing_from_filesystem
    (tmp_path / "packages" / "core" / "mod.py").write_text(
        "# packages/core/mod.py\n", encoding="utf-8", newline="\n"
    )

    # Scenario C: File tracked in Git inside declared scope missing from manifest
    extra_tracked = [*tracked, "packages/core/in_git_not_manifest.py"]
    (tmp_path / "packages" / "core" / "in_git_not_manifest.py").write_text(
        "# extra\n", encoding="utf-8", newline="\n"
    )
    rep_disagree = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=tmp_path,
        git_tracked_paths=extra_tracked,
        fail_on_disagreement=False,
    )
    assert rep_disagree.reconciliation_passed is False
    assert (
        "packages/core/in_git_not_manifest.py"
        in rep_disagree.git_tracked_in_scope_missing_from_manifest
    )


def test_s4_live_v1_6_1_1_hardening_and_v1_6_1_preservation() -> None:
    """S4: Verify live M003.7.1.1 artifacts, preserved v1.6.1/v1.0-v1.6 hashes & gates."""
    assert len(HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES) == 68
    assert len(V1_6_1_IMMUTABLE_FILES) == 9
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_FILES) == 77
    assert len(V1_6_1_1_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_1_FILES) == 83
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_FILES) == 89
    assert len(V1_6_1_1_2_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES) == 95

    # Writing over ANY preserved v1.6.1 artifact is blocked by default
    with pytest.raises(SecurityViolationError) as exc_prot:
        assert_non_historical_write_target(
            Path("data/manifests/cluster_aware_eval_v1_6_1.json"),
            repo_root=Path("."),
        )
    assert exc_prot.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"

    manifests = Path("data/manifests")
    summary = json.loads((manifests / "m003_7_1_1_remediation_summary.json").read_text("utf-8"))
    assert summary["model_training_gate"] == "NO-GO / FROZEN"
    assert summary["m003_8_status"] == "BLOCKED"
    assert (
        summary["preserved_v1_6_1_manifest_sha256"]
        == "2c5c0e47e930282342ae34442537b4ac868965d951e2d0b30275b171d5e0507c"
    )
    assert summary["s2_strict_validation"]["strict_schema_validated"] is True
    assert summary["s2_strict_validation"]["coercion_prohibited"] is True
    assert summary["s2_reference_parity_verified"] is True

    # S1: Check inconclusive flagging on small held-out clusters & unrounded fractional stats
    s1 = json.loads((manifests / "cluster_uncertainty_v1_6_1_1.json").read_text("utf-8"))
    test_spec_rec = s1["test_quarantined"]["clustering_dimensions"]["spec_pair"][
        "cluster_weighted_breaking_consumer_impact_recall"
    ]
    assert test_spec_rec["descriptive"]["cluster_count"] == 13
    assert test_spec_rec["descriptive"]["fractional_clusters_count"] == 1
    assert test_spec_rec["inferential_cluster_bootstrap"]["inconclusive"] is True
    assert (
        test_spec_rec["inferential_cluster_bootstrap"]["status"]
        == "INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30"
    )

    # S3: Verify live v1.6.1.1.2.4 completeness & Git-index blob reconciliation while keeping
    # v1.6.1.1, v1.6.1.1.1, v1.6.1.1.2 and v1.6.1.1.2.1 non-code artifacts immutable.
    comp = audit_complete_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        fail_on_incomplete=True,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert comp.completeness_passed is True

    rec_bundle = json.loads(
        (manifests / "git_manifest_reconciliation_v1_6_1_1_2_4.json").read_text("utf-8")
    )
    v1611_non_code = [
        p
        for p in rec_bundle["preserved_v1_6_1_1_snapshot_reconciliation"][
            "manifest_hash_mismatches"
        ]
        if not p.startswith(("packages/", "scripts/"))
    ]
    assert v1611_non_code == []

    live_rec = reconcile_git_index_and_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=True,
    )
    assert live_rec.verification_status == "PASS"
    assert live_rec.reconciliation_passed is True
    assert live_rec.git_index_content_verified is True
    live_bundle = rec_bundle["live_reconciliation"]
    assert live_bundle["verification_status"] == "PASS"
    assert live_bundle["reconciliation_passed"] is True
    assert live_bundle["git_tracked_outside_declared_scopes_count"] > 0
    for cat_counts in live_bundle["category_git_vs_manifest_counts"].values():
        assert (
            cat_counts["git_tracked"]
            == cat_counts["filesystem"]
            == cat_counts["manifest"]
        )
