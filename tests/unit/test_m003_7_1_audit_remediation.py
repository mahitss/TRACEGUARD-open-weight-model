"""M003.7.1 Independent Audit Remediation & Adversarial Integrity Tests.

Covers Workstreams R1-R6 and every required Section 4 adversarial scenario:
1. Missing files in freeze manifest
2. Modified source files & unexpected files post-freeze
3. Duplicate observations across splits
4. Shared spec pairs across splits
5. Incorrect breaking/non-breaking labels (ServerKit R4 + label/pred mismatch)
6. Empty prediction sets
7. Zero-denominator metrics (no 0/0 -> 1.0 fabrication)
8. Metric disagreement between evaluators
9. Tampered provenance metadata
10. Attempted historical artifact overwrites
11. R5 independent evaluator import isolation & hand-verified manual math
12. Sealed v1.6.1 complete freeze & remediation report invariants
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.freeze import (
    ALL_HISTORICAL_IMMUTABLE_FILES,
    COMPLETE_FREEZE_CATEGORIES,
    HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    audit_complete_freeze_manifest,
    build_complete_freeze_manifest_v1_6_1,
)
from packages.dataset.independent_eval import (
    FORBIDDEN_EVAL_IMPORTS,
    build_metric_entry,
    compare_with_reference_eval_report,
    evaluate_prediction_subset,
    run_independent_evaluator,
    verify_predictions_against_labels,
)
from packages.dataset.remediation_v1_6_1 import audit_cluster_contamination
from packages.domain.errors import LeakageDetectedError, SecurityViolationError


def _create_minimal_freeze_repo(root: Path) -> None:
    (root / "packages" / "diff_engine").mkdir(parents=True)
    (root / "apps" / "api").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    (root / "tests" / "fixtures" / "case_x").mkdir(parents=True)
    (root / "data" / "oracles").mkdir(parents=True)
    (root / "data" / "tracebench" / "real_oss_evidence_v1_6" / "_sdk_sources").mkdir(
        parents=True
    )
    (root / "data" / "tracebench" / "real_oss_evidence_v1_6" / "case_r").mkdir(parents=True)
    (root / "data" / "manifests").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)

    (root / "packages" / "diff_engine" / "engine.py").write_text(
        "def diff_specs():\n    return []\n", encoding="utf-8", newline="\n"
    )
    (root / "apps" / "api" / "main.py").write_text(
        "APP_VERSION = '1'\n", encoding="utf-8", newline="\n"
    )
    (root / "scripts" / "eval_tmp.py").write_text(
        "print('ok')\n", encoding="utf-8", newline="\n"
    )
    for rel in (
        "pyproject.toml",
        "uv.lock",
        ".gitattributes",
        ".github/workflows/ci.yml",
    ):
        (root / rel).write_text(f"# {rel}\n", encoding="utf-8", newline="\n")
    (root / "tests" / "fixtures" / "case_x" / "v1.json").write_text(
        "{}\n", encoding="utf-8", newline="\n"
    )
    (root / "tests" / "fixtures" / "case_x" / "client.py").write_text(
        "x = 1\n", encoding="utf-8", newline="\n"
    )
    (root / "data" / "oracles" / "ora.txt").write_text("pass\n", encoding="utf-8", newline="\n")
    (
        root
        / "data"
        / "tracebench"
        / "real_oss_evidence_v1_6"
        / "_sdk_sources"
        / "sdk.py"
    ).write_text("x = 1\n", encoding="utf-8", newline="\n")
    (root / "data" / "manifests" / "sdk_operation_mappings_v1_6.json").write_text(
        "[]\n", encoding="utf-8", newline="\n"
    )
    (root / "data" / "tracebench" / "real_oss_evidence_v1_6" / "case_r" / "c.py").write_text(
        "call()\n", encoding="utf-8", newline="\n"
    )
    (root / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl").write_text(
        "{}\n", encoding="utf-8", newline="\n"
    )
    (root / "data" / "manifests" / "eval_report_v1_6_1_remediated.json").write_text(
        "{}\n", encoding="utf-8", newline="\n"
    )


def _sample_pred_row(
    *,
    record_id: str,
    split: str = "dev_train",
    src_sha: str = "aaa111",
    repo_id: str = "org/repo_a",
    old_spec: str = "old_1",
    new_spec: str = "new_1",
    exp_b: bool = True,
    exp_c: str = "CONFIRMED_REFERENCE",
    exp_a: bool = False,
    pred_b: bool = True,
    pred_brk_c: bool = True,
    pred_ref: bool = True,
    pred_a: bool = False,
    c_ver: int = 2,
    c_tot: int = 2,
    r_m: int = 1,
    r_t: int = 1,
    has_cons: bool = True,
    has_spec: bool = True,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
        "provider_id": "test_provider",
        "api_family_id": "fam_1",
        "consumer_repo_id": repo_id,
        "normalized_consumer_repo_id": repo_id.lower(),
        "consumer_language": "python",
        "consumer_source_sha256": src_sha,
        "old_spec_sha256": old_spec,
        "new_spec_sha256": new_spec,
        "has_local_spec_pair": has_spec,
        "has_local_consumer": has_cons,
        "expected_breaking": exp_b,
        "expected_consumer_impact": exp_c,
        "expected_abstain": exp_a,
        "predicted_breaking": pred_b,
        "predicted_breaking_consumer_impact": pred_brk_c,
        "predicted_operation_reference_confirmed": pred_ref,
        "predicted_abstain": pred_a,
        "citations_verified": c_ver,
        "citations_total": c_tot,
        "matched_pointers_count": r_m,
        "required_pointers_count": r_t,
        "json_valid": True,
    }


def test_r1_complete_freeze_detects_missing_modified_and_unexpected_files(tmp_path: Path) -> None:
    """Section 4 (1, 2): Missing files, modified code/fixtures, and unexpected files fail."""
    _create_minimal_freeze_repo(tmp_path)
    man_path = tmp_path / "data" / "manifests" / "tracebench_v1_6_1_complete_freeze_manifest.json"
    manifest = build_complete_freeze_manifest_v1_6_1(
        repo_root=tmp_path,
        parent_freeze_path=None,
        output_path=man_path,
        include_historical_pins=False,
    )
    assert manifest.total_frozen_artifacts == 15
    clean_rep = audit_complete_freeze_manifest(
        man_path, repo_root=tmp_path, fail_on_incomplete=True
    )
    assert clean_rep.completeness_passed is True
    assert clean_rep.expected_file_count == clean_rep.discovered_file_count == 15
    assert set(clean_rep.category_coverage.keys()) == set(COMPLETE_FREEZE_CATEGORIES)

    # Adversarial 2a: Post-freeze analyzer source modification
    eng = tmp_path / "packages" / "diff_engine" / "engine.py"
    orig_eng = eng.read_text(encoding="utf-8")
    eng.write_text("def diff_specs():\n    return ['tampered']\n", encoding="utf-8", newline="\n")
    with pytest.raises(LeakageDetectedError) as exc_mod:
        audit_complete_freeze_manifest(man_path, repo_root=tmp_path, fail_on_incomplete=True)
    assert "packages/diff_engine/engine.py" in exc_mod.value.details["hash_mismatches"]
    eng.write_text(orig_eng, encoding="utf-8", newline="\n")

    # Adversarial 1: Delete frozen fixture file
    oracle = tmp_path / "data" / "oracles" / "ora.txt"
    oracle.unlink()
    with pytest.raises(LeakageDetectedError) as exc_miss:
        audit_complete_freeze_manifest(man_path, repo_root=tmp_path, fail_on_incomplete=True)
    assert "data/oracles/ora.txt" in exc_miss.value.details["missing_files"]
    oracle.write_text("pass\n", encoding="utf-8", newline="\n")

    # Adversarial 2b: Inject untracked file into analyzer scope after freeze
    new_mod = tmp_path / "packages" / "diff_engine" / "sneaky_rule.py"
    new_mod.write_text("X = 1\n", encoding="utf-8", newline="\n")
    with pytest.raises(LeakageDetectedError) as exc_unexp:
        audit_complete_freeze_manifest(man_path, repo_root=tmp_path, fail_on_incomplete=True)
    assert "packages/diff_engine/sneaky_rule.py" in exc_unexp.value.details["unexpected_files"]


def test_r1_blocks_tampered_provenance_and_historical_overwrite(tmp_path: Path) -> None:
    """Section 4 (9, 10): Tampered manifest metadata & historical overwrite attempts fail."""
    _create_minimal_freeze_repo(tmp_path)
    man_path = tmp_path / "data" / "manifests" / "tracebench_v1_6_1_complete_freeze_manifest.json"
    manifest = build_complete_freeze_manifest_v1_6_1(
        repo_root=tmp_path,
        parent_freeze_path=None,
        output_path=man_path,
        include_historical_pins=False,
    )
    # Tamper historical pin & unlocked code flag in manifest JSON
    tampered = manifest.model_copy(
        update={"historical_v1_0_to_v1_6_pinned": {"data/oracles/ora.txt": "0" * 64}}
    )
    tampered_path = tmp_path / "tampered_manifest.json"
    tampered_path.write_text(tampered.model_dump_json(indent=2), encoding="utf-8")
    with pytest.raises(LeakageDetectedError) as exc_pin:
        audit_complete_freeze_manifest(tampered_path, repo_root=tmp_path, fail_on_incomplete=True)
    assert "data/oracles/ora.txt" in exc_pin.value.details["historical_pin_mismatches"]

    unlocked = manifest.model_copy(update={"analyzer_code_frozen": False})
    with pytest.raises(SecurityViolationError) as exc_unlock:
        audit_complete_freeze_manifest(unlocked, repo_root=tmp_path, fail_on_incomplete=True)
    assert exc_unlock.value.code == "COMPLETE_FREEZE_UNLOCKED"

    # Attempt to overwrite historical v1.0-v1.6 artifact raises SecurityViolationError
    for protected_rel in (
        "data/tracebench/tracebench_test_quarantined_v1_6.jsonl",
        "data/manifests/tracebench_v1_6_freeze_manifest.json",
        "data/manifests/eval_report_v1_6.json",
        "data/manifests/tracebench_v1_5_manifest.json",
        "data/raw/spec.json",
    ):
        with pytest.raises(SecurityViolationError) as exc_ov:
            assert_non_historical_write_target(Path(protected_rel), repo_root=Path("."))
        assert exc_ov.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"


def test_r3_detects_cross_split_duplicate_observations_and_shared_spec_pairs() -> None:
    """Section 4 (3, 4): Cross-split source duplicates & shared spec pairs explicitly flagged."""
    rows = [
        _sample_pred_row(
            record_id="r_train",
            split="dev_train",
            src_sha="deadbeef" * 8,
            repo_id="org/dup_repo",
            old_spec="spec_old_x",
            new_spec="spec_new_x",
        ),
        _sample_pred_row(
            record_id="r_test_same_src",
            split="test_quarantined",
            src_sha="deadbeef" * 8,
            repo_id="org/dup_repo",
            old_spec="spec_old_y",
            new_spec="spec_new_y",
        ),
        _sample_pred_row(
            record_id="r_val_spec_share",
            split="dev_val",
            src_sha="1111" * 16,
            repo_id="org/val_repo",
            old_spec="spec_old_x",
            new_spec="spec_new_x",
        ),
    ]
    res = audit_cluster_contamination(rows, scope_name="adversarial_cross_split")
    dims = res["clustering_dimensions"]
    assert dims["consumer_source_sha256"]["cross_split_contamination_count"] == 1
    assert dims["consumer_repo_id"]["cross_split_contamination_count"] == 1
    assert dims["spec_pair"]["cross_split_contamination_count"] == 1
    assert dims["consumer_source_sha256"]["unique_clusters"] == 2
    assert dims["spec_pair"]["unique_clusters"] == 2


def test_r5_isolation_manual_math_empty_zero_denom_and_disagreement(tmp_path: Path) -> None:
    """Section 4 (5, 6, 7, 8) + R5 isolation: independent evaluator checks & error modes."""
    # AST import isolation guard on packages/dataset/independent_eval.py
    tree = ast.parse(
        Path("packages/dataset/independent_eval.py").read_text(encoding="utf-8")
    )
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_modules.add(node.module)
    for forbidden in FORBIDDEN_EVAL_IMPORTS:
        assert forbidden not in imported_modules

    # Zero-denominator and empty prediction set checks (never 0/0 -> 1.0)
    zero_entry = build_metric_entry(
        0, 0, positive_definition="pos", negative_definition="neg"
    )
    assert zero_entry["value"] is None
    assert zero_entry["ci_low"] is None
    assert zero_entry["ci_high"] is None
    assert zero_entry["inconclusive"] is True
    assert zero_entry["status"] == "UNDEFINED_ZERO_DENOMINATOR"

    empty_eval = evaluate_prediction_subset([], subset_name="empty")
    assert empty_eval["evaluated_records"] == 0
    assert empty_eval["structural_breaking"]["precision"]["value"] is None
    assert empty_eval["breaking_only_consumer_impact"]["recall"]["value"] is None
    assert empty_eval["evidence_micro"]["evidence_precision"]["value"] is None

    # Manually verified 5-record dataset differentiating R2 contracts & micro vs macro
    toy = [
        # 1: true breaking + confirmed ref -> predicted hit
        _sample_pred_row(
            record_id="t1",
            exp_b=True,
            exp_c="CONFIRMED_REFERENCE",
            pred_b=True,
            pred_brk_c=True,
            pred_ref=True,
            c_ver=4,
            c_tot=4,
            r_m=2,
            r_t=2,
        ),
        # 2: non-breaking + confirmed ref -> legacy counted FN, breaking-only excludes from denom
        _sample_pred_row(
            record_id="t2",
            exp_b=False,
            exp_c="CONFIRMED_REFERENCE",
            pred_b=False,
            pred_brk_c=False,
            pred_ref=True,
            c_ver=1,
            c_tot=2,
            r_m=1,
            r_t=1,
        ),
        # 3: true breaking + confirmed ref -> missed completely
        _sample_pred_row(
            record_id="t3",
            exp_b=True,
            exp_c="CONFIRMED_REFERENCE",
            pred_b=True,
            pred_brk_c=False,
            pred_ref=False,
            c_ver=0,
            c_tot=0,
            r_m=0,
            r_t=1,
        ),
        # 4: unused breaking control -> negative consumer impact (TN)
        _sample_pred_row(
            record_id="t4",
            exp_b=True,
            exp_c="NO_REFERENCE_FOUND",
            pred_b=True,
            pred_brk_c=False,
            pred_ref=False,
            c_ver=0,
            c_tot=0,
            r_m=0,
            r_t=0,
        ),
        # 5: spec-only excluded from local eval
        _sample_pred_row(record_id="t5", has_spec=False, has_cons=False),
    ]
    manual = evaluate_prediction_subset(toy, subset_name="manual_5")
    assert manual["evaluated_records"] == 4
    assert manual["excluded_spec_only_records"] == 1
    assert manual["structural_breaking"]["precision"]["numerator"] == 3
    assert manual["structural_breaking"]["precision"]["denominator"] == 3
    assert manual["breaking_only_consumer_impact"]["recall"]["numerator"] == 1
    assert manual["breaking_only_consumer_impact"]["recall"]["denominator"] == 2
    assert manual["breaking_only_consumer_impact"]["recall"]["value"] == 0.5
    assert manual["all_change_operation_reference"]["recall"]["numerator"] == 2
    assert manual["all_change_operation_reference"]["recall"]["denominator"] == 3
    assert manual["legacy_v1_6_confounded_consumer_impact"]["recall"]["numerator"] == 1
    assert manual["legacy_v1_6_confounded_consumer_impact"]["recall"]["denominator"] == 3
    # Micro prec = (4+1)/(4+2) = 5/6 = 0.8333; Macro prec = mean([1.0, 0.5]) = 0.75
    assert manual["evidence_micro"]["evidence_precision"]["value"] == 0.8333
    assert manual["evidence_macro"]["mean_case_evidence_precision"] == 0.75

    # Mismatched prediction vs label check raises LABEL_PREDICTION_MISMATCH
    with pytest.raises(SecurityViolationError) as exc_lbl:
        verify_predictions_against_labels(
            {
                "t1": {
                    "record_id": "t1",
                    "split": "dev_train",
                    "expected_breaking": False,
                    "expected_consumer_impact": "CONFIRMED_REFERENCE",
                    "expected_abstain": False,
                }
            },
            [toy[0]],
        )
    assert exc_lbl.value.code == "LABEL_PREDICTION_MISMATCH"

    # Evaluator disagreement check against deliberately altered reference report
    bad_ref = {
        "dataset_version": "v1.6",
        "split_evaluated": "manual_5",
        "structural_metric_counts": {
            "breaking_precision": {"numerator": 2, "denominator": 3, "value": 0.6667},
            "breaking_recall": {"numerator": 3, "denominator": 3, "value": 1.0},
            "breaking_f1": {"numerator": 6, "denominator": 6, "value": 1.0},
        },
        "static_consumer_metric_counts": {
            "consumer_impact_precision": {"numerator": 1, "denominator": 1, "value": 1.0},
            "consumer_impact_recall": {"numerator": 1, "denominator": 3, "value": 0.3333},
            "abstention_accuracy": {"numerator": 4, "denominator": 4, "value": 1.0},
        },
        "evidence_metric_counts": {
            "evidence_precision": {"numerator": 5, "denominator": 6, "value": 0.8333},
            "evidence_recall": {"numerator": 3, "denominator": 4, "value": 0.75},
            "json_validity": {"numerator": 4, "denominator": 4, "value": 1.0},
        },
    }
    bad_ref_path = tmp_path / "bad_ref.json"
    bad_ref_path.write_text(json.dumps(bad_ref), encoding="utf-8")
    comp = compare_with_reference_eval_report(manual, bad_ref_path)
    assert comp["parity_verified"] is False
    assert comp["unexpected_disagreements_count"] == 1
    assert comp["unexpected_disagreements"][0]["metric"] == "breaking_precision"


def test_empty_prediction_set_vs_nonempty_labels_raises(tmp_path: Path) -> None:
    """Section 4 (6): Empty predictions against non-empty frozen labels fails explicitly."""
    dev_p = tmp_path / "dev.jsonl"
    test_p = tmp_path / "test.jsonl"
    preds_p = tmp_path / "preds.json"
    row_lbl = {
        "record_id": "x1",
        "split": "dev_train",
        "expected_breaking": True,
        "expected_consumer_impact": "CONFIRMED_REFERENCE",
        "expected_abstain": False,
    }
    dev_p.write_text(json.dumps(row_lbl) + "\n", encoding="utf-8")
    test_p.write_text("", encoding="utf-8")
    preds_p.write_text(json.dumps({"records": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="Prediction count"):
        run_independent_evaluator(
            dev_jsonl_path=dev_p,
            test_jsonl_path=test_p,
            predictions_path=preds_p,
            reference_reports={},
            output_path=None,
        )


def test_m003_7_1_generated_manifests_and_immutability_invariants() -> None:
    """Verify sealed v1.6.1 complete freeze, R2-R6 reports & v1.0-v1.6 immutability."""
    assert len(ALL_HISTORICAL_IMMUTABLE_FILES) == 51
    assert len(V1_6_IMMUTABLE_FILES) == 17
    assert len(HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES) == 68

    manifests = Path("data/manifests")
    comp_rep = json.loads(
        (manifests / "manifest_completeness_audit_v1_6_1.json").read_text("utf-8")
    )
    assert comp_rep["completeness_passed"] is True
    assert comp_rep["missing_files"] == []
    assert comp_rep["unexpected_files"] == []
    assert comp_rep["hash_mismatches"] == []
    assert comp_rep["historical_pin_mismatches"] == []
    assert comp_rep["historical_pins_checked"] == 68
    assert comp_rep["expected_file_count"] == comp_rep["discovered_file_count"]
    assert comp_rep["hashed_file_count"] == comp_rep["expected_file_count"]
    assert set(comp_rep["category_coverage"].keys()) == set(COMPLETE_FREEZE_CATEGORIES)
    assert all(v["complete"] for v in comp_rep["category_coverage"].values())

    # Preserved v1.6.1.1.2 snapshot: all non-code data, specs, fixtures, SDKs, locks & prior
    # labels remain immutable, while v1.6.1.1.2.4 complete freeze passes across live repo.
    v16112_non_code_audit = json.loads(
        (manifests / "git_manifest_reconciliation_v1_6_1_1_2_4.json").read_text("utf-8")
    )["preserved_v1_6_1_1_2_1_snapshot_reconciliation"]
    non_code_mismatches = [
        p
        for p in v16112_non_code_audit["manifest_hash_mismatches"]
        if not p.startswith(("packages/", "scripts/"))
    ]
    assert non_code_mismatches == []

    live_audit = audit_complete_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        fail_on_incomplete=True,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert live_audit.completeness_passed is True
    manifest_obj = json.loads(
        (manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json").read_text("utf-8")
    )
    assert not any(
        str(a["relative_path"]).startswith(("bin/", "data/raw/", "data/artifacts/"))
        for a in manifest_obj["artifacts"]
    )

    indep = json.loads((manifests / "independent_eval_v1_6_1.json").read_text("utf-8"))
    assert indep["all_reference_parity_verified"] is True

    r2_all = json.loads((manifests / "eval_report_v1_6_1_remediated.json").read_text("utf-8"))
    r2_test = json.loads(
        (manifests / "eval_report_v1_6_1_test_quarantined.json").read_text("utf-8")
    )
    all_brk_rec = r2_all["summary"]["breaking_only_consumer_impact"]["recall"]
    assert all_brk_rec["numerator"] == 47
    assert all_brk_rec["denominator"] == 57
    test_brk_rec = r2_test["summary"]["breaking_only_consumer_impact"]["recall"]
    assert test_brk_rec["numerator"] == 16
    assert test_brk_rec["denominator"] == 19

    r3 = json.loads((manifests / "cluster_aware_eval_v1_6_1.json").read_text("utf-8"))
    cf = r3["test_quarantined"]["cfmobile_cluster_forensics"]
    assert cf["identical_source_sha256"] is True
    assert cf["same_consumer_repository"] is True
    assert cf["citations_contributed"] == 54
    assert cf["raw_file_sha256_values"] == [
        "1b3a08143de69b4f2d7468c8c1dd7bc848086c5a503e45e96959d99a0f95cd2e"
    ]

    r4 = json.loads((manifests / "serverkit_adjudication_v1_6_1.json").read_text("utf-8"))
    assert r4["historical_v1_6_record_mutated"] is False
    ev4 = r4["source_evidence"]
    assert ev4["target_operation_v1"] == "GET /zones/{zone_identifier}/firewall/rules"
    assert ev4["target_operation_v2"] == "GET /zones/{zone_id}/firewall/rules"
    assert ev4["target_operation_oasdiff_changes_count"] == 14
    assert ev4["target_operation_breaking_diffs_count"] == 2
    assert ev4["target_operation_uncertain_diffs_count"] == 6
    assert ev4["target_operation_non_breaking_diffs_count"] == 6
    assert ev4["consumer_calls_firewall_rules"] is False
    assert r4["adjudication"]["expected_breaking"]["verdict"] == "INCORRECT"
    assert r4["adjudication"]["expected_breaking"]["adjudicated_value"] is True
    assert r4["adjudication"]["expected_consumer_impact"]["verdict"] == "CORRECT"
    assert r4["adjudication"]["expected_abstain"]["verdict"] == "AMBIGUOUS"
    sens_t = r4["post_hoc_sensitivity_analysis"]["test_quarantined"]
    assert sens_t["original_v1_6_labels"]["precision"]["numerator"] == 24
    assert sens_t["original_v1_6_labels"]["precision"]["denominator"] == 25
    assert sens_t["adjudicated_expected_breaking_true"]["precision"]["numerator"] == 25
    assert sens_t["adjudicated_expected_breaking_true"]["precision"]["denominator"] == 25

    summary = json.loads((manifests / "m003_7_1_remediation_summary.json").read_text("utf-8"))
    assert summary["model_training_gate"] == "NO-GO / FROZEN"
    assert summary["m003_8_status"] == "BLOCKED"
    assert summary["r6_held_out_governance"]["level_c_verified_count"] == 0
    assert summary["r6_held_out_governance"]["level_d_heldout_confirmed"] == 1
    assert summary["r6_held_out_governance"]["level_d_heldout_total"] == 9
