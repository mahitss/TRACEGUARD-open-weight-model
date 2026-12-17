"""R5: Standalone minimal independent evaluator for TraceBench v1.6 / v1.6.1.

Design isolation guarantee:
- MUST NOT import packages.dataset.eval_v1_6, packages.dataset.eval_v1_5,
  packages.dataset.eval_harness, packages.dataset.semantic_eval, or
  packages.dataset.audit_v1_6.
- Independently loads frozen JSONL ground-truth records and standalone frozen
  prediction artifacts, recomputes confusion matrices from scratch, applies
  explicit zero-denominator rules, and cross-checks original reports.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.dataset.freeze import assert_non_historical_write_target
from packages.domain.errors import SecurityViolationError

FORBIDDEN_EVAL_IMPORTS: tuple[str, ...] = (
    "packages.dataset.eval_v1_6",
    "packages.dataset.eval_v1_5",
    "packages.dataset.eval_harness",
    "packages.dataset.semantic_eval",
    "packages.dataset.audit_v1_6",
)


def compute_wilson_ci(numerator: int, denominator: int, z: float = 1.96) -> tuple[float, float]:
    """Compute bounded 95% Wilson score confidence interval."""
    if denominator <= 0:
        return (0.0, 1.0)
    p = numerator / denominator
    z2 = z * z
    denom = 1.0 + z2 / denominator
    center = (p + z2 / (2.0 * denominator)) / denom
    rad = math.sqrt((p * (1.0 - p) + z2 / (4.0 * denominator)) / denominator)
    margin = (z * rad) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def build_metric_entry(
    numerator: int,
    denominator: int,
    *,
    positive_definition: str,
    negative_definition: str,
    minimum_sample_threshold: int = 30,
) -> dict[str, Any]:
    """Construct an explicit metric count entry that refuses 0/0 -> 1.0 fabrication."""
    if denominator <= 0:
        return {
            "numerator": 0,
            "denominator": 0,
            "value": None,
            "ci_low": None,
            "ci_high": None,
            "inconclusive": True,
            "status": "UNDEFINED_ZERO_DENOMINATOR",
            "positive_class": positive_definition,
            "negative_class": negative_definition,
        }
    val = round(numerator / denominator, 4)
    ci_low, ci_high = compute_wilson_ci(numerator, denominator)
    inconclusive = denominator < minimum_sample_threshold
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": val,
        "ci_low": ci_low,
        "ci_high": ci_high,
        "inconclusive": inconclusive,
        "status": f"SMALL_SAMPLE_N_LT_{minimum_sample_threshold}" if inconclusive else "SUFFICIENT",
        "positive_class": positive_definition,
        "negative_class": negative_definition,
    }


def _confusion_metrics(
    tp: int,
    fp: int,
    fn: int,
    tn: int,
    *,
    positive_definition: str,
    negative_definition: str,
) -> dict[str, Any]:
    total = tp + fp + fn + tn
    precision = build_metric_entry(
        tp,
        tp + fp,
        positive_definition=positive_definition,
        negative_definition=negative_definition,
    )
    recall = build_metric_entry(
        tp,
        tp + fn,
        positive_definition=positive_definition,
        negative_definition=negative_definition,
    )
    f1 = build_metric_entry(
        2 * tp,
        2 * tp + fp + fn,
        positive_definition=positive_definition,
        negative_definition=negative_definition,
    )
    accuracy = build_metric_entry(
        tp + tn,
        total,
        positive_definition=positive_definition,
        negative_definition=negative_definition,
    )
    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def load_frozen_labels_jsonl(paths: list[Path]) -> dict[str, dict[str, Any]]:
    """Independently load raw JSONL label rows and reject duplicate record IDs."""
    by_id: dict[str, dict[str, Any]] = {}
    for p in paths:
        if not p.exists():
            raise FileNotFoundError(f"Frozen TraceBench JSONL file missing: '{p}'")
        for line_no, raw_line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            row = json.loads(stripped)
            rid = str(row["record_id"])
            if rid in by_id:
                raise ValueError(f"Duplicate record_id '{rid}' at {p}:{line_no}")
            by_id[rid] = row
    return by_id


def verify_predictions_against_labels(
    labels_by_id: dict[str, dict[str, Any]],
    prediction_rows: list[dict[str, Any]],
) -> None:
    """Ensure prediction artifact ground-truth copies agree exactly with frozen JSONL labels."""
    seen: set[str] = set()
    mismatches: list[str] = []
    for pred in prediction_rows:
        rid = str(pred.get("record_id", ""))
        if rid in seen:
            raise ValueError(f"Duplicate record_id '{rid}' in predictions artifact")
        seen.add(rid)
        if rid not in labels_by_id:
            mismatches.append(f"unknown_record_id:{rid}")
            continue
        lbl = labels_by_id[rid]
        if bool(pred.get("expected_breaking")) != bool(lbl.get("expected_breaking")):
            mismatches.append(f"expected_breaking_mismatch:{rid}")
        if str(pred.get("expected_consumer_impact")) != str(lbl.get("expected_consumer_impact")):
            mismatches.append(f"expected_consumer_impact_mismatch:{rid}")
        if bool(pred.get("expected_abstain")) != bool(lbl.get("expected_abstain")):
            mismatches.append(f"expected_abstain_mismatch:{rid}")
        if str(pred.get("split")) != str(lbl.get("split")):
            mismatches.append(f"split_mismatch:{rid}")
    if mismatches:
        raise SecurityViolationError(
            "Prediction ground-truth fields disagree with frozen TraceBench labels",
            code="LABEL_PREDICTION_MISMATCH",
            details={"mismatches": mismatches[:25]},
        )


def evaluate_prediction_subset(
    rows: list[dict[str, Any]],
    *,
    subset_name: str,
    override_expected_breaking: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Independently compute all confusion matrices and metrics for a row slice."""
    evaluated = [r for r in rows if bool(r.get("has_local_spec_pair", True))]
    excluded = [r for r in rows if not bool(r.get("has_local_spec_pair", True))]

    b_tp = b_fp = b_fn = b_tn = 0
    brk_c_tp = brk_c_fp = brk_c_fn = brk_c_tn = 0
    ref_c_tp = ref_c_fp = ref_c_fn = ref_c_tn = 0
    leg_c_tp = leg_c_fp = leg_c_fn = leg_c_tn = 0
    a_tp = a_fp = a_fn = a_tn = 0

    ev_ver_sum = 0
    ev_tot_sum = 0
    req_m_sum = 0
    req_t_sum = 0
    json_ok_count = 0

    macro_prec_vals: list[float] = []
    macro_rec_vals: list[float] = []

    overrides = override_expected_breaking or {}
    for row in evaluated:
        rid = str(row["record_id"])
        exp_b = overrides.get(rid, bool(row["expected_breaking"]))
        pred_b = bool(row["predicted_breaking"])
        if pred_b and exp_b:
            b_tp += 1
        elif pred_b and not exp_b:
            b_fp += 1
        elif not pred_b and exp_b:
            b_fn += 1
        else:
            b_tn += 1

        if bool(row.get("has_local_consumer", False)):
            exp_ref = str(row["expected_consumer_impact"]) == "CONFIRMED_REFERENCE"
            exp_brk_imp = exp_b and exp_ref
            pred_brk_imp = bool(row["predicted_breaking_consumer_impact"])
            pred_ref_only = bool(row["predicted_operation_reference_confirmed"])

            # 1. R2 primary breaking-only consumer impact
            if pred_brk_imp and exp_brk_imp:
                brk_c_tp += 1
            elif pred_brk_imp and not exp_brk_imp:
                brk_c_fp += 1
            elif not pred_brk_imp and exp_brk_imp:
                brk_c_fn += 1
            else:
                brk_c_tn += 1

            # 2. R2 all-change operation-reference linkage
            if pred_ref_only and exp_ref:
                ref_c_tp += 1
            elif pred_ref_only and not exp_ref:
                ref_c_fp += 1
            elif not pred_ref_only and exp_ref:
                ref_c_fn += 1
            else:
                ref_c_tn += 1

            # 3. Legacy v1.6 confounded consumer impact (pred_brk_imp vs exp_ref)
            if pred_brk_imp and exp_ref:
                leg_c_tp += 1
            elif pred_brk_imp and not exp_ref:
                leg_c_fp += 1
            elif not pred_brk_imp and exp_ref:
                leg_c_fn += 1
            else:
                leg_c_tn += 1

            # 4. Abstention (paired consumer scope matching v1.6 eval)
            exp_a = bool(row["expected_abstain"])
            pred_a = bool(row["predicted_abstain"])
            if pred_a and exp_a:
                a_tp += 1
            elif pred_a and not exp_a:
                a_fp += 1
            elif not pred_a and exp_a:
                a_fn += 1
            else:
                a_tn += 1

        c_ver = int(row.get("citations_verified", 0))
        c_tot = int(row.get("citations_total", 0))
        r_m = int(row.get("matched_pointers_count", 0))
        r_t = int(row.get("required_pointers_count", 0))
        ev_ver_sum += c_ver
        ev_tot_sum += c_tot
        req_m_sum += r_m
        req_t_sum += r_t
        if c_tot > 0:
            macro_prec_vals.append(c_ver / c_tot)
        if r_t > 0:
            macro_rec_vals.append(r_m / r_t)
        if bool(row.get("json_valid", False)):
            json_ok_count += 1

    structural = _confusion_metrics(
        b_tp,
        b_fp,
        b_fn,
        b_tn,
        positive_definition="expected_breaking == True",
        negative_definition="expected_breaking == False",
    )
    breaking_consumer_impact = _confusion_metrics(
        brk_c_tp,
        brk_c_fp,
        brk_c_fn,
        brk_c_tn,
        positive_definition=(
            "expected_breaking == True AND expected_consumer_impact == CONFIRMED_REFERENCE"
        ),
        negative_definition=(
            "expected_breaking == False OR expected_consumer_impact != CONFIRMED_REFERENCE"
        ),
    )
    operation_reference_linkage = _confusion_metrics(
        ref_c_tp,
        ref_c_fp,
        ref_c_fn,
        ref_c_tn,
        positive_definition="expected_consumer_impact == CONFIRMED_REFERENCE (all changes)",
        negative_definition="expected_consumer_impact != CONFIRMED_REFERENCE",
    )
    legacy_confounded_consumer_impact = _confusion_metrics(
        leg_c_tp,
        leg_c_fp,
        leg_c_fn,
        leg_c_tn,
        positive_definition=(
            "Legacy v1.6: predicted_breaking_impact vs "
            "expected_consumer_impact == CONFIRMED_REFERENCE"
        ),
        negative_definition="expected_consumer_impact != CONFIRMED_REFERENCE",
    )
    abstention = _confusion_metrics(
        a_tp,
        a_fp,
        a_fn,
        a_tn,
        positive_definition="expected_abstain == True (consumer-paired records)",
        negative_definition="expected_abstain == False (consumer-paired records)",
    )

    macro_prec_mean = (
        round(sum(macro_prec_vals) / len(macro_prec_vals), 4) if macro_prec_vals else None
    )
    macro_rec_mean = (
        round(sum(macro_rec_vals) / len(macro_rec_vals), 4) if macro_rec_vals else None
    )

    return {
        "subset_name": subset_name,
        "total_input_records": len(rows),
        "evaluated_records": len(evaluated),
        "excluded_spec_only_records": len(excluded),
        "paired_consumer_records": brk_c_tp + brk_c_fp + brk_c_fn + brk_c_tn,
        "structural_breaking": structural,
        "breaking_only_consumer_impact": breaking_consumer_impact,
        "all_change_operation_reference": operation_reference_linkage,
        "legacy_v1_6_confounded_consumer_impact": legacy_confounded_consumer_impact,
        "abstention": abstention,
        "evidence_micro": {
            "evidence_precision": build_metric_entry(
                ev_ver_sum,
                ev_tot_sum,
                positive_definition="Verified citation",
                negative_definition="Unverified citation",
            ),
            "evidence_recall": build_metric_entry(
                req_m_sum,
                req_t_sum,
                positive_definition="Matched required pointer",
                negative_definition="Missing required pointer",
            ),
            "json_validity": build_metric_entry(
                json_ok_count,
                len(evaluated),
                positive_definition="Valid report schema",
                negative_definition="Invalid report schema",
            ),
        },
        "evidence_macro": {
            "cases_with_citations": len(macro_prec_vals),
            "mean_case_evidence_precision": macro_prec_mean,
            "cases_with_required_pointers": len(macro_rec_vals),
            "mean_case_evidence_recall": macro_rec_mean,
        },
    }


def compare_with_reference_eval_report(
    independent_slice: dict[str, Any],
    reference_report_path: Path,
) -> dict[str, Any]:
    """Compare standalone independent evaluator metrics against original eval_v1_6 JSON report."""
    ref = json.loads(reference_report_path.read_text(encoding="utf-8"))
    ref_struct = ref.get("structural_metric_counts") or {}
    ref_cons = ref.get("static_consumer_metric_counts") or {}
    ref_ev = ref.get("evidence_metric_counts") or {}

    comparisons: list[dict[str, Any]] = []
    disagreements: list[dict[str, Any]] = []

    pairs = [
        (
            "breaking_precision",
            independent_slice["structural_breaking"]["precision"],
            ref_struct.get("breaking_precision"),
            "exact_contract_parity",
        ),
        (
            "breaking_recall",
            independent_slice["structural_breaking"]["recall"],
            ref_struct.get("breaking_recall"),
            "exact_contract_parity",
        ),
        (
            "breaking_f1",
            independent_slice["structural_breaking"]["f1"],
            ref_struct.get("breaking_f1"),
            "exact_contract_parity",
        ),
        (
            "legacy_confounded_consumer_impact_precision",
            independent_slice["legacy_v1_6_confounded_consumer_impact"]["precision"],
            ref_cons.get("consumer_impact_precision"),
            "exact_legacy_reproduction",
        ),
        (
            "legacy_confounded_consumer_impact_recall",
            independent_slice["legacy_v1_6_confounded_consumer_impact"]["recall"],
            ref_cons.get("consumer_impact_recall"),
            "exact_legacy_reproduction",
        ),
        (
            "breaking_only_consumer_impact_recall_vs_v1_6",
            independent_slice["breaking_only_consumer_impact"]["recall"],
            ref_cons.get("consumer_impact_recall"),
            "expected_denominator_correction",
        ),
        (
            "abstention_accuracy",
            independent_slice["abstention"]["accuracy"],
            ref_cons.get("abstention_accuracy"),
            "exact_contract_parity",
        ),
        (
            "evidence_precision_micro",
            independent_slice["evidence_micro"]["evidence_precision"],
            ref_ev.get("evidence_precision"),
            "exact_contract_parity",
        ),
        (
            "evidence_recall_micro",
            independent_slice["evidence_micro"]["evidence_recall"],
            ref_ev.get("evidence_recall"),
            "exact_contract_parity",
        ),
        (
            "json_validity",
            independent_slice["evidence_micro"]["json_validity"],
            ref_ev.get("json_validity"),
            "exact_contract_parity",
        ),
    ]

    for metric_name, ind_mc, ref_mc, relation in pairs:
        if not isinstance(ref_mc, dict):
            disagreements.append(
                {"metric": metric_name, "reason": "missing_in_reference_report"}
            )
            continue
        num_eq = ind_mc.get("numerator") == ref_mc.get("numerator")
        den_eq = ind_mc.get("denominator") == ref_mc.get("denominator")
        val_eq = ind_mc.get("value") == ref_mc.get("value")
        entry = {
            "metric": metric_name,
            "relation_expected": relation,
            "independent": {
                "numerator": ind_mc.get("numerator"),
                "denominator": ind_mc.get("denominator"),
                "value": ind_mc.get("value"),
            },
            "reference_v1_6": {
                "numerator": ref_mc.get("numerator"),
                "denominator": ref_mc.get("denominator"),
                "value": ref_mc.get("value"),
            },
            "exact_match": bool(num_eq and den_eq and val_eq),
        }
        comparisons.append(entry)
        if relation != "expected_denominator_correction" and not entry["exact_match"]:
            disagreements.append(
                {
                    "metric": metric_name,
                    "reason": "metric_value_or_count_disagreement",
                    "independent": entry["independent"],
                    "reference_v1_6": entry["reference_v1_6"],
                }
            )

    ref_rel = reference_report_path.as_posix()
    return {
        "reference_report_path": ref_rel,
        "reference_dataset_version": ref.get("dataset_version"),
        "reference_split": ref.get("split_evaluated"),
        "comparisons": comparisons,
        "unexpected_disagreements_count": len(disagreements),
        "unexpected_disagreements": disagreements,
        "parity_verified": len(disagreements) == 0,
    }


def run_independent_evaluator(
    *,
    dev_jsonl_path: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl_path: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    predictions_path: Path = Path("data/manifests/predictions_v1_6_1_frozen_baseline.json"),
    reference_reports: dict[str, Path] | None = None,
    output_path: Path | None = Path("data/manifests/independent_eval_v1_6_1.json"),
    repo_root: Path = Path("."),
) -> dict[str, Any]:
    """Run standalone R5 independent evaluation and reference cross-verification."""
    labels_by_id = load_frozen_labels_jsonl([dev_jsonl_path, test_jsonl_path])
    pred_payload = json.loads(predictions_path.read_text(encoding="utf-8"))
    prediction_rows: list[dict[str, Any]] = list(pred_payload.get("records") or [])
    verify_predictions_against_labels(labels_by_id, prediction_rows)

    if len(prediction_rows) != len(labels_by_id):
        raise ValueError(
            f"Prediction count ({len(prediction_rows)}) != label count ({len(labels_by_id)})"
        )

    split_buckets: dict[str, list[dict[str, Any]]] = {
        "all": prediction_rows,
        "dev_train": [r for r in prediction_rows if r.get("split") == "dev_train"],
        "dev_val": [r for r in prediction_rows if r.get("split") == "dev_val"],
        "test_quarantined": [r for r in prediction_rows if r.get("split") == "test_quarantined"],
    }

    split_metrics = {
        name: evaluate_prediction_subset(rows, subset_name=name)
        for name, rows in split_buckets.items()
    }

    # Post-hoc ServerKit sensitivity (non-mutating: expected_breaking=True on ServerKit)
    serverkit_override = {"m036_static_cloudflare_serverkit_py": True}
    post_hoc_serverkit = {
        "all": evaluate_prediction_subset(
            split_buckets["all"],
            subset_name="all_serverkit_adjudicated_post_hoc",
            override_expected_breaking=serverkit_override,
        ),
        "test_quarantined": evaluate_prediction_subset(
            split_buckets["test_quarantined"],
            subset_name="test_quarantined_serverkit_adjudicated_post_hoc",
            override_expected_breaking=serverkit_override,
        ),
    }

    ref_map = reference_reports
    if ref_map is None:
        ref_map = {
            "all": Path("data/manifests/eval_report_v1_6.json"),
            "dev_train": Path("data/manifests/eval_report_v1_6_dev_train.json"),
            "dev_val": Path("data/manifests/eval_report_v1_6_dev_val.json"),
            "test_quarantined": Path("data/manifests/eval_report_v1_6_test_quarantined.json"),
        }

    def _rel(p: Path) -> str:
        r_res = repo_root.resolve()
        p_res = p.resolve() if not p.is_absolute() else p
        try:
            return p_res.relative_to(r_res).as_posix()
        except ValueError:
            return p.as_posix()

    ref_comparisons: dict[str, Any] = {}
    all_parity_ok = True
    for split_key, ref_path in ref_map.items():
        if ref_path.exists() and split_key in split_metrics:
            comp = compare_with_reference_eval_report(split_metrics[split_key], ref_path)
            comp["reference_report_path"] = _rel(ref_path)
            ref_comparisons[split_key] = comp
            if not comp["parity_verified"]:
                all_parity_ok = False

    split_counts = dict(sorted(Counter(str(r.get("split")) for r in prediction_rows).items()))
    result: dict[str, Any] = {
        "report_version": "v1.6.1",
        "evaluator_name": "packages.dataset.independent_eval",
        "forbidden_eval_imports_checked": list(FORBIDDEN_EVAL_IMPORTS),
        "generated_at": datetime.now(UTC).isoformat(),
        "inputs": {
            "dev_jsonl_path": _rel(dev_jsonl_path),
            "test_jsonl_path": _rel(test_jsonl_path),
            "predictions_path": _rel(predictions_path),
            "total_records": len(prediction_rows),
            "split_counts": split_counts,
        },
        "zero_denominator_policy": (
            "Any metric with denominator == 0 emits value=null, ci_low=null, ci_high=null, "
            "status='UNDEFINED_ZERO_DENOMINATOR' (never 1.0)."
        ),
        "split_metrics": split_metrics,
        "post_hoc_serverkit_sensitivity": post_hoc_serverkit,
        "reference_v1_6_comparison": ref_comparisons,
        "all_reference_parity_verified": all_parity_ok,
        "discrepancy_explanations": [
            {
                "discrepancy_id": "R2_CONSUMER_IMPACT_DENOMINATOR",
                "summary": (
                    "Original v1.6 consumer_impact_recall divided BREAKING+CONFIRMED predictions "
                    "by all CONFIRMED_REFERENCE records (including non-breaking/uncertain specs)."
                ),
                "effect_all": {
                    "v1_6_legacy": split_metrics["all"][
                        "legacy_v1_6_confounded_consumer_impact"
                    ]["recall"],
                    "v1_6_1_breaking_only": split_metrics["all"][
                        "breaking_only_consumer_impact"
                    ]["recall"],
                    "v1_6_1_operation_reference": split_metrics["all"][
                        "all_change_operation_reference"
                    ]["recall"],
                },
                "effect_test_quarantined": {
                    "v1_6_legacy": split_metrics["test_quarantined"][
                        "legacy_v1_6_confounded_consumer_impact"
                    ]["recall"],
                    "v1_6_1_breaking_only": split_metrics["test_quarantined"][
                        "breaking_only_consumer_impact"
                    ]["recall"],
                    "v1_6_1_operation_reference": split_metrics["test_quarantined"][
                        "all_change_operation_reference"
                    ]["recall"],
                },
            }
        ],
    }

    if output_path is not None:
        assert_non_historical_write_target(output_path, repo_root=repo_root)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return result
