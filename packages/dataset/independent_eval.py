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


ALLOWED_SPLITS: frozenset[str] = frozenset({"dev_train", "dev_val", "test_quarantined"})
ALLOWED_CONSUMER_IMPACTS: frozenset[str] = frozenset(
    {
        "CONFIRMED_REFERENCE",
        "POSSIBLE_REFERENCE",
        "NO_REFERENCE_FOUND",
        "ANALYSIS_UNSUPPORTED",
    }
)

REQUIRED_LABEL_FIELDS: tuple[str, ...] = (
    "record_id",
    "split",
    "expected_breaking",
    "expected_consumer_impact",
    "expected_abstain",
)

REQUIRED_PREDICTION_FIELDS: tuple[str, ...] = (
    "record_id",
    "split",
    "has_local_spec_pair",
    "has_local_consumer",
    "expected_breaking",
    "expected_consumer_impact",
    "expected_abstain",
    "predicted_breaking",
    "predicted_breaking_consumer_impact",
    "predicted_operation_reference_confirmed",
    "predicted_abstain",
    "citations_total",
    "citations_verified",
    "matched_pointers_count",
    "required_pointers_count",
    "json_valid",
)

_STRICT_BOOL_FIELDS: tuple[str, ...] = (
    "has_local_spec_pair",
    "has_local_consumer",
    "expected_breaking",
    "expected_abstain",
    "predicted_breaking",
    "predicted_breaking_consumer_impact",
    "predicted_operation_reference_confirmed",
    "predicted_abstain",
    "json_valid",
)

_STRICT_INT_FIELDS: tuple[str, ...] = (
    "citations_total",
    "citations_verified",
    "matched_pointers_count",
    "required_pointers_count",
)


def validate_label_row(row: Any, *, source: str = "<label>") -> dict[str, Any]:
    """Strictly reject missing, null, malformed, or out-of-enum frozen label rows."""
    if not isinstance(row, dict):
        raise SecurityViolationError(
            f"Label row in {source} must be a JSON object, got {type(row).__name__}.",
            code="INVALID_LABEL_SCHEMA",
        )
    errors: list[str] = []
    for fld in REQUIRED_LABEL_FIELDS:
        if fld not in row:
            errors.append(f"missing:{fld}")
        elif row[fld] is None:
            errors.append(f"null:{fld}")
    if "record_id" in row and row["record_id"] is not None:
        if not isinstance(row["record_id"], str) or not row["record_id"].strip():
            errors.append("invalid_type_or_empty:record_id")
    if "split" in row and row["split"] is not None:
        if not isinstance(row["split"], str) or row["split"] not in ALLOWED_SPLITS:
            errors.append(f"invalid_split:{row['split']!r}")
    if "expected_consumer_impact" in row and row["expected_consumer_impact"] is not None:
        val = row["expected_consumer_impact"]
        if not isinstance(val, str) or val not in ALLOWED_CONSUMER_IMPACTS:
            errors.append(f"invalid_expected_consumer_impact:{val!r}")
    for bf in ("expected_breaking", "expected_abstain"):
        if bf in row and row[bf] is not None and not isinstance(row[bf], bool):
            errors.append(f"invalid_bool:{bf}:{type(row[bf]).__name__}")
    if errors:
        raise SecurityViolationError(
            f"Label row failed strict schema validation in {source}",
            code="INVALID_LABEL_SCHEMA",
            details={"errors": errors[:25]},
        )
    return row


def validate_prediction_row(row: Any, *, index: int = 0) -> dict[str, Any]:
    """Validate prediction row strictly with zero truthy/falsy or default coercions."""
    if not isinstance(row, dict):
        raise SecurityViolationError(
            f"Prediction row at index {index} must be an object, got {type(row).__name__}.",
            code="INVALID_PREDICTION_SCHEMA",
            details={"index": index},
        )
    errors: list[str] = []
    for fld in REQUIRED_PREDICTION_FIELDS:
        if fld not in row:
            errors.append(f"missing:{fld}")
        elif row[fld] is None:
            errors.append(f"null:{fld}")

    rid = row.get("record_id")
    if "record_id" in row and rid is not None:
        if not isinstance(rid, str) or not rid.strip():
            errors.append("invalid_type_or_empty:record_id")

    sp = row.get("split")
    if "split" in row and sp is not None:
        if not isinstance(sp, str) or sp not in ALLOWED_SPLITS:
            errors.append(f"invalid_split:{sp!r}")

    eci = row.get("expected_consumer_impact")
    if "expected_consumer_impact" in row and eci is not None:
        if not isinstance(eci, str) or eci not in ALLOWED_CONSUMER_IMPACTS:
            errors.append(f"invalid_expected_consumer_impact:{eci!r}")

    for bf in _STRICT_BOOL_FIELDS:
        if bf in row and row[bf] is not None and not isinstance(row[bf], bool):
            errors.append(f"invalid_bool:{bf}:{type(row[bf]).__name__}")

    for inf in _STRICT_INT_FIELDS:
        if inf in row and row[inf] is not None:
            val = row[inf]
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                errors.append(f"invalid_non_neg_int:{inf}:{val!r}")

    c_ver = row.get("citations_verified")
    c_tot = row.get("citations_total")
    if (
        not isinstance(c_ver, bool)
        and isinstance(c_ver, int)
        and not isinstance(c_tot, bool)
        and isinstance(c_tot, int)
        and c_ver > c_tot
    ):
        errors.append(f"citations_verified_gt_total:{c_ver}>{c_tot}")

    r_m = row.get("matched_pointers_count")
    r_t = row.get("required_pointers_count")
    if (
        not isinstance(r_m, bool)
        and isinstance(r_m, int)
        and not isinstance(r_t, bool)
        and isinstance(r_t, int)
        and r_m > r_t
    ):
        errors.append(f"matched_pointers_gt_required:{r_m}>{r_t}")

    if errors:
        raise SecurityViolationError(
            f"Prediction row '{rid or index}' failed strict schema validation",
            code="INVALID_PREDICTION_SCHEMA",
            details={"index": index, "record_id": str(rid or ""), "errors": errors[:25]},
        )
    return row


def validate_predictions_artifact(payload: Any) -> list[dict[str, Any]]:
    """Validate top-level predictions JSON payload before record-level verification."""
    if not isinstance(payload, dict):
        raise SecurityViolationError(
            "Predictions artifact must decode to a JSON object.",
            code="INVALID_PREDICTION_SCHEMA",
        )
    if "records" not in payload or payload["records"] is None:
        raise SecurityViolationError(
            "Predictions artifact is missing required non-null 'records' list.",
            code="INVALID_PREDICTION_SCHEMA",
        )
    records = payload["records"]
    if not isinstance(records, list):
        raise SecurityViolationError(
            f"Predictions 'records' must be a list, got {type(records).__name__}.",
            code="INVALID_PREDICTION_SCHEMA",
        )
    return [validate_prediction_row(row, index=idx) for idx, row in enumerate(records)]


def load_frozen_labels_jsonl(paths: list[Path]) -> dict[str, dict[str, Any]]:
    """Independently load raw JSONL label rows, validate schema, and reject duplicates."""
    by_id: dict[str, dict[str, Any]] = {}
    for p in paths:
        if not p.exists():
            raise FileNotFoundError(f"Frozen TraceBench JSONL file missing: '{p}'")
        for line_no, raw_line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            row = validate_label_row(json.loads(stripped), source=f"{p}:{line_no}")
            rid = str(row["record_id"])
            if rid in by_id:
                raise SecurityViolationError(
                    f"Duplicate record_id '{rid}' at {p}:{line_no}",
                    code="DUPLICATE_RECORD_ID",
                    details={"record_id": rid},
                )
            by_id[rid] = row
    return by_id


def verify_predictions_against_labels(
    labels_by_id: dict[str, dict[str, Any]],
    prediction_rows: list[dict[str, Any]],
) -> None:
    """Strictly validate prediction schemas, completeness, duplicates & label parity."""
    for lid, lbl in labels_by_id.items():
        validate_label_row(lbl, source=f"labels[{lid}]")

    seen: set[str] = set()
    unknown_ids: list[str] = []
    mismatches: list[str] = []
    for idx, raw_pred in enumerate(prediction_rows):
        pred = validate_prediction_row(raw_pred, index=idx)
        rid = pred["record_id"]
        if rid in seen:
            raise SecurityViolationError(
                f"Duplicate record_id '{rid}' in predictions artifact",
                code="DUPLICATE_RECORD_ID",
                details={"record_id": rid},
            )
        seen.add(rid)
        if rid not in labels_by_id:
            unknown_ids.append(rid)
            continue
        lbl = labels_by_id[rid]
        if pred["expected_breaking"] is not lbl["expected_breaking"]:
            mismatches.append(f"expected_breaking_mismatch:{rid}")
        if pred["expected_consumer_impact"] != lbl["expected_consumer_impact"]:
            mismatches.append(f"expected_consumer_impact_mismatch:{rid}")
        if pred["expected_abstain"] is not lbl["expected_abstain"]:
            mismatches.append(f"expected_abstain_mismatch:{rid}")
        if pred["split"] != lbl["split"]:
            mismatches.append(f"split_mismatch:{rid}")

    if unknown_ids:
        raise SecurityViolationError(
            "Predictions artifact contains unknown record_id values not in frozen labels",
            code="UNKNOWN_RECORD_ID",
            details={"unknown_record_ids": sorted(unknown_ids)[:25]},
        )
    missing_ids = sorted(labels_by_id.keys() - seen)
    if missing_ids:
        raise SecurityViolationError(
            "Predictions artifact is missing records present in frozen TraceBench labels",
            code="MISSING_PREDICTION_RECORDS",
            details={"missing_record_ids": missing_ids[:25], "missing_count": len(missing_ids)},
        )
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
    """Independently compute all confusion matrices and metrics after strict row validation."""
    seen_ids: set[str] = set()
    validated_rows: list[dict[str, Any]] = []
    for idx, raw_row in enumerate(rows):
        clean_row = validate_prediction_row(raw_row, index=idx)
        rid = clean_row["record_id"]
        if rid in seen_ids:
            raise SecurityViolationError(
                f"Duplicate record_id '{rid}' passed to evaluate_prediction_subset",
                code="DUPLICATE_RECORD_ID",
                details={"record_id": rid},
            )
        seen_ids.add(rid)
        validated_rows.append(clean_row)

    evaluated = [r for r in validated_rows if r["has_local_spec_pair"]]
    excluded = [r for r in validated_rows if not r["has_local_spec_pair"]]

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
        rid = row["record_id"]
        exp_b = overrides.get(rid, row["expected_breaking"])
        pred_b = row["predicted_breaking"]
        if pred_b and exp_b:
            b_tp += 1
        elif pred_b and not exp_b:
            b_fp += 1
        elif not pred_b and exp_b:
            b_fn += 1
        else:
            b_tn += 1

        if row["has_local_consumer"]:
            exp_ref = row["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
            exp_brk_imp = exp_b and exp_ref
            pred_brk_imp = row["predicted_breaking_consumer_impact"]
            pred_ref_only = row["predicted_operation_reference_confirmed"]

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
            exp_a = row["expected_abstain"]
            pred_a = row["predicted_abstain"]
            if pred_a and exp_a:
                a_tp += 1
            elif pred_a and not exp_a:
                a_fp += 1
            elif not pred_a and exp_a:
                a_fn += 1
            else:
                a_tn += 1

        c_ver = row["citations_verified"]
        c_tot = row["citations_total"]
        r_m = row["matched_pointers_count"]
        r_t = row["required_pointers_count"]
        ev_ver_sum += c_ver
        ev_tot_sum += c_tot
        req_m_sum += r_m
        req_t_sum += r_t
        if c_tot > 0:
            macro_prec_vals.append(c_ver / c_tot)
        if r_t > 0:
            macro_rec_vals.append(r_m / r_t)
        if row["json_valid"]:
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


def validate_and_verify_predictions(
    *,
    dev_jsonl_path: Path,
    test_jsonl_path: Path,
    predictions_path: Path,
    allow_empty_vs_nonempty_value_error: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Single strict validation boundary for frozen labels and prediction artifacts.

    Executes sequentially:
    1. Load and strictly validate frozen JSONL label rows.
    2. Parse and validate prediction JSON top-level structure and every row schema.
    3. Verify label identity, completeness, and un-coerced ground-truth parity.
    """
    labels_by_id = load_frozen_labels_jsonl([dev_jsonl_path, test_jsonl_path])
    if not predictions_path.exists():
        raise FileNotFoundError(f"Predictions artifact missing: '{predictions_path}'")
    try:
        raw_payload = json.loads(predictions_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SecurityViolationError(
            f"Predictions artifact '{predictions_path}' is not valid JSON: {exc}",
            code="INVALID_PREDICTION_SCHEMA",
            details={"path": predictions_path.as_posix()},
        ) from exc

    prediction_rows = validate_predictions_artifact(raw_payload)
    if (
        allow_empty_vs_nonempty_value_error
        and len(prediction_rows) == 0
        and len(labels_by_id) > 0
    ):
        raise ValueError(
            f"Prediction count ({len(prediction_rows)}) != label count ({len(labels_by_id)})"
        )
    verify_predictions_against_labels(labels_by_id, prediction_rows)
    return (labels_by_id, raw_payload, prediction_rows)


def run_independent_evaluator(
    *,
    dev_jsonl_path: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl_path: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    predictions_path: Path = Path("data/manifests/predictions_v1_6_1_frozen_baseline.json"),
    reference_reports: dict[str, Path] | None = None,
    output_path: Path | None = Path("data/manifests/independent_eval_v1_6_1.json"),
    repo_root: Path = Path("."),
    report_version: str = "v1.6.1",
    prevalidated_data: tuple[dict[str, dict[str, Any]], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Run standalone R5/S2 independent evaluation and reference cross-verification."""
    if prevalidated_data is not None:
        labels_by_id, prediction_rows = prevalidated_data
        verify_predictions_against_labels(labels_by_id, prediction_rows)
    else:
        labels_by_id, _, prediction_rows = validate_and_verify_predictions(
            dev_jsonl_path=dev_jsonl_path,
            test_jsonl_path=test_jsonl_path,
            predictions_path=predictions_path,
            allow_empty_vs_nonempty_value_error=True,
        )

    split_buckets: dict[str, list[dict[str, Any]]] = {
        "all": prediction_rows,
        "dev_train": [r for r in prediction_rows if r["split"] == "dev_train"],
        "dev_val": [r for r in prediction_rows if r["split"] == "dev_val"],
        "test_quarantined": [r for r in prediction_rows if r["split"] == "test_quarantined"],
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

    split_counts = dict(sorted(Counter(r["split"] for r in prediction_rows).items()))
    result: dict[str, Any] = {
        "report_version": report_version,
        "evaluator_name": "packages.dataset.independent_eval",
        "forbidden_eval_imports_checked": list(FORBIDDEN_EVAL_IMPORTS),
        "generated_at": datetime.now(UTC).isoformat(),
        "input_schema_validation": {
            "strict_schema_validated": True,
            "coercion_prohibited": True,
            "labels_validated": len(labels_by_id),
            "predictions_validated": len(prediction_rows),
            "allowed_splits": sorted(ALLOWED_SPLITS),
            "allowed_consumer_impacts": sorted(ALLOWED_CONSUMER_IMPACTS),
        },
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
