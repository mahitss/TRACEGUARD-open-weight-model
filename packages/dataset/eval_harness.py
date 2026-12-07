"""Reproducible deterministic and optional pretrained baseline evaluation harness."""

from __future__ import annotations

import json
from pathlib import Path

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.parser import parse_openapi_bytes
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.models import (
    ChangeCategory,
    ConsumerScanResult,
    EvalMetricsReport,
    ReferenceStatus,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.validator import validate_report_citations
from packages.inference.providers import create_inference_provider


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * prec * rec, prec + rec)
    return prec, rec, f1


def evaluate_deterministic_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path = Path("tests/fixtures/tracebench_cases"),
    split_name: str = "all_fixtures",
    settings: TraceGuardSettings | None = None,
) -> EvalMetricsReport:
    """Evaluate structural rules, static consumer analyzer, and evidence validation reproducibly."""
    cfg = settings or get_settings()

    # Counters for structural breaking classification
    b_tp = b_fp = b_fn = 0
    # Counters for consumer impact classification (CONFIRMED_REFERENCE == impacted)
    c_tp = c_fp = c_fn = 0
    # Counters for abstention (UNCERTAIN/POSSIBLE_REFERENCE/ANALYSIS_UNSUPPORTED)
    a_tp = a_fp = a_fn = a_tn = 0
    # Evidence citation metrics
    cit_total = cit_verified = req_total = req_matched = 0
    json_valid_count = 0

    case_dirs = (
        {p.name: p for p in fixtures_root.iterdir() if p.is_dir()}
        if fixtures_root.exists()
        else {}
    )

    for rec in records:
        case_dir = case_dirs.get(rec.record_id)
        if case_dir is None:
            continue
        meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
        old_doc = parse_openapi_bytes(
            (case_dir / meta["old_spec_file"]).read_bytes(), spec_id="old", settings=cfg
        )
        new_doc = parse_openapi_bytes(
            (case_dir / meta["new_spec_file"]).read_bytes(), spec_id="new", settings=cfg
        )
        diff = diff_specs(old_doc, new_doc, settings=cfg)

        cons_rel = meta.get("consumer_dir")
        if cons_rel and (case_dir / cons_rel).exists():
            scan_res, files_map = analyze_consumer_workspace(
                case_dir / cons_rel,
                consumer_repo_id=rec.consumer_repo_id,
                settings=cfg,
            )
        else:
            scan_res = ConsumerScanResult(consumer_repo_id=rec.consumer_repo_id)
            files_map = {}

        findings = validate_report_citations(
            build_findings(diff, scan_res, files_map),
            files_map,
            strict=False,
        )

        # JSON serialization validity check
        try:
            for f in findings:
                json.loads(f.model_dump_json())
            json_valid_count += 1
        except (TypeError, ValueError) as exc:
            json_valid_count += 0
            _ = exc

        pred_breaking = any(c.category == ChangeCategory.BREAKING for c in diff.changes)
        if pred_breaking and rec.expected_breaking:
            b_tp += 1
        elif pred_breaking and not rec.expected_breaking:
            b_fp += 1
        elif not pred_breaking and rec.expected_breaking:
            b_fn += 1

        pred_impacted = any(
            f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE for f in findings
        )
        exp_impacted = rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
        if pred_impacted and exp_impacted:
            c_tp += 1
        elif pred_impacted and not exp_impacted:
            c_fp += 1
        elif not pred_impacted and exp_impacted:
            c_fn += 1

        pred_abstain = any(
            f.confidence_status
            in (ReferenceStatus.POSSIBLE_REFERENCE, ReferenceStatus.ANALYSIS_UNSUPPORTED)
            or f.change_category == ChangeCategory.UNCERTAIN
            for f in findings
        )
        if rec.expected_abstain and pred_abstain:
            a_tp += 1
        elif not rec.expected_abstain and pred_abstain:
            a_fp += 1
        elif rec.expected_abstain and not pred_abstain:
            a_fn += 1
        else:
            a_tn += 1

        for f in findings:
            for cit in f.consumer_citations:
                cit_total += 1
                if cit.verified:
                    cit_verified += 1

        found_pointers = {f.affected_endpoint for f in findings} | {
            cit.file_path for f in findings for cit in f.consumer_citations if cit.verified
        } | {c.json_path for c in diff.changes}
        for req in rec.required_evidence_pointers:
            req_total += 1
            if any(req in fp or fp in req for fp in found_pointers):
                req_matched += 1

    bp, br, bf1 = _prf(b_tp, b_fp, b_fn)
    cp, cr, _ = _prf(c_tp, c_fp, c_fn)
    evaluated_n = sum(1 for r in records if r.record_id in case_dirs)
    abst_acc = _safe_div(a_tp + a_tn, evaluated_n)

    provider = create_inference_provider(cfg)
    health = provider.check_health()
    if provider.mode == "deterministic_only" or not health.available:
        model_status = (
            f"UNAVAILABLE_IN_ZERO_COST_CPU_ENV ({provider.mode}: {health.reason}); "
            "deterministic baseline completed without paid GPU or Adaption credits"
        )
    else:
        model_status = f"PROVIDER_READY ({provider.mode})"

    return EvalMetricsReport(
        split_evaluated=split_name,
        total_records=evaluated_n,
        structural_rules_metrics={
            "breaking_precision": bp,
            "breaking_recall": br,
            "breaking_f1": bf1,
        },
        static_consumer_metrics={
            "consumer_impact_precision": cp,
            "consumer_impact_recall": cr,
            "abstention_accuracy": abst_acc,
        },
        evidence_metrics={
            "evidence_precision": _safe_div(cit_verified, cit_total) if cit_total else 1.0,
            "evidence_recall": _safe_div(req_matched, req_total),
            "json_validity": _safe_div(json_valid_count, evaluated_n),
        },
        pretrained_model_status=model_status,
        pretrained_model_metrics=None,
    )
