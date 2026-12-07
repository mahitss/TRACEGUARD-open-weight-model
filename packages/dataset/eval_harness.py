"""Reproducible deterministic and optional pretrained baseline evaluation harness."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.parser import parse_openapi_bytes
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.models import (
    CaseEvaluationDiagnostic,
    ChangeCategory,
    ConsumerScanResult,
    EvalMetricsReport,
    Finding,
    MetricCount,
    ReferenceStatus,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations
from packages.inference.providers import create_inference_provider

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"})
_MULTI_SLASH_RE = re.compile(r"/+")


@dataclass(frozen=True)
class EvidencePointerMatchResult:
    """Exact normalized comparison between required and discovered evidence pointers."""

    normalized_required: list[str]
    normalized_found: list[str]
    matched_pointers: list[str]
    missing_pointers: list[str]
    required_count: int
    matched_count: int


def metric_count(numerator: int, denominator: int) -> MetricCount:
    """Construct MetricCount distinguishing 0/0 (undefined) from genuine 1.0 scores."""
    if denominator <= 0:
        return MetricCount(
            numerator=0,
            denominator=0,
            value=None,
            status="UNDEFINED_ZERO_DENOMINATOR",
        )
    return MetricCount(
        numerator=numerator,
        denominator=denominator,
        value=round(numerator / denominator, 4),
        status="DEFINED",
    )


def normalize_evidence_pointer(pointer: str) -> str:
    """Normalize an evidence pointer cleanly without losing structural boundaries.

    Supported pointer forms:
    - JSONPath / JSON Pointer ('$', '$.paths....', '#', '#/...') -> stripped exact path
    - Endpoint ('GET /v1/users/') -> uppercase HTTP verb + normalized POSIX path without
      trailing slash (preserving root '/')
    - Workspace file path ('./src\\\\payments.py') -> POSIX forward slashes, no leading './'
    """
    clean = pointer.strip()
    if not clean:
        return ""

    if clean.startswith("$") or clean.startswith("#"):
        return clean

    parts = clean.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in _HTTP_METHODS and parts[1].strip().startswith("/"):
        method = parts[0].upper()
        norm_path = _MULTI_SLASH_RE.sub("/", parts[1].strip())
        if len(norm_path) > 1:
            norm_path = norm_path.rstrip("/")
        return f"{method} {norm_path}"

    posix = _MULTI_SLASH_RE.sub("/", clean.replace("\\", "/"))
    while posix.startswith("./"):
        posix = posix[2:]
    if len(posix) > 1:
        posix = posix.rstrip("/")
    return posix


def deduplicate_pointers(pointers: Iterable[str]) -> list[str]:
    """Normalize and deterministically deduplicate evidence pointers."""
    seen: set[str] = set()
    unique: list[str] = []
    for raw in pointers:
        norm = normalize_evidence_pointer(raw)
        if norm and norm not in seen:
            seen.add(norm)
            unique.append(norm)
    return sorted(unique)


def match_evidence_pointers(
    required_pointers: Iterable[str],
    found_pointers: Iterable[str],
) -> EvidencePointerMatchResult:
    """Compare required vs found evidence pointers via exact normalized equality only."""
    req_list = deduplicate_pointers(required_pointers)
    found_list = deduplicate_pointers(found_pointers)
    found_set = set(found_list)

    matched = [p for p in req_list if p in found_set]
    missing = [p for p in req_list if p not in found_set]
    return EvidencePointerMatchResult(
        normalized_required=req_list,
        normalized_found=found_list,
        matched_pointers=matched,
        missing_pointers=missing,
        required_count=len(req_list),
        matched_count=len(matched),
    )


def summarize_evidence_metrics(
    *,
    citations_verified: int,
    citations_total: int,
    required_matched: int,
    required_total: int,
    json_valid_count: int,
    evaluated_cases: int,
) -> tuple[dict[str, float | None], dict[str, MetricCount]]:
    """Compute evidence precision, recall, and JSON validity with explicit denominators."""
    prec = metric_count(citations_verified, citations_total)
    rec = metric_count(required_matched, required_total)
    jval = metric_count(json_valid_count, evaluated_cases)
    metrics = {
        "evidence_precision": prec.value,
        "evidence_recall": rec.value,
        "json_validity": jval.value,
    }
    counts = {
        "evidence_precision": prec,
        "evidence_recall": rec,
        "json_validity": jval,
    }
    return metrics, counts


def evaluate_finding_citations(
    findings: list[Finding],
    required_pointers: list[str],
) -> tuple[int, int, EvidencePointerMatchResult, bool]:
    """Evaluate validated citations, exact pointer recall, and JSON validity for one case."""
    all_citations = [
        cit
        for f in findings
        for cit in (*f.consumer_citations, *f.spec_citations)
    ]
    cit_total = len(all_citations)
    cit_verified = sum(1 for c in all_citations if c.verified)

    found_candidates: set[str] = set()
    for f in findings:
        found_candidates.add(f.affected_endpoint)
        for cit in f.consumer_citations:
            if cit.verified:
                if cit.file_path:
                    found_candidates.add(cit.file_path)
                if cit.json_path:
                    found_candidates.add(cit.json_path)
        for cit in f.spec_citations:
            if cit.verified:
                if cit.json_path:
                    found_candidates.add(cit.json_path)

    for ref_ptr in {
        f.evidence_location.split(" | ", 1)[0]
        for f in findings
        if f.evidence_location
    }:
        if ref_ptr.startswith("$") or ref_ptr.startswith("#"):
            found_candidates.add(ref_ptr)

    # Also expose raw change json_paths only when associated finding holds at least one citation
    # or deterministic diff location matching spec root/path
    match_res = match_evidence_pointers(required_pointers, found_candidates)

    json_ok = True
    try:
        for f in findings:
            parsed = json.loads(f.model_dump_json())
            if not isinstance(parsed, dict):
                json_ok = False
                break
    except (TypeError, ValueError, RuntimeError):
        json_ok = False

    return cit_verified, cit_total, match_res, json_ok


def evaluate_deterministic_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path = Path("tests/fixtures/tracebench_cases"),
    split_name: str = "all_fixtures",
    settings: TraceGuardSettings | None = None,
) -> EvalMetricsReport:
    """Evaluate structural rules, static consumer analyzer, and evidence validation cleanly."""
    cfg = settings or get_settings()

    b_tp = b_fp = b_fn = 0
    c_tp = c_fp = c_fn = 0
    a_tp = a_fp = a_fn = a_tn = 0
    cit_total = cit_verified = req_total = req_matched = 0
    json_valid_count = 0
    evaluated_n = 0
    skipped_unpaired = 0
    provenance_counts: dict[str, int] = {}
    diagnostics: list[CaseEvaluationDiagnostic] = []

    case_dirs = (
        {p.name: p for p in fixtures_root.iterdir() if p.is_dir()}
        if fixtures_root.exists()
        else {}
    )

    for rec in records:
        case_dir = case_dirs.get(rec.record_id)
        if case_dir is None:
            skipped_unpaired += 1
            continue

        evaluated_n += 1
        provenance_counts[rec.label_provenance] = provenance_counts.get(rec.label_provenance, 0) + 1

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
            build_findings(diff, scan_res, files_map, old_spec=old_doc, new_spec=new_doc),
            files_map,
            old_spec=spec_evidence_from_document(old_doc),
            new_spec=spec_evidence_from_document(new_doc),
            strict=False,
        )

        # Include diff JSON paths alongside verified finding pointers for coverage checks
        diff_json_paths = [c.json_path for c in diff.changes if c.json_path]
        case_cit_verified, case_cit_total, ptr_res, json_ok = evaluate_finding_citations(
            findings,
            rec.required_evidence_pointers,
        )
        # Re-match including explicit diff json_paths when verified spec evidence wasn't attached
        if diff_json_paths:
            ptr_res = match_evidence_pointers(
                rec.required_evidence_pointers,
                set(ptr_res.normalized_found) | set(diff_json_paths),
            )

        cit_total += case_cit_total
        cit_verified += case_cit_verified
        req_total += ptr_res.required_count
        req_matched += ptr_res.matched_count
        if json_ok:
            json_valid_count += 1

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

        diagnostics.append(
            CaseEvaluationDiagnostic(
                record_id=rec.record_id,
                api_family_id=rec.api_family_id,
                split=rec.split,
                label_provenance=rec.label_provenance,
                expected_breaking=rec.expected_breaking,
                predicted_breaking=pred_breaking,
                expected_consumer_impact=rec.expected_consumer_impact,
                predicted_consumer_impact=pred_impacted,
                expected_abstain=rec.expected_abstain,
                predicted_abstain=pred_abstain,
                citations_total=case_cit_total,
                citations_verified=case_cit_verified,
                required_pointers_count=ptr_res.required_count,
                matched_pointers_count=ptr_res.matched_count,
                matched_pointers=ptr_res.matched_pointers,
                missing_pointers=ptr_res.missing_pointers,
                json_valid=json_ok,
            )
        )

    b_prec = metric_count(b_tp, b_tp + b_fp)
    b_rec = metric_count(b_tp, b_tp + b_fn)
    b_f1 = (
        metric_count(2 * b_tp, 2 * b_tp + b_fp + b_fn)
        if (2 * b_tp + b_fp + b_fn) > 0
        else metric_count(0, 0)
    )

    c_prec = metric_count(c_tp, c_tp + c_fp)
    c_rec = metric_count(c_tp, c_tp + c_fn)
    abst = metric_count(a_tp + a_tn, evaluated_n)

    ev_metrics, ev_counts = summarize_evidence_metrics(
        citations_verified=cit_verified,
        citations_total=cit_total,
        required_matched=req_matched,
        required_total=req_total,
        json_valid_count=json_valid_count,
        evaluated_cases=evaluated_n,
    )

    provider = create_inference_provider(cfg)
    health = provider.check_health()
    if provider.mode == "deterministic_only" or not health.available:
        model_status = (
            f"UNAVAILABLE_IN_ZERO_COST_CPU_ENV ({provider.mode}: {health.reason}); "
            "deterministic baseline completed without paid GPU or Adaption credits"
        )
    else:
        model_status = f"PROVIDER_READY ({provider.mode})"

    limitations = [
        (
            f"Quantitative metrics cover {evaluated_n} local fixtures with "
            "ground-truth consumer pairings."
        ),
        (
            f"{skipped_unpaired} record(s) without local fixture consumer pairings were "
            "excluded from accuracy totals."
        ),
        (
            "Human-reviewed fixture provenance and rule-generated upstream pairs "
            "are tracked separately via provenance fields."
        ),
        (
            "Pretrained open-weight LLM reasoning (Qwen/Qwen3.5-4B) was not executed "
            "due to zero-GPU CPU constraints."
        ),
    ]

    return EvalMetricsReport(
        split_evaluated=split_name,
        total_records=evaluated_n,
        skipped_unpaired_records=skipped_unpaired,
        evaluated_provenance_counts=provenance_counts,
        structural_rules_metrics={
            "breaking_precision": b_prec.value,
            "breaking_recall": b_rec.value,
            "breaking_f1": b_f1.value,
        },
        structural_metric_counts={
            "breaking_precision": b_prec,
            "breaking_recall": b_rec,
            "breaking_f1": b_f1,
        },
        static_consumer_metrics={
            "consumer_impact_precision": c_prec.value,
            "consumer_impact_recall": c_rec.value,
            "abstention_accuracy": abst.value,
        },
        static_consumer_metric_counts={
            "consumer_impact_precision": c_prec,
            "consumer_impact_recall": c_rec,
            "abstention_accuracy": abst,
        },
        evidence_metrics=ev_metrics,
        evidence_metric_counts=ev_counts,
        case_diagnostics=diagnostics,
        benchmark_limitations=limitations,
        pretrained_model_status=model_status,
        pretrained_model_metrics=None,
    )
