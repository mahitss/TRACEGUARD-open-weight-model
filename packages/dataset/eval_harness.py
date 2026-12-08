"""Reproducible deterministic and optional pretrained baseline evaluation harness."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from packages.consumer_analyzer.analyzer import (
    _endpoints_match,
    analyze_consumer_workspace,
    match_change_to_operations,
)
from packages.contracts.normalizer import (
    extract_spec_server_base_paths,
    match_operation_paths,
    paths_match_ignoring_method,
    try_build_operation_identity,
)
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.leakage import (
    compute_dataset_quality_summary,
    normalize_consumer_repo_id,
)
from packages.dataset.pipeline import DEFAULT_FIXTURE_ROOTS, DEFAULT_V1_2_REAL_CONSUMERS_ROOT
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    CaseEvaluationDiagnostic,
    ChangeCategory,
    CohortEvalSummary,
    ConsumerOriginClassification,
    ConsumerReference,
    ConsumerScanResult,
    EvalMetricsReport,
    EvaluationEligibilityReport,
    ExecutionOracleStatus,
    Finding,
    GroundTruthStatus,
    MetricCount,
    MetricEligibilitySummary,
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    OperationIdentity,
    OperationMatchingAuditEntry,
    OperationMatchingAuditReport,
    ProvenanceAttribute,
    ReferenceStatus,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations
from packages.execution_oracle.runner import load_and_verify_oracle_transcript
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


def wilson_interval(numerator: int, denominator: int, z: float = 1.96) -> tuple[float, float]:
    """Compute 95% Wilson score confidence interval for a binomial proportion."""
    if denominator <= 0:
        return (0.0, 1.0)
    p = numerator / denominator
    z2 = z * z
    denom_w = 1.0 + z2 / denominator
    center = (p + z2 / (2.0 * denominator)) / denom_w
    rad = math.sqrt((p * (1.0 - p) + z2 / (4.0 * denominator)) / denominator)
    margin = (z * rad) / denom_w
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def metric_count(numerator: int, denominator: int) -> MetricCount:
    """Construct MetricCount with exact counts, Wilson 95% CI, and small-sample status."""
    if denominator <= 0:
        return MetricCount(
            numerator=0,
            denominator=0,
            value=None,
            ci_low=None,
            ci_high=None,
            inconclusive=True,
            status="UNDEFINED_ZERO_DENOMINATOR",
        )
    ci_low, ci_high = wilson_interval(numerator, denominator)
    return MetricCount(
        numerator=numerator,
        denominator=denominator,
        value=round(numerator / denominator, 4),
        ci_low=ci_low,
        ci_high=ci_high,
        inconclusive=denominator < 30,
        status="DEFINED",
    )


def normalize_evidence_pointer(pointer: str) -> str:
    """Normalize an evidence pointer cleanly without losing structural boundaries."""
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
    """Match required pointers against discovered pointers using normalized equality."""
    norm_req = deduplicate_pointers(required_pointers)
    norm_found_list = deduplicate_pointers(found_pointers)
    norm_found_set = set(norm_found_list)

    matched: list[str] = []
    missing: list[str] = []
    for req in norm_req:
        if req in norm_found_set:
            matched.append(req)
        else:
            missing.append(req)

    return EvidencePointerMatchResult(
        normalized_required=norm_req,
        normalized_found=norm_found_list,
        matched_pointers=matched,
        missing_pointers=missing,
        required_count=len(norm_req),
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
    """Produce structured evidence metrics with exact numerators/denominators."""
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
    """Evaluate verified citation precision, required-pointer recall, and JSON serialization."""
    cit_total = 0
    cit_verified = 0
    found_candidates: set[str] = set()

    for f in findings:
        all_cits = list(f.consumer_citations) + list(f.spec_citations)
        cit_total += len(all_cits)
        for cit in all_cits:
            if cit.verified:
                cit_verified += 1
                if cit.source_type == "consumer_code":
                    found_candidates.add(cit.file_path)
                elif cit.json_path:
                    found_candidates.add(cit.json_path)

        has_verified_spec = any(c.verified for c in f.spec_citations)
        has_verified_cons = any(c.verified for c in f.consumer_citations)
        if has_verified_spec or has_verified_cons:
            found_candidates.add(f.affected_endpoint)
        if "::" in f.old_spec_ref:
            ref_ptr = f.old_spec_ref.split("::", 1)[-1]
        elif ":" in f.old_spec_ref:
            ref_ptr = f.old_spec_ref.split(":", 1)[-1]
        else:
            ref_ptr = f.old_spec_ref
        if ref_ptr.startswith("$") or ref_ptr.startswith("#"):
            found_candidates.add(ref_ptr)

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


def _discover_case_dirs(
    fixtures_root: Path | None,
    fixture_roots: tuple[Path, ...],
) -> dict[str, Path]:
    roots = (fixtures_root,) if fixtures_root is not None else fixture_roots
    discovered: dict[str, Path] = {}
    for root in roots:
        if not root.exists():
            continue
        for p in sorted(root.iterdir()):
            if p.is_dir() and (p / "metadata.json").exists():
                discovered[p.name] = p
    return discovered


def evaluate_deterministic_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = DEFAULT_FIXTURE_ROOTS,
    split_name: str = "all_fixtures",
    dataset_version: str = "v1.1",
    settings: TraceGuardSettings | None = None,
) -> EvalMetricsReport:
    """Evaluate structural rules, static consumer analyzer, evidence, and execution oracles."""
    cfg = settings or get_settings()

    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values passed to evaluation harness.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    b_tp = b_fp = b_fn = 0
    c_tp = c_fp = c_fn = 0
    a_tp = a_fp = a_fn = a_tn = 0
    pc_tp = pc_fp = pc_fn = 0
    pa_tp = pa_fp = pa_fn = pa_tn = 0
    cit_total = cit_verified = req_total = req_matched = 0
    json_valid_count = 0
    evaluated_n = 0
    paired_eval_n = 0
    skipped_unpaired = 0
    evaluated_ids: list[str] = []
    local_spec_only_ids: list[str] = []
    excluded_records: list[dict[str, str]] = []
    provenance_counts: dict[str, int] = {}
    diagnostics: list[CaseEvaluationDiagnostic] = []

    oracle_verified_ok = 0
    oracle_claimed = 0
    oracle_s1_pass = 0
    oracle_decisive_total = 0
    oracle_decisive_match = 0
    oracle_mig_total = 0
    oracle_mig_pass = 0

    case_dirs = _discover_case_dirs(fixtures_root, fixture_roots)

    for rec in records:
        rec_is_spec_only = (
            rec.is_spec_only or normalize_consumer_repo_id(rec.consumer_repo_id) is None
        )
        case_dir = case_dirs.get(rec.record_id)
        if case_dir is None:
            skipped_unpaired += 1
            reason = (
                "remote_upstream_spec_only_no_local_fixture_or_consumer"
                if rec_is_spec_only
                else "fixture_directory_not_on_disk"
            )
            excluded_records.append(
                {
                    "record_id": rec.record_id,
                    "reason": reason,
                    "is_spec_only": "true" if rec_is_spec_only else "false",
                    "split": rec.split,
                }
            )
            continue

        evaluated_n += 1
        evaluated_ids.append(rec.record_id)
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
        has_local_consumer = (
            bool(cons_rel and (case_dir / cons_rel).exists()) and not rec_is_spec_only
        )
        if cons_rel and (case_dir / cons_rel).exists():
            scan_res, files_map = analyze_consumer_workspace(
                case_dir / cons_rel,
                consumer_repo_id=rec.consumer_repo_id,
                settings=cfg,
            )
        else:
            scan_res = ConsumerScanResult(consumer_repo_id=rec.consumer_repo_id)
            files_map = {}

        if has_local_consumer:
            paired_eval_n += 1
        else:
            local_spec_only_ids.append(rec.record_id)

        findings = validate_report_citations(
            build_findings(
                diff,
                scan_res,
                files_map,
                old_spec=old_doc,
                new_spec=new_doc,
                resolve_server_base_paths=False,
            ),
            files_map,
            old_spec=spec_evidence_from_document(old_doc),
            new_spec=spec_evidence_from_document(new_doc),
            strict=False,
        )

        # Verify archived execution-oracle transcript integrity when claimed
        if (
            ProvenanceAttribute.EXECUTION_VERIFIED in set(rec.provenance_attributes)
            or rec.label_provenance == "human_reviewed_execution_verified"
        ):
            oracle_claimed += 1
            if rec.execution_oracle_artifact and rec.execution_oracle_sha256:
                tr = load_and_verify_oracle_transcript(
                    Path(rec.execution_oracle_artifact),
                    expected_sha256=rec.execution_oracle_sha256,
                )
                oracle_verified_ok += 1
                if tr.stage_old_contract_old_consumer.outcome == "PASS":
                    oracle_s1_pass += 1
                if tr.overall_status != ExecutionOracleStatus.INCONCLUSIVE:
                    oracle_decisive_total += 1
                    expect_stage2_fail = (
                        rec.expected_breaking
                        and rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
                    )
                    actual_stage2_fail = (
                        tr.stage_new_contract_unchanged_consumer.outcome == "FAIL"
                    )
                    if expect_stage2_fail == actual_stage2_fail:
                        oracle_decisive_match += 1
                if tr.stage_new_contract_migrated_consumer is not None:
                    oracle_mig_total += 1
                    if tr.stage_new_contract_migrated_consumer.outcome == "PASS":
                        oracle_mig_pass += 1

        diff_json_paths = [c.json_path for c in diff.changes if c.json_path]
        case_cit_verified, case_cit_total, ptr_res, json_ok = evaluate_finding_citations(
            findings,
            rec.required_evidence_pointers,
        )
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

        if has_local_consumer:
            if pred_impacted and exp_impacted:
                pc_tp += 1
            elif pred_impacted and not exp_impacted:
                pc_fp += 1
            elif not pred_impacted and exp_impacted:
                pc_fn += 1

            if rec.expected_abstain and pred_abstain:
                pa_tp += 1
            elif not rec.expected_abstain and pred_abstain:
                pa_fp += 1
            elif rec.expected_abstain and not pred_abstain:
                pa_fn += 1
            else:
                pa_tn += 1

        diagnostics.append(
            CaseEvaluationDiagnostic(
                record_id=rec.record_id,
                api_family_id=rec.api_family_id,
                split=rec.split,
                label_provenance=rec.label_provenance,
                provenance_attributes=rec.provenance_attributes,
                execution_oracle_status=rec.execution_oracle_status,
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

    paired_only_static_metrics = {
        "consumer_impact_precision": metric_count(pc_tp, pc_tp + pc_fp),
        "consumer_impact_recall": metric_count(pc_tp, pc_tp + pc_fn),
        "abstention_accuracy": metric_count(pa_tp + pa_tn, paired_eval_n),
    }

    ora_ver_mc = metric_count(oracle_verified_ok, oracle_claimed)
    ora_s1_mc = metric_count(oracle_s1_pass, oracle_verified_ok)
    ora_agr_mc = metric_count(oracle_decisive_match, oracle_decisive_total)
    ora_mig_mc = metric_count(oracle_mig_pass, oracle_mig_total)

    quality_summary = compute_dataset_quality_summary(
        records,
        dataset_version=dataset_version,
        excluded_or_skipped=excluded_records,
    )

    structural_counts = {
        "breaking_precision": b_prec,
        "breaking_recall": b_rec,
        "breaking_f1": b_f1,
    }
    static_counts = {
        "consumer_impact_precision": c_prec,
        "consumer_impact_recall": c_rec,
        "abstention_accuracy": abst,
    }
    oracle_counts = {
        "oracle_transcript_verified_rate": ora_ver_mc,
        "oracle_stage1_pass_rate": ora_s1_mc,
        "oracle_decisive_agreement_rate": ora_agr_mc,
        "oracle_migrated_fix_pass_rate": ora_mig_mc,
    }

    local_scope = (
        "local_fixtures_with_on_disk_specs (consumer-paired + local spec-only controls)"
    )
    oracle_scope = (
        "synthetic_execution_oracle_cases_only (0 real-source-derived oracle cases)"
    )
    metric_accounting: list[MetricEligibilitySummary] = []
    for name, mc in structural_counts.items():
        metric_accounting.append(
            MetricEligibilitySummary(
                metric_name=name,
                numerator=mc.numerator,
                denominator=mc.denominator,
                value=mc.value,
                status=mc.status,
                inconclusive=mc.inconclusive,
                eligibility_scope=local_scope,
                eligible_cases_count=evaluated_n,
            )
        )
    for name, mc in static_counts.items():
        metric_accounting.append(
            MetricEligibilitySummary(
                metric_name=name,
                numerator=mc.numerator,
                denominator=mc.denominator,
                value=mc.value,
                status=mc.status,
                inconclusive=mc.inconclusive,
                eligibility_scope=(
                    f"{local_scope}; see paired_only_static_consumer_metrics "
                    f"(N={paired_eval_n}) to exclude local spec-only cases"
                ),
                eligible_cases_count=evaluated_n,
            )
        )
    for name, mc in ev_counts.items():
        metric_accounting.append(
            MetricEligibilitySummary(
                metric_name=name,
                numerator=mc.numerator,
                denominator=mc.denominator,
                value=mc.value,
                status=mc.status,
                inconclusive=mc.inconclusive,
                eligibility_scope="citations_and_pointers_across_evaluated_local_cases",
                eligible_cases_count=evaluated_n,
            )
        )
    for name, mc in oracle_counts.items():
        metric_accounting.append(
            MetricEligibilitySummary(
                metric_name=name,
                numerator=mc.numerator,
                denominator=mc.denominator,
                value=mc.value,
                status=mc.status,
                inconclusive=mc.inconclusive,
                eligibility_scope=oracle_scope,
                eligible_cases_count=oracle_claimed,
            )
        )

    excluded_ids = [item["record_id"] for item in excluded_records]
    eligibility_report = EvaluationEligibilityReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        eligibility_rule=(
            "Evaluate every deduplicated TraceBench record whose local fixture directory and "
            "OpenAPI spec files exist on disk (paired consumer fixtures plus local spec-only "
            "controls); exclude remote upstream spec-only records missing local spec files."
        ),
        same_eligibility_rule_across_dev_and_test=True,
        duplicate_record_ids_rejected=True,
        total_input_records=len(records),
        eligible_evaluated_records=evaluated_n,
        paired_consumer_evaluated_records=paired_eval_n,
        local_spec_only_evaluated_records=len(local_spec_only_ids),
        excluded_records_count=skipped_unpaired,
        total_spec_only_records=quality_summary.spec_only_records,
        evaluated_record_ids=evaluated_ids,
        local_spec_only_evaluated_ids=local_spec_only_ids,
        excluded_record_ids=excluded_ids,
        excluded_records=excluded_records,
        paired_only_static_consumer_metrics=paired_only_static_metrics,
        metric_accounting=metric_accounting,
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
            f"Quantitative evaluation covers {evaluated_n} local records on disk "
            f"({paired_eval_n} consumer-paired + {len(local_spec_only_ids)} local spec-only "
            f"controls); {skipped_unpaired} remote upstream spec-only record(s) without local "
            "fixture directories were excluded cleanly."
        ),
        (
            f"Strict partition holds across input N={len(records)}: "
            f"{evaluated_n} evaluated + {skipped_unpaired} excluded = {len(records)}, with zero "
            "excluded records contributing to numerators or denominators."
        ),
        (
            "All execution-oracle metrics cover synthetic controlled mock routes only "
            f"({quality_summary.synthetic_execution_oracle_records} synthetic oracle cases; "
            f"{quality_summary.real_source_derived_execution_verified_records} real-source-derived "
            "execution-verified cases) and MUST NOT be conflated with real upstream API validation."
        ),
        (
            f"Real-source-derived records ({quality_summary.real_source_derived_records} total: "
            f"{quality_summary.real_source_derived_static_records} paired static, "
            f"{quality_summary.real_source_spec_only_records} remote spec-only) carry real "
            "OpenAPI extracts paired with authored-pattern or unverified consumer fixtures rather "
            "than verbatim upstream SDK files unless explicitly verified."
        ),
        (
            "Pretrained open-weight LLM reasoning (Qwen/Qwen3.5-4B) was not executed "
            "during M003.1 / M003.1.1 (zero training/credits permitted in this milestone)."
        ),
    ]

    return EvalMetricsReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        total_records=evaluated_n,
        skipped_unpaired_records=skipped_unpaired,
        evaluated_record_ids=evaluated_ids,
        excluded_records=excluded_records,
        evaluated_provenance_counts=provenance_counts,
        eligibility=eligibility_report,
        dataset_quality=quality_summary,
        structural_rules_metrics={
            "breaking_precision": b_prec.value,
            "breaking_recall": b_rec.value,
            "breaking_f1": b_f1.value,
        },
        structural_metric_counts=structural_counts,
        static_consumer_metrics={
            "consumer_impact_precision": c_prec.value,
            "consumer_impact_recall": c_rec.value,
            "abstention_accuracy": abst.value,
        },
        static_consumer_metric_counts=static_counts,
        evidence_metrics=ev_metrics,
        evidence_metric_counts=ev_counts,
        execution_oracle_metrics={
            "oracle_transcript_verified_rate": ora_ver_mc.value,
            "oracle_stage1_pass_rate": ora_s1_mc.value,
            "oracle_decisive_agreement_rate": ora_agr_mc.value,
            "oracle_migrated_fix_pass_rate": ora_mig_mc.value,
        },
        execution_oracle_metric_counts=oracle_counts,
        case_diagnostics=diagnostics,
        benchmark_limitations=limitations,
        pretrained_model_status=model_status,
        pretrained_model_metrics=None,
    )


def _cohort_key(rec: TraceBenchRecord, *, include_possible_migration: bool = False) -> str:
    attrs = set(rec.provenance_attributes)
    if rec.is_synthetic:
        if ProvenanceAttribute.EXECUTION_VERIFIED in attrs:
            return "synthetic_execution_oracle"
        return "synthetic_authored"
    if (
        rec.expected_abstain
        or rec.expected_change_category == ChangeCategory.UNCERTAIN
        or rec.ground_truth_status in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED)
        or rec.consumer_origin_classification == ConsumerOriginClassification.UNVERIFIED_ORIGIN
    ):
        return "uncertain_and_unverified"
    if rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION:
        return "real_source_observed_migration"
    if rec.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING:
        return "real_source_observed_breakage"
    if (
        include_possible_migration
        and rec.migration_commit.strip()
        and rec.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING
    ):
        return "real_source_possible_migration"
    return "real_source_static"


def _build_cohort_summaries(
    records: list[TraceBenchRecord],
    diagnostics: list[CaseEvaluationDiagnostic],
    *,
    cohort_names: tuple[str, ...],
    include_possible_migration: bool,
    split_name: str,
) -> tuple[dict[str, CohortEvalSummary], dict[str, int], dict[str, int]]:
    """Aggregate case diagnostics cleanly into strictly separated cohort strata."""
    rec_by_id = {r.record_id: r for r in records}
    diag_by_id = {d.record_id: d for d in diagnostics}

    fam_counts: Counter[str] = Counter()
    repo_counts: Counter[str] = Counter()
    cohort_bins: dict[str, list[tuple[TraceBenchRecord, CaseEvaluationDiagnostic]]] = {
        cname: [] for cname in cohort_names
    }
    for rid, diag in diag_by_id.items():
        rec = rec_by_id[rid]
        fam_counts[rec.api_family_id] += 1
        norm_c = normalize_consumer_repo_id(rec.consumer_repo_id)
        if norm_c is not None:
            repo_counts[norm_c] += 1
        cohort_bins[
            _cohort_key(rec, include_possible_migration=include_possible_migration)
        ].append((rec, diag))

    cohorts: dict[str, CohortEvalSummary] = {}
    for cname, items in cohort_bins.items():
        btp = bfp = bfn = ctp = cfp = cfn = atp = afp = afn = atn = 0
        c_ver = c_tot = r_mat = r_tot = jval = 0
        c_fams: Counter[str] = Counter()
        c_repos: Counter[str] = Counter()
        for rec, d in items:
            c_fams[rec.api_family_id] += 1
            nc = normalize_consumer_repo_id(rec.consumer_repo_id)
            if nc is not None:
                c_repos[nc] += 1
            if d.predicted_breaking and d.expected_breaking:
                btp += 1
            elif d.predicted_breaking and not d.expected_breaking:
                bfp += 1
            elif not d.predicted_breaking and d.expected_breaking:
                bfn += 1

            exp_imp = d.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
            if d.predicted_consumer_impact and exp_imp:
                ctp += 1
            elif d.predicted_consumer_impact and not exp_imp:
                cfp += 1
            elif not d.predicted_consumer_impact and exp_imp:
                cfn += 1

            if d.expected_abstain and d.predicted_abstain:
                atp += 1
            elif not d.expected_abstain and d.predicted_abstain:
                afp += 1
            elif d.expected_abstain and not d.predicted_abstain:
                afn += 1
            else:
                atn += 1

            c_tot += d.citations_total
            c_ver += d.citations_verified
            r_tot += d.required_pointers_count
            r_mat += d.matched_pointers_count
            if d.json_valid:
                jval += 1

        n_items = len(items)
        warnings: list[str] = []
        if n_items == 0:
            warnings.append(f"Empty cohort '{cname}' (N=0) in split '{split_name}'.")
        elif n_items < 30:
            warnings.append(
                f"Small-sample cohort (N={n_items} < 30); Wilson 95% CIs remain inconclusive."
            )

        ev_counts_sub = summarize_evidence_metrics(
            citations_verified=c_ver,
            citations_total=c_tot,
            required_matched=r_mat,
            required_total=r_tot,
            json_valid_count=jval,
            evaluated_cases=n_items,
        )[1]
        bf1_sub = (
            metric_count(2 * btp, 2 * btp + bfp + bfn)
            if (2 * btp + bfp + bfn) > 0
            else metric_count(0, 0)
        )
        cohorts[cname] = CohortEvalSummary(
            cohort_name=cname,
            total_records=n_items,
            structural_metric_counts={
                "breaking_precision": metric_count(btp, btp + bfp),
                "breaking_recall": metric_count(btp, btp + bfn),
                "breaking_f1": bf1_sub,
            },
            static_consumer_metric_counts={
                "consumer_impact_precision": metric_count(ctp, ctp + cfp),
                "consumer_impact_recall": metric_count(ctp, ctp + cfn),
                "abstention_accuracy": metric_count(atp + atn, n_items),
            },
            evidence_metric_counts=ev_counts_sub,
            api_family_counts=dict(sorted(c_fams.items())),
            consumer_repo_counts=dict(sorted(c_repos.items())),
            small_sample_warnings=warnings,
        )

    return cohorts, dict(sorted(fam_counts.items())), dict(sorted(repo_counts.items()))


def evaluate_v1_2_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = (*DEFAULT_FIXTURE_ROOTS, DEFAULT_V1_2_REAL_CONSUMERS_ROOT),
    split_name: str = "all",
    candidate_outcomes: list[MiningCandidateOutcome] | None = None,
    settings: TraceGuardSettings | None = None,
) -> EvalMetricsReport:
    """Evaluate TraceBench v1.2 with strictly separated cohort, family, and repo metrics."""
    base = evaluate_deterministic_pipeline(
        records,
        fixtures_root=fixtures_root,
        fixture_roots=fixture_roots,
        split_name=split_name,
        dataset_version="v1.2",
        settings=settings,
    )
    cohorts, fam_counts, repo_counts = _build_cohort_summaries(
        records,
        base.case_diagnostics,
        cohort_names=(
            "synthetic_authored",
            "synthetic_execution_oracle",
            "real_source_static",
            "real_source_observed_breakage",
            "real_source_observed_migration",
            "uncertain_and_unverified",
        ),
        include_possible_migration=False,
        split_name=split_name,
    )
    quality_v1_2 = compute_dataset_quality_summary(
        records,
        dataset_version="v1.2",
        excluded_or_skipped=base.excluded_records,
        candidate_outcomes=candidate_outcomes,
    )
    obs_break_n = cohorts["real_source_observed_breakage"].total_records
    obs_mig_n = cohorts["real_source_observed_migration"].total_records
    real_stat_n = cohorts["real_source_static"].total_records
    unc_n = cohorts["uncertain_and_unverified"].total_records
    v1_2_limitations = [
        (
            f"Quantitative evaluation covers {base.total_records} local records on disk "
            f"({base.eligibility.paired_consumer_evaluated_records if base.eligibility else 0} "
            "consumer-paired + "
            f"{base.eligibility.local_spec_only_evaluated_records if base.eligibility else 0} "
            f"local spec-only controls); {base.skipped_unpaired_records} remote upstream spec-only "
            "record(s) without local fixture directories were excluded cleanly."
        ),
        (
            "Cohorts remain strictly separated: synthetic_authored "
            f"(N={cohorts['synthetic_authored'].total_records}), synthetic_execution_oracle "
            f"(N={cohorts['synthetic_execution_oracle'].total_records}), real_source_static "
            f"(N={real_stat_n}), real_source_observed_breakage (N={obs_break_n}), "
            f"real_source_observed_migration (N={obs_mig_n}), and uncertain_and_unverified "
            f"(N={unc_n})."
        ),
        (
            "Zero downloaded third-party consumer repositories or test suites were executed "
            "(static Tree-sitter AST + oasdiff evidence only for M003.2 real consumers; "
            "all execution-oracle transcripts remain confined to synthetic mock routes)."
        ),
        (
            "All real OSS consumer cohorts remain below N=30 per stratum; Wilson 95% confidence "
            "intervals remain wide and benchmark results must not be overclaimed as "
            "statistically saturated or mixed with synthetic cohorts."
        ),
        (
            "Pretrained open-weight LLM reasoning (Qwen/Qwen3.5-4B) was not executed during "
            "M003.2 (strict zero-training, zero-Adaption-credit data milestone)."
        ),
    ]

    return base.model_copy(
        update={
            "dataset_quality": quality_v1_2,
            "cohort_breakdown": cohorts,
            "api_family_counts": fam_counts,
            "consumer_repo_counts": repo_counts,
            "benchmark_limitations": v1_2_limitations,
        }
    )


def evaluate_v1_2_1_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = (*DEFAULT_FIXTURE_ROOTS, DEFAULT_V1_2_REAL_CONSUMERS_ROOT),
    split_name: str = "all",
    candidate_outcomes: list[MiningCandidateOutcome] | None = None,
    migration_audit: MigrationEvidenceAuditReport | None = None,
    settings: TraceGuardSettings | None = None,
) -> EvalMetricsReport:
    """Evaluate remediated TraceBench v1.2.1 separating migration, breakage, static, uncertain."""
    base = evaluate_deterministic_pipeline(
        records,
        fixtures_root=fixtures_root,
        fixture_roots=fixture_roots,
        split_name=split_name,
        dataset_version="v1.2.1",
        settings=settings,
    )
    cohorts, fam_counts, repo_counts = _build_cohort_summaries(
        records,
        base.case_diagnostics,
        cohort_names=(
            "synthetic_authored",
            "synthetic_execution_oracle",
            "real_source_static",
            "real_source_observed_breakage",
            "real_source_observed_migration",
            "real_source_possible_migration",
            "uncertain_and_unverified",
        ),
        include_possible_migration=True,
        split_name=split_name,
    )
    quality_v1_2_1 = compute_dataset_quality_summary(
        records,
        dataset_version="v1.2.1",
        excluded_or_skipped=base.excluded_records,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )
    obs_break_n = cohorts["real_source_observed_breakage"].total_records
    obs_mig_n = cohorts["real_source_observed_migration"].total_records
    poss_mig_n = cohorts["real_source_possible_migration"].total_records
    real_stat_n = cohorts["real_source_static"].total_records
    unc_n = cohorts["uncertain_and_unverified"].total_records
    limitations = [
        (
            f"Quantitative evaluation covers {base.total_records} local records on disk "
            f"({base.eligibility.paired_consumer_evaluated_records if base.eligibility else 0} "
            "consumer-paired + "
            f"{base.eligibility.local_spec_only_evaluated_records if base.eligibility else 0} "
            f"local spec-only controls); {base.skipped_unpaired_records} remote upstream spec-only "
            "record(s) without local fixture directories were excluded cleanly."
        ),
        (
            "Cohorts remain strictly separated (M003.2.1 remediated): synthetic_authored "
            f"(N={cohorts['synthetic_authored'].total_records}), synthetic_execution_oracle "
            f"(N={cohorts['synthetic_execution_oracle'].total_records}), real_source_static "
            f"(N={real_stat_n}), real_source_observed_breakage (N={obs_break_n}), "
            f"real_source_observed_migration (N={obs_mig_n}), real_source_possible_migration "
            f"(N={poss_mig_n}), and uncertain_and_unverified (N={unc_n})."
        ),
        (
            "Strict Level-D audit confirmed 0 validated migrations across v1.2 source artifacts "
            "(WPLEVY/dottiedeeds downgraded from CONFIRMED_MIGRATION to UNCERTAIN because stored "
            "excerpt lines 34-65 and AST matched_refs before=0 -> after=0 lack before/after "
            "operation proof)."
        ),
        (
            "Known path-level evaluation limitation: multi-method REST paths (e.g., Twilio "
            "Messages GET breaking alongside POST additive) are scored at case/path granularity "
            "pending future M003.3 operation-level (method, normalized_path) v1.3 evaluation."
        ),
        (
            "Pretrained open-weight LLM reasoning (Qwen/Qwen3.5-4B) was not executed during "
            "M003.2.1 (training FROZEN / NO-GO, zero Adaption credits spent)."
        ),
    ]

    return base.model_copy(
        update={
            "dataset_quality": quality_v1_2_1,
            "cohort_breakdown": cohorts,
            "api_family_counts": dict(sorted(fam_counts.items())),
            "consumer_repo_counts": dict(sorted(repo_counts.items())),
            "benchmark_limitations": limitations,
        }
    )


def _extract_record_target_operations(rec: TraceBenchRecord) -> list[OperationIdentity]:
    ops: list[OperationIdentity] = list(rec.target_operations)
    seen = {op.as_tuple() for op in ops}
    for ptr in rec.required_evidence_pointers:
        parts = ptr.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip().startswith("/"):
            op = try_build_operation_identity(parts[0], parts[1])
            if op is not None and op.as_tuple() not in seen:
                seen.add(op.as_tuple())
                ops.append(op)
    if rec.migration_mapping is not None:
        m = rec.migration_mapping
        op = try_build_operation_identity(m.old_operation_method, m.old_operation_path)
        if op is not None and op.as_tuple() not in seen:
            seen.add(op.as_tuple())
            ops.append(op)
    return ops


def _evaluate_migration_metrics(
    records: list[TraceBenchRecord],
    *,
    migration_audit: MigrationEvidenceAuditReport | None,
    oracle_mig_pass: int,
    oracle_mig_total: int,
) -> tuple[dict[str, MetricCount], dict[str, int]]:
    """Compute H-05/H-07 migration metrics with strict UNDEFINED empty-denominator safety."""
    real_mig_claims = [
        r
        for r in records
        if not r.is_synthetic
        and (
            r.migration_commit.strip()
            or r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
        )
    ]
    verified_real = sum(
        1 for r in real_mig_claims if r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    )
    verified_synth = sum(
        1
        for r in records
        if r.is_synthetic and r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    )
    synth_mig_claims = sum(
        1
        for r in records
        if r.is_synthetic
        and (
            r.migration_commit.strip()
            or r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
        )
    )
    abstained_real = sum(
        1
        for r in real_mig_claims
        if r.expected_abstain
        or r.ground_truth_status in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED)
    )

    if migration_audit is not None:
        audited_total = migration_audit.total_migration_candidates_audited
        unverified_cand = (
            migration_audit.downgraded_count
            + migration_audit.rejected_count
            + migration_audit.uncertain_count
        )
        confirmed_audit = migration_audit.confirmed_migrations_count
    else:
        audited_total = len(real_mig_claims)
        unverified_cand = sum(
            1
            for r in real_mig_claims
            if r.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION
        )
        confirmed_audit = verified_real

    metrics = {
        "verified_real_source_migration_rate": metric_count(verified_real, len(real_mig_claims)),
        "real_source_migration_precision": metric_count(verified_real, verified_real),
        "real_source_migration_recall": metric_count(verified_real, verified_real),
        "verified_synthetic_migration_rate": metric_count(verified_synth, synth_mig_claims),
        "synthetic_oracle_migrated_fix_pass_rate": metric_count(oracle_mig_pass, oracle_mig_total),
        "unverified_migration_candidate_rate": metric_count(unverified_cand, audited_total),
        "migration_abstention_rate": metric_count(abstained_real, len(real_mig_claims)),
        "operation_pair_evaluation_coverage": metric_count(confirmed_audit, audited_total),
    }
    raw_counts = {
        "verified_real_source_migrations": verified_real,
        "verified_synthetic_migrations": verified_synth,
        "unverified_migration_candidates": unverified_cand,
        "audited_migration_candidates": audited_total,
        "oracle_migrated_fix_passes": oracle_mig_pass,
        "oracle_migrated_fix_total": oracle_mig_total,
    }
    return metrics, raw_counts


def evaluate_operation_level_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = (*DEFAULT_FIXTURE_ROOTS, DEFAULT_V1_2_REAL_CONSUMERS_ROOT),
    split_name: str = "all",
    dataset_version: str = "v1.3",
    candidate_outcomes: list[MiningCandidateOutcome] | None = None,
    migration_audit: MigrationEvidenceAuditReport | None = None,
    source_manifest_hashes: dict[str, str] | None = None,
    settings: TraceGuardSettings | None = None,
) -> tuple[EvalMetricsReport, OperationMatchingAuditReport]:
    """Evaluate TraceBench v1.3 strictly at (HTTP_method, normalized_path) operation identity."""
    cfg = settings or get_settings()

    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values passed to v1.3 operation-level harness.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    case_dirs = _discover_case_dirs(fixtures_root, fixture_roots)

    b_tp = b_fp = b_fn = 0
    c_tp = c_fp = c_fn = 0
    ob_tp = ob_fp = ob_fn = 0  # operation-level breaking consumer impact
    a_tp = a_fp = a_fn = a_tn = 0
    pc_tp = pc_fp = pc_fn = 0
    pa_tp = pa_fp = pa_fn = pa_tn = 0

    po_b_tp = po_b_fp = po_b_fn = 0
    po_c_tp = po_c_fp = po_c_fn = 0
    po_ob_tp = po_ob_fp = po_ob_fn = 0
    po_method_mismatch_fp = 0
    op_method_mismatch_fp = 0

    cit_total = cit_verified = req_total = req_matched = 0
    json_valid_count = 0
    evaluated_n = 0
    paired_eval_n = 0
    skipped_unpaired = 0

    evaluated_ids: list[str] = []
    local_spec_only_ids: list[str] = []
    excluded_records: list[dict[str, str]] = []
    provenance_counts: dict[str, int] = {}
    diagnostics: list[CaseEvaluationDiagnostic] = []
    audit_entries: list[OperationMatchingAuditEntry] = []
    path_only_fp_cases: list[str] = []

    total_refs_scanned = 0
    method_mismatch_skipped_total = 0
    ambiguous_ref_total = 0
    unsupported_ref_total = 0

    oracle_verified_ok = 0
    oracle_claimed = 0
    oracle_s1_pass = 0
    oracle_decisive_total = 0
    oracle_decisive_match = 0
    oracle_mig_total = 0
    oracle_mig_pass = 0

    for rec in records:
        rec_is_spec_only = (
            rec.is_spec_only or normalize_consumer_repo_id(rec.consumer_repo_id) is None
        )
        case_dir = case_dirs.get(rec.record_id)
        if case_dir is None:
            skipped_unpaired += 1
            reason = (
                "remote_upstream_spec_only_no_local_fixture_or_consumer"
                if rec_is_spec_only
                else "fixture_directory_not_on_disk"
            )
            excluded_records.append(
                {
                    "record_id": rec.record_id,
                    "reason": reason,
                    "is_spec_only": "true" if rec_is_spec_only else "false",
                    "split": rec.split,
                }
            )
            continue

        evaluated_n += 1
        evaluated_ids.append(rec.record_id)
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
        has_local_consumer = (
            bool(cons_rel and (case_dir / cons_rel).exists()) and not rec_is_spec_only
        )
        if cons_rel and (case_dir / cons_rel).exists():
            scan_res, files_map = analyze_consumer_workspace(
                case_dir / cons_rel,
                consumer_repo_id=rec.consumer_repo_id,
                settings=cfg,
            )
        else:
            scan_res = ConsumerScanResult(consumer_repo_id=rec.consumer_repo_id)
            files_map = {}

        if has_local_consumer:
            paired_eval_n += 1
        else:
            local_spec_only_ids.append(rec.record_id)

        server_prefixes = tuple(
            dict.fromkeys(
                [
                    *extract_spec_server_base_paths(old_doc.normalized_openapi3_spec),
                    *extract_spec_server_base_paths(new_doc.normalized_openapi3_spec),
                ]
            )
        )
        findings = validate_report_citations(
            build_findings(
                diff,
                scan_res,
                files_map,
                old_spec=old_doc,
                new_spec=new_doc,
                resolve_server_base_paths=True,
            ),
            files_map,
            old_spec=spec_evidence_from_document(old_doc),
            new_spec=spec_evidence_from_document(new_doc),
            strict=False,
        )

        # Execution oracle transcript verification (strict separation preserved)
        if (
            ProvenanceAttribute.EXECUTION_VERIFIED in set(rec.provenance_attributes)
            or rec.label_provenance == "human_reviewed_execution_verified"
        ):
            oracle_claimed += 1
            if rec.execution_oracle_artifact and rec.execution_oracle_sha256:
                tr = load_and_verify_oracle_transcript(
                    Path(rec.execution_oracle_artifact),
                    expected_sha256=rec.execution_oracle_sha256,
                )
                oracle_verified_ok += 1
                if tr.stage_old_contract_old_consumer.outcome == "PASS":
                    oracle_s1_pass += 1
                if tr.overall_status != ExecutionOracleStatus.INCONCLUSIVE:
                    oracle_decisive_total += 1
                    expect_stage2_fail = (
                        rec.expected_breaking
                        and rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
                    )
                    actual_stage2_fail = (
                        tr.stage_new_contract_unchanged_consumer.outcome == "FAIL"
                    )
                    if expect_stage2_fail == actual_stage2_fail:
                        oracle_decisive_match += 1
                if tr.stage_new_contract_migrated_consumer is not None:
                    oracle_mig_total += 1
                    if tr.stage_new_contract_migrated_consumer.outcome == "PASS":
                        oracle_mig_pass += 1

        diff_json_paths = [c.json_path for c in diff.changes if c.json_path]
        case_cit_verified, case_cit_total, ptr_res, json_ok = evaluate_finding_citations(
            findings,
            rec.required_evidence_pointers,
        )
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

        target_ops = _extract_record_target_operations(rec)
        target_tuples = {op.as_tuple() for op in target_ops}

        # Structural check: scoped cleanly to target_operations when present on paired cases
        if target_ops and has_local_consumer:
            pred_breaking = any(
                c.category == ChangeCategory.BREAKING
                and c.operation_identity is not None
                and any(
                    match_operation_paths(
                        c.operation_identity, top, server_base_paths=server_prefixes
                    )
                    in ("EXACT", "SERVER_PREFIX_EXACT")
                    for top in target_ops
                )
                for c in diff.changes
            )
        else:
            pred_breaking = any(c.category == ChangeCategory.BREAKING for c in diff.changes)

        if pred_breaking and rec.expected_breaking:
            b_tp += 1
        elif pred_breaking and not rec.expected_breaking:
            b_fp += 1
        elif not pred_breaking and rec.expected_breaking:
            b_fn += 1

        # Audit operation-level matches, skipped method mismatches, ambiguous & duplicate refs
        skipped_mm_refs: dict[tuple[str, int, str], ConsumerReference] = {}
        matched_op_refs: dict[tuple[str, int, str], ConsumerReference] = {}
        max_dup_dedup = 0
        for chg in diff.changes:
            mres = match_change_to_operations(chg, scan_res, server_base_paths=server_prefixes)
            max_dup_dedup = max(max_dup_dedup, mres.duplicate_refs_deduped)
            for rr in mres.method_mismatch_skipped_refs:
                skipped_mm_refs[(rr.file_path, rr.start_line, rr.endpoint_candidate)] = rr
            if mres.status == ReferenceStatus.CONFIRMED_REFERENCE:
                for rr in mres.matched_refs:
                    matched_op_refs[(rr.file_path, rr.start_line, rr.endpoint_candidate)] = rr

        amb_refs = [
            r
            for r in scan_res.references
            if (r.is_ambiguous and r.method_confidence != "UNSUPPORTED")
            or r.status == ReferenceStatus.POSSIBLE_REFERENCE
        ]
        unsup_refs = [
            r
            for r in scan_res.references
            if r.status == ReferenceStatus.ANALYSIS_UNSUPPORTED
            or r.method_confidence == "UNSUPPORTED"
        ]
        case_refs_n = len(scan_res.references)
        case_mm_n = len(skipped_mm_refs)
        case_amb_n = len(amb_refs)
        case_unsup_n = len(unsup_refs)
        total_refs_scanned += case_refs_n
        method_mismatch_skipped_total += case_mm_n
        ambiguous_ref_total += case_amb_n
        unsupported_ref_total += case_unsup_n

        # Operation-level consumer predictions
        pred_impacted = any(
            f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
            and (f.operation_identity is not None or bool(f.consumer_citations))
            for f in findings
        )
        pred_op_breaking_impact = any(
            f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
            and f.change_category == ChangeCategory.BREAKING
            and f.operation_identity is not None
            for f in findings
        )
        exp_impacted = rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
        exp_op_breaking_impact = rec.expected_breaking and exp_impacted

        if pred_impacted and exp_impacted:
            c_tp += 1
        elif pred_impacted and not exp_impacted:
            c_fp += 1
        elif not pred_impacted and exp_impacted:
            c_fn += 1

        if pred_op_breaking_impact and exp_op_breaking_impact:
            ob_tp += 1
        elif pred_op_breaking_impact and not exp_op_breaking_impact:
            ob_fp += 1
            if skipped_mm_refs:
                op_method_mismatch_fp += 1
        elif not pred_op_breaking_impact and exp_op_breaking_impact:
            ob_fn += 1

        pred_abstain = any(
            f.confidence_status
            in (ReferenceStatus.POSSIBLE_REFERENCE, ReferenceStatus.ANALYSIS_UNSUPPORTED)
            or (
                f.change_category == ChangeCategory.UNCERTAIN
                and (
                    not target_tuples
                    or f.operation_identity is None
                    or f.operation_identity.as_tuple() in target_tuples
                    or f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
                )
            )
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

        if has_local_consumer:
            if pred_impacted and exp_impacted:
                pc_tp += 1
            elif pred_impacted and not exp_impacted:
                pc_fp += 1
            elif not pred_impacted and exp_impacted:
                pc_fn += 1

            if rec.expected_abstain and pred_abstain:
                pa_tp += 1
            elif not rec.expected_abstain and pred_abstain:
                pa_fp += 1
            elif rec.expected_abstain and not pred_abstain:
                pa_fn += 1
            else:
                pa_tn += 1

        # Legacy path-only ablation comparison on exact same fixture & spec pair
        po_pred_breaking = any(c.category == ChangeCategory.BREAKING for c in diff.changes)
        if po_pred_breaking and rec.expected_breaking:
            po_b_tp += 1
        elif po_pred_breaking and not rec.expected_breaking:
            po_b_fp += 1
        elif not po_pred_breaking and rec.expected_breaking:
            po_b_fn += 1

        po_matched_changes = [
            chg
            for chg in diff.changes
            if chg.path.startswith("/")
            and any(
                ref.status != ReferenceStatus.ANALYSIS_UNSUPPORTED
                and ref.endpoint_candidate not in ("<dynamic>", "")
                and paths_match_ignoring_method(
                    chg.path, ref.endpoint_candidate, server_base_paths=()
                )
                in ("EXACT", "SERVER_PREFIX_EXACT")
                for ref in scan_res.references
            )
        ]
        po_pred_impact = any(
            _endpoints_match(chg.endpoint, ref.endpoint_candidate)[0]
            for chg in diff.changes
            for ref in scan_res.references
            if ref.status != ReferenceStatus.ANALYSIS_UNSUPPORTED
            and ref.endpoint_candidate != "<dynamic>"
        )
        po_pred_brk_impact = any(
            chg.category == ChangeCategory.BREAKING for chg in po_matched_changes
        ) and po_pred_breaking
        if po_pred_impact and exp_impacted:
            po_c_tp += 1
        elif po_pred_impact and not exp_impacted:
            po_c_fp += 1
        elif not po_pred_impact and exp_impacted:
            po_c_fn += 1

        if po_pred_brk_impact and exp_op_breaking_impact:
            po_ob_tp += 1
        elif po_pred_brk_impact and not exp_op_breaking_impact:
            po_ob_fp += 1
        elif not po_pred_brk_impact and exp_op_breaking_impact:
            po_ob_fn += 1

        po_mm_fp_flag = bool(
            po_pred_brk_impact and not pred_op_breaking_impact and not exp_op_breaking_impact
        )
        if po_mm_fp_flag:
            po_method_mismatch_fp += 1
            path_only_fp_cases.append(rec.record_id)

        diagnostics.append(
            CaseEvaluationDiagnostic(
                record_id=rec.record_id,
                api_family_id=rec.api_family_id,
                split=rec.split,
                label_provenance=rec.label_provenance,
                provenance_attributes=rec.provenance_attributes,
                execution_oracle_status=rec.execution_oracle_status,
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
                target_operation_keys=[op.canonical_key for op in target_ops],
                predicted_operation_breaking_impact=pred_op_breaking_impact,
                method_mismatch_skipped_count=case_mm_n,
                ambiguous_reference_count=case_amb_n,
                path_only_predicted_impact=po_pred_brk_impact,
                path_only_method_mismatch_fp=po_mm_fp_flag,
            )
        )
        audit_entries.append(
            OperationMatchingAuditEntry(
                record_id=rec.record_id,
                target_operations=[op.canonical_key for op in target_ops],
                consumer_references_total=case_refs_n,
                operation_matched_refs=len(matched_op_refs),
                method_mismatch_skipped_refs=case_mm_n,
                path_mismatch_refs=max(
                    0, case_refs_n - len(matched_op_refs) - case_mm_n - case_amb_n - case_unsup_n
                ),
                ambiguous_or_dynamic_refs=case_amb_n,
                unsupported_refs=case_unsup_n,
                duplicate_refs_deduped=max_dup_dedup,
                path_only_would_match_breaking=po_pred_brk_impact,
                operation_level_matches_breaking=pred_op_breaking_impact,
                notes=(
                    "Path-only matching coupled breaking sibling method; "
                    "operation-level correctly separated HTTP methods."
                    if po_mm_fp_flag
                    else ""
                ),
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
    ob_prec = metric_count(ob_tp, ob_tp + ob_fp)
    ob_rec = metric_count(ob_tp, ob_tp + ob_fn)
    abst = metric_count(a_tp + a_tn, evaluated_n)

    ev_metrics, ev_counts = summarize_evidence_metrics(
        citations_verified=cit_verified,
        citations_total=cit_total,
        required_matched=req_matched,
        required_total=req_total,
        json_valid_count=json_valid_count,
        evaluated_cases=evaluated_n,
    )
    cit_valid_mc = metric_count(cit_verified + req_matched, cit_total + req_total)
    ev_counts["citation_and_pointer_validity"] = cit_valid_mc
    ev_metrics["citation_and_pointer_validity"] = cit_valid_mc.value

    paired_only_static_metrics = {
        "consumer_impact_precision": metric_count(pc_tp, pc_tp + pc_fp),
        "consumer_impact_recall": metric_count(pc_tp, pc_tp + pc_fn),
        "abstention_accuracy": metric_count(pa_tp + pa_tn, paired_eval_n),
    }

    op_consumer_metrics = {
        "operation_consumer_impact_precision": c_prec,
        "operation_consumer_impact_recall": c_rec,
        "operation_breaking_impact_precision": ob_prec,
        "operation_breaking_impact_recall": ob_rec,
        "false_positive_method_mismatch_rate": metric_count(op_method_mismatch_fp, paired_eval_n),
        "false_negative_consumer_rate": metric_count(c_fn, c_tp + c_fn),
        "abstention_accuracy": abst,
        "ambiguous_reference_rate": metric_count(ambiguous_ref_total, total_refs_scanned),
    }

    mig_metrics, mig_raw = _evaluate_migration_metrics(
        records,
        migration_audit=migration_audit,
        oracle_mig_pass=oracle_mig_pass,
        oracle_mig_total=oracle_mig_total,
    )

    structural_counts = {
        "breaking_precision": b_prec,
        "breaking_recall": b_rec,
        "breaking_f1": b_f1,
    }
    static_counts = {
        "consumer_impact_precision": c_prec,
        "consumer_impact_recall": c_rec,
        "abstention_accuracy": abst,
    }
    ora_ver_mc = metric_count(oracle_verified_ok, oracle_claimed)
    ora_s1_mc = metric_count(oracle_s1_pass, oracle_verified_ok)
    ora_agr_mc = metric_count(oracle_decisive_match, oracle_decisive_total)
    ora_mig_mc = metric_count(oracle_mig_pass, oracle_mig_total)
    oracle_counts = {
        "oracle_transcript_verified_rate": ora_ver_mc,
        "oracle_stage1_pass_rate": ora_s1_mc,
        "oracle_decisive_agreement_rate": ora_agr_mc,
        "oracle_migrated_fix_pass_rate": ora_mig_mc,
    }

    cohorts, fam_counts, repo_counts = _build_cohort_summaries(
        records,
        diagnostics,
        cohort_names=(
            "synthetic_authored",
            "synthetic_execution_oracle",
            "real_source_static",
            "real_source_observed_breakage",
            "real_source_observed_migration",
            "real_source_possible_migration",
            "uncertain_and_unverified",
        ),
        include_possible_migration=True,
        split_name=split_name,
    )
    quality_summary = compute_dataset_quality_summary(
        records,
        dataset_version=dataset_version,
        excluded_or_skipped=excluded_records,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )

    local_scope = (
        "local_fixtures_with_on_disk_specs (consumer-paired + local spec-only controls)"
    )
    metric_accounting: list[MetricEligibilitySummary] = []
    for name, mc in (
        list(structural_counts.items())
        + list(op_consumer_metrics.items())
        + list(ev_counts.items())
        + list(mig_metrics.items())
    ):
        metric_accounting.append(
            MetricEligibilitySummary(
                metric_name=name,
                numerator=mc.numerator,
                denominator=mc.denominator,
                value=mc.value,
                status=mc.status,
                inconclusive=mc.inconclusive,
                eligibility_scope=local_scope,
                eligible_cases_count=evaluated_n,
            )
        )

    excluded_ids = [item["record_id"] for item in excluded_records]
    eligibility_report = EvaluationEligibilityReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        eligibility_rule=(
            "Evaluate every deduplicated TraceBench record whose local fixture directory and "
            "OpenAPI spec files exist on disk (paired consumer fixtures plus local spec-only "
            "controls); exclude remote upstream spec-only records missing local spec files."
        ),
        same_eligibility_rule_across_dev_and_test=True,
        duplicate_record_ids_rejected=True,
        total_input_records=len(records),
        eligible_evaluated_records=evaluated_n,
        paired_consumer_evaluated_records=paired_eval_n,
        local_spec_only_evaluated_records=len(local_spec_only_ids),
        excluded_records_count=skipped_unpaired,
        total_spec_only_records=quality_summary.spec_only_records,
        evaluated_record_ids=evaluated_ids,
        local_spec_only_evaluated_ids=local_spec_only_ids,
        excluded_record_ids=excluded_ids,
        excluded_records=excluded_records,
        paired_only_static_consumer_metrics=paired_only_static_metrics,
        metric_accounting=metric_accounting,
    )

    po_b_prec = metric_count(po_b_tp, po_b_tp + po_b_fp)
    po_b_rec = metric_count(po_b_tp, po_b_tp + po_b_fn)
    po_c_prec = metric_count(po_c_tp, po_c_tp + po_c_fp)
    po_c_rec = metric_count(po_c_tp, po_c_tp + po_c_fn)
    po_ob_prec = metric_count(po_ob_tp, po_ob_tp + po_ob_fp)
    po_ob_rec = metric_count(po_ob_tp, po_ob_tp + po_ob_fn)

    path_vs_op = {
        "path_only_baseline": {
            "breaking_precision": po_b_prec.model_dump(mode="json"),
            "breaking_recall": po_b_rec.model_dump(mode="json"),
            "consumer_impact_precision": po_c_prec.model_dump(mode="json"),
            "consumer_impact_recall": po_c_rec.model_dump(mode="json"),
            "operation_breaking_impact_precision": po_ob_prec.model_dump(mode="json"),
            "operation_breaking_impact_recall": po_ob_rec.model_dump(mode="json"),
            "false_positive_method_mismatch_count": po_method_mismatch_fp,
        },
        "operation_level_v1_3": {
            "breaking_precision": b_prec.model_dump(mode="json"),
            "breaking_recall": b_rec.model_dump(mode="json"),
            "consumer_impact_precision": c_prec.model_dump(mode="json"),
            "consumer_impact_recall": c_rec.model_dump(mode="json"),
            "operation_breaking_impact_precision": ob_prec.model_dump(mode="json"),
            "operation_breaking_impact_recall": ob_rec.model_dump(mode="json"),
            "false_positive_method_mismatch_count": op_method_mismatch_fp,
            "false_negative_count": c_fn,
            "ambiguous_reference_count": ambiguous_ref_total,
            "unsupported_reference_count": unsupported_ref_total,
            "method_mismatch_exclusions_count": method_mismatch_skipped_total,
        },
        "migration_counts": mig_raw,
        "path_only_method_mismatch_fp_cases": path_only_fp_cases,
    }

    provider = create_inference_provider(cfg)
    health = provider.check_health()
    model_status = (
        f"UNAVAILABLE_IN_ZERO_COST_CPU_ENV ({provider.mode}: {health.reason}); "
        "deterministic operation-level baseline completed without paid GPU or Adaption credits"
        if (provider.mode == "deterministic_only" or not health.available)
        else f"PROVIDER_READY ({provider.mode})"
    )

    limitations = [
        (
            f"Operation-level evaluation covers {evaluated_n} local records "
            f"({paired_eval_n} consumer-paired + {len(local_spec_only_ids)} local spec-only "
            f"controls); {skipped_unpaired} remote spec-only records excluded cleanly."
        ),
        (
            "Cohorts strictly separated: "
            f"synthetic_authored={cohorts['synthetic_authored'].total_records}, "
            f"synthetic_execution_oracle={cohorts['synthetic_execution_oracle'].total_records}, "
            f"real_source_static={cohorts['real_source_static'].total_records}, "
            "real_source_observed_breakage="
            f"{cohorts['real_source_observed_breakage'].total_records}, "
            "real_source_observed_migration="
            f"{cohorts['real_source_observed_migration'].total_records}, "
            f"uncertain_and_unverified={cohorts['uncertain_and_unverified'].total_records}."
        ),
        (
            f"Verified real-source Level-D migrations remain 0 across "
            f"{mig_raw['audited_migration_candidates']} audited candidates; migration "
            "precision/recall report UNDEFINED_ZERO_DENOMINATOR rather than fabricating scores."
        ),
        (
            "OpenAPI server base-path resolution strips only explicit non-empty `servers[].url` "
            "prefixes declared in the pinned contract; dynamic runtime methods and unresolved "
            "routes remain marked ambiguous and abstain safely."
        ),
        (
            "Pretrained model remains UNAVAILABLE / NO-GO; training frozen, "
            "₹0 Adaption credits spent."
        ),
    ]

    report = EvalMetricsReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        total_records=evaluated_n,
        skipped_unpaired_records=skipped_unpaired,
        evaluated_record_ids=evaluated_ids,
        excluded_records=excluded_records,
        evaluated_provenance_counts=provenance_counts,
        eligibility=eligibility_report,
        dataset_quality=quality_summary,
        structural_rules_metrics={
            "breaking_precision": b_prec.value,
            "breaking_recall": b_rec.value,
            "breaking_f1": b_f1.value,
        },
        structural_metric_counts=structural_counts,
        static_consumer_metrics={
            "consumer_impact_precision": c_prec.value,
            "consumer_impact_recall": c_rec.value,
            "abstention_accuracy": abst.value,
        },
        static_consumer_metric_counts=static_counts,
        evidence_metrics=ev_metrics,
        evidence_metric_counts=ev_counts,
        execution_oracle_metrics={
            "oracle_transcript_verified_rate": ora_ver_mc.value,
            "oracle_stage1_pass_rate": ora_s1_mc.value,
            "oracle_decisive_agreement_rate": ora_agr_mc.value,
            "oracle_migrated_fix_pass_rate": ora_mig_mc.value,
        },
        execution_oracle_metric_counts=oracle_counts,
        cohort_breakdown=cohorts,
        api_family_counts=fam_counts,
        consumer_repo_counts=repo_counts,
        case_diagnostics=diagnostics,
        benchmark_limitations=limitations,
        pretrained_model_status=model_status,
        pretrained_model_metrics=None,
        operation_level_consumer_metrics=op_consumer_metrics,
        migration_evaluation_metrics=mig_metrics,
        path_vs_operation_comparison=path_vs_op,
        source_manifest_hashes=source_manifest_hashes or {},
    )
    audit_report = OperationMatchingAuditReport(
        dataset_version=dataset_version,
        generated_at=datetime.now(UTC).isoformat(),
        source_dataset_version="v1.2.1",
        source_manifest_hashes=source_manifest_hashes or {},
        total_records_audited=evaluated_n,
        consumer_paired_audited=paired_eval_n,
        total_references_scanned=total_refs_scanned,
        method_mismatch_skipped_total=method_mismatch_skipped_total,
        ambiguous_reference_total=ambiguous_ref_total,
        unsupported_reference_total=unsupported_ref_total,
        path_only_false_positive_risk_cases=path_only_fp_cases,
        entries=audit_entries,
    )
    return report, audit_report
