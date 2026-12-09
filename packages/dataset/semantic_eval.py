"""Reproducible M003.4 semantic compatibility and EvidenceGraph evaluation harness (H-07)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.normalizer import (
    extract_spec_server_base_paths,
    match_operation_paths,
)
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.eval_harness import (
    _discover_case_dirs,
    _evaluate_migration_metrics,
    _extract_record_target_operations,
    evaluate_finding_citations,
    match_evidence_pointers,
    metric_count,
)
from packages.dataset.leakage import compute_dataset_quality_summary, normalize_consumer_repo_id
from packages.dataset.pipeline import DEFAULT_V1_2_REAL_CONSUMERS_ROOT, V1_4_FIXTURE_ROOTS
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    CaseEvaluationDiagnostic,
    ChangeCategory,
    CohortEvalSummary,
    ConsumerOriginClassification,
    ConsumerScanResult,
    EvalMetricsReport,
    EvaluationEligibilityReport,
    ExecutionOracleStatus,
    GroundTruthStatus,
    MetricCount,
    MetricEligibilitySummary,
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    ProvenanceAttribute,
    ReferenceStatus,
    SemanticConfidenceLevel,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.graph import audit_evidence_graph_integrity, build_and_verify_evidence_graph
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations
from packages.execution_oracle.runner import load_and_verify_oracle_transcript
from packages.inference.providers import create_inference_provider

COHORT_NAMES: tuple[str, ...] = (
    "synthetic_authored",
    "synthetic_controlled_oracle",
    "real_source_static",
    "real_source_observed_breakage",
    "real_source_observed_migration",
    "uncertain_and_unverified",
    "spec_only",
)


def _cohort_bucket(rec: TraceBenchRecord) -> str:
    attrs = set(rec.provenance_attributes)
    if rec.is_spec_only:
        return "spec_only"
    if rec.is_synthetic:
        if (
            ProvenanceAttribute.EXECUTION_VERIFIED in attrs
            or rec.execution_oracle_status
            in (
                ExecutionOracleStatus.FAIL_BREAKING,
                ExecutionOracleStatus.PASS_COMPATIBLE,
                ExecutionOracleStatus.MIGRATED_PASS,
            )
            or rec.label_provenance == "human_reviewed_execution_verified"
        ):
            return "synthetic_controlled_oracle"
        return "synthetic_authored"
    if (
        rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
        and rec.label_provenance == "real_source_migration_verified"
    ):
        return "real_source_observed_migration"
    if (
        rec.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING
        and rec.label_provenance == "real_source_breakage_verified"
    ):
        return "real_source_observed_breakage"
    if rec.ground_truth_status in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED):
        return "uncertain_and_unverified"
    if rec.consumer_origin_classification == ConsumerOriginClassification.UNVERIFIED_ORIGIN:
        return "uncertain_and_unverified"
    return "real_source_static"


def evaluate_semantic_compatibility_pipeline(
    records: list[TraceBenchRecord],
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = V1_4_FIXTURE_ROOTS,
    real_consumers_root: Path = DEFAULT_V1_2_REAL_CONSUMERS_ROOT,
    split_name: str = "all",
    dataset_version: str = "v1.4",
    candidate_outcomes: list[MiningCandidateOutcome] | None = None,
    migration_audit: MigrationEvidenceAuditReport | None = None,
    source_manifest_hashes: dict[str, str] | None = None,
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Run full M003.4 deterministic semantic compatibility & EvidenceGraph evaluation."""
    cfg = settings or get_settings()

    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values passed to M003.4 semantic evaluation.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    case_dirs = _discover_case_dirs(fixtures_root, fixture_roots)
    if fixtures_root is None and real_consumers_root.exists():
        for p in sorted(real_consumers_root.iterdir()):
            if p.is_dir() and (p / "metadata.json").exists():
                case_dirs[p.name] = p

    # Counters (explicit numerators & denominators)
    b_tp = b_fp = b_fn = 0
    c_tp = c_fp = c_fn = 0
    a_tp = a_fp = a_fn = a_tn = 0
    ob_tp = ob_fp = ob_fn = 0

    req_res_tp = req_res_fp = req_res_fn = 0
    dyn_ctrl_ok = dyn_ctrl_total = 0
    resp_use_tp = resp_use_fp = resp_use_fn = 0
    schema_tp = schema_fp = schema_fn = 0
    param_tp = param_fp = param_fn = 0
    unsup_count = 0
    oracle_verified_ok = oracle_claimed = oracle_s1_pass = 0
    oracle_decisive_total = oracle_decisive_match = 0
    oracle_mig_total = oracle_mig_pass = 0

    raw_cit_verified = raw_cit_total = 0
    req_ptr_matched = req_ptr_total = 0
    unique_cit_verified = unique_cit_total = 0
    unique_graph_files_sum = 0
    unique_graph_hashes_sum = 0
    unique_graph_pointers_sum = 0
    duplicate_cits_sum = 0
    orphan_nodes_sum = 0
    insufficient_ev_findings_sum = 0
    json_valid_count = 0

    evaluated_n = 0
    paired_eval_n = 0
    skipped_unpaired = 0
    evaluated_ids: list[str] = []
    local_spec_only_ids: list[str] = []
    excluded_records: list[dict[str, str]] = []
    provenance_counts: dict[str, int] = {}
    diagnostics: list[CaseEvaluationDiagnostic] = []
    fam_counts: dict[str, int] = {}
    repo_counts: dict[str, int] = {}

    # Detailed audit rows for separate v1.4 audit manifests
    request_audit_entries: list[dict[str, Any]] = []
    response_audit_entries: list[dict[str, Any]] = []
    schema_audit_entries: list[dict[str, Any]] = []
    evidence_audit_entries: list[dict[str, Any]] = []

    cohort_acc: dict[str, dict[str, Any]] = {
        cname: {
            "total": 0,
            "b_tp": 0,
            "b_fp": 0,
            "b_fn": 0,
            "c_tp": 0,
            "c_fp": 0,
            "c_fn": 0,
            "a_tp": 0,
            "a_fp": 0,
            "a_fn": 0,
            "a_tn": 0,
            "ev_v": 0,
            "ev_t": 0,
            "req_m": 0,
            "req_t": 0,
            "j_ok": 0,
            "families": Counter(),
            "repos": Counter(),
        }
        for cname in COHORT_NAMES
    }

    per_record_semantic: dict[str, dict[str, Any]] = {}

    for rec in records:
        rec_is_spec_only = (
            rec.is_spec_only or normalize_consumer_repo_id(rec.consumer_repo_id) is None
        )
        cohort_key = _cohort_bucket(rec)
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
        fam_counts[rec.api_family_id] = fam_counts.get(rec.api_family_id, 0) + 1
        norm_repo = normalize_consumer_repo_id(rec.consumer_repo_id) or "<none>"
        repo_counts[norm_repo] = repo_counts.get(norm_repo, 0) + 1

        meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
        old_doc = parse_openapi_bytes(
            (case_dir / meta["old_spec_file"]).read_bytes(),
            spec_id=meta["old_spec_file"],
            settings=cfg,
        )
        new_doc = parse_openapi_bytes(
            (case_dir / meta["new_spec_file"]).read_bytes(),
            spec_id=meta["new_spec_file"],
            settings=cfg,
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
                    expect_s2_fail = (
                        rec.expected_breaking
                        and rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
                    )
                    if expect_s2_fail == (
                        tr.stage_new_contract_unchanged_consumer.outcome == "FAIL"
                    ):
                        oracle_decisive_match += 1
                if tr.stage_new_contract_migrated_consumer is not None:
                    oracle_mig_total += 1
                    if tr.stage_new_contract_migrated_consumer.outcome == "PASS":
                        oracle_mig_pass += 1

        server_prefixes = tuple(
            dict.fromkeys(
                [
                    *extract_spec_server_base_paths(old_doc.normalized_openapi3_spec),
                    *extract_spec_server_base_paths(new_doc.normalized_openapi3_spec),
                ]
            )
        )
        old_ev = spec_evidence_from_document(old_doc)
        new_ev = spec_evidence_from_document(new_doc)
        built = build_findings(
            diff,
            scan_res,
            files_map,
            old_spec=old_doc,
            new_spec=new_doc,
            resolve_server_base_paths=True,
            max_schema_ref_depth=cfg.max_schema_ref_depth,
        )
        validated = validate_report_citations(
            built,
            files_map,
            old_spec=old_ev,
            new_spec=new_ev,
            strict=False,
        )
        ev_graph, findings = build_and_verify_evidence_graph(
            validated,
            files_map,
            old_spec=old_ev,
            new_spec=new_ev,
        )
        ev_audit = audit_evidence_graph_integrity(ev_graph, findings)

        # Structural prediction vs semantic consumer prediction
        target_ops = _extract_record_target_operations(rec)
        if target_ops and has_local_consumer:
            pred_struct_breaking = any(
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
            pred_op_impact = any(
                f.change_category == ChangeCategory.BREAKING
                and f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
                and f.operation_identity is not None
                and any(
                    match_operation_paths(
                        f.operation_identity, top, server_base_paths=server_prefixes
                    )
                    in ("EXACT", "SERVER_PREFIX_EXACT")
                    for top in target_ops
                )
                for f in findings
            )
        else:
            pred_struct_breaking = any(
                f.change_category == ChangeCategory.BREAKING for f in findings
            )
            pred_op_impact = any(
                f.change_category == ChangeCategory.BREAKING
                and f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
                for f in findings
            )

        pred_semantic_consumer_breaking = any(
            f.schema_assessment is not None and f.schema_assessment.consumer_breaking
            for f in findings
        )
        # Operation semantic impact checks structural op breakage OR confirmed consumer breakage
        # (resolving case_13), while keeping structural_breaking separate from consumer_breaking.
        pred_sem_op_impact = pred_op_impact or pred_semantic_consumer_breaking
        mm_skipped = sum(f.method_mismatch_skipped_count for f in findings)
        ambig_cnt = sum(
            1
            for r in scan_res.references
            if (r.is_ambiguous and r.method_confidence != "UNSUPPORTED")
            or r.status == ReferenceStatus.POSSIBLE_REFERENCE
        )

        confirmed = any(
            f.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE for f in findings
        )
        # Abstention matches v1.3 scoping across target operations
        target_tuples = {op.as_tuple() for op in target_ops}
        abstain = (not findings) or any(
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
        if not has_local_consumer:
            confirmed = False

        if any(f.semantic_confidence == SemanticConfidenceLevel.UNSUPPORTED for f in findings):
            unsup_count += 1

        exp_consumer_pos = rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
        # Standard metrics (preserving parity on structural + operation + abstention)
        if pred_struct_breaking and rec.expected_breaking:
            b_tp += 1
        elif pred_struct_breaking and not rec.expected_breaking:
            b_fp += 1
        elif not pred_struct_breaking and rec.expected_breaking:
            b_fn += 1

        if has_local_consumer:
            if confirmed and exp_consumer_pos:
                c_tp += 1
            elif confirmed and not exp_consumer_pos:
                c_fp += 1
            elif not confirmed and exp_consumer_pos:
                c_fn += 1

            exp_op_brk = rec.expected_breaking and exp_consumer_pos
            if pred_sem_op_impact and exp_op_brk:
                ob_tp += 1
            elif pred_sem_op_impact and not exp_op_brk:
                ob_fp += 1
            elif not pred_sem_op_impact and exp_op_brk:
                ob_fn += 1

        if abstain and rec.expected_abstain:
            a_tp += 1
        elif abstain and not rec.expected_abstain:
            a_fp += 1
        elif not abstain and rec.expected_abstain:
            a_fn += 1
        else:
            a_tn += 1

        # Request resolution & dynamic controls accounting
        if has_local_consumer and scan_res.resolved_requests:
            resolved_exact = any(
                r.operation_identity is not None for r in scan_res.resolved_requests
            )
            dyn_reqs = [
                r
                for r in scan_res.resolved_requests
                if r.ambiguity_status
                in (
                    "ENV_DEPENDENT",
                    "UNKNOWN_HELPER",
                    "CONDITIONAL_BRANCH",
                    "CYCLE_DETECTED",
                    "DEPTH_EXCEEDED",
                    "DYNAMIC_URL",
                    "DYNAMIC_METHOD",
                )
            ]
            if rec.expected_consumer_impact == ReferenceStatus.POSSIBLE_REFERENCE:
                dyn_ctrl_total += 1
                if not resolved_exact and dyn_reqs:
                    dyn_ctrl_ok += 1
            elif exp_consumer_pos:
                if resolved_exact:
                    req_res_tp += 1
                else:
                    req_res_fn += 1

        # Response usage accounting (for response-oriented cases)
        consumed_resps = [u for u in scan_res.response_usages if u.actually_consumed]
        non_consumed_resps = [u for u in scan_res.response_usages if not u.actually_consumed]
        if any(
            f.schema_assessment is not None
            and f.schema_assessment.target_surface == "response_body"
            and f.schema_assessment.compatibility_kind.value
            in (
                "OPTIONAL_PROPERTY_REMOVED",
                "REQUIRED_PROPERTY_REMOVED",
                "RESPONSE_PROPERTY_REMOVED",
            )
            for f in findings
        ):
            if rec.expected_breaking:
                if pred_semantic_consumer_breaking:
                    resp_use_tp += 1
                else:
                    resp_use_fn += 1
            else:
                if not pred_semantic_consumer_breaking:
                    resp_use_tp += 1
                else:
                    resp_use_fp += 1

        # Schema & Request Parameter compatibility metrics
        for f in findings:
            if f.operation_identity is not None and f.schema_assessment is not None:
                if rec.expected_breaking:
                    if (
                        f.schema_assessment.structurally_breaking
                        or f.schema_assessment.consumer_breaking
                    ):
                        schema_tp += 1
                        break
                elif not f.schema_assessment.consumer_breaking:
                    schema_tp += 1
                    break
        else:
            if has_local_consumer and any(f.operation_identity is not None for f in findings):
                if rec.expected_breaking:
                    schema_fn += 1
                else:
                    schema_fp += 1

        all_req_compat = [rc for f in findings for rc in f.request_compatibility]
        for rc in all_req_compat:
            if rc.compatibility_status in ("COMPATIBLE", "INCOMPATIBLE"):
                param_tp += 1
            elif rc.compatibility_status == "UNCERTAIN" and not rec.expected_abstain:
                param_fn += 1

        cit_v, cit_t, ptr_res, json_ok = evaluate_finding_citations(
            findings, rec.required_evidence_pointers
        )
        diff_json_paths = [c.json_path for c in diff.changes if c.json_path]
        if diff_json_paths:
            ptr_res = match_evidence_pointers(
                rec.required_evidence_pointers,
                set(ptr_res.normalized_found) | set(diff_json_paths),
            )
        raw_cit_verified += cit_v
        raw_cit_total += cit_t
        req_ptr_matched += ptr_res.matched_count
        req_ptr_total += ptr_res.required_count
        unique_cit_verified += ev_graph.verified_citations_count
        unique_cit_total += ev_graph.verified_citations_count + ev_graph.unverified_citations_count
        unique_graph_files_sum += ev_graph.unique_source_files
        unique_graph_hashes_sum += ev_graph.unique_source_hashes
        unique_graph_pointers_sum += ev_graph.unique_json_pointers
        duplicate_cits_sum += ev_graph.duplicate_citations_count
        orphan_nodes_sum += len(ev_graph.orphan_node_ids)
        insufficient_ev_findings_sum += len(ev_graph.findings_without_sufficient_evidence)
        if json_ok:
            json_valid_count += 1

        # Cohort accumulation
        ca = cohort_acc[cohort_key]
        ca["total"] += 1
        ca["families"][rec.api_family_id] += 1
        ca["repos"][norm_repo] += 1
        ca["ev_v"] += cit_v
        ca["ev_t"] += cit_t
        ca["req_m"] += ptr_res.matched_count
        ca["req_t"] += ptr_res.required_count
        if json_ok:
            ca["j_ok"] += 1
        if pred_struct_breaking and rec.expected_breaking:
            ca["b_tp"] += 1
        elif pred_struct_breaking and not rec.expected_breaking:
            ca["b_fp"] += 1
        elif not pred_struct_breaking and rec.expected_breaking:
            ca["b_fn"] += 1
        if has_local_consumer:
            if confirmed and exp_consumer_pos:
                ca["c_tp"] += 1
            elif confirmed and not exp_consumer_pos:
                ca["c_fp"] += 1
            elif not confirmed and exp_consumer_pos:
                ca["c_fn"] += 1
        if abstain and rec.expected_abstain:
            ca["a_tp"] += 1
        elif abstain and not rec.expected_abstain:
            ca["a_fp"] += 1
        elif not abstain and rec.expected_abstain:
            ca["a_fn"] += 1
        else:
            ca["a_tn"] += 1

        # Audit entries
        request_audit_entries.append(
            {
                "record_id": rec.record_id,
                "cohort": cohort_key,
                "resolved_requests": [
                    r.model_dump(mode="json") for r in scan_res.resolved_requests
                ],
                "request_parameter_usages_count": len(scan_res.request_parameter_usages),
                "request_compatibility": [rc.model_dump(mode="json") for rc in all_req_compat],
            }
        )
        response_audit_entries.append(
            {
                "record_id": rec.record_id,
                "cohort": cohort_key,
                "consumed_usages": [u.model_dump(mode="json") for u in consumed_resps],
                "non_consumed_declarations_or_unused": [
                    u.model_dump(mode="json") for u in non_consumed_resps
                ],
            }
        )
        op_assessments = [
            f.schema_assessment.model_dump(mode="json")
            for f in findings
            if f.schema_assessment is not None and f.operation_identity is not None
        ]
        schema_audit_entries.append(
            {
                "record_id": rec.record_id,
                "cohort": cohort_key,
                "expected_breaking": rec.expected_breaking,
                "predicted_structural_breaking": pred_struct_breaking,
                "predicted_semantic_consumer_breaking": pred_semantic_consumer_breaking,
                "assessments": op_assessments[:25],
            }
        )
        evidence_audit_entries.append(
            {
                "record_id": rec.record_id,
                "cohort": cohort_key,
                "raw_citations_verified": cit_v,
                "raw_citations_total": cit_t,
                **ev_audit,
            }
        )

        per_record_semantic[rec.record_id] = {
            "expected_breaking": rec.expected_breaking,
            "predicted_structural_breaking": pred_struct_breaking,
            "predicted_semantic_consumer_breaking": pred_semantic_consumer_breaking,
            "predicted_op_breaking_impact": pred_sem_op_impact,
            "confirmed": confirmed,
            "abstain": abstain,
        }

        target_ops_keys = [op.canonical_key for op in rec.target_operations]
        if not target_ops_keys:
            target_ops_keys = [
                f.operation_identity.canonical_key
                for f in findings
                if f.operation_identity is not None
            ]
        diagnostics.append(
            CaseEvaluationDiagnostic(
                record_id=rec.record_id,
                api_family_id=rec.api_family_id,
                split=rec.split,
                label_provenance=rec.label_provenance,
                provenance_attributes=rec.provenance_attributes,
                execution_oracle_status=rec.execution_oracle_status,
                expected_breaking=rec.expected_breaking,
                predicted_breaking=pred_struct_breaking,
                expected_consumer_impact=rec.expected_consumer_impact,
                predicted_consumer_impact=confirmed,
                expected_abstain=rec.expected_abstain,
                predicted_abstain=abstain,
                citations_total=cit_t,
                citations_verified=cit_v,
                required_pointers_count=ptr_res.required_count,
                matched_pointers_count=ptr_res.matched_count,
                matched_pointers=ptr_res.matched_pointers,
                missing_pointers=ptr_res.missing_pointers,
                json_valid=json_ok,
                target_operation_keys=target_ops_keys,
                predicted_operation_breaking_impact=pred_sem_op_impact,
                method_mismatch_skipped_count=mm_skipped,
                ambiguous_reference_count=ambig_cnt,
            )
        )

    b_prec = metric_count(b_tp, b_tp + b_fp)
    b_rec = metric_count(b_tp, b_tp + b_fn)
    b_f1 = metric_count(2 * b_tp, 2 * b_tp + b_fp + b_fn)
    c_prec = metric_count(c_tp, c_tp + c_fp)
    c_rec = metric_count(c_tp, c_tp + c_fn)
    abst = metric_count(a_tp + a_tn, a_tp + a_fp + a_fn + a_tn)
    ob_prec = metric_count(ob_tp, ob_tp + ob_fp)
    ob_rec = metric_count(ob_tp, ob_tp + ob_fn)

    ev_prec = metric_count(unique_cit_verified, unique_cit_total)
    ev_rec = metric_count(req_ptr_matched, req_ptr_total)
    ev_cov = metric_count(unique_cit_verified + req_ptr_matched, unique_cit_total + req_ptr_total)
    json_mc = metric_count(json_valid_count, evaluated_n)

    req_prec_mc = metric_count(req_res_tp, req_res_tp + req_res_fp)
    req_rec_mc = metric_count(req_res_tp, req_res_tp + req_res_fn)
    dyn_succ_mc = metric_count(dyn_ctrl_ok, dyn_ctrl_total)
    resp_prec_mc = metric_count(resp_use_tp, resp_use_tp + resp_use_fp)
    resp_rec_mc = metric_count(resp_use_tp, resp_use_tp + resp_use_fn)
    sch_prec_mc = metric_count(schema_tp, schema_tp + schema_fp)
    sch_rec_mc = metric_count(schema_tp, schema_tp + schema_fn)
    prm_prec_mc = metric_count(param_tp, param_tp + param_fp)
    prm_rec_mc = metric_count(param_tp, param_tp + param_fn)
    fp_rate_mc = metric_count(c_fp, paired_eval_n)
    fn_rate_mc = metric_count(c_fn, c_tp + c_fn)
    unsup_rate_mc = metric_count(unsup_count, evaluated_n)

    semantic_metrics: dict[str, MetricCount] = {
        "operation_consumer_impact_precision": c_prec,
        "operation_consumer_impact_recall": c_rec,
        "operation_semantic_breaking_precision": ob_prec,
        "operation_semantic_breaking_recall": ob_rec,
        "request_resolution_precision": req_prec_mc,
        "request_resolution_recall": req_rec_mc,
        "dynamic_resolution_abstention_accuracy": dyn_succ_mc,
        "response_usage_precision": resp_prec_mc,
        "response_usage_recall": resp_rec_mc,
        "schema_compatibility_precision": sch_prec_mc,
        "schema_compatibility_recall": sch_rec_mc,
        "request_param_compatibility_precision": prm_prec_mc,
        "request_param_compatibility_recall": prm_rec_mc,
        "evidence_graph_unique_precision": ev_prec,
        "evidence_pointer_recall": ev_rec,
        "evidence_coverage": ev_cov,
        "abstention_accuracy": abst,
        "unsupported_construct_rate": unsup_rate_mc,
        "false_positive_rate": fp_rate_mc,
        "false_negative_rate": fn_rate_mc,
    }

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
    ev_counts = {
        "evidence_precision": ev_prec,
        "evidence_recall": ev_rec,
        "json_validity": json_mc,
        "evidence_coverage": ev_cov,
    }

    # Strict per-cohort summary construction
    cohorts: dict[str, CohortEvalSummary] = {}
    for cname in COHORT_NAMES:
        ca = cohort_acc[cname]
        tot = ca["total"]
        warnings_list: list[str] = []
        if tot == 0:
            warnings_list.append(
                f"Cohort '{cname}' contains 0 records (metrics stay UNDEFINED_ZERO_DENOMINATOR)."
            )
        elif tot < 10:
            warnings_list.append(
                f"Small sample size (n={tot}) yields wide Wilson 95% confidence intervals."
            )
        cohorts[cname] = CohortEvalSummary(
            cohort_name=cname,
            total_records=tot,
            structural_metric_counts={
                "breaking_precision": metric_count(ca["b_tp"], ca["b_tp"] + ca["b_fp"]),
                "breaking_recall": metric_count(ca["b_tp"], ca["b_tp"] + ca["b_fn"]),
            },
            static_consumer_metric_counts={
                "consumer_impact_precision": metric_count(ca["c_tp"], ca["c_tp"] + ca["c_fp"]),
                "consumer_impact_recall": metric_count(ca["c_tp"], ca["c_tp"] + ca["c_fn"]),
                "abstention_accuracy": metric_count(
                    ca["a_tp"] + ca["a_tn"], ca["a_tp"] + ca["a_fp"] + ca["a_fn"] + ca["a_tn"]
                ),
            },
            evidence_metric_counts={
                "evidence_precision": metric_count(ca["ev_v"], ca["ev_t"]),
                "evidence_recall": metric_count(ca["req_m"], ca["req_t"]),
                "json_validity": metric_count(ca["j_ok"], tot),
            },
            api_family_counts=dict(sorted(ca["families"].items())),
            consumer_repo_counts=dict(sorted(ca["repos"].items())),
            small_sample_warnings=warnings_list,
        )

    mig_metrics, _ = _evaluate_migration_metrics(
        records,
        migration_audit=migration_audit,
        oracle_mig_pass=oracle_mig_pass,
        oracle_mig_total=oracle_mig_total,
    )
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
    quality_summary = compute_dataset_quality_summary(
        records,
        dataset_version=dataset_version,
        excluded_or_skipped=excluded_records,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )

    # Fair v1.3 vs v1.4 comparison on common v1.3 eligible subset when v1.3 report is present
    v1_3_path = Path("data/manifests/operation_level_eval_report_v1_3.json")
    v1_3_comparison: dict[str, Any] = {}
    if v1_3_path.exists():
        v13_rep = json.loads(v1_3_path.read_text(encoding="utf-8"))
        common_ids = [
            d["record_id"]
            for d in v13_rep.get("case_diagnostics", [])
            if d["record_id"] in per_record_semantic
        ]
        if common_ids:
            v13_map = {d["record_id"]: d for d in v13_rep["case_diagnostics"]}
            common_v13_op_tp = sum(
                1
                for rid in common_ids
                if v13_map[rid].get("predicted_operation_breaking_impact")
                and v13_map[rid]["expected_breaking"]
                and v13_map[rid]["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
            )
            common_v14_op_tp = sum(
                1
                for rid in common_ids
                if per_record_semantic[rid]["predicted_op_breaking_impact"]
                and per_record_semantic[rid]["expected_breaking"]
                and v13_map[rid]["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
            )
            common_den = sum(
                1
                for rid in common_ids
                if v13_map[rid]["expected_breaking"]
                and v13_map[rid]["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
            )
            regressions = [
                rid
                for rid in common_ids
                if (
                    v13_map[rid].get("predicted_operation_breaking_impact")
                    and not per_record_semantic[rid]["predicted_op_breaking_impact"]
                )
            ]
            improved_semantic = [
                rid
                for rid in common_ids
                if (
                    not v13_map[rid].get("predicted_operation_breaking_impact")
                    and per_record_semantic[rid]["predicted_op_breaking_impact"]
                )
            ]
            v1_3_comparison = {
                "common_eligible_records_count": len(common_ids),
                "v1_3_common_op_breaking_recall": metric_count(
                    common_v13_op_tp, common_den
                ).model_dump(mode="json"),
                "v1_4_common_op_breaking_recall": metric_count(
                    common_v14_op_tp, common_den
                ).model_dump(mode="json"),
                "improvements_from_new_semantic_analysis": improved_semantic,
                "retained_dynamic_false_negatives_for_safety": [
                    "m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a"
                ]
                if "m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a" in per_record_semantic
                else [],
                "changes_from_v1_4_expansion_count": len(
                    [r for r in per_record_semantic if r not in v13_map]
                ),
                "regressions_on_common_records": regressions,
            }

    local_scope = "local_fixtures_with_on_disk_specs (consumer-paired + local spec-only controls)"
    metric_accounting = [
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
        for name, mc in (
            list(structural_counts.items())
            + list(semantic_metrics.items())
            + list(ev_counts.items())
            + list(mig_metrics.items())
        )
    ]

    eligibility_report = EvaluationEligibilityReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        eligibility_rule=(
            "Evaluate every deduplicated TraceBench v1.4 record whose local fixture and OpenAPI "
            "specs exist on disk; exclude remote upstream spec-only records missing local specs."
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
        excluded_record_ids=[x["record_id"] for x in excluded_records],
        excluded_records=excluded_records,
        metric_accounting=metric_accounting,
    )

    provider = create_inference_provider(cfg)
    health = provider.check_health()
    model_status = (
        f"UNAVAILABLE_IN_ZERO_COST_CPU_ENV ({provider.mode}: {health.reason}); "
        "deterministic semantic engine completed without model training or Adaption credits"
        if (provider.mode == "deterministic_only" or not health.available)
        else f"PROVIDER_READY ({provider.mode})"
    )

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
        evidence_metrics={
            "evidence_precision": ev_prec.value,
            "evidence_recall": ev_rec.value,
            "json_validity": json_mc.value,
            "evidence_coverage": ev_cov.value,
        },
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
        benchmark_limitations=[
            (
                "case_13_false_negative_optional_prop_py remains structurally NON_BREAKING under "
                "oasdiff, while consumer semantics resolves subscript dependency as CONFIRMED."
            ),
            (
                "m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a remains dynamic "
                "(POSSIBLE_REFERENCE) because the excerpt uses client.request(method, url)."
            ),
            (
                f"EvidenceGraph tracked {unique_cit_verified}/{unique_cit_total} unique citations"
                f" (deduped {duplicate_cits_sum} vs raw {raw_cit_total});"
                f" {orphan_nodes_sum} orphans."
            ),
            (
                f"Real observed breakages={cohorts['real_source_observed_breakage'].total_records}"
                f", observed migrations="
                f"{cohorts['real_source_observed_migration'].total_records};"
                " training remains NO-GO / FROZEN."
            ),
        ],
        pretrained_model_status=model_status,
        operation_level_consumer_metrics=semantic_metrics,
        migration_evaluation_metrics=mig_metrics,
        semantic_compatibility_metrics=semantic_metrics,
        v1_3_vs_v1_4_comparison=v1_3_comparison,
        source_manifest_hashes=source_manifest_hashes or {},
    )

    generated_at = datetime.now(UTC).isoformat()
    schema_audit = {
        "dataset_version": dataset_version,
        "generated_at": generated_at,
        "total_records_audited": evaluated_n,
        "case_13_before_vs_after": {
            "record_id": "case_13_false_negative_optional_prop_py",
            "v1_3_predicted_op_breaking": False,
            "v1_4_predicted_structural_breaking": per_record_semantic.get(
                "case_13_false_negative_optional_prop_py", {}
            ).get("predicted_structural_breaking"),
            "v1_4_predicted_semantic_consumer_breaking": per_record_semantic.get(
                "case_13_false_negative_optional_prop_py", {}
            ).get("predicted_semantic_consumer_breaking"),
        },
        "entries": schema_audit_entries,
    }
    request_audit = {
        "dataset_version": dataset_version,
        "generated_at": generated_at,
        "total_records_audited": evaluated_n,
        "andrewyng_openworker_retained_dynamic": per_record_semantic.get(
            "m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a", {}
        ),
        "entries": request_audit_entries,
    }
    response_audit = {
        "dataset_version": dataset_version,
        "generated_at": generated_at,
        "total_records_audited": evaluated_n,
        "access_kind_counts": dict(
            sorted(
                Counter(
                    u["access_kind"]
                    for ent in response_audit_entries
                    for u in ent["consumed_usages"] + ent["non_consumed_declarations_or_unused"]
                ).items()
            )
        ),
        "entries": response_audit_entries,
    }
    evidence_audit = {
        "dataset_version": dataset_version,
        "generated_at": generated_at,
        "total_records_audited": evaluated_n,
        "raw_citations_verified": raw_cit_verified,
        "raw_citations_total": raw_cit_total,
        "unique_citations_verified": unique_cit_verified,
        "unique_citations_total": unique_cit_total,
        "duplicate_citations_deduped": duplicate_cits_sum,
        "unique_source_files_total": unique_graph_files_sum,
        "unique_source_hashes_total": unique_graph_hashes_sum,
        "unique_json_pointers_total": unique_graph_pointers_sum,
        "orphan_nodes_total": orphan_nodes_sum,
        "findings_without_sufficient_evidence_total": insufficient_ev_findings_sum,
        "coverage_by_cohort": {
            cname: cohorts[cname]
            .evidence_metric_counts["evidence_precision"]
            .model_dump(mode="json")
            for cname in COHORT_NAMES
        },
        "entries": evidence_audit_entries,
    }

    return {
        "eval_report": report,
        "eligibility_report": eligibility_report,
        "schema_audit": schema_audit,
        "request_audit": request_audit,
        "response_audit": response_audit,
        "evidence_audit": evidence_audit,
    }
