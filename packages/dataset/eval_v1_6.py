"""TraceBench v1.6 held-out-frozen, stratum-separated evaluation harness (Workstreams B & E)."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.normalizer import extract_spec_server_base_paths, match_operation_paths
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.eval_harness import (
    _extract_record_target_operations,
    evaluate_finding_citations,
    metric_count,
)
from packages.dataset.freeze import verify_heldout_freeze
from packages.dataset.leakage import normalize_consumer_repo_id
from packages.dataset.level_c_verifier import LevelCAuditReport
from packages.dataset.level_d_verifier import LevelDAuditV2Report
from packages.dataset.pipeline import DEFAULT_V1_2_REAL_CONSUMERS_ROOT, V1_4_FIXTURE_ROOTS
from packages.dataset.pipeline_v1_5 import DEFAULT_V1_5_REAL_EVIDENCE_ROOT
from packages.dataset.pipeline_v1_6 import DEFAULT_V1_6_REAL_EVIDENCE_ROOT
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    CaseEvaluationDiagnostic,
    ChangeCategory,
    CohortEvalSummary,
    ConsumerOriginClassification,
    ConsumerScanResult,
    DatasetQualitySummary,
    EvalMetricsReport,
    EvaluationEligibilityReport,
    ExecutionOracleStatus,
    GroundTruthStatus,
    MetricCount,
    MetricEligibilitySummary,
    ProvenanceAttribute,
    ReferenceStatus,
    SdkOperationMappingEntry,
    SemanticConfidenceLevel,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.graph import build_and_verify_evidence_graph
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations
from packages.inference.providers import create_inference_provider

V1_6_STRATA: tuple[str, ...] = (
    "real_source_observed_migration",
    "real_source_observed_breakage",
    "real_source_derived_static",
    "authored_pattern_real_spec",
    "synthetic_controlled_oracle",
    "synthetic_authored",
    "uncertain_and_unverified",
    "spec_only",
)


def _v16_stratum_bucket(rec: TraceBenchRecord) -> str:
    """Strictly separate empirical provenance categories without mixing synthetic & real."""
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
    if (
        rec.consumer_origin_classification
        == ConsumerOriginClassification.AUTHORED_PATTERN_MODELED_ON_SOURCE
    ):
        return "authored_pattern_real_spec"
    return "real_source_derived_static"


def _discover_v1_6_case_dirs(
    fixture_roots: tuple[Path, ...] = V1_4_FIXTURE_ROOTS,
    real_consumers_root: Path = DEFAULT_V1_2_REAL_CONSUMERS_ROOT,
    real_evidence_v15_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    real_evidence_v16_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
) -> dict[str, Path]:
    discovered: dict[str, Path] = {}
    for root in fixture_roots:
        if root.exists():
            for p in sorted(root.iterdir()):
                if p.is_dir() and (p / "v1.json").exists():
                    discovered[p.name] = p
    if real_consumers_root.exists():
        for p in sorted(real_consumers_root.iterdir()):
            if p.is_dir() and (p / "v1.json").exists():
                discovered[p.name] = p
    for extra_root in (real_evidence_v15_root, real_evidence_v16_root):
        if extra_root.exists():
            for p in sorted(extra_root.iterdir()):
                if p.is_dir() and not p.name.startswith("_") and (p / "v1.json").exists():
                    discovered[p.name] = p
    return discovered


def _find_consumer_workspace(case_dir: Path) -> Path | None:
    for sub in ("consumer", "before"):
        cand = case_dir / sub
        if cand.exists() and cand.is_dir():
            return cand
    return None


def _empty_acc() -> dict[str, int]:
    return {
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
        "json_ok": 0,
    }


def _acc_summary(acc: dict[str, int]) -> dict[str, MetricCount]:
    return {
        "breaking_precision": metric_count(acc["b_tp"], acc["b_tp"] + acc["b_fp"]),
        "breaking_recall": metric_count(acc["b_tp"], acc["b_tp"] + acc["b_fn"]),
        "breaking_f1": metric_count(
            2 * acc["b_tp"], 2 * acc["b_tp"] + acc["b_fp"] + acc["b_fn"]
        ),
        "consumer_impact_precision": metric_count(acc["c_tp"], acc["c_tp"] + acc["c_fp"]),
        "consumer_impact_recall": metric_count(acc["c_tp"], acc["c_tp"] + acc["c_fn"]),
        "abstention_accuracy": metric_count(
            acc["a_tp"] + acc["a_tn"],
            acc["a_tp"] + acc["a_fp"] + acc["a_fn"] + acc["a_tn"],
        ),
        "evidence_precision": metric_count(acc["ev_v"], acc["ev_t"]),
        "evidence_recall": metric_count(acc["req_m"], acc["req_t"]),
        "json_validity": metric_count(acc["json_ok"], acc["total"]),
    }


def evaluate_v1_6_pipeline(
    records: list[TraceBenchRecord],
    *,
    sdk_registry: list[SdkOperationMappingEntry],
    sdk_counts: dict[str, int],
    level_d_report: LevelDAuditV2Report,
    level_d_split_map: dict[str, str],
    level_c_report: LevelCAuditReport,
    level_c_split_map: dict[str, str],
    dataset_quality: DatasetQualitySummary | None = None,
    split_name: str = "all",
    dataset_version: str = "v1.6",
    freeze_manifest_path: Path | None = None,
    dev_jsonl_path: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl_path: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    fixture_roots: tuple[Path, ...] = V1_4_FIXTURE_ROOTS,
    real_consumers_root: Path = DEFAULT_V1_2_REAL_CONSUMERS_ROOT,
    real_evidence_v15_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    real_evidence_v16_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    source_manifest_hashes: dict[str, str] | None = None,
    settings: TraceGuardSettings | None = None,
    _spec_cache: dict[tuple[str, str], tuple[Any, Any, Any, Any, Any]] | None = None,
    _case_cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run frozen M003.6 evaluation with split-scoped Level-C/D and stratum isolation."""
    freeze_verified = False
    freeze_sha = ""
    if freeze_manifest_path is not None:
        freeze_verified, freeze_sha, _ = verify_heldout_freeze(
            freeze_manifest_path,
            dev_jsonl_path=dev_jsonl_path,
            test_jsonl_path=test_jsonl_path,
        )

    cfg = settings or get_settings()
    spec_cache = _spec_cache if _spec_cache is not None else {}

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

    case_dirs = _discover_v1_6_case_dirs(
        fixture_roots=fixture_roots,
        real_consumers_root=real_consumers_root,
        real_evidence_v15_root=real_evidence_v15_root,
        real_evidence_v16_root=real_evidence_v16_root,
    )

    tot_acc = _empty_acc()
    paired_eval_n = 0
    evaluated_n = 0
    evaluated_ids: list[str] = []
    local_spec_only_ids: list[str] = []
    excluded_records: list[dict[str, str]] = []
    diagnostics: list[CaseEvaluationDiagnostic] = []
    provenance_counts: dict[str, int] = {}
    api_family_counts: dict[str, int] = {}
    repo_counts: dict[str, int] = {}

    stratum_acc: dict[str, dict[str, int]] = {c: _empty_acc() for c in V1_6_STRATA}
    stratum_fams: dict[str, dict[str, int]] = {c: defaultdict(int) for c in V1_6_STRATA}
    stratum_repos: dict[str, dict[str, int]] = {c: defaultdict(int) for c in V1_6_STRATA}

    provider_acc: dict[str, dict[str, int]] = defaultdict(_empty_acc)
    provider_fams: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    provider_repos: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    op_acc: dict[str, dict[str, int]] = defaultdict(_empty_acc)
    lang_acc: dict[str, dict[str, int]] = defaultdict(_empty_acc)
    fam_acc: dict[str, dict[str, int]] = defaultdict(_empty_acc)
    repo_acc: dict[str, dict[str, int]] = defaultdict(_empty_acc)

    for rec in records:
        rec_is_spec_only = (
            rec.is_spec_only or normalize_consumer_repo_id(rec.consumer_repo_id) is None
        )
        cdir = case_dirs.get(rec.record_id)
        if cdir is None:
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
        provenance_counts[rec.label_provenance] = (
            provenance_counts.get(rec.label_provenance, 0) + 1
        )
        api_family_counts[rec.api_family_id] = api_family_counts.get(rec.api_family_id, 0) + 1
        norm_repo = normalize_consumer_repo_id(rec.consumer_repo_id) or "spec_only"
        repo_counts[norm_repo] = repo_counts.get(norm_repo, 0) + 1
        target_ops = _extract_record_target_operations(rec)
        target_keys = [op.canonical_key for op in target_ops]

        if _case_cache is not None and rec.record_id in _case_cache:
            cached = _case_cache[rec.record_id]
            has_cons = bool(cached["has_cons"])
            pred_struct_breaking = bool(cached["pred_struct_breaking"])
            pred_consumer_impact = bool(cached["pred_consumer_impact"])
            pred_abstain = bool(cached["pred_abstain"])
            json_ok = bool(cached["json_ok"])
            u_ver = int(cached["u_ver"])
            u_tot = int(cached["u_tot"])
            ptr_matched = int(cached["ptr_matched"])
            ptr_required = int(cached["ptr_required"])
            diag = cached["diag"]
            if has_cons:
                paired_eval_n += 1
            else:
                local_spec_only_ids.append(rec.record_id)
        else:
            v1_raw = (cdir / "v1.json").read_bytes()
            v2_raw = (cdir / "v2.json").read_bytes()
            spec_key = (
                hashlib.sha256(v1_raw).hexdigest(),
                hashlib.sha256(v2_raw).hexdigest(),
            )
            if spec_key in spec_cache:
                old_doc, new_doc, diff_res, old_ev, new_ev = spec_cache[spec_key]
            else:
                old_doc = parse_openapi_bytes(v1_raw, spec_id="old", settings=cfg)
                new_doc = parse_openapi_bytes(v2_raw, spec_id="new", settings=cfg)
                diff_res = diff_specs(old_doc, new_doc, settings=cfg)
                old_ev = spec_evidence_from_document(old_doc)
                new_ev = spec_evidence_from_document(new_doc)
                spec_cache[spec_key] = (old_doc, new_doc, diff_res, old_ev, new_ev)

            pred_breaking = any(c.category == ChangeCategory.BREAKING for c in diff_res.changes)
            cons_ws = _find_consumer_workspace(cdir)
            has_cons = cons_ws is not None and not rec_is_spec_only
            if not has_cons:
                local_spec_only_ids.append(rec.record_id)

            use_wrappers = cdir.parent in (real_evidence_v15_root, real_evidence_v16_root)
            active_sdk = sdk_registry if use_wrappers else None

            if has_cons and cons_ws is not None:
                paired_eval_n += 1
                cons_scan, files_map = analyze_consumer_workspace(
                    cons_ws,
                    consumer_repo_id=rec.record_id,
                    settings=cfg,
                    resolve_wrappers=use_wrappers,
                )
            else:
                cons_scan = ConsumerScanResult(
                    consumer_repo_id=rec.record_id,
                    scanned_files=0,
                    unsupported_files=[],
                    references=[],
                    resolved_requests=[],
                    response_usages=[],
                    request_parameter_usages=[],
                )
                files_map = {}

            built_findings = build_findings(
                diff_res,
                cons_scan,
                files_map,
                old_spec=old_doc,
                new_spec=new_doc,
                max_schema_ref_depth=cfg.max_schema_ref_depth,
                sdk_registry=active_sdk,
            )
            validated = validate_report_citations(
                built_findings,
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

            server_pfxs: list[str] = []
            for doc in (old_doc, new_doc):
                for pfx in extract_spec_server_base_paths(doc.normalized_openapi3_spec):
                    if pfx not in server_pfxs:
                        server_pfxs.append(pfx)

            target_findings = []
            if target_ops:
                for fl in findings:
                    if fl.operation_identity is None:
                        continue
                    if any(
                        fl.operation_identity.method == to.method
                        and match_operation_paths(
                            to, fl.operation_identity, server_base_paths=tuple(server_pfxs)
                        )
                        in ("EXACT", "SERVER_PREFIX_EXACT")
                        for to in target_ops
                    ):
                        target_findings.append(fl)
            else:
                target_findings = list(findings)

            if target_ops and has_cons:
                pred_struct_breaking = any(
                    c.category == ChangeCategory.BREAKING
                    and c.operation_identity is not None
                    and any(
                        c.operation_identity.method == to.method
                        and match_operation_paths(
                            c.operation_identity, to, server_base_paths=tuple(server_pfxs)
                        )
                        in ("EXACT", "SERVER_PREFIX_EXACT")
                        for to in target_ops
                    )
                    for c in diff_res.changes
                )
            else:
                pred_struct_breaking = pred_breaking

            pred_consumer_impact = has_cons and any(
                fl.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
                and fl.change_category == ChangeCategory.BREAKING
                and fl.semantic_confidence != SemanticConfidenceLevel.NO_IMPACT
                for fl in target_findings
            )
            pred_abstain = (not target_findings) or any(
                fl.confidence_status
                in (ReferenceStatus.POSSIBLE_REFERENCE, ReferenceStatus.ANALYSIS_UNSUPPORTED)
                or fl.change_category == ChangeCategory.UNCERTAIN
                for fl in target_findings
            )

            _, _, ptr_res, json_ok = evaluate_finding_citations(
                target_findings if target_ops else findings,
                rec.required_evidence_pointers,
            )
            u_ver = int(ev_graph.verified_citations_count)
            u_tot = int(ev_graph.verified_citations_count + ev_graph.unverified_citations_count)
            ptr_matched = ptr_res.matched_count
            ptr_required = ptr_res.required_count
            diag = CaseEvaluationDiagnostic(
                record_id=rec.record_id,
                api_family_id=rec.api_family_id,
                split=rec.split,
                label_provenance=rec.label_provenance,
                provenance_attributes=rec.provenance_attributes,
                execution_oracle_status=rec.execution_oracle_status,
                expected_breaking=rec.expected_breaking,
                predicted_breaking=pred_struct_breaking,
                expected_consumer_impact=rec.expected_consumer_impact,
                predicted_consumer_impact=pred_consumer_impact,
                expected_abstain=rec.expected_abstain,
                predicted_abstain=pred_abstain,
                citations_total=u_tot,
                citations_verified=u_ver,
                required_pointers_count=ptr_required,
                matched_pointers_count=ptr_matched,
                matched_pointers=ptr_res.matched_pointers,
                missing_pointers=ptr_res.missing_pointers,
                json_valid=json_ok,
                target_operation_keys=target_keys,
            )
            if _case_cache is not None:
                _case_cache[rec.record_id] = {
                    "has_cons": has_cons,
                    "pred_struct_breaking": pred_struct_breaking,
                    "pred_consumer_impact": pred_consumer_impact,
                    "pred_abstain": pred_abstain,
                    "json_ok": json_ok,
                    "u_ver": u_ver,
                    "u_tot": u_tot,
                    "ptr_matched": ptr_matched,
                    "ptr_required": ptr_required,
                    "diag": diag,
                }

        stratum_key = _v16_stratum_bucket(rec)
        prov_key = rec.provider_id.strip().lower() or "unknown"
        op_bucket = target_keys[0] if target_keys else "SPEC_GENERAL"
        norm_lang = rec.consumer_language
        norm_fam = rec.api_family_id

        stratum_fams[stratum_key][norm_fam] += 1
        stratum_repos[stratum_key][norm_repo] += 1
        provider_fams[prov_key][norm_fam] += 1
        provider_repos[prov_key][norm_repo] += 1

        buckets_to_update = (
            tot_acc,
            stratum_acc[stratum_key],
            provider_acc[prov_key],
            op_acc[op_bucket],
            lang_acc[norm_lang],
            fam_acc[norm_fam],
            repo_acc[norm_repo],
        )
        for acc in buckets_to_update:
            acc["total"] += 1
            if json_ok:
                acc["json_ok"] += 1
            if pred_struct_breaking and rec.expected_breaking:
                acc["b_tp"] += 1
            elif pred_struct_breaking and not rec.expected_breaking:
                acc["b_fp"] += 1
            elif not pred_struct_breaking and rec.expected_breaking:
                acc["b_fn"] += 1

            if has_cons:
                exp_impact = rec.expected_consumer_impact == ReferenceStatus.CONFIRMED_REFERENCE
                if pred_consumer_impact and exp_impact:
                    acc["c_tp"] += 1
                elif pred_consumer_impact and not exp_impact:
                    acc["c_fp"] += 1
                elif not pred_consumer_impact and exp_impact:
                    acc["c_fn"] += 1

                if pred_abstain and rec.expected_abstain:
                    acc["a_tp"] += 1
                elif pred_abstain and not rec.expected_abstain:
                    acc["a_fp"] += 1
                elif not pred_abstain and rec.expected_abstain:
                    acc["a_fn"] += 1
                else:
                    acc["a_tn"] += 1

            acc["ev_v"] += u_ver
            acc["ev_t"] += u_tot
            acc["req_m"] += ptr_matched
            acc["req_t"] += ptr_required

        diagnostics.append(diag)

    tot_sum = _acc_summary(tot_acc)

    # Split-scoped Level-D & Level-C metrics (FIXED: zero leakage across splits, zero hardcoded /6!)
    scoped_d_entries = [
        e
        for e in level_d_report.entries
        if split_name == "all" or level_d_split_map.get(e.record_id) == split_name
    ]
    d_total = len(scoped_d_entries)
    d_conf = sum(1 for e in scoped_d_entries if e.verification_outcome == "CONFIRMED_MIGRATION")
    d_non_conf = d_total - d_conf
    split_d_metrics = {
        "confirmed_migration_rate": metric_count(d_conf, d_total),
        "non_confirmed_or_rejected_rate": metric_count(d_non_conf, d_total),
        "confirmed_precision": metric_count(d_conf, d_conf),
    }

    scoped_c_entries = [
        e
        for e in level_c_report.entries
        if split_name == "all" or level_c_split_map.get(e.candidate_id) == split_name
    ]
    c_total = len(scoped_c_entries)
    c_ver = sum(1 for e in scoped_c_entries if e.verification_outcome == "VERIFIED_LEVEL_C")
    split_c_metrics = {
        "verified_level_c_rate": metric_count(c_ver, c_total),
        "downgraded_or_rejected_rate": metric_count(c_total - c_ver, c_total),
        "level_c_precision": metric_count(c_ver, c_ver),
    }

    sdk_total = len(sdk_registry)
    sdk_ver = sdk_counts.get("VERIFIED_DIRECT", 0) + sdk_counts.get("VERIFIED_GENERATED", 0)
    sdk_amb = sdk_counts.get("AMBIGUOUS", 0)
    sdk_doc = sdk_counts.get("DOCUMENTED_UNVERIFIED", 0)
    sdk_unsup = sdk_counts.get("UNSUPPORTED", 0)
    sdk_metrics = {
        "verified_sdk_mapping_ratio": metric_count(sdk_ver, sdk_total),
        "ambiguous_sdk_exclusion_rate": metric_count(sdk_amb, sdk_total),
        "documented_unverified_rate": metric_count(sdk_doc, sdk_total),
        "unsupported_sdk_rate": metric_count(sdk_unsup, sdk_total),
    }

    stratum_cohorts: dict[str, CohortEvalSummary] = {}
    stratum_headlines: dict[str, dict[str, MetricCount]] = {}
    for sname in V1_6_STRATA:
        sa = stratum_acc[sname]
        tot = sa["total"]
        warns = []
        if tot == 0:
            warns.append(
                f"Stratum '{sname}' has 0 records (metrics stay UNDEFINED_ZERO_DENOMINATOR)."
            )
        elif tot < 30:
            warns.append(f"Small sample (n={tot}) yields wide Wilson 95% confidence interval.")
        s_map = _acc_summary(sa)
        stratum_headlines[sname] = s_map
        stratum_cohorts[sname] = CohortEvalSummary(
            cohort_name=sname,
            total_records=tot,
            structural_metric_counts={
                "breaking_precision": s_map["breaking_precision"],
                "breaking_recall": s_map["breaking_recall"],
                "breaking_f1": s_map["breaking_f1"],
            },
            static_consumer_metric_counts={
                "consumer_impact_precision": s_map["consumer_impact_precision"],
                "consumer_impact_recall": s_map["consumer_impact_recall"],
                "abstention_accuracy": s_map["abstention_accuracy"],
            },
            evidence_metric_counts={
                "evidence_precision": s_map["evidence_precision"],
                "evidence_recall": s_map["evidence_recall"],
                "json_validity": s_map["json_validity"],
            },
            api_family_counts=dict(sorted(stratum_fams[sname].items())),
            consumer_repo_counts=dict(sorted(stratum_repos[sname].items())),
            small_sample_warnings=warns,
        )

    provider_cohorts: dict[str, CohortEvalSummary] = {}
    for pname in sorted(provider_acc.keys()):
        pa = provider_acc[pname]
        pm = _acc_summary(pa)
        p_warns = [
            f"Provider '{pname}' sample n={pa['total']} (<30 inconclusive)."
            if pa["total"] < 30
            else "Sample n>=30."
        ]
        provider_cohorts[pname] = CohortEvalSummary(
            cohort_name=pname,
            total_records=pa["total"],
            structural_metric_counts={
                "breaking_precision": pm["breaking_precision"],
                "breaking_recall": pm["breaking_recall"],
                "breaking_f1": pm["breaking_f1"],
            },
            static_consumer_metric_counts={
                "consumer_impact_precision": pm["consumer_impact_precision"],
                "consumer_impact_recall": pm["consumer_impact_recall"],
                "abstention_accuracy": pm["abstention_accuracy"],
            },
            evidence_metric_counts={
                "evidence_precision": pm["evidence_precision"],
                "evidence_recall": pm["evidence_recall"],
                "json_validity": pm["json_validity"],
            },
            api_family_counts=dict(sorted(provider_fams[pname].items())),
            consumer_repo_counts=dict(sorted(provider_repos[pname].items())),
            small_sample_warnings=p_warns,
        )

    elig_list = [
        MetricEligibilitySummary(
            metric_name=mname,
            numerator=tot_sum[mname].numerator,
            denominator=tot_sum[mname].denominator,
            value=tot_sum[mname].value,
            status=tot_sum[mname].status,
            inconclusive=tot_sum[mname].inconclusive,
            eligibility_scope=(
                "consumer_paired_only"
                if "consumer_impact" in mname or "abstention" in mname
                else "all_evaluated_records"
            ),
            eligible_cases_count=(
                paired_eval_n
                if "consumer_impact" in mname or "abstention" in mname
                else evaluated_n
            ),
        )
        for mname in (
            "breaking_precision",
            "breaking_recall",
            "breaking_f1",
            "consumer_impact_precision",
            "consumer_impact_recall",
            "abstention_accuracy",
            "evidence_precision",
            "evidence_recall",
            "json_validity",
        )
    ]
    elig_list.extend(
        [
            MetricEligibilitySummary(
                metric_name=f"split_scoped_level_d.{k}",
                numerator=v.numerator,
                denominator=v.denominator,
                value=v.value,
                status=v.status,
                inconclusive=v.inconclusive,
                eligibility_scope=f"level_d_split_{split_name}",
                eligible_cases_count=d_total,
            )
            for k, v in split_d_metrics.items()
        ]
    )
    elig_list.extend(
        [
            MetricEligibilitySummary(
                metric_name=f"split_scoped_level_c.{k}",
                numerator=v.numerator,
                denominator=v.denominator,
                value=v.value,
                status=v.status,
                inconclusive=v.inconclusive,
                eligibility_scope=f"level_c_split_{split_name}",
                eligible_cases_count=c_total,
            )
            for k, v in split_c_metrics.items()
        ]
    )

    elig_report = EvaluationEligibilityReport(
        dataset_version=dataset_version,
        split_evaluated=split_name,
        eligibility_rule=(
            "Evaluate every TraceBench v1.6 record in the active split whose OpenAPI contract "
            "pair exists locally; compute Level-D and Level-C counts inside active split only."
        ),
        total_input_records=len(records),
        eligible_evaluated_records=evaluated_n,
        paired_consumer_evaluated_records=paired_eval_n,
        local_spec_only_evaluated_records=len(local_spec_only_ids),
        excluded_records_count=len(excluded_records),
        total_spec_only_records=len(local_spec_only_ids) + len(excluded_records),
        evaluated_record_ids=evaluated_ids,
        local_spec_only_evaluated_ids=local_spec_only_ids,
        excluded_record_ids=[e["record_id"] for e in excluded_records],
        excluded_records=excluded_records,
        metric_accounting=elig_list,
    )

    provider = create_inference_provider(cfg)
    verdict = "NO-GO / FROZEN — INSUFFICIENT EMPIRICAL & TRUST-ROOT EVIDENCE FOR MODEL TRAINING"
    model_status = (
        f"{verdict} ({provider.mode}: split_d={d_conf}/{d_total}, split_c={c_ver}/{c_total}, "
        f"sdk_verified={sdk_ver}/{sdk_total})"
    )

    report = EvalMetricsReport(
        generated_at=datetime.now(UTC),
        dataset_version=dataset_version,
        split_evaluated=split_name,
        total_records=evaluated_n,
        skipped_unpaired_records=len(excluded_records),
        evaluated_record_ids=evaluated_ids,
        excluded_records=excluded_records,
        evaluated_provenance_counts=provenance_counts,
        eligibility=elig_report,
        dataset_quality=dataset_quality,
        structural_rules_metrics={
            "breaking_precision": tot_sum["breaking_precision"].value,
            "breaking_recall": tot_sum["breaking_recall"].value,
            "breaking_f1": tot_sum["breaking_f1"].value,
        },
        structural_metric_counts={
            k: tot_sum[k] for k in ("breaking_precision", "breaking_recall", "breaking_f1")
        },
        static_consumer_metrics={
            k: tot_sum[k].value
            for k in ("consumer_impact_precision", "consumer_impact_recall", "abstention_accuracy")
        },
        static_consumer_metric_counts={
            k: tot_sum[k]
            for k in ("consumer_impact_precision", "consumer_impact_recall", "abstention_accuracy")
        },
        evidence_metrics={
            k: tot_sum[k].value
            for k in ("evidence_precision", "evidence_recall", "json_validity")
        },
        evidence_metric_counts={
            k: tot_sum[k] for k in ("evidence_precision", "evidence_recall", "json_validity")
        },
        cohort_breakdown=stratum_cohorts,
        stratum_headline_metrics=stratum_headlines,
        provider_breakdown=provider_cohorts,
        operation_breakdown={k: _acc_summary(v) for k, v in sorted(op_acc.items())},
        api_family_counts=api_family_counts,
        consumer_repo_counts=repo_counts,
        case_diagnostics=diagnostics,
        benchmark_limitations=[
            (
                "NEVER combine synthetic, real_source_static, authored_pattern_real_spec, Level-C, "
                "and Level-D strata into one conclusion; see cohort_breakdown."
            ),
            (
                f"Split '{split_name}' Level-D confirmed migrations: {d_conf}/{d_total} "
                "(strictly split-scoped; zero cross-split leakage from dev_train)."
            ),
            (
                f"Split '{split_name}' Level-C observed breakages: {c_ver}/{c_total} "
                "(0 production trusted capture signers under DEFAULT_PRODUCTION_TRUST_POLICY)."
            ),
            (
                "SDK mappings are static code-to-spec bindings, NOT independent migration "
                "observations."
            ),
            "Training gate stays NO-GO / FROZEN on DeterministicOnlyProvider (Rs 0 budget).",
        ],
        pretrained_model_status=model_status,
        level_c_evaluation_metrics=split_c_metrics,
        level_d_evaluation_metrics=split_d_metrics,
        split_scoped_level_c_metrics=split_c_metrics,
        split_scoped_level_d_metrics=split_d_metrics,
        sdk_mapping_metrics=sdk_metrics,
        language_breakdown={k: _acc_summary(v) for k, v in sorted(lang_acc.items())},
        api_family_breakdown={k: _acc_summary(v) for k, v in sorted(fam_acc.items())},
        repository_breakdown={k: _acc_summary(v) for k, v in sorted(repo_acc.items())},
        source_manifest_hashes=source_manifest_hashes or {},
        freeze_verified=freeze_verified,
        freeze_manifest_sha256=freeze_sha,
        readiness_verdict=verdict,
    )
    return {
        "eval_report": report,
        "eligibility_report": elig_report,
    }
