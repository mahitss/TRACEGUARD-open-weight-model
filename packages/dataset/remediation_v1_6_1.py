"""M003.7.1 Benchmark Integrity Remediation (Workstreams R2, R3, R4, R6).

Preserves all historical v1.0-v1.6 artifacts immutably and produces separately
versioned v1.6.1 predictions, metric contracts, cluster-aware evaluations,
ServerKit label adjudication, and governance summaries.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.normalizer import extract_spec_server_base_paths, match_operation_paths
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.eval_harness import (
    _extract_record_target_operations,
    evaluate_finding_citations,
)
from packages.dataset.eval_v1_6 import (
    _discover_v1_6_case_dirs,
    _find_consumer_workspace,
    _v16_stratum_bucket,
)
from packages.dataset.freeze import (
    ALL_HISTORICAL_IMMUTABLE_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES,
    COMPLETE_FREEZE_CATEGORIES,
    HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
    SELF_REFERENTIAL_V1_6_1_1_1_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_CERTIFICATES,
    V1_6_1_1_1_IMMUTABLE_FILES,
    V1_6_1_1_2_1_IMMUTABLE_FILES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    V1_6_1_1_IMMUTABLE_FILES,
    V1_6_1_IMMUTABLE_FILES,
    V1_6_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    atomic_write_text,
    audit_complete_freeze_manifest,
    build_complete_freeze_manifest_v1_6_1,
    discover_complete_freeze_scope_files,
    reconcile_git_index_and_freeze_manifest,
    verify_heldout_freeze,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.independent_eval import (
    evaluate_prediction_subset,
    run_independent_evaluator,
    validate_and_verify_predictions,
    validate_prediction_row,
    validate_predictions_artifact,
    verify_predictions_against_labels,
)
from packages.dataset.leakage import normalize_consumer_repo_id
from packages.dataset.pipeline_v1_5 import DEFAULT_V1_5_REAL_EVIDENCE_ROOT
from packages.dataset.pipeline_v1_6 import (
    DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    load_and_verify_v1_6_sdk_registry,
    run_level_c_audit_v1_6,
    run_level_d_audit_v1_6,
)
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import (
    ChangeCategory,
    CompleteFreezeManifest,
    ManifestCompletenessAuditReport,
    ReferenceStatus,
    SemanticConfidenceLevel,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.graph import build_and_verify_evidence_graph
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations


def _load_v16_records(
    dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
) -> list[TraceBenchRecord]:
    out: list[TraceBenchRecord] = []
    for p in (dev_jsonl, test_jsonl):
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(TraceBenchRecord.model_validate_json(line))
    return out


def _hash_consumer_workspace(ws: Path | None) -> tuple[str, list[dict[str, Any]]]:
    """Compute a deterministic content hash across consumer workspace source files.

    Ignores the outer workspace directory name ('consumer' vs 'before') so
    duplicate files cloned into both layouts share an identical cluster hash.
    """
    if ws is None or not ws.exists() or not ws.is_dir():
        return ("", [])
    file_entries: list[dict[str, Any]] = []
    hasher = hashlib.sha256()
    files = sorted(
        p for p in ws.rglob("*") if p.is_file() and "__pycache__" not in p.parts
    )
    for fp in files:
        rel_in_ws = fp.relative_to(ws).as_posix()
        raw = fp.read_bytes()
        fsha = sha256_hex(raw)
        file_entries.append({"relative_path": rel_in_ws, "sha256": fsha, "bytes": len(raw)})
        hasher.update(rel_in_ws.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(fsha.encode("utf-8"))
        hasher.update(b"\n")
    return (hasher.hexdigest(), file_entries)


def _write_json_safe(
    target: Path,
    payload: dict[str, Any],
    *,
    repo_root: Path = Path("."),
) -> None:
    atomic_write_text(
        target,
        json.dumps(payload, indent=2) + "\n",
        repo_root=repo_root,
    )


def generate_frozen_baseline_predictions(
    *,
    dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    freeze_manifest_path: Path = Path("data/manifests/tracebench_v1_6_freeze_manifest.json"),
    reference_eval_all_path: Path = Path("data/manifests/eval_report_v1_6.json"),
    output_path: Path | None = Path("data/manifests/predictions_v1_6_1_frozen_baseline.json"),
    repo_root: Path = Path("."),
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Run the unmodified frozen deterministic baseline and persist v1.6.1 predictions."""
    verify_heldout_freeze(
        freeze_manifest_path,
        dev_jsonl_path=dev_jsonl,
        test_jsonl_path=test_jsonl,
        repo_root=repo_root,
    )
    cfg = settings or get_settings()
    _, sdk_reg, _ = load_and_verify_v1_6_sdk_registry(
        output_registry_path=None, output_audit_path=None
    )
    records = _load_v16_records(dev_jsonl=dev_jsonl, test_jsonl=test_jsonl)
    case_dirs = _discover_v1_6_case_dirs()

    ref_diag_map: dict[str, dict[str, Any]] = {}
    if reference_eval_all_path.exists():
        ref_payload = json.loads(reference_eval_all_path.read_text(encoding="utf-8"))
        ref_diag_map = {
            str(d["record_id"]): d for d in (ref_payload.get("case_diagnostics") or [])
        }

    spec_cache: dict[tuple[str, str], tuple[Any, Any, Any, Any, Any]] = {}
    prediction_rows: list[dict[str, Any]] = []
    parity_mismatches: list[str] = []

    for rec in records:
        rec_is_spec_only = (
            rec.is_spec_only or normalize_consumer_repo_id(rec.consumer_repo_id) is None
        )
        cdir = case_dirs.get(rec.record_id)
        stratum = _v16_stratum_bucket(rec)
        target_ops = _extract_record_target_operations(rec)
        target_keys = [op.canonical_key for op in target_ops]

        if cdir is None:
            prediction_rows.append(
                {
                    "record_id": rec.record_id,
                    "split": rec.split,
                    "provider_id": rec.provider_id.strip().lower() or "unknown",
                    "api_family_id": rec.api_family_id,
                    "consumer_repo_id": rec.consumer_repo_id,
                    "normalized_consumer_repo_id": normalize_consumer_repo_id(rec.consumer_repo_id)
                    or "",
                    "consumer_language": rec.consumer_language,
                    "consumer_source_sha256": rec.consumer_file_sha256,
                    "consumer_workspace_files": [],
                    "old_spec_sha256": rec.old_spec_sha256,
                    "new_spec_sha256": rec.new_spec_sha256,
                    "label_provenance": rec.label_provenance,
                    "is_synthetic": rec.is_synthetic,
                    "is_spec_only": rec_is_spec_only,
                    "has_local_spec_pair": False,
                    "has_local_consumer": False,
                    "stratum": stratum,
                    "target_operation_keys": target_keys,
                    "expected_breaking": rec.expected_breaking,
                    "expected_consumer_impact": rec.expected_consumer_impact.value,
                    "expected_abstain": rec.expected_abstain,
                    "required_evidence_pointers": list(rec.required_evidence_pointers),
                    "predicted_breaking": False,
                    "predicted_breaking_consumer_impact": False,
                    "predicted_operation_reference_confirmed": False,
                    "predicted_abstain": True,
                    "citations_total": 0,
                    "citations_verified": 0,
                    "matched_pointers": [],
                    "missing_pointers": [],
                    "matched_pointers_count": 0,
                    "required_pointers_count": len(rec.required_evidence_pointers),
                    "json_valid": False,
                }
            )
            continue

        v1_raw = (cdir / "v1.json").read_bytes()
        v2_raw = (cdir / "v2.json").read_bytes()
        spec_key = (sha256_hex(v1_raw), sha256_hex(v2_raw))
        if spec_key in spec_cache:
            old_doc, new_doc, diff_res, old_ev, new_ev = spec_cache[spec_key]
        else:
            old_doc = parse_openapi_bytes(v1_raw, spec_id="old", settings=cfg)
            new_doc = parse_openapi_bytes(v2_raw, spec_id="new", settings=cfg)
            diff_res = diff_specs(old_doc, new_doc, settings=cfg)
            old_ev = spec_evidence_from_document(old_doc)
            new_ev = spec_evidence_from_document(new_doc)
            spec_cache[spec_key] = (old_doc, new_doc, diff_res, old_ev, new_ev)

        cons_ws = _find_consumer_workspace(cdir)
        has_cons = cons_ws is not None and not rec_is_spec_only
        ws_sha, ws_files = _hash_consumer_workspace(cons_ws if has_cons else None)
        if not ws_sha and rec.consumer_file_sha256:
            ws_sha = rec.consumer_file_sha256

        use_wrappers = cdir.parent in (
            DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
            DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
        )
        active_sdk = sdk_reg if use_wrappers else None

        if has_cons and cons_ws is not None:
            cons_scan, files_map = analyze_consumer_workspace(
                cons_ws,
                consumer_repo_id=rec.record_id,
                settings=cfg,
                resolve_wrappers=use_wrappers,
            )
        else:
            from packages.domain.models import ConsumerScanResult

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

        built = build_findings(
            diff_res,
            cons_scan,
            files_map,
            old_spec=old_doc,
            new_spec=new_doc,
            max_schema_ref_depth=cfg.max_schema_ref_depth,
            sdk_registry=active_sdk,
        )
        validated = validate_report_citations(
            built, files_map, old_spec=old_ev, new_spec=new_ev, strict=False
        )
        ev_graph, findings = build_and_verify_evidence_graph(
            validated, files_map, old_spec=old_ev, new_spec=new_ev
        )

        server_pfxs: list[str] = []
        for doc in (old_doc, new_doc):
            for pfx in extract_spec_server_base_paths(doc.normalized_openapi3_spec):
                if pfx not in server_pfxs:
                    server_pfxs.append(pfx)

        if target_ops:
            target_findings = [
                fl
                for fl in findings
                if fl.operation_identity is not None
                and any(
                    fl.operation_identity.method == to.method
                    and match_operation_paths(
                        to, fl.operation_identity, server_base_paths=tuple(server_pfxs)
                    )
                    in ("EXACT", "SERVER_PREFIX_EXACT")
                    for to in target_ops
                )
            ]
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
            pred_struct_breaking = any(
                c.category == ChangeCategory.BREAKING for c in diff_res.changes
            )

        pred_brk_impact = has_cons and any(
            fl.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
            and fl.change_category == ChangeCategory.BREAKING
            and fl.semantic_confidence != SemanticConfidenceLevel.NO_IMPACT
            for fl in target_findings
        )
        pred_ref_confirmed = has_cons and any(
            fl.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE for fl in target_findings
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

        if rec.record_id in ref_diag_map:
            rd = ref_diag_map[rec.record_id]
            for fld, actual_val in (
                ("predicted_breaking", pred_struct_breaking),
                ("predicted_consumer_impact", pred_brk_impact),
                ("predicted_abstain", pred_abstain),
                ("citations_total", u_tot),
                ("citations_verified", u_ver),
                ("matched_pointers_count", ptr_res.matched_count),
                ("required_pointers_count", ptr_res.required_count),
                ("json_valid", json_ok),
            ):
                if rd.get(fld) != actual_val:
                    parity_mismatches.append(f"{rec.record_id}:{fld}:{rd.get(fld)}!={actual_val}")

        prediction_rows.append(
            {
                "record_id": rec.record_id,
                "split": rec.split,
                "provider_id": rec.provider_id.strip().lower() or "unknown",
                "api_family_id": rec.api_family_id,
                "consumer_repo_id": rec.consumer_repo_id,
                "normalized_consumer_repo_id": normalize_consumer_repo_id(rec.consumer_repo_id)
                or "",
                "consumer_language": rec.consumer_language,
                "consumer_source_sha256": ws_sha,
                "consumer_workspace_files": ws_files,
                "old_spec_sha256": spec_key[0],
                "new_spec_sha256": spec_key[1],
                "label_provenance": rec.label_provenance,
                "is_synthetic": rec.is_synthetic,
                "is_spec_only": rec_is_spec_only,
                "has_local_spec_pair": True,
                "has_local_consumer": has_cons,
                "stratum": stratum,
                "target_operation_keys": target_keys,
                "expected_breaking": rec.expected_breaking,
                "expected_consumer_impact": rec.expected_consumer_impact.value,
                "expected_abstain": rec.expected_abstain,
                "required_evidence_pointers": list(rec.required_evidence_pointers),
                "predicted_breaking": pred_struct_breaking,
                "predicted_breaking_consumer_impact": pred_brk_impact,
                "predicted_operation_reference_confirmed": pred_ref_confirmed,
                "predicted_abstain": pred_abstain,
                "citations_total": u_tot,
                "citations_verified": u_ver,
                "matched_pointers": ptr_res.matched_pointers,
                "missing_pointers": ptr_res.missing_pointers,
                "matched_pointers_count": ptr_res.matched_count,
                "required_pointers_count": ptr_res.required_count,
                "json_valid": json_ok,
            }
        )

    payload: dict[str, Any] = {
        "artifact_version": "v1.6.1",
        "generated_at": datetime.now(UTC).isoformat(),
        "source_dataset_version": "v1.6",
        "inference_provider": "DeterministicOnlyProvider",
        "total_records": len(prediction_rows),
        "evaluated_records": sum(1 for r in prediction_rows if r["has_local_spec_pair"]),
        "excluded_spec_only_records": sum(
            1 for r in prediction_rows if not r["has_local_spec_pair"]
        ),
        "v1_6_reference_parity_mismatches_count": len(parity_mismatches),
        "v1_6_reference_parity_mismatches": parity_mismatches,
        "records": prediction_rows,
    }
    if output_path is not None:
        _write_json_safe(output_path, payload, repo_root=repo_root)
    return payload


def _breakdown_by_key(
    rows: list[dict[str, Any]],
    key_name: str,
) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        val = str(row.get(key_name) or "unknown")
        grouped[val].append(row)
    return {
        k: evaluate_prediction_subset(grouped[k], subset_name=f"{key_name}:{k}")
        for k in sorted(grouped.keys())
    }


def build_remediated_metric_reports_v1_6_1(
    predictions_payload: dict[str, Any],
    *,
    output_all_path: Path | None = Path("data/manifests/eval_report_v1_6_1_remediated.json"),
    output_test_path: Path | None = Path("data/manifests/eval_report_v1_6_1_test_quarantined.json"),
    repo_root: Path = Path("."),
) -> dict[str, dict[str, Any]]:
    """Produce R2 separate metric-contract reports from validated baseline predictions."""
    rows = validate_predictions_artifact(predictions_payload)
    test_rows = [r for r in rows if r["split"] == "test_quarantined"]

    # Exclude v14_case_05_req_body_supplied_safe_py in secondary semantic sensitivity view
    semantic_safe_excluded = [
        r for r in rows if r["record_id"] != "v14_case_05_req_body_supplied_safe_py"
    ]
    all_semantic_excl = evaluate_prediction_subset(
        semantic_safe_excluded,
        subset_name="all_excluding_req_body_supplied_safe",
    )

    non_breaking_conf_ids_all = sorted(
        r["record_id"]
        for r in rows
        if r["has_local_consumer"]
        and not r["expected_breaking"]
        and r["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
    )
    non_breaking_conf_ids_test = sorted(
        r["record_id"]
        for r in test_rows
        if r["has_local_consumer"]
        and not r["expected_breaking"]
        and r["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
    )

    def _assemble(slice_rows: list[dict[str, Any]], split_lbl: str) -> dict[str, Any]:
        overall = evaluate_prediction_subset(slice_rows, subset_name=split_lbl)
        confound_ids = (
            non_breaking_conf_ids_test
            if split_lbl == "test_quarantined"
            else non_breaking_conf_ids_all
        )
        return {
            "report_version": "v1.6.1",
            "generated_at": datetime.now(UTC).isoformat(),
            "source_dataset_version": "v1.6",
            "split_evaluated": split_lbl,
            "inference_mode": "DeterministicOnlyProvider",
            "historical_v1_6_preserved": True,
            "metric_contract": {
                "breaking_only_consumer_impact": {
                    "positive_class": (
                        "expected_breaking == True AND "
                        "expected_consumer_impact == CONFIRMED_REFERENCE"
                    ),
                    "predicted_positive": (
                        "CONFIRMED_REFERENCE AND ChangeCategory.BREAKING AND "
                        "semantic_confidence != NO_IMPACT"
                    ),
                },
                "all_change_operation_reference": {
                    "positive_class": (
                        "expected_consumer_impact == CONFIRMED_REFERENCE (breaking + non-breaking)"
                    ),
                    "predicted_positive": "CONFIRMED_REFERENCE on target operation(s)",
                },
                "legacy_v1_6_confounded": {
                    "defect_summary": (
                        "Used BREAKING-gated prediction against breaking + non-breaking/uncertain "
                        f"denominator (including {len(confound_ids)} non-breaking/uncertain cases)."
                    ),
                    "confounded_non_breaking_record_ids": confound_ids,
                },
            },
            "summary": overall,
            "by_provider": _breakdown_by_key(slice_rows, "provider_id"),
            "by_ecosystem_language": _breakdown_by_key(slice_rows, "consumer_language"),
            "by_stratum": _breakdown_by_key(slice_rows, "stratum"),
        }

    rep_all = _assemble(rows, "all")
    rep_all["secondary_semantic_sensitivity_excluding_v14_case_05"] = {
        "note": (
            "v14_case_05_req_body_supplied_safe_py has expected_breaking=True on spec, "
            "expected_consumer_impact=CONFIRMED_REFERENCE on endpoint, and supplies required "
            "request field safely (NO_IMPACT). Excluding it cleanly yields 47/56=0.8393."
        ),
        "breaking_only_consumer_impact": all_semantic_excl["breaking_only_consumer_impact"],
    }
    rep_test = _assemble(test_rows, "test_quarantined")

    if output_all_path is not None:
        _write_json_safe(output_all_path, rep_all, repo_root=repo_root)
    if output_test_path is not None:
        _write_json_safe(output_test_path, rep_test, repo_root=repo_root)
    return {"all": rep_all, "test_quarantined": rep_test}


def _percentile_quantile(sorted_vals: list[float], q: float) -> float:
    """Compute Type-7 linear-interpolated empirical quantile from sorted values."""
    if not sorted_vals:
        raise ValueError("Cannot compute quantile on empty sequence")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * (len(sorted_vals) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _validate_non_bool_int(val: Any, *, field_name: str, min_value: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(
            f"{field_name} must be a strict non-bool integer, got {type(val).__name__} ({val!r})"
        )
    if min_value is not None and val < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}, got {val}")
    return val


def _validate_bootstrap_params(
    *,
    n_resamples: Any,
    seed: Any,
    min_clusters_for_inference: Any,
    confidence_level: Any,
) -> tuple[int, int, int, float]:
    n_res = _validate_non_bool_int(n_resamples, field_name="n_resamples", min_value=100)
    s_int = _validate_non_bool_int(seed, field_name="seed")
    min_cl = _validate_non_bool_int(
        min_clusters_for_inference, field_name="min_clusters_for_inference", min_value=1
    )
    if isinstance(confidence_level, bool) or not isinstance(confidence_level, (int, float)):
        raise ValueError(
            "confidence_level must be a finite float in (0, 1), "
            f"got {type(confidence_level).__name__} ({confidence_level!r})"
        )
    conf_f = float(confidence_level)
    if not math.isfinite(conf_f) or conf_f <= 0.0 or conf_f >= 1.0:
        raise ValueError(
            f"confidence_level must be finite and strictly in (0, 1), got {confidence_level!r}"
        )
    return (n_res, s_int, min_cl, conf_f)


def compute_cluster_bootstrap_uncertainty(
    cluster_observations: list[tuple[float, int, int]],
    *,
    resampling_unit: str,
    metric_name: str,
    n_resamples: int = 2000,
    seed: int = 20261217,
    min_clusters_for_inference: int = 30,
    confidence_level: float = 0.95,
) -> dict[str, Any]:
    """Compute S1 descriptive cluster stats & cluster-level nonparametric bootstrap uncertainty.

    Each tuple in cluster_observations is (cluster_score, hits_in_cluster, denom_in_cluster)
    ordered deterministically by cluster key. Resampling operates strictly at the cluster unit
    to preserve within-cluster dependence without rounding fractional cluster scores.
    """
    if not isinstance(resampling_unit, str) or not resampling_unit.strip():
        raise ValueError("resampling_unit must be a non-empty string")
    if not isinstance(metric_name, str) or not metric_name.strip():
        raise ValueError("metric_name must be a non-empty string")

    n_res, s_int, min_cl, conf_f = _validate_bootstrap_params(
        n_resamples=n_resamples,
        seed=seed,
        min_clusters_for_inference=min_clusters_for_inference,
        confidence_level=confidence_level,
    )

    if isinstance(cluster_observations, (str, bytes, bytearray, dict)) or not isinstance(
        cluster_observations, Iterable
    ):
        raise ValueError("cluster_observations must be a sequence of (score, hits, denom) tuples")

    obs_list = list(cluster_observations)
    rates: list[float] = []
    hits: list[int] = []
    denoms: list[int] = []
    for idx, obs in enumerate(obs_list):
        if not isinstance(obs, (tuple, list)) or len(obs) != 3:
            raise ValueError(
                f"cluster_observations[{idx}] must be a 3-tuple (score, hits, denom), got {obs!r}"
            )
        raw_score, raw_hit, raw_denom = obs
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            raise ValueError(
                f"cluster_observations[{idx}] score must be finite numeric in [0, 1], "
                f"got {raw_score!r}"
            )
        score_f = float(raw_score)
        if not math.isfinite(score_f) or score_f < 0.0 or score_f > 1.0:
            raise ValueError(
                f"cluster_observations[{idx}] score must be finite in [0, 1], got {raw_score!r}"
            )
        denom_i = _validate_non_bool_int(
            raw_denom, field_name=f"cluster_observations[{idx}].denom", min_value=1
        )
        hit_i = _validate_non_bool_int(
            raw_hit, field_name=f"cluster_observations[{idx}].hits", min_value=0
        )
        if hit_i > denom_i:
            raise ValueError(
                f"cluster_observations[{idx}] hit count ({hit_i}) exceeds denom ({denom_i})"
            )
        rates.append(score_f)
        hits.append(hit_i)
        denoms.append(denom_i)

    c_count = len(obs_list)
    fractional_count = sum(1 for r in rates if 0.0 < r < 1.0)
    tot_hits = sum(hits)
    tot_denoms = sum(denoms)
    heuristic_note = (
        f"Cluster bootstrap still relies on selected '{resampling_unit}' clusters behaving as "
        f"reasonably independent sampling units; C >= {min_cl} is a governance heuristic, not "
        "proof of statistical validity."
    )

    if c_count == 0:
        return {
            "metric_name": metric_name,
            "resampling_unit": resampling_unit,
            "descriptive": {
                "cluster_count": 0,
                "total_eligible_items": 0,
                "total_hits": 0,
                "cluster_score_sum": 0.0,
                "fractional_clusters_count": 0,
                "equal_weighted_cluster_mean": None,
                "cluster_pooled_ratio": None,
                "min_cluster_score": None,
                "max_cluster_score": None,
                "cluster_score_sd": None,
            },
            "inferential_cluster_bootstrap": {
                "method": "nonparametric_cluster_percentile_bootstrap",
                "bootstrap_applicable": False,
                "n_resamples": n_res,
                "seed": s_int,
                "confidence_level": conf_f,
                "ci_low": None,
                "ci_high": None,
                "pooled_ratio_ci_low": None,
                "pooled_ratio_ci_high": None,
                "degenerate_zero_variance": False,
                "inconclusive": True,
                "status": "UNDEFINED_ZERO_CLUSTERS",
                "limitations": [
                    "Zero eligible clusters present; uncertainty is undefined.",
                    heuristic_note,
                ],
            },
        }

    mean_score = round(sum(rates) / c_count, 4)
    pooled_ratio = round(tot_hits / tot_denoms, 4)
    sd_val: float | None = None
    if c_count >= 2:
        raw_mean = sum(rates) / c_count
        var = sum((r - raw_mean) ** 2 for r in rates) / (c_count - 1)
        sd_val = round(math.sqrt(var), 4)

    descriptive = {
        "cluster_count": c_count,
        "total_eligible_items": tot_denoms,
        "total_hits": tot_hits,
        "cluster_score_sum": round(sum(rates), 4),
        "fractional_clusters_count": fractional_count,
        "equal_weighted_cluster_mean": mean_score,
        "cluster_pooled_ratio": pooled_ratio,
        "min_cluster_score": round(min(rates), 4),
        "max_cluster_score": round(max(rates), 4),
        "cluster_score_sd": sd_val,
    }

    if c_count < 2:
        return {
            "metric_name": metric_name,
            "resampling_unit": resampling_unit,
            "descriptive": descriptive,
            "inferential_cluster_bootstrap": {
                "method": "nonparametric_cluster_percentile_bootstrap",
                "bootstrap_applicable": False,
                "n_resamples": n_res,
                "seed": s_int,
                "confidence_level": conf_f,
                "ci_low": None,
                "ci_high": None,
                "pooled_ratio_ci_low": None,
                "pooled_ratio_ci_high": None,
                "degenerate_zero_variance": False,
                "inconclusive": True,
                "status": "INCONCLUSIVE_SINGLE_CLUSTER_C_EQ_1",
                "limitations": [
                    "Only C=1 cluster exists; resampling a single cluster provides zero "
                    "between-cluster variance and cannot support confidence interval inference.",
                    heuristic_note,
                ],
            },
        }

    # Statistical PRNG solely for reproducible cluster bootstrap resampling
    rng = random.Random(s_int)  # noqa: S311
    mean_draws: list[float] = []
    ratio_draws: list[float] = []
    for _ in range(n_res):
        r_sum = 0.0
        h_sum = 0
        d_sum = 0
        for _ in range(c_count):
            j = rng.randrange(c_count)
            r_sum += rates[j]
            h_sum += hits[j]
            d_sum += denoms[j]
        mean_draws.append(r_sum / c_count)
        if d_sum > 0:
            ratio_draws.append(h_sum / d_sum)

    mean_draws.sort()
    ratio_draws.sort()
    alpha_low = (1.0 - conf_f) / 2.0
    alpha_high = 1.0 - alpha_low
    ci_low = round(_percentile_quantile(mean_draws, alpha_low), 4)
    ci_high = round(_percentile_quantile(mean_draws, alpha_high), 4)
    pooled_ci_low = (
        round(_percentile_quantile(ratio_draws, alpha_low), 4) if ratio_draws else None
    )
    pooled_ci_high = (
        round(_percentile_quantile(ratio_draws, alpha_high), 4) if ratio_draws else None
    )

    zero_var = (ci_low == ci_high) and (
        pooled_ci_low is None or pooled_ci_low == pooled_ci_high
    )
    limitations: list[str] = [
        f"Nonparametric cluster percentile bootstrap resamples independent '{resampling_unit}' "
        "clusters intact to preserve within-cluster correlation; replaces the invalid rounded-sum "
        "Wilson binomial interval.",
        "Not claimed as a guaranteed conservative bound; empirical percentile bootstrap does not "
        "guarantee exact nominal 95% coverage in small samples or at ceiling boundaries.",
        heuristic_note,
    ]
    if c_count < min_cl:
        status = "INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30"
        inconclusive = True
        limitations.append(
            f"Small cluster sample (C={c_count} < {min_cl}) makes bootstrap "
            "coverage unreliable; treat as inconclusive."
        )
    elif zero_var:
        status = "DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE"
        inconclusive = True
        limitations.append(
            "Observed clusters exhibit zero empirical variance (all clusters achieved identical "
            "scores); zero bootstrap width reflects a boundary ceiling artifact, not proof of zero "
            "tail risk."
        )
    else:
        status = "CLUSTER_PERCENTILE_BOOTSTRAP_95"
        inconclusive = False

    return {
        "metric_name": metric_name,
        "resampling_unit": resampling_unit,
        "descriptive": descriptive,
        "inferential_cluster_bootstrap": {
            "method": "nonparametric_cluster_percentile_bootstrap",
            "bootstrap_applicable": True,
            "n_resamples": n_res,
            "seed": s_int,
            "confidence_level": conf_f,
            "ci_low": ci_low,
            "ci_high": ci_high,
            "pooled_ratio_ci_low": pooled_ci_low,
            "pooled_ratio_ci_high": pooled_ci_high,
            "degenerate_zero_variance": zero_var,
            "inconclusive": inconclusive,
            "status": status,
            "limitations": limitations,
        },
    }


def _optional_cluster_str(row: dict[str, Any], key: str) -> str:
    if key not in row or row[key] is None:
        return ""
    val = row[key]
    if not isinstance(val, str):
        raise SecurityViolationError(
            f"Optional cluster metadata '{key}' on record '{row['record_id']}' must be str or "
            f"None, got {type(val).__name__}.",
            code="INVALID_PREDICTION_SCHEMA",
            details={"record_id": row["record_id"], "field": key},
        )
    return val.strip()


def audit_cluster_contamination(
    rows: list[dict[str, Any]],
    *,
    scope_name: str,
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    labels_by_id: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Audit R3/S1 correlated clusters after strict zero-coercion input validation."""
    _validate_bootstrap_params(
        n_resamples=bootstrap_resamples,
        seed=bootstrap_seed,
        min_clusters_for_inference=min_clusters_for_inference,
        confidence_level=confidence_level,
    )
    if not isinstance(rows, list):
        raise SecurityViolationError(
            f"Cluster rows must be a list, got {type(rows).__name__}.",
            code="INVALID_PREDICTION_SCHEMA",
        )

    validated_rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, raw_row in enumerate(rows):
        clean_row = validate_prediction_row(raw_row, index=idx)
        rid = clean_row["record_id"]
        if rid in seen_ids:
            raise SecurityViolationError(
                f"Duplicate record_id '{rid}' passed to audit_cluster_contamination",
                code="DUPLICATE_RECORD_ID",
                details={"record_id": rid},
            )
        seen_ids.add(rid)
        ws_files = clean_row.get("consumer_workspace_files")
        if ws_files is not None:
            if not isinstance(ws_files, list) or not all(isinstance(f, dict) for f in ws_files):
                raise SecurityViolationError(
                    f"Optional field 'consumer_workspace_files' on '{rid}' must be list[dict].",
                    code="INVALID_PREDICTION_SCHEMA",
                    details={"record_id": rid, "field": "consumer_workspace_files"},
                )
        validated_rows.append(clean_row)

    if labels_by_id is not None:
        verify_predictions_against_labels(labels_by_id, validated_rows)

    source_clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    repo_clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    spec_clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in validated_rows:
        rid = row["record_id"]
        src_sha = _optional_cluster_str(row, "consumer_source_sha256")
        repo_norm = _optional_cluster_str(row, "normalized_consumer_repo_id")
        old_s = _optional_cluster_str(row, "old_spec_sha256")
        new_s = _optional_cluster_str(row, "new_spec_sha256")
        _ = _optional_cluster_str(row, "consumer_repo_id")
        _ = _optional_cluster_str(row, "provider_id")

        src_key = src_sha if src_sha else f"unique_record:{rid}"
        repo_key = repo_norm if repo_norm else f"spec_only:{rid}"
        spec_key = f"{old_s}|{new_s}" if (old_s and new_s) else f"missing_spec:{rid}"

        source_clusters[src_key].append(row)
        repo_clusters[repo_key].append(row)
        spec_clusters[spec_key].append(row)

    def _summarize_clusters(cmap: dict[str, list[dict[str, Any]]], label: str) -> dict[str, Any]:
        sizes = [len(v) for v in cmap.values()]
        n_records = sum(sizes)
        n_clusters = len(cmap)
        sum_sq = sum(s * s for s in sizes)
        kish_n_eff = round((n_records * n_records) / sum_sq, 2) if sum_sq > 0 else 0.0

        cross_split: list[dict[str, Any]] = []
        multi_record: list[dict[str, Any]] = []
        struct_cluster_obs: list[tuple[float, int, int]] = []
        brk_imp_cluster_obs: list[tuple[float, int, int]] = []
        ev_prec_cluster_obs: list[tuple[float, int, int]] = []

        for ckey in sorted(cmap.keys()):
            members = cmap[ckey]
            splits = sorted({m["split"] for m in members})
            item = {
                "cluster_key": ckey,
                "record_count": len(members),
                "splits": splits,
                "record_ids": [m["record_id"] for m in members],
                "providers": sorted(
                    {_optional_cluster_str(m, "provider_id") or "unknown" for m in members}
                ),
            }
            if len(splits) > 1:
                cross_split.append(item)
            if len(members) > 1:
                multi_record.append(item)

            eval_members = [m for m in members if m["has_local_spec_pair"]]
            if eval_members:
                correct = sum(
                    1
                    for m in eval_members
                    if m["predicted_breaking"] is m["expected_breaking"]
                )
                struct_cluster_obs.append((correct / len(eval_members), correct, len(eval_members)))

            pos_cons = [
                m
                for m in eval_members
                if m["has_local_consumer"]
                and m["expected_breaking"]
                and m["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
            ]
            if pos_cons:
                hits = sum(1 for m in pos_cons if m["predicted_breaking_consumer_impact"])
                brk_imp_cluster_obs.append((hits / len(pos_cons), hits, len(pos_cons)))

            tot_cit = sum(m["citations_total"] for m in eval_members)
            ver_cit = sum(m["citations_verified"] for m in eval_members)
            if tot_cit > 0:
                ev_prec_cluster_obs.append((ver_cit / tot_cit, ver_cit, tot_cit))

        def _cluster_rate_summary(
            obs: list[tuple[float, int, int]], *, metric_name: str
        ) -> dict[str, Any]:
            return compute_cluster_bootstrap_uncertainty(
                obs,
                resampling_unit=label,
                metric_name=metric_name,
                n_resamples=bootstrap_resamples,
                seed=bootstrap_seed,
                min_clusters_for_inference=min_clusters_for_inference,
                confidence_level=confidence_level,
            )

        return {
            "dimension": label,
            "total_records": n_records,
            "unique_clusters": n_clusters,
            "kish_effective_sample_size": kish_n_eff,
            "multi_record_clusters_count": len(multi_record),
            "multi_record_clusters": multi_record,
            "cross_split_contamination_count": len(cross_split),
            "cross_split_contaminated_clusters": cross_split,
            "cluster_weighted_structural_accuracy": _cluster_rate_summary(
                struct_cluster_obs, metric_name="structural_accuracy"
            ),
            "cluster_weighted_breaking_consumer_impact_recall": _cluster_rate_summary(
                brk_imp_cluster_obs, metric_name="breaking_only_consumer_impact_recall"
            ),
            "cluster_weighted_evidence_precision": _cluster_rate_summary(
                ev_prec_cluster_obs, metric_name="evidence_citation_precision"
            ),
        }

    # Explicit CFMobile forensic inspection on test_quarantined/all
    cf_members = [
        r
        for r in validated_rows
        if _optional_cluster_str(r, "normalized_consumer_repo_id") == "imtaqin/cfmobile"
    ]
    cf_hashes = sorted({_optional_cluster_str(r, "consumer_source_sha256") for r in cf_members})
    cf_raw_file_hashes = sorted(
        {
            str(f["sha256"])
            for r in cf_members
            for f in (r.get("consumer_workspace_files") or [])
            if isinstance(f.get("sha256"), str) and f.get("sha256")
        }
    )
    cf_citations = sum(r["citations_total"] for r in cf_members)
    total_citations = sum(r["citations_total"] for r in validated_rows)

    rec_eval = evaluate_prediction_subset(validated_rows, subset_name=f"{scope_name}_record_level")
    return {
        "scope": scope_name,
        "records_preserved_count": len(validated_rows),
        "record_level_summary": {
            "structural_breaking": rec_eval["structural_breaking"],
            "breaking_only_consumer_impact": rec_eval["breaking_only_consumer_impact"],
            "evidence_micro": rec_eval["evidence_micro"],
            "evidence_macro": rec_eval["evidence_macro"],
        },
        "cfmobile_cluster_forensics": {
            "records": [r["record_id"] for r in cf_members],
            "identical_source_sha256": len(cf_hashes) == 1 and bool(cf_hashes[0]),
            "source_sha256_values": cf_hashes,
            "raw_file_sha256_values": cf_raw_file_hashes,
            "same_consumer_repository": len(
                {_optional_cluster_str(r, "consumer_repo_id") for r in cf_members}
            )
            <= 1,
            "citations_contributed": cf_citations,
            "total_slice_citations": total_citations,
            "citation_volume_share": (
                round(cf_citations / total_citations, 4) if total_citations > 0 else None
            ),
        },
        "clustering_dimensions": {
            "consumer_source_sha256": _summarize_clusters(
                source_clusters, "consumer_source_sha256"
            ),
            "consumer_repo_id": _summarize_clusters(repo_clusters, "consumer_repo_id"),
            "spec_pair": _summarize_clusters(spec_clusters, "spec_pair"),
        },
    }


def build_cluster_aware_eval_v1_6_1(
    predictions_payload: dict[str, Any],
    *,
    output_path: Path | None = Path("data/manifests/cluster_aware_eval_v1_6_1.json"),
    repo_root: Path = Path("."),
    labels_by_id: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Produce R3 cluster-aware evaluation after strict prediction validation."""
    rows = validate_predictions_artifact(predictions_payload)
    if labels_by_id is not None:
        verify_predictions_against_labels(labels_by_id, rows)
    test_rows = [r for r in rows if r["split"] == "test_quarantined"]

    all_audit = audit_cluster_contamination(rows, scope_name="all")
    test_audit = audit_cluster_contamination(test_rows, scope_name="test_quarantined")

    report = {
        "report_version": "v1.6.1",
        "generated_at": datetime.now(UTC).isoformat(),
        "records_deleted": 0,
        "independence_warning": (
            "Records sharing identical consumer_source_sha256 or identical OpenAPI spec pairs "
            "are NOT statistically independent. Naive binomial Wilson CIs over N_records "
            "overstate precision compared with N_clusters / Kish effective sample size."
        ),
        "all_records": all_audit,
        "test_quarantined": test_audit,
    }
    if output_path is not None:
        _write_json_safe(output_path, report, repo_root=repo_root)
    return report


def adjudicate_serverkit_v1_6_1(
    predictions_payload: dict[str, Any],
    *,
    test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    output_path: Path | None = Path("data/manifests/serverkit_adjudication_v1_6_1.json"),
    repo_root: Path = Path("."),
) -> dict[str, Any]:
    """Perform R4 evidence-based adjudication on m036_static_cloudflare_serverkit_py."""
    target_id = "m036_static_cloudflare_serverkit_py"
    records = _load_v16_records(dev_jsonl=dev_jsonl, test_jsonl=test_jsonl)
    by_id = {r.record_id: r for r in records}
    rec = by_id[target_id]

    case_dirs = _discover_v1_6_case_dirs()
    cdir = case_dirs[target_id]
    v1_bytes = (cdir / "v1.json").read_bytes()
    v2_bytes = (cdir / "v2.json").read_bytes()
    v1_obj = json.loads(v1_bytes.decode("utf-8"))
    v2_obj = json.loads(v2_bytes.decode("utf-8"))
    from packages.contracts.normalizer import try_build_operation_identity

    op_path = "/zones/{zone_identifier}/firewall/rules"
    v2_paths = v2_obj.get("paths") or {}
    v2_op_path = next((p for p in v2_paths if "firewall/rules" in p), op_path)
    target_op_id = try_build_operation_identity("GET", op_path)

    old_sec = ((v1_obj.get("paths") or {}).get(op_path) or {}).get("get", {}).get("security")
    new_sec = (v2_paths.get(v2_op_path) or {}).get("get", {}).get("security")

    old_doc = parse_openapi_bytes(v1_bytes, spec_id="old")
    new_doc = parse_openapi_bytes(v2_bytes, spec_id="new")
    diff_res = diff_specs(old_doc, new_doc)
    target_diffs = [
        {
            "rule_id": c.rule_id,
            "category": c.category.value,
            "endpoint": c.endpoint,
            "normalized_path": c.operation_identity.normalized_path,
            "json_path": c.json_path,
            "message": c.message,
        }
        for c in diff_res.changes
        if c.operation_identity is not None
        and target_op_id is not None
        and c.operation_identity.method == target_op_id.method
        and match_operation_paths(c.operation_identity, target_op_id) == "EXACT"
    ]

    cons_ws = _find_consumer_workspace(cdir)
    assert cons_ws is not None
    cons_scan, _ = analyze_consumer_workspace(cons_ws, consumer_repo_id=target_id)
    observed_endpoints = sorted({ref.endpoint_candidate for ref in cons_scan.references})

    sibling_unused_controls = [
        {
            "record_id": r.record_id,
            "split": r.split,
            "expected_breaking": r.expected_breaking,
            "expected_consumer_impact": r.expected_consumer_impact.value,
            "expected_abstain": r.expected_abstain,
        }
        for r in records
        if r.record_id != target_id
        and (
            "unused" in r.record_id
            or (
                r.expected_consumer_impact == ReferenceStatus.NO_REFERENCE_FOUND
                and r.expected_breaking
            )
        )
    ]

    rows: list[dict[str, Any]] = list(predictions_payload.get("records") or [])
    test_rows = [r for r in rows if r.get("split") == "test_quarantined"]
    overrides = {target_id: True}

    orig_all = evaluate_prediction_subset(rows, subset_name="all_original_v1_6")
    adj_all = evaluate_prediction_subset(
        rows,
        subset_name="all_post_hoc_serverkit_expected_breaking_true",
        override_expected_breaking=overrides,
    )
    orig_test = evaluate_prediction_subset(test_rows, subset_name="test_original_v1_6")
    adj_test = evaluate_prediction_subset(
        test_rows,
        subset_name="test_post_hoc_serverkit_expected_breaking_true",
        override_expected_breaking=overrides,
    )

    adjudication = {
        "report_version": "v1.6.1",
        "generated_at": datetime.now(UTC).isoformat(),
        "record_id": target_id,
        "split": rec.split,
        "historical_v1_6_record_mutated": False,
        "original_v1_6_jsonl_sha256": sha256_hex(test_jsonl.read_bytes()),
        "original_labels": {
            "expected_breaking": rec.expected_breaking,
            "expected_consumer_impact": rec.expected_consumer_impact.value,
            "expected_abstain": rec.expected_abstain,
            "expected_change_category": rec.expected_change_category.value,
        },
        "source_evidence": {
            "target_operation_v1": f"GET {op_path}",
            "target_operation_v2": f"GET {v2_op_path}",
            "v1_security_requirement_or_semantics": old_sec,
            "v2_security_requirement_and_semantics": new_sec,
            "target_operation_oasdiff_changes_count": len(target_diffs),
            "target_operation_breaking_diffs_count": sum(
                1 for d in target_diffs if d["category"] == "BREAKING"
            ),
            "target_operation_uncertain_diffs_count": sum(
                1 for d in target_diffs if d["category"] == "UNCERTAIN"
            ),
            "target_operation_non_breaking_diffs_count": sum(
                1 for d in target_diffs if d["category"] == "NON_BREAKING"
            ),
            "target_operation_diffs": target_diffs,
            "consumer_file": "consumer/cloudflare_service.py",
            "consumer_observed_endpoints": observed_endpoints,
            "consumer_calls_firewall_rules": any(
                "firewall/rules" in ep for ep in observed_endpoints
            ),
            "sibling_unused_controls": sibling_unused_controls,
        },
        "adjudication": {
            "expected_breaking": {
                "verdict": "INCORRECT",
                "original_value": False,
                "adjudicated_value": True,
                "rationale": (
                    "Under TraceBench structural spec-diff labeling used across all 6 sibling "
                    "unused-endpoint controls, expected_breaking reflects whether the target "
                    "OpenAPI operation underwent a structural BREAKING change. v1->v2 converts "
                    "OR security [{'api_email','api_key'},{'api_token'}] to single AND requirement "
                    "[{'api_email','api_key','api_token'}], triggering 2 deterministic BREAKING "
                    "oasdiff api-security-removed changes."
                ),
            },
            "expected_consumer_impact": {
                "verdict": "CORRECT",
                "original_value": "NO_REFERENCE_FOUND",
                "adjudicated_value": "NO_REFERENCE_FOUND",
                "rationale": (
                    "cloudflare_service.py exclusively queries Cloudflare Rulesets API "
                    "(/rulesets/phases/.../entrypoint) and never references /firewall/rules."
                ),
            },
            "expected_abstain": {
                "verdict": "AMBIGUOUS",
                "original_value": False,
                "adjudicated_value": None,
                "rationale": (
                    "The target operation contains 6 UNCERTAIN response-body schema diffs "
                    "(allOf removal & optionality shifts) alongside 2 BREAKING security diffs, "
                    "while consumer impact is cleanly unreferenced. Whether unused-op controls "
                    "with UNCERTAIN spec diffs should expect abstain=False or abstain=True is "
                    "contract-ambiguous without tightening unused-control policy."
                ),
            },
        },
        "post_hoc_sensitivity_analysis": {
            "warning": (
                "Post-hoc sensitivity ONLY. Original v1.6 JSONL labels and historical "
                "eval_report_v1_6*.json remain untouched; no analyzer rules were changed."
            ),
            "all": {
                "original_v1_6_labels": orig_all["structural_breaking"],
                "adjudicated_expected_breaking_true": adj_all["structural_breaking"],
            },
            "test_quarantined": {
                "original_v1_6_labels": orig_test["structural_breaking"],
                "adjudicated_expected_breaking_true": adj_test["structural_breaking"],
            },
        },
    }
    if output_path is not None:
        _write_json_safe(output_path, adjudication, repo_root=repo_root)
    return adjudication


def run_m003_7_1_remediation(
    *,
    repo_root: Path = Path("."),
    reuse_existing_predictions: bool = False,
) -> dict[str, Any]:
    """Execute complete M003.7.1 R1-R6 remediation pipeline cleanly into v1.6.1 artifacts."""
    manifests = repo_root / "data" / "manifests"
    dev_jsonl = repo_root / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_jsonl = repo_root / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    v16_freeze = manifests / "tracebench_v1_6_freeze_manifest.json"
    pred_path = manifests / "predictions_v1_6_1_frozen_baseline.json"

    # R1 prerequisite check: verify v1.6 held-out freeze & all historical v1.0-v1.5.2 pins
    verify_heldout_freeze(
        v16_freeze,
        dev_jsonl_path=dev_jsonl,
        test_jsonl_path=test_jsonl,
        repo_root=repo_root,
    )

    if reuse_existing_predictions and pred_path.exists():
        predictions = json.loads(pred_path.read_text(encoding="utf-8"))
    else:
        predictions = generate_frozen_baseline_predictions(
            dev_jsonl=dev_jsonl,
            test_jsonl=test_jsonl,
            freeze_manifest_path=v16_freeze,
            reference_eval_all_path=manifests / "eval_report_v1_6.json",
            output_path=pred_path,
            repo_root=repo_root,
        )

    # R2: Separate breaking-only vs all-change metric contract reports
    r2_reports = build_remediated_metric_reports_v1_6_1(
        predictions,
        output_all_path=manifests / "eval_report_v1_6_1_remediated.json",
        output_test_path=manifests / "eval_report_v1_6_1_test_quarantined.json",
        repo_root=repo_root,
    )

    # R3: Cluster-aware evaluation & cross-split contamination audit
    r3_cluster = build_cluster_aware_eval_v1_6_1(
        predictions,
        output_path=manifests / "cluster_aware_eval_v1_6_1.json",
        repo_root=repo_root,
    )

    # R4: ServerKit label adjudication + post-hoc sensitivity
    r4_adj = adjudicate_serverkit_v1_6_1(
        predictions,
        test_jsonl=test_jsonl,
        dev_jsonl=dev_jsonl,
        output_path=manifests / "serverkit_adjudication_v1_6_1.json",
        repo_root=repo_root,
    )

    # R5: Standalone minimal independent evaluator cross-verification
    r5_indep = run_independent_evaluator(
        dev_jsonl_path=dev_jsonl,
        test_jsonl_path=test_jsonl,
        predictions_path=pred_path,
        reference_reports={
            "all": manifests / "eval_report_v1_6.json",
            "dev_train": manifests / "eval_report_v1_6_dev_train.json",
            "dev_val": manifests / "eval_report_v1_6_dev_val.json",
            "test_quarantined": manifests / "eval_report_v1_6_test_quarantined.json",
        },
        output_path=manifests / "independent_eval_v1_6_1.json",
        repo_root=repo_root,
    )

    # R6: Held-out empirical governance counts (recomputed directly via v1.6 verifiers)
    _, sdk_reg, sdk_audit = load_and_verify_v1_6_sdk_registry(
        output_registry_path=None,
        output_audit_path=None,
    )
    level_d_report, level_d_split_map = run_level_d_audit_v1_6(
        sdk_registry=sdk_reg,
        output_path=None,
    )
    level_c_report, _ = run_level_c_audit_v1_6(output_path=None)

    heldout_ld = [
        e
        for e in level_d_report.entries
        if level_d_split_map.get(e.record_id) == "test_quarantined"
    ]
    heldout_ld_conf = sum(
        1 for e in heldout_ld if e.verification_outcome == "CONFIRMED_MIGRATION"
    )

    test_prov_breakdown = r2_reports["test_quarantined"]["by_provider"]
    insufficient_test_providers = sorted(
        p
        for p, pdata in test_prov_breakdown.items()
        if int(pdata.get("evaluated_records", 0)) < 30
    )

    summary_path = manifests / "m003_7_1_remediation_summary.json"
    complete_manifest_path = manifests / "tracebench_v1_6_1_complete_freeze_manifest.json"
    completeness_audit_path = manifests / "manifest_completeness_audit_v1_6_1.json"

    scope_preview = discover_complete_freeze_scope_files(repo_root=repo_root)
    preview_counts = {
        cat: sum(1 for c in scope_preview.values() if c == cat)
        for cat in COMPLETE_FREEZE_CATEGORIES
    }
    if not summary_path.exists():
        preview_counts["labels_and_predictions"] += 1

    summary_payload: dict[str, Any] = {
        "remediation_version": "v1.6.1",
        "generated_at": datetime.now(UTC).isoformat(),
        "model_training_gate": "NO-GO / FROZEN",
        "m003_8_status": "BLOCKED",
        "recommended_inference_mode": "DeterministicOnlyProvider",
        "budget_spent_inr": 0,
        "historical_v1_0_to_v1_6_files_verified": (
            len(ALL_HISTORICAL_IMMUTABLE_FILES) + len(V1_6_IMMUTABLE_FILES)
        ),
        "r1_manifest_audit": {
            "complete_freeze_manifest_path": (
                "data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json"
            ),
            "completeness_audit_path": "data/manifests/manifest_completeness_audit_v1_6_1.json",
            "categories_declared": list(COMPLETE_FREEZE_CATEGORIES),
            "category_counts_at_seal": preview_counts,
            "total_artifacts_at_seal": sum(preview_counts.values()),
        },
        "r2_metric_contract_summary": {
            "all": r2_reports["all"]["summary"]["breaking_only_consumer_impact"],
            "all_operation_reference": r2_reports["all"]["summary"][
                "all_change_operation_reference"
            ],
            "test_quarantined_breaking_only": r2_reports["test_quarantined"]["summary"][
                "breaking_only_consumer_impact"
            ],
            "test_quarantined_operation_reference": r2_reports["test_quarantined"]["summary"][
                "all_change_operation_reference"
            ],
        },
        "r3_cluster_summary": {
            "test_quarantined_records": r3_cluster["test_quarantined"]["records_preserved_count"],
            "test_quarantined_unique_source_clusters": r3_cluster["test_quarantined"][
                "clustering_dimensions"
            ]["consumer_source_sha256"]["unique_clusters"],
            "cfmobile_forensics": r3_cluster["test_quarantined"]["cfmobile_cluster_forensics"],
            "all_cross_split_source_overlap": r3_cluster["all_records"][
                "clustering_dimensions"
            ]["consumer_source_sha256"]["cross_split_contamination_count"],
            "all_cross_split_spec_pair_overlap": r3_cluster["all_records"][
                "clustering_dimensions"
            ]["spec_pair"]["cross_split_contamination_count"],
        },
        "r4_serverkit_adjudication": {
            "record_id": "m036_static_cloudflare_serverkit_py",
            "expected_breaking_verdict": "INCORRECT (should be True; 2 api-security-removed diffs)",
            "expected_consumer_impact_verdict": "CORRECT (NO_REFERENCE_FOUND)",
            "expected_abstain_verdict": "AMBIGUOUS",
            "test_precision_original": r4_adj["post_hoc_sensitivity_analysis"][
                "test_quarantined"
            ]["original_v1_6_labels"]["precision"],
            "test_precision_post_hoc": r4_adj["post_hoc_sensitivity_analysis"][
                "test_quarantined"
            ]["adjudicated_expected_breaking_true"]["precision"],
        },
        "r5_independent_evaluator_parity": r5_indep["all_reference_parity_verified"],
        "r6_held_out_governance": {
            "level_c_total_candidates": level_c_report.total_candidates_audited,
            "level_c_verified_count": level_c_report.verified_level_c_count,
            "level_c_reason": "0 trusted production capture signers under Fail-Closed Trust Policy",
            "level_d_total_confirmed": level_d_report.confirmed_migrations_count,
            "level_d_total_audited": level_d_report.total_candidates_audited,
            "level_d_heldout_confirmed": heldout_ld_conf,
            "level_d_heldout_total": len(heldout_ld),
            "test_quarantined_providers_lt_30": insufficient_test_providers,
            "sdk_dedup_note": (
                f"{len(sdk_reg)} deduplicated static SDK-to-operation bindings across 7 packages "
                f"(raw={sdk_audit.total_mappings_inspected}); static code-to-spec bindings only, "
                "NOT independent migration proof."
            ),
            "training_verdict": "NO-GO / FROZEN — M003.8 BLOCKED",
        },
    }
    _write_json_safe(summary_path, summary_payload, repo_root=repo_root)

    complete_manifest = build_complete_freeze_manifest_v1_6_1(
        repo_root=repo_root,
        parent_freeze_path=v16_freeze,
        output_path=complete_manifest_path,
        include_historical_pins=True,
    )
    completeness_audit = audit_complete_freeze_manifest(
        complete_manifest_path,
        repo_root=repo_root,
        output_path=completeness_audit_path,
        fail_on_incomplete=True,
    )

    return {
        "predictions": predictions,
        "r2_reports": r2_reports,
        "r3_cluster": r3_cluster,
        "r4_adjudication": r4_adj,
        "r5_independent_eval": r5_indep,
        "summary": summary_payload,
        "complete_freeze_manifest": complete_manifest.model_dump(mode="json"),
        "manifest_completeness_audit": completeness_audit.model_dump(mode="json"),
    }


def build_cluster_uncertainty_v1_6_1_1(
    predictions_payload: dict[str, Any],
    *,
    historical_cluster_eval_path: Path = Path("data/manifests/cluster_aware_eval_v1_6_1.json"),
    output_path: Path | None = Path("data/manifests/cluster_uncertainty_v1_6_1_1.json"),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    repo_root: Path = Path("."),
    report_version: str = "v1.6.1.1",
    labels_by_id: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate S1 cluster-bootstrap uncertainty report strictly after validation."""
    rows = validate_predictions_artifact(predictions_payload)
    if labels_by_id is not None:
        verify_predictions_against_labels(labels_by_id, rows)
    test_rows = [r for r in rows if r["split"] == "test_quarantined"]

    all_audit = audit_cluster_contamination(
        rows,
        scope_name="all",
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        labels_by_id=labels_by_id,
    )
    test_audit = audit_cluster_contamination(
        test_rows,
        scope_name="test_quarantined",
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
    )

    wilson_comparison: list[dict[str, Any]] = []
    if historical_cluster_eval_path.exists():
        old_rep = json.loads(historical_cluster_eval_path.read_text(encoding="utf-8"))
        for old_key, new_key in (
            ("all_records", "all_records"),
            ("test_quarantined", "test_quarantined"),
        ):
            old_dims = (old_rep.get(old_key) or {}).get("clustering_dimensions") or {}
            new_dims = (all_audit if new_key == "all_records" else test_audit)[
                "clustering_dimensions"
            ]
            for dim_name in ("consumer_source_sha256", "consumer_repo_id", "spec_pair"):
                od = old_dims.get(dim_name) or {}
                nd = new_dims.get(dim_name) or {}
                for mkey in (
                    "cluster_weighted_structural_accuracy",
                    "cluster_weighted_breaking_consumer_impact_recall",
                    "cluster_weighted_evidence_precision",
                ):
                    om = od.get(mkey) or {}
                    nm = nd.get(mkey) or {}
                    desc = nm.get("descriptive") or {}
                    inf = nm.get("inferential_cluster_bootstrap") or {}
                    wilson_comparison.append(
                        {
                            "scope": new_key,
                            "dimension": dim_name,
                            "metric": mkey,
                            "legacy_v1_6_1_rounded_wilson": {
                                "cluster_numerator_sum": om.get("cluster_numerator_sum"),
                                "cluster_denominator": om.get("cluster_denominator"),
                                "ci_low": om.get("conservative_cluster_wilson_ci_low"),
                                "ci_high": om.get("conservative_cluster_wilson_ci_high"),
                            },
                            "cluster_bootstrap": {
                                "fractional_clusters_count": desc.get("fractional_clusters_count"),
                                "equal_weighted_cluster_mean": desc.get(
                                    "equal_weighted_cluster_mean"
                                ),
                                "cluster_pooled_ratio": desc.get("cluster_pooled_ratio"),
                                "ci_low": inf.get("ci_low"),
                                "ci_high": inf.get("ci_high"),
                                "status": inf.get("status"),
                                "inconclusive": inf.get("inconclusive"),
                            },
                        }
                    )

    payload: dict[str, Any] = {
        "report_version": report_version,
        "generated_at": datetime.now(UTC).isoformat(),
        "historical_v1_6_1_preserved": True,
        "historical_v1_6_1_1_preserved": report_version != "v1.6.1.1",
        "historical_v1_6_1_1_1_preserved": report_version not in ("v1.6.1.1", "v1.6.1.1.1"),
        "resampling_methodology": {
            "method": "nonparametric_cluster_percentile_bootstrap",
            "n_resamples": bootstrap_resamples,
            "seed": bootstrap_seed,
            "confidence_level": confidence_level,
            "min_clusters_heuristic": min_clusters_for_inference,
            "resampling_guarantees": (
                "Resamples independent cluster units intact (never individual records) to "
                "preserve within-cluster dependence; removes invalid rounding of fractional "
                "cluster scores into binomial Wilson counts."
            ),
            "interval_limitations": (
                "Cluster bootstrap relies on selected clusters acting as reasonably independent "
                f"sampling units; C >= {min_clusters_for_inference} is a governance heuristic, not "
                "proof of statistical validity. Empirical percentile bootstrap is not claimed "
                "conservative, and small-cluster or zero-variance ceilings are marked inconclusive."
            ),
        },
        "all_records": all_audit,
        "test_quarantined": test_audit,
        "legacy_v1_6_1_wilson_vs_bootstrap_comparison": wilson_comparison,
    }
    if output_path is not None:
        _write_json_safe(output_path, payload, repo_root=repo_root)
    return payload


def _snapshot_preserved_digests(
    repo_root: Path, *, paths: Iterable[str] = ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES
) -> dict[str, str]:
    """Hash all existing preserved historical & prior remediation files under repo_root."""
    out: dict[str, str] = {}
    for rel in paths:
        fp = repo_root / rel
        if fp.exists():
            out[rel] = sha256_hex(fp.read_bytes())
    return out


def _verify_preserved_digests_unchanged(
    repo_root: Path, baseline_digests: dict[str, str]
) -> dict[str, str]:
    """Verify preserved pre-M003.7.1.1.2.1 artifacts were not modified during execution."""
    mismatches: list[str] = []
    for rel, expected_sha in sorted(baseline_digests.items()):
        fp = repo_root / rel
        if not fp.exists() or sha256_hex(fp.read_bytes()) != expected_sha:
            mismatches.append(rel)
    if mismatches:
        raise LeakageDetectedError(
            "Preserved historical / v1.6.1 / v1.6.1.1 / v1.6.1.1.1 / v1.6.1.1.2 benchmark "
            "artifact changed during run",
            details={"mismatches": mismatches[:25], "mismatch_count": len(mismatches)},
        )
    return baseline_digests


def _strip_ephemeral_timestamps(obj: Any) -> Any:
    """Strip ephemeral timestamps for deterministic parity checks on sealed JSON artifacts."""
    if isinstance(obj, dict):
        return {
            k: _strip_ephemeral_timestamps(v)
            for k, v in obj.items()
            if k not in ("generated_at", "frozen_at")
        }
    if isinstance(obj, list):
        return [_strip_ephemeral_timestamps(v) for v in obj]
    return obj


def _audit_preserved_snapshot_non_code_integrity(
    *,
    repo_root: Path,
    snapshot_manifest_path: Path,
    snapshot_version: str,
    excluded_paths: frozenset[str],
    allowed_code_prefixes: tuple[str, ...],
    audit_version: str,
    require_git_index_verification: bool,
) -> tuple[dict[str, Any] | None, list[str], str]:
    """Inspect a preserved historical manifest without mislabeling it live verification."""
    if not snapshot_manifest_path.exists():
        return (None, [], "NOT_PRESENT")
    if not require_git_index_verification:
        return (
            {
                "snapshot_version": snapshot_version,
                "manifest_path": snapshot_manifest_path.relative_to(repo_root).as_posix(),
                "verification_status": "NOT_VERIFIED",
                "reason": "GIT_INDEX_VERIFICATION_DISABLED",
            },
            [],
            "NOT_VERIFIED",
        )
    rec = reconcile_git_index_and_freeze_manifest(
        snapshot_manifest_path,
        repo_root=repo_root,
        excluded_paths=excluded_paths,
        fail_on_disagreement=False,
        audit_version=audit_version,
    )
    if rec.merge_conflict_paths or rec.missing_git_objects or rec.non_regular_git_index_entries:
        raise LeakageDetectedError(
            f"Git index corruption detected while inspecting preserved {snapshot_version} snapshot",
            details={
                "snapshot_version": snapshot_version,
                "merge_conflict_paths": rec.merge_conflict_paths[:20],
                "missing_git_objects": rec.missing_git_objects[:20],
                "non_regular_git_index_entries": rec.non_regular_git_index_entries[:20],
            },
        )
    non_code_deltas = [
        p for p in rec.manifest_hash_mismatches if not p.startswith(allowed_code_prefixes)
    ]
    if non_code_deltas:
        raise LeakageDetectedError(
            f"Preserved non-code artifacts in {snapshot_version} changed unexpectedly",
            details={"snapshot_version": snapshot_version, "mismatches": non_code_deltas[:25]},
        )
    return (rec.model_dump(mode="json"), sorted(rec.manifest_hash_mismatches), "PASS")


def _cleanup_staged_paths(paths: list[Path]) -> None:
    """Remove candidate outputs written during a failed gate run to prevent partial artifacts."""
    for p in reversed(paths):
        if p.exists() and p.is_file():
            p.unlink(missing_ok=True)


def _rel_or_posix(target: Path, repo_root: Path) -> str:
    try:
        return target.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return target.as_posix()


class _ArtifactPublicationTransaction:
    """Two-phase staging and rollback boundary for candidate & certificate outputs.

    Guarantees:
    - All targets pass ``assert_non_historical_write_target`` before any write.
    - Existing targets have original bytes snapshotted before mutation.
    - Certificates are staged in unique ``.stage.tmp`` files before atomic ``os.replace``.
    - ``rollback()`` deletes ONLY files created during this invocation, restores any
      pre-existing modified files byte-for-byte, and cleans all temporary files.
    """

    def __init__(
        self, *, repo_root: Path, allow_v1_6_1_1_2_1_overwrite: bool = False
    ) -> None:
        self.repo_root = repo_root
        self.allow_v1_6_1_1_2_1_overwrite = allow_v1_6_1_1_2_1_overwrite
        self._created_paths: list[Path] = []
        self._preexisting_backups: dict[Path, bytes] = {}
        self._staged_ops: list[tuple[Path, Path]] = []
        self._temp_files: list[Path] = []
        self.committed: bool = False
        self.rolled_back: bool = False
        self.rolled_back_paths: list[str] = []
        self.restored_paths: list[str] = []

    def capture_before_write(self, target: Path) -> None:
        assert_non_historical_write_target(
            target,
            repo_root=self.repo_root,
            allow_v1_6_1_1_2_1_overwrite=self.allow_v1_6_1_1_2_1_overwrite,
        )
        if target not in self._preexisting_backups and target not in self._created_paths:
            if target.exists():
                self._preexisting_backups[target] = target.read_bytes()
            else:
                self._created_paths.append(target)

    def write_ephemeral_text(self, target: Path, content: str) -> None:
        self.capture_before_write(target)
        atomic_write_text(
            target,
            content,
            repo_root=self.repo_root,
            allow_v1_6_1_1_2_1_overwrite=self.allow_v1_6_1_1_2_1_overwrite,
        )

    def write_ephemeral_json(self, target: Path, payload: dict[str, Any]) -> None:
        self.write_ephemeral_text(target, json.dumps(payload, indent=2) + "\n")

    def stage_json(self, target: Path, payload: dict[str, Any]) -> None:
        self.capture_before_write(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_stage = target.with_name(
            f".tx.{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.stage.tmp"
        )
        self._temp_files.append(tmp_stage)
        tmp_stage.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
        self._staged_ops.append((tmp_stage, target))

    def commit_staged(
        self,
        *,
        before_replace_hook: Callable[[Path, int], None] | None = None,
    ) -> list[str]:
        committed_rels: list[str] = []
        for idx, (tmp_stage, target) in enumerate(self._staged_ops):
            assert_non_historical_write_target(
                target,
                repo_root=self.repo_root,
                allow_v1_6_1_1_2_1_overwrite=self.allow_v1_6_1_1_2_1_overwrite,
            )
            if before_replace_hook is not None:
                before_replace_hook(target, idx)
            os.replace(tmp_stage, target)
            committed_rels.append(_rel_or_posix(target, self.repo_root))
        self.committed = True
        self.cleanup_temp_files()
        return committed_rels

    def cleanup_temp_files(self) -> None:
        for tmp_p in reversed(self._temp_files):
            if tmp_p.exists() and tmp_p.is_file():
                tmp_p.unlink(missing_ok=True)

    def rollback(self) -> list[str]:
        if self.rolled_back:
            return list(self.rolled_back_paths)
        self.cleanup_temp_files()
        for p in reversed(self._created_paths):
            if p.exists() and p.is_file():
                p.unlink(missing_ok=True)
                self.rolled_back_paths.append(_rel_or_posix(p, self.repo_root))
        for p, orig_bytes in reversed(list(self._preexisting_backups.items())):
            assert_non_historical_write_target(
                p,
                repo_root=self.repo_root,
                allow_v1_6_1_1_2_1_overwrite=self.allow_v1_6_1_1_2_1_overwrite,
            )
            p.parent.mkdir(parents=True, exist_ok=True)
            restore_tmp = p.with_name(
                f".tx.{p.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.restore.tmp"
            )
            replaced = False
            try:
                restore_tmp.write_bytes(orig_bytes)
                os.replace(restore_tmp, p)
                replaced = True
            finally:
                if not replaced and restore_tmp.exists():
                    restore_tmp.unlink(missing_ok=True)
            self.restored_paths.append(_rel_or_posix(p, self.repo_root))
        self.rolled_back = True
        self.committed = False
        return list(self.rolled_back_paths)


_ALLOWED_EXECUTION_MODES: frozenset[str] = frozenset({"verify", "diagnostic", "prepare"})


def _resolve_execution_mode(
    *,
    mode: Literal["verify", "diagnostic", "prepare"] | None,
    prepare_uncommitted_outputs: bool,
    diagnostic_only: bool,
) -> Literal["verify", "diagnostic", "prepare"]:
    """Validate and resolve the explicit pipeline execution mode contract.

    Resolved modes:
    - ``verify``: Fail-closed gate verification; rejects non-PASS, rolls back staged artifacts.
    - ``diagnostic``: Non-throwing after schema/immutability checks; rolls back temp files, never
      publishes PASS certificates.
    - ``prepare``: Two-phase setup keeping the 4 freeze-input files iff preparation succeeds cleanly
      without overwriting conflicting existing files.

    Rejected combinations (raise ``SecurityViolationError`` with ``INVALID_EXECUTION_MODE``):
    - ``prepare_uncommitted_outputs=True`` combined with ``diagnostic_only=True``.
    - Any unknown/non-string ``mode`` outside ``{'verify', 'diagnostic', 'prepare'}``.
    - ``mode='verify'`` combined with ``prepare_uncommitted_outputs=True`` or
      ``diagnostic_only=True``.
    - ``mode='prepare'`` combined with ``diagnostic_only=True``.
    - ``mode='diagnostic'`` combined with ``prepare_uncommitted_outputs=True``.
    """
    if prepare_uncommitted_outputs and diagnostic_only:
        raise SecurityViolationError(
            "Invalid execution mode: cannot combine prepare mode with diagnostic_only=True.",
            code="INVALID_EXECUTION_MODE",
        )
    if mode is not None:
        if not isinstance(mode, str) or mode not in _ALLOWED_EXECUTION_MODES:
            raise SecurityViolationError(
                f"Invalid execution mode {mode!r}; expected one of "
                f"{sorted(_ALLOWED_EXECUTION_MODES)}.",
                code="INVALID_EXECUTION_MODE",
                details={"mode": mode},
            )
        if mode == "verify" and (prepare_uncommitted_outputs or diagnostic_only):
            raise SecurityViolationError(
                "Invalid execution mode: mode='verify' conflicts with "
                "prepare_uncommitted_outputs=True or diagnostic_only=True.",
                code="INVALID_EXECUTION_MODE",
                details={
                    "mode": mode,
                    "prepare_uncommitted_outputs": prepare_uncommitted_outputs,
                    "diagnostic_only": diagnostic_only,
                },
            )
        if mode == "prepare" and diagnostic_only:
            raise SecurityViolationError(
                "Invalid execution mode: mode='prepare' conflicts with diagnostic_only=True.",
                code="INVALID_EXECUTION_MODE",
                details={"mode": mode, "diagnostic_only": diagnostic_only},
            )
        if mode == "diagnostic" and prepare_uncommitted_outputs:
            raise SecurityViolationError(
                "Invalid execution mode: mode='diagnostic' conflicts with "
                "prepare_uncommitted_outputs=True.",
                code="INVALID_EXECUTION_MODE",
                details={
                    "mode": mode,
                    "prepare_uncommitted_outputs": prepare_uncommitted_outputs,
                },
            )
        return mode
    if prepare_uncommitted_outputs:
        return "prepare"
    if diagnostic_only:
        return "diagnostic"
    return "verify"


def _normalize_completeness_audit_for_parity(
    obj: dict[str, Any],
    completeness_manifest: CompleteFreezeManifest | None,
) -> dict[str, Any]:
    """Allow safe cross-OS EOL telemetry differences only for canonical_lf_text artifacts.

    Never ignores raw diffs on exact_bytes/data/binary paths, hash_mismatches,
    unexpected binary transformations, or symlink entries.
    """
    if completeness_manifest is None:
        return obj
    if not (
        obj.get("completeness_passed") is True
        and obj.get("hash_mismatches") == []
        and obj.get("unexpected_binary_transformations") == []
        and obj.get("non_regular_working_tree_entries") == []
    ):
        return obj
    manifest_modes = {
        a.relative_path: a.eol_mode for a in completeness_manifest.artifacts
    }
    raw_diffs = obj.get("raw_hash_cross_eol_diffs", [])
    if isinstance(raw_diffs, list) and all(
        isinstance(p, str) and manifest_modes.get(p) == "canonical_lf_text"
        for p in raw_diffs
    ):
        normalized = dict(obj)
        normalized["raw_hash_cross_eol_diffs"] = []
        return normalized
    return obj


def _verify_existing_candidate_json(
    path: Path,
    expected_payload: dict[str, Any],
    *,
    kind: str,
    model_cls: type[Any] | None = None,
    completeness_manifest: CompleteFreezeManifest | None = None,
) -> dict[str, Any]:
    """Verify pre-existing candidate JSON matches recomputed output without modifying it."""
    try:
        raw = path.read_text(encoding="utf-8")
        disk_obj = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LeakageDetectedError(
            f"Pre-existing {kind} candidate '{path.name}' is unreadable or invalid JSON",
            details={
                "error_code": "PREPARE_CANDIDATE_CONFLICT",
                "artifact": path.name,
                "reason": str(exc),
            },
        ) from exc
    if not isinstance(disk_obj, dict):
        raise LeakageDetectedError(
            f"Pre-existing {kind} candidate '{path.name}' must be a JSON object",
            details={"error_code": "PREPARE_CANDIDATE_CONFLICT", "artifact": path.name},
        )
    if model_cls is not None:
        try:
            validated = model_cls.model_validate(disk_obj)
            disk_cmp = validated.model_dump(mode="json")
        except Exception as exc:
            raise LeakageDetectedError(
                f"Pre-existing {kind} candidate '{path.name}' failed schema validation",
                details={
                    "error_code": "PREPARE_CANDIDATE_CONFLICT",
                    "artifact": path.name,
                    "reason": str(exc),
                },
            ) from exc
    else:
        disk_cmp = disk_obj
    if completeness_manifest is not None:
        disk_cmp = _normalize_completeness_audit_for_parity(disk_cmp, completeness_manifest)
        exp_cmp = _normalize_completeness_audit_for_parity(
            expected_payload, completeness_manifest
        )
    else:
        exp_cmp = expected_payload
    if _strip_ephemeral_timestamps(disk_cmp) != _strip_ephemeral_timestamps(exp_cmp):
        raise LeakageDetectedError(
            f"Pre-existing {kind} candidate '{path.name}' conflicts with computed output "
            "(refusing to overwrite silently)",
            details={
                "error_code": "PREPARE_CANDIDATE_CONFLICT",
                "artifact": path.name,
            },
        )
    return disk_obj


def _run_hardening_pipeline(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    output_version: str = "v1.6.1.1.2.1",
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
    _certificate_commit_hook: Callable[[Path, int], None] | None = None,
) -> dict[str, Any]:
    """Execute ordered hardening pipeline inside a single transactional rollback boundary.

    Modes:
    - ``verify`` (default): Strictly fail-closed. Non-PASS outcomes always roll back newly
      created artifacts, restore any modified pre-existing files, publish zero certificates,
      and raise ``LeakageDetectedError`` even if ``fail_on_reconciliation_failure=False`` or
      ``require_git_index_verification=False`` was passed.
    - ``diagnostic`` (``diagnostic_only=True``): Non-throwing after strict Steps 1-3 input
      validation. Rolls back all staged candidate artifacts, publishes zero certificates, and
      never reports PASS when ``require_git_index_verification=False``.
    - ``prepare`` (via ``prepare_v1_6_1_1_2_1_freeze_inputs``): Intentional two-phase setup
      that keeps only the 4 freeze-input files on success (``NOT_VERIFIED``) and rolls back
      cleanly if any preparation step fails. Never publishes summary/reconciliation files.
    """
    execution_mode = _resolve_execution_mode(
        mode=mode,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
    )
    _validate_bootstrap_params(
        n_resamples=bootstrap_resamples,
        seed=bootstrap_seed,
        min_clusters_for_inference=min_clusters_for_inference,
        confidence_level=confidence_level,
    )
    execution_sequence: list[str] = []
    manifests = repo_root / "data" / "manifests"
    dev_jsonl = repo_root / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_jsonl = repo_root / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    v16_freeze = manifests / "tracebench_v1_6_freeze_manifest.json"
    v161_freeze = manifests / "tracebench_v1_6_1_complete_freeze_manifest.json"
    v1611_freeze = manifests / "tracebench_v1_6_1_1_complete_freeze_manifest.json"
    v16111_freeze = manifests / "tracebench_v1_6_1_1_1_complete_freeze_manifest.json"
    v16112_freeze = manifests / "tracebench_v1_6_1_1_2_complete_freeze_manifest.json"
    v161121_freeze = manifests / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    pred_path = manifests / "predictions_v1_6_1_frozen_baseline.json"

    ver_slug = output_version.replace(".", "_")
    summary_name_map = {
        "v1.6.1.1": "m003_7_1_1_remediation_summary.json",
        "v1.6.1.1.1": "m003_7_1_1_1_remediation_summary.json",
        "v1.6.1.1.2": "m003_7_1_1_2_remediation_summary.json",
        "v1.6.1.1.2.1": "m003_7_1_1_2_1_remediation_summary.json",
        "v1.6.1.1.2.4": "m003_7_1_1_2_4_remediation_summary.json",
    }
    cluster_path = manifests / f"cluster_uncertainty_{ver_slug}.json"
    indep_path = manifests / f"independent_eval_{ver_slug}.json"
    summary_path = manifests / summary_name_map.get(
        output_version, f"m003_7_1_1_2_1_remediation_summary_{ver_slug}.json"
    )
    freeze_path = manifests / f"tracebench_{ver_slug}_complete_freeze_manifest.json"
    audit_path = manifests / f"manifest_completeness_audit_{ver_slug}.json"
    reconcile_path = manifests / f"git_manifest_reconciliation_{ver_slug}.json"
    cert_exclusions = (
        SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES
        if output_version == "v1.6.1.1.2.4"
        else (
            SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES
            if output_version == "v1.6.1.1.2.1"
            else (
                SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES
                if output_version == "v1.6.1.1.2"
                else frozenset(
                    {
                        _rel_or_posix(freeze_path, repo_root),
                        _rel_or_posix(audit_path, repo_root),
                        _rel_or_posix(reconcile_path, repo_root),
                        _rel_or_posix(summary_path, repo_root),
                    }
                )
            )
        )
    )

    allow_v161121_self_write = output_version == "v1.6.1.1.2.1"
    assert_non_historical_write_target(
        summary_path, repo_root=repo_root, allow_v1_6_1_1_2_1_overwrite=allow_v161121_self_write
    )
    assert_non_historical_write_target(
        reconcile_path, repo_root=repo_root, allow_v1_6_1_1_2_1_overwrite=allow_v161121_self_write
    )

    tx = _ArtifactPublicationTransaction(
        repo_root=repo_root, allow_v1_6_1_1_2_1_overwrite=allow_v161121_self_write
    )
    try:
        # Step 1-3: Single strict validation boundary BEFORE S1 runs
        execution_sequence.append("1_load_frozen_labels_and_predictions")
        preserved_targets = (
            ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES
            if output_version == "v1.6.1.1.2.4"
            else ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES
        )
        pre_digests = _snapshot_preserved_digests(repo_root, paths=preserved_targets)

        execution_sequence.append("2_validate_prediction_structure_and_row_schemas")
        execution_sequence.append("3_verify_label_identity_completeness_and_parity")
        labels_by_id, predictions, prediction_rows = validate_and_verify_predictions(
            dev_jsonl_path=dev_jsonl,
            test_jsonl_path=test_jsonl,
            predictions_path=pred_path,
            allow_empty_vs_nonempty_value_error=False,
        )
        verify_heldout_freeze(
            v16_freeze,
            dev_jsonl_path=dev_jsonl,
            test_jsonl_path=test_jsonl,
            repo_root=repo_root,
        )

        # Step 4: Verify preserved historical snapshots (distinct from current-version rec)
        execution_sequence.append("4_verify_preserved_historical_snapshots")
        v161_snap, _v161_code_deltas, v161_snap_status = (
            _audit_preserved_snapshot_non_code_integrity(
                repo_root=repo_root,
                snapshot_manifest_path=v161_freeze,
                snapshot_version="v1.6.1",
                excluded_paths=SELF_REFERENTIAL_V1_6_1_CERTIFICATES | cert_exclusions,
                allowed_code_prefixes=("packages/",),
                audit_version=output_version,
                require_git_index_verification=require_git_index_verification,
            )
        )
        v1611_snap, _v1611_code_deltas, v1611_snap_status = (
            _audit_preserved_snapshot_non_code_integrity(
                repo_root=repo_root,
                snapshot_manifest_path=v1611_freeze,
                snapshot_version="v1.6.1.1",
                excluded_paths=SELF_REFERENTIAL_V1_6_1_1_CERTIFICATES | cert_exclusions,
                allowed_code_prefixes=("packages/", "scripts/"),
                audit_version=output_version,
                require_git_index_verification=require_git_index_verification,
            )
        )
        v16111_snap, _v16111_code_deltas, v16111_snap_status = (
            _audit_preserved_snapshot_non_code_integrity(
                repo_root=repo_root,
                snapshot_manifest_path=v16111_freeze,
                snapshot_version="v1.6.1.1.1",
                excluded_paths=SELF_REFERENTIAL_V1_6_1_1_1_CERTIFICATES | cert_exclusions,
                allowed_code_prefixes=("packages/", "scripts/"),
                audit_version=output_version,
                require_git_index_verification=require_git_index_verification,
            )
        )
        v16112_snap, v16112_code_deltas, v16112_snap_status = (
            _audit_preserved_snapshot_non_code_integrity(
                repo_root=repo_root,
                snapshot_manifest_path=v16112_freeze,
                snapshot_version="v1.6.1.1.2",
                excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES | cert_exclusions,
                allowed_code_prefixes=("packages/", "scripts/"),
                audit_version=output_version,
                require_git_index_verification=require_git_index_verification,
            )
        )
        v161121_snap: dict[str, Any] | None = None
        v161121_code_deltas: list[str] = []
        v161121_snap_status = "NOT_APPLICABLE"
        if output_version == "v1.6.1.1.2.4":
            v161121_snap, v161121_code_deltas, v161121_snap_status = (
                _audit_preserved_snapshot_non_code_integrity(
                    repo_root=repo_root,
                    snapshot_manifest_path=v161121_freeze,
                    snapshot_version="v1.6.1.1.2.1",
                    excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES | cert_exclusions,
                    allowed_code_prefixes=("packages/", "scripts/"),
                    audit_version=output_version,
                    require_git_index_verification=require_git_index_verification,
                )
            )

        # Step 5-6: Compute S1 cluster stats & S2 independent eval strictly in memory
        execution_sequence.append("5_generate_s1_cluster_statistics")
        s1_cluster = build_cluster_uncertainty_v1_6_1_1(
            predictions,
            historical_cluster_eval_path=manifests / "cluster_aware_eval_v1_6_1.json",
            output_path=None,
            bootstrap_resamples=bootstrap_resamples,
            bootstrap_seed=bootstrap_seed,
            confidence_level=confidence_level,
            min_clusters_for_inference=min_clusters_for_inference,
            repo_root=repo_root,
            report_version=output_version,
            labels_by_id=labels_by_id,
        )

        execution_sequence.append("6_generate_s2_independent_evaluation")
        s2_indep = run_independent_evaluator(
            dev_jsonl_path=dev_jsonl,
            test_jsonl_path=test_jsonl,
            predictions_path=pred_path,
            reference_reports={
                "all": manifests / "eval_report_v1_6.json",
                "dev_train": manifests / "eval_report_v1_6_dev_train.json",
                "dev_val": manifests / "eval_report_v1_6_dev_val.json",
                "test_quarantined": manifests / "eval_report_v1_6_test_quarantined.json",
            },
            output_path=None,
            repo_root=repo_root,
            report_version=output_version,
            prevalidated_data=(labels_by_id, prediction_rows),
        )
        if not s2_indep["all_reference_parity_verified"]:
            raise LeakageDetectedError(
                "Independent evaluator parity verification failed",
                details={"reference_v1_6_comparison": s2_indep["reference_v1_6_comparison"]},
            )

        # Step 7-8: Verify sealed inputs OR non-clobbering prepare/stage inside transaction tx
        execution_sequence.append("7_stage_or_verify_versioned_data_and_freeze_manifest")
        candidate_paths = (cluster_path, indep_path, freeze_path, audit_path)
        pre_existing_candidates = [p for p in candidate_paths if p.exists()]
        sealed_already_present = (
            execution_mode != "prepare"
            and cluster_path.exists()
            and indep_path.exists()
            and freeze_path.exists()
        )
        if sealed_already_present:
            s1_cluster = _verify_existing_candidate_json(
                cluster_path, s1_cluster, kind="sealed S1"
            )
            s2_indep = _verify_existing_candidate_json(
                indep_path, s2_indep, kind="sealed S2"
            )
            try:
                sealed_manifest = CompleteFreezeManifest.model_validate_json(
                    freeze_path.read_text(encoding="utf-8")
                )
            except Exception as exc:
                raise LeakageDetectedError(
                    f"Sealed freeze manifest '{freeze_path.name}' failed schema validation",
                    details={"artifact": freeze_path.name, "reason": str(exc)},
                ) from exc
            execution_sequence.append("8_audit_current_version_manifest_completeness")
            sealed_completeness = audit_complete_freeze_manifest(
                freeze_path,
                repo_root=repo_root,
                output_path=None,
                fail_on_incomplete=True,
                excluded_paths=cert_exclusions,
            )
            if audit_path.exists():
                _verify_existing_candidate_json(
                    audit_path,
                    sealed_completeness.model_dump(mode="json"),
                    kind="sealed completeness audit",
                    model_cls=ManifestCompletenessAuditReport,
                    completeness_manifest=sealed_manifest,
                )
        else:
            # Pre-check pre-existing S1/S2 & schema validity BEFORE writing any missing file!
            if cluster_path.exists():
                s1_cluster = _verify_existing_candidate_json(
                    cluster_path, s1_cluster, kind="S1 cluster"
                )
            if indep_path.exists():
                s2_indep = _verify_existing_candidate_json(
                    indep_path, s2_indep, kind="S2 independent eval"
                )
            parent_for_seal = (
                v161121_freeze
                if v161121_freeze.exists() and output_version == "v1.6.1.1.2.4"
                else (
                    v16112_freeze
                    if v16112_freeze.exists() and output_version != "v1.6.1.1.2"
                    else (
                        v16111_freeze
                        if v16111_freeze.exists()
                        else (
                            v1611_freeze
                            if v1611_freeze.exists()
                            else (v161_freeze if v161_freeze.exists() else v16_freeze)
                        )
                    )
                )
            )
            parent_ver = (
                "v1.6.1.1.2.1"
                if v161121_freeze.exists() and output_version == "v1.6.1.1.2.4"
                else (
                    "v1.6.1.1.2"
                    if v16112_freeze.exists() and output_version != "v1.6.1.1.2"
                    else (
                        "v1.6.1.1.1"
                        if v16111_freeze.exists()
                        else (
                            "v1.6.1.1"
                            if v1611_freeze.exists()
                            else ("v1.6.1" if v161_freeze.exists() else "v1.6")
                        )
                    )
                )
            )
            if freeze_path.exists():
                try:
                    existing_freeze_obj = json.loads(freeze_path.read_text(encoding="utf-8"))
                    CompleteFreezeManifest.model_validate(existing_freeze_obj)
                except Exception as exc:
                    raise LeakageDetectedError(
                        f"Pre-existing complete freeze manifest '{freeze_path.name}' is invalid",
                        details={
                            "error_code": "PREPARE_CANDIDATE_CONFLICT",
                            "artifact": freeze_path.name,
                            "reason": str(exc),
                        },
                    ) from exc
                if cluster_path.exists() and indep_path.exists():
                    precomputed_manifest = build_complete_freeze_manifest_v1_6_1(
                        repo_root=repo_root,
                        parent_freeze_path=parent_for_seal,
                        output_path=None,
                        include_historical_pins=include_historical_pins,
                        freeze_version=output_version,
                        parent_freeze_version=parent_ver,
                        excluded_paths=cert_exclusions,
                        pinned_paths=HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
                    )
                    _verify_existing_candidate_json(
                        freeze_path,
                        precomputed_manifest.model_dump(mode="json"),
                        kind="complete freeze manifest",
                        model_cls=CompleteFreezeManifest,
                    )
            if audit_path.exists():
                try:
                    existing_audit_obj = json.loads(audit_path.read_text(encoding="utf-8"))
                    ManifestCompletenessAuditReport.model_validate(existing_audit_obj)
                except Exception as exc:
                    raise LeakageDetectedError(
                        f"Pre-existing completeness audit '{audit_path.name}' is invalid",
                        details={
                            "error_code": "PREPARE_CANDIDATE_CONFLICT",
                            "artifact": audit_path.name,
                            "reason": str(exc),
                        },
                    ) from exc
                if freeze_path.exists() and cluster_path.exists() and indep_path.exists():
                    pre_manifest_for_audit = CompleteFreezeManifest.model_validate_json(
                        freeze_path.read_text(encoding="utf-8")
                    )
                    precomputed_audit = audit_complete_freeze_manifest(
                        freeze_path,
                        repo_root=repo_root,
                        output_path=None,
                        fail_on_incomplete=True,
                        excluded_paths=cert_exclusions,
                    )
                    _verify_existing_candidate_json(
                        audit_path,
                        precomputed_audit.model_dump(mode="json"),
                        kind="manifest completeness audit",
                        model_cls=ManifestCompletenessAuditReport,
                        completeness_manifest=pre_manifest_for_audit,
                    )

            # Write ONLY missing S1/S2 candidates (preserving existing files byte-for-byte)
            if not cluster_path.exists():
                tx.write_ephemeral_json(cluster_path, s1_cluster)
            if not indep_path.exists():
                tx.write_ephemeral_json(indep_path, s2_indep)

            sealed_manifest = build_complete_freeze_manifest_v1_6_1(
                repo_root=repo_root,
                parent_freeze_path=parent_for_seal,
                output_path=None,
                include_historical_pins=include_historical_pins,
                freeze_version=output_version,
                parent_freeze_version=parent_ver,
                excluded_paths=cert_exclusions,
                pinned_paths=HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
            )
            if freeze_path.exists():
                _verify_existing_candidate_json(
                    freeze_path,
                    sealed_manifest.model_dump(mode="json"),
                    kind="complete freeze manifest",
                    model_cls=CompleteFreezeManifest,
                )
            else:
                tx.write_ephemeral_text(
                    freeze_path, sealed_manifest.model_dump_json(indent=2) + "\n"
                )

            execution_sequence.append("8_audit_current_version_manifest_completeness")
            sealed_completeness = audit_complete_freeze_manifest(
                freeze_path,
                repo_root=repo_root,
                output_path=None,
                fail_on_incomplete=True,
                excluded_paths=cert_exclusions,
            )
            if audit_path.exists():
                _verify_existing_candidate_json(
                    audit_path,
                    sealed_completeness.model_dump(mode="json"),
                    kind="manifest completeness audit",
                    model_cls=ManifestCompletenessAuditReport,
                    completeness_manifest=sealed_manifest,
                )
            else:
                tx.write_ephemeral_text(
                    audit_path, sealed_completeness.model_dump_json(indent=2) + "\n"
                )

        # Step 9: Current-version live Git-index blob reconciliation AFTER freeze_path exists
        execution_sequence.append("9_perform_current_version_git_index_reconciliation")
        reconciliation_bundle: dict[str, Any] = {
            "audit_version": output_version,
            "generated_at": datetime.now(UTC).isoformat(),
            "declared_freeze_scope_categories": list(COMPLETE_FREEZE_CATEGORIES),
        }
        if v161121_snap is not None:
            reconciliation_bundle["preserved_v1_6_1_1_2_1_snapshot_reconciliation"] = v161121_snap
        if v16112_snap is not None:
            reconciliation_bundle["preserved_v1_6_1_1_2_snapshot_reconciliation"] = v16112_snap
        if v16111_snap is not None:
            reconciliation_bundle["preserved_v1_6_1_1_1_snapshot_reconciliation"] = v16111_snap
        if v1611_snap is not None:
            reconciliation_bundle["preserved_v1_6_1_1_snapshot_reconciliation"] = v1611_snap
        if v161_snap is not None:
            reconciliation_bundle["preserved_v1_6_1_733_snapshot_reconciliation"] = v161_snap

        if execution_mode == "prepare":
            reconciliation_bundle["verification_status"] = "NOT_VERIFIED"
            reconciliation_bundle["reconciliation_passed"] = False
            reconciliation_bundle["live_reconciliation"] = {
                "audit_version": output_version,
                "verification_status": "NOT_VERIFIED",
                "path_inventory_verified": False,
                "git_index_content_verified": False,
                "working_tree_content_verified": False,
                "manifest_content_verified": False,
                "reconciliation_passed": False,
                "failure_reasons": ["UNCOMMITTED_PREPARE_MODE_NOT_RECONCILED"],
            }
            execution_sequence.append("10_verify_immutable_historical_artifacts")
            _verify_preserved_digests_unchanged(repo_root, pre_digests)
            tx.committed = True
            return {
                "mode": "prepare",
                "output_version": output_version,
                "verification_status": "NOT_VERIFIED",
                "git_index_verification_status": "NOT_VERIFIED",
                "reconciliation_passed": False,
                "certificates_published": False,
                "rollback_executed": False,
                "cleanup_executed": False,
                "rolled_back_paths": [],
                "preserved_existing_candidates": sorted(
                    _rel_or_posix(p, repo_root) for p in pre_existing_candidates
                ),
                "created_candidates": sorted(
                    _rel_or_posix(p, repo_root) for p in tx._created_paths
                ),
                "execution_sequence": execution_sequence,
                "s1_cluster_uncertainty": s1_cluster,
                "s2_independent_eval": s2_indep,
                "complete_freeze_manifest": sealed_manifest.model_dump(mode="json"),
                "manifest_completeness_audit": sealed_completeness.model_dump(mode="json"),
                "reconciliation_bundle": reconciliation_bundle,
                "preserved_artifact_digests": pre_digests,
            }

        live_failure_reasons: list[str]
        if not require_git_index_verification:
            git_status = "NOT_VERIFIED"
            overall_status = "NOT_VERIFIED"
            reconciliation_passed = False
            live_failure_reasons = ["GIT_INDEX_VERIFICATION_DISABLED"]
            reconciliation_bundle["verification_status"] = "NOT_VERIFIED"
            reconciliation_bundle["reconciliation_passed"] = False
            reconciliation_bundle["live_reconciliation"] = {
                "audit_version": output_version,
                "verification_status": "NOT_VERIFIED",
                "path_inventory_verified": False,
                "git_index_content_verified": False,
                "working_tree_content_verified": False,
                "manifest_content_verified": False,
                "reconciliation_passed": False,
                "failure_reasons": live_failure_reasons,
            }
        else:
            # Always evaluate reconciliation report completely first so full diagnostics remain
            # available after the single transaction rollback boundary decides PASS vs non-PASS.
            live_reconcile = reconcile_git_index_and_freeze_manifest(
                freeze_path,
                repo_root=repo_root,
                excluded_paths=cert_exclusions,
                fail_on_disagreement=False,
                audit_version=output_version,
            )
            reconciliation_bundle["verification_status"] = live_reconcile.verification_status
            reconciliation_bundle["reconciliation_passed"] = live_reconcile.reconciliation_passed
            reconciliation_bundle["live_reconciliation"] = live_reconcile.model_dump(mode="json")
            git_status = live_reconcile.verification_status
            reconciliation_passed = live_reconcile.reconciliation_passed
            live_failure_reasons = list(live_reconcile.failure_reasons)
            overall_status = (
                "PASS" if reconciliation_passed else live_reconcile.verification_status
            )

        # Step 10: Re-verify all immutable historical artifacts unchanged
        execution_sequence.append("10_verify_immutable_historical_artifacts")
        _verify_preserved_digests_unchanged(repo_root, pre_digests)

        # Prepare diagnostic/summary view in memory before checking gate outcome
        preserved_v161_digests = {
            rel: sha256_hex((repo_root / rel).read_bytes())
            for rel in V1_6_1_IMMUTABLE_FILES
            if (repo_root / rel).exists()
        }
        preserved_v1611_digests = {
            rel: sha256_hex((repo_root / rel).read_bytes())
            for rel in V1_6_1_1_IMMUTABLE_FILES
            if (repo_root / rel).exists()
        }
        preserved_v16111_digests = {
            rel: sha256_hex((repo_root / rel).read_bytes())
            for rel in V1_6_1_1_1_IMMUTABLE_FILES
            if (repo_root / rel).exists()
        }
        preserved_v16112_digests = {
            rel: sha256_hex((repo_root / rel).read_bytes())
            for rel in V1_6_1_1_2_IMMUTABLE_FILES
            if (repo_root / rel).exists()
        }
        preserved_v161121_digests = (
            {
                rel: sha256_hex((repo_root / rel).read_bytes())
                for rel in V1_6_1_1_2_1_IMMUTABLE_FILES
                if (repo_root / rel).exists()
            }
            if output_version == "v1.6.1.1.2.4"
            else {}
        )
        test_spec_inf = s1_cluster["test_quarantined"]["clustering_dimensions"]["spec_pair"][
            "cluster_weighted_breaking_consumer_impact_recall"
        ]["inferential_cluster_bootstrap"]
        stat_status = (
            "INCONCLUSIVE_ON_SMALL_HELD_OUT_CLUSTERS"
            if test_spec_inf.get("inconclusive")
            else "SUFFICIENT"
        )

        summary_payload: dict[str, Any] = {
            "remediation_version": output_version,
            "parent_remediation_version": (
                "v1.6.1.1.2.1"
                if output_version == "v1.6.1.1.2.4"
                else ("v1.6.1.1.2" if output_version == "v1.6.1.1.2.1" else "v1.6.1.1.1")
            ),
            "generated_at": datetime.now(UTC).isoformat(),
            "verification_status": overall_status,
            "git_index_verification_status": git_status,
            "git_index_reconciliation_passed": reconciliation_passed,
            "statistical_inference_status": stat_status,
            "model_training_gate": "NO-GO / FROZEN",
            "m003_8_status": "BLOCKED",
            "recommended_inference_mode": "DeterministicOnlyProvider",
            "budget_spent_inr": 0,
            "execution_sequence": execution_sequence,
            "preserved_v1_6_1_file_digests": preserved_v161_digests,
            "preserved_v1_6_1_1_file_digests": preserved_v1611_digests,
            "preserved_v1_6_1_1_1_file_digests": preserved_v16111_digests,
            "preserved_v1_6_1_1_2_file_digests": preserved_v16112_digests,
            "historical_v1_0_to_v1_6_files_verified": len(
                HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES
            ),
            "preserved_pre_m003_7_1_1_2_1_files_verified": len(
                ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES
            ),
            "s1_cluster_uncertainty": {
                "method": "nonparametric_cluster_percentile_bootstrap",
                "n_resamples": bootstrap_resamples,
                "seed": bootstrap_seed,
                "confidence_level": confidence_level,
                "min_clusters_heuristic": min_clusters_for_inference,
                "all_spec_pair_breaking_recall": s1_cluster["all_records"][
                    "clustering_dimensions"
                ]["spec_pair"]["cluster_weighted_breaking_consumer_impact_recall"],
                "test_spec_pair_breaking_recall": s1_cluster["test_quarantined"][
                    "clustering_dimensions"
                ]["spec_pair"]["cluster_weighted_breaking_consumer_impact_recall"],
                "test_source_breaking_recall": s1_cluster["test_quarantined"][
                    "clustering_dimensions"
                ]["consumer_source_sha256"]["cluster_weighted_breaking_consumer_impact_recall"],
            },
            "s2_strict_validation": s2_indep["input_schema_validation"],
            "s2_reference_parity_verified": s2_indep["all_reference_parity_verified"],
        }
        summary_payload["s3_preserved_snapshots_status"] = {
            "v1_6_1_status": v161_snap_status,
            "v1_6_1_non_code_hash_mismatches": [],
            "v1_6_1_1_status": v1611_snap_status,
            "v1_6_1_1_non_code_hash_mismatches": [],
            "v1_6_1_1_1_status": v16111_snap_status,
            "v1_6_1_1_1_non_code_hash_mismatches": [],
            "v1_6_1_1_2_status": v16112_snap_status,
            "v1_6_1_1_2_non_code_hash_mismatches": [],
            "code_modules_updated_vs_v1_6_1_1_2": v16112_code_deltas,
        }
        if output_version == "v1.6.1.1.2.4":
            summary_payload["preserved_v1_6_1_1_2_1_file_digests"] = preserved_v161121_digests
            summary_payload["preserved_pre_m003_7_1_1_2_4_files_verified"] = len(pre_digests)
            summary_payload["s3_preserved_snapshots_status"]["v1_6_1_1_2_1_status"] = (
                v161121_snap_status
            )
            summary_payload["s3_preserved_snapshots_status"][
                "v1_6_1_1_2_1_non_code_hash_mismatches"
            ] = []
            summary_payload["s3_preserved_snapshots_status"][
                "code_modules_updated_vs_v1_6_1_1_2_1"
            ] = v161121_code_deltas
        summary_payload["s3_live_reconciliation"] = reconciliation_bundle["live_reconciliation"]

        # Single exit/rollback boundary for diagnostic vs verify modes:
        if execution_mode == "diagnostic":
            rolled_back_paths = tx.rollback()
            return {
                "mode": "diagnostic",
                "diagnostic_only": True,
                "output_version": output_version,
                "verification_status": overall_status,
                "git_index_verification_status": git_status,
                "reconciliation_passed": reconciliation_passed,
                "certificates_published": False,
                "rollback_executed": True,
                "rolled_back_paths": rolled_back_paths,
                "restored_paths": list(tx.restored_paths),
                "failure_reasons": live_failure_reasons,
                "execution_sequence": execution_sequence,
                "s1_cluster_uncertainty": s1_cluster,
                "s2_independent_eval": s2_indep,
                "summary": summary_payload,
                "complete_freeze_manifest": sealed_manifest.model_dump(mode="json"),
                "manifest_completeness_audit": sealed_completeness.model_dump(mode="json"),
                "reconciliation_bundle": reconciliation_bundle,
                "preserved_artifact_digests": pre_digests,
            }

        # Verify mode MUST fail closed on ANY non-PASS outcome, even if legacy
        # fail_on_reconciliation_failure=False or require_git_index_verification=False.
        if overall_status != "PASS":
            rolled_back_paths = tx.rollback()
            raise LeakageDetectedError(
                f"Verification gate failed closed (status={overall_status}); "
                "all candidate artifacts rolled back.",
                details={
                    "mode": "verify",
                    "verification_status": overall_status,
                    "git_index_verification_status": git_status,
                    "reconciliation_passed": False,
                    "certificates_published": False,
                    "rollback_executed": True,
                    "rolled_back_paths": rolled_back_paths,
                    "restored_paths": list(tx.restored_paths),
                    "failure_reasons": live_failure_reasons,
                    "fail_on_reconciliation_failure_bypass_rejected": (
                        not fail_on_reconciliation_failure
                    ),
                    "reconciliation_summary": reconciliation_bundle.get("live_reconciliation"),
                },
            )

        # Step 11: Stage both certificates and commit atomically ONLY when verification PASSES
        execution_sequence.append("11_publish_verified_summary_and_certificates")
        tx.stage_json(reconcile_path, reconciliation_bundle)
        tx.stage_json(summary_path, summary_payload)
        published_paths = tx.commit_staged(before_replace_hook=_certificate_commit_hook)

        return {
            "mode": "verify",
            "diagnostic_only": False,
            "output_version": output_version,
            "verification_status": "PASS",
            "git_index_verification_status": git_status,
            "reconciliation_passed": True,
            "certificates_published": True,
            "published_paths": published_paths,
            "rollback_executed": False,
            "rolled_back_paths": [],
            "execution_sequence": execution_sequence,
            "s1_cluster_uncertainty": s1_cluster,
            "s2_independent_eval": s2_indep,
            "summary": summary_payload,
            "complete_freeze_manifest": sealed_manifest.model_dump(mode="json"),
            "manifest_completeness_audit": sealed_completeness.model_dump(mode="json"),
            "reconciliation_bundle": reconciliation_bundle,
            "preserved_artifact_digests": pre_digests,
        }
    except Exception:
        tx.rollback()
        raise


def prepare_v1_6_1_1_2_freeze_inputs(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    include_historical_pins: bool = True,
    output_version: str = "v1.6.1.1.2.1",
) -> dict[str, Any]:
    """Generate uncommitted freeze-input candidates prior to Git commit (NOT_VERIFIED)."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version=output_version,
        require_git_index_verification=False,
        fail_on_reconciliation_failure=False,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=True,
        mode="prepare",
    )


def prepare_v1_6_1_1_2_1_freeze_inputs(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    include_historical_pins: bool = True,
) -> dict[str, Any]:
    """Generate v1.6.1.1.2.1 data outputs and freeze manifest prior to Git commit."""
    return prepare_v1_6_1_1_2_freeze_inputs(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        include_historical_pins=include_historical_pins,
        output_version="v1.6.1.1.2.1",
    )


def prepare_v1_6_1_1_2_4_freeze_inputs(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    include_historical_pins: bool = True,
) -> dict[str, Any]:
    """Generate v1.6.1.1.2.4 data outputs and freeze manifest prior to Git commit."""
    return prepare_v1_6_1_1_2_freeze_inputs(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        include_historical_pins=include_historical_pins,
        output_version="v1.6.1.1.2.4",
    )


def _reconcile_version_only(
    *,
    repo_root: Path,
    version: str,
    freeze_path: Path,
    excluded_paths: frozenset[str],
    output_path: Path | None,
    require_git_index_verification: bool,
    fail_on_disagreement: bool,
    diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Fail-closed reconciliation helper for sealed freeze certificates."""
    manifests = repo_root / "data" / "manifests"
    preserved_paths = (
        ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES
        if version == "v1.6.1.1.2.4"
        else ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES
    )
    allow_v161121_self_write = version == "v1.6.1.1.2.1"
    pre_digests = _snapshot_preserved_digests(repo_root, paths=preserved_paths)

    if output_path is not None:
        assert_non_historical_write_target(
            output_path,
            repo_root=repo_root,
            allow_v1_6_1_1_2_1_overwrite=allow_v161121_self_write,
        )

    if not require_git_index_verification:
        if not diagnostic_only:
            raise LeakageDetectedError(
                "Git-index verification disabled in reconciliation gate "
                "(verification_status=NOT_VERIFIED).",
                details={
                    "mode": "reconcile_only",
                    "verification_status": "NOT_VERIFIED",
                    "reconciliation_passed": False,
                    "certificates_published": False,
                    "rollback_executed": False,
                    "failure_reasons": ["GIT_INDEX_VERIFICATION_DISABLED"],
                    "fail_on_disagreement_bypass_rejected": (not fail_on_disagreement),
                },
            )
        return {
            "mode": "diagnostic",
            "diagnostic_only": True,
            "audit_version": version,
            "generated_at": datetime.now(UTC).isoformat(),
            "verification_status": "NOT_VERIFIED",
            "reconciliation_passed": False,
            "certificates_published": False,
            "rollback_executed": False,
            "cleanup_executed": False,
            "rolled_back_paths": [],
            "restored_paths": [],
            "failure_reasons": ["GIT_INDEX_VERIFICATION_DISABLED"],
            "live_reconciliation": {
                "audit_version": version,
                "verification_status": "NOT_VERIFIED",
                "path_inventory_verified": False,
                "git_index_content_verified": False,
                "working_tree_content_verified": False,
                "manifest_content_verified": False,
                "reconciliation_passed": False,
                "failure_reasons": ["GIT_INDEX_VERIFICATION_DISABLED"],
            },
        }

    live_reconcile = reconcile_git_index_and_freeze_manifest(
        freeze_path,
        repo_root=repo_root,
        excluded_paths=excluded_paths,
        fail_on_disagreement=(not diagnostic_only),
        audit_version=version,
    )

    v16112_snap, _, _ = _audit_preserved_snapshot_non_code_integrity(
        repo_root=repo_root,
        snapshot_manifest_path=manifests / "tracebench_v1_6_1_1_2_complete_freeze_manifest.json",
        snapshot_version="v1.6.1.1.2",
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES | excluded_paths,
        allowed_code_prefixes=("packages/", "scripts/"),
        audit_version=version,
        require_git_index_verification=True,
    )
    v16111_snap, _, _ = _audit_preserved_snapshot_non_code_integrity(
        repo_root=repo_root,
        snapshot_manifest_path=manifests / "tracebench_v1_6_1_1_1_complete_freeze_manifest.json",
        snapshot_version="v1.6.1.1.1",
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_1_CERTIFICATES | excluded_paths,
        allowed_code_prefixes=("packages/", "scripts/"),
        audit_version=version,
        require_git_index_verification=True,
    )
    v1611_snap, _, _ = _audit_preserved_snapshot_non_code_integrity(
        repo_root=repo_root,
        snapshot_manifest_path=manifests / "tracebench_v1_6_1_1_complete_freeze_manifest.json",
        snapshot_version="v1.6.1.1",
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_CERTIFICATES | excluded_paths,
        allowed_code_prefixes=("packages/", "scripts/"),
        audit_version=version,
        require_git_index_verification=True,
    )
    v161_snap, _, _ = _audit_preserved_snapshot_non_code_integrity(
        repo_root=repo_root,
        snapshot_manifest_path=manifests / "tracebench_v1_6_1_complete_freeze_manifest.json",
        snapshot_version="v1.6.1",
        excluded_paths=SELF_REFERENTIAL_V1_6_1_CERTIFICATES | excluded_paths,
        allowed_code_prefixes=("packages/",),
        audit_version=version,
        require_git_index_verification=True,
    )

    bundle: dict[str, Any] = {
        "mode": "diagnostic" if diagnostic_only else "reconcile_only",
        "diagnostic_only": diagnostic_only,
        "audit_version": version,
        "generated_at": datetime.now(UTC).isoformat(),
        "verification_status": live_reconcile.verification_status,
        "reconciliation_passed": live_reconcile.reconciliation_passed,
        "certificates_published": False,
        "rollback_executed": False,
        "cleanup_executed": False,
        "rolled_back_paths": [],
        "restored_paths": [],
        "declared_freeze_scope_categories": list(COMPLETE_FREEZE_CATEGORIES),
        "live_reconciliation": live_reconcile.model_dump(mode="json"),
    }
    if v16112_snap is not None:
        bundle["preserved_v1_6_1_1_2_snapshot_reconciliation"] = v16112_snap
    if v16111_snap is not None:
        bundle["preserved_v1_6_1_1_1_snapshot_reconciliation"] = v16111_snap
    if v1611_snap is not None:
        bundle["preserved_v1_6_1_1_snapshot_reconciliation"] = v1611_snap
    if v161_snap is not None:
        bundle["preserved_v1_6_1_733_snapshot_reconciliation"] = v161_snap

    _verify_preserved_digests_unchanged(repo_root, pre_digests)
    if (
        not diagnostic_only
        and output_path is not None
        and live_reconcile.verification_status == "PASS"
    ):
        cert_tx = _ArtifactPublicationTransaction(
            repo_root=repo_root,
            allow_v1_6_1_1_2_1_overwrite=allow_v161121_self_write,
        )
        try:
            cert_tx.stage_json(output_path, bundle)
            cert_tx.commit_staged()
            bundle["certificates_published"] = True
        except Exception:
            cert_tx.rollback()
            raise
    return bundle


def reconcile_v1_6_1_1_1_only(
    *,
    repo_root: Path = Path("."),
    require_git_index_verification: bool = True,
    fail_on_disagreement: bool = True,
    output_path: Path | None = None,
    diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Fail-closed check of v1.6.1.1.1 freeze manifest (never overwrites immutable v1.6.1.1.1)."""
    freeze_path = (
        repo_root / "data" / "manifests" / "tracebench_v1_6_1_1_1_complete_freeze_manifest.json"
    )
    return _reconcile_version_only(
        repo_root=repo_root,
        version="v1.6.1.1.1",
        freeze_path=freeze_path,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_1_CERTIFICATES,
        output_path=output_path,
        require_git_index_verification=require_git_index_verification,
        fail_on_disagreement=fail_on_disagreement,
        diagnostic_only=diagnostic_only,
    )


def reconcile_v1_6_1_1_2_only(
    *,
    repo_root: Path = Path("."),
    require_git_index_verification: bool = True,
    fail_on_disagreement: bool = True,
    output_path: Path | None = None,
    diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Fail-closed check of v1.6.1.1.2 freeze manifest (never overwrites immutable v1.6.1.1.2)."""
    freeze_path = (
        repo_root / "data" / "manifests" / "tracebench_v1_6_1_1_2_complete_freeze_manifest.json"
    )
    return _reconcile_version_only(
        repo_root=repo_root,
        version="v1.6.1.1.2",
        freeze_path=freeze_path,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_CERTIFICATES,
        output_path=output_path,
        require_git_index_verification=require_git_index_verification,
        fail_on_disagreement=fail_on_disagreement,
        diagnostic_only=diagnostic_only,
    )


def reconcile_v1_6_1_1_2_1_only(
    *,
    repo_root: Path = Path("."),
    require_git_index_verification: bool = True,
    fail_on_disagreement: bool = True,
    output_path: Path | None = Path(
        "data/manifests/git_manifest_reconciliation_v1_6_1_1_2_1.json"
    ),
    diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Fail-closed Git-index blob reconciliation for sealed v1.6.1.1.2.1 freeze manifest."""
    freeze_path = (
        repo_root / "data" / "manifests" / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    )
    resolved_out = (
        (repo_root / output_path)
        if (output_path and not output_path.is_absolute())
        else output_path
    )
    return _reconcile_version_only(
        repo_root=repo_root,
        version="v1.6.1.1.2.1",
        freeze_path=freeze_path,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        output_path=resolved_out,
        require_git_index_verification=require_git_index_verification,
        fail_on_disagreement=fail_on_disagreement,
        diagnostic_only=diagnostic_only,
    )


def reconcile_v1_6_1_1_2_4_only(
    *,
    repo_root: Path = Path("."),
    require_git_index_verification: bool = True,
    fail_on_disagreement: bool = True,
    output_path: Path | None = Path(
        "data/manifests/git_manifest_reconciliation_v1_6_1_1_2_4.json"
    ),
    diagnostic_only: bool = False,
) -> dict[str, Any]:
    """Fail-closed Git-index blob reconciliation for sealed v1.6.1.1.2.4 freeze manifest."""
    freeze_path = (
        repo_root / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json"
    )
    resolved_out = (
        (repo_root / output_path)
        if (output_path and not output_path.is_absolute())
        else output_path
    )
    return _reconcile_version_only(
        repo_root=repo_root,
        version="v1.6.1.1.2.4",
        freeze_path=freeze_path,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        output_path=resolved_out,
        require_git_index_verification=require_git_index_verification,
        fail_on_disagreement=fail_on_disagreement,
        diagnostic_only=diagnostic_only,
    )


def run_m003_7_1_1_hardening(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    output_version: str = "v1.6.1.1.2.1",
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
) -> dict[str, Any]:
    """Execute fail-closed M003.7.1.1+ hardening pipeline into non-overwriting outputs."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version=output_version,
        require_git_index_verification=require_git_index_verification,
        fail_on_reconciliation_failure=fail_on_reconciliation_failure,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
        mode=mode,
    )


def run_m003_7_1_1_1_hardening(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
) -> dict[str, Any]:
    """Execute fail-closed M003.7.1.1.1+ hardening pipeline (default target v1.6.1.1.2.1)."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version="v1.6.1.1.2.1",
        require_git_index_verification=require_git_index_verification,
        fail_on_reconciliation_failure=fail_on_reconciliation_failure,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
        mode=mode,
    )


def run_m003_7_1_1_2_hardening(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
) -> dict[str, Any]:
    """Execute fail-closed M003.7.1.1.2+ hardening pipeline (default target v1.6.1.1.2.1)."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version="v1.6.1.1.2.1",
        require_git_index_verification=require_git_index_verification,
        fail_on_reconciliation_failure=fail_on_reconciliation_failure,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
        mode=mode,
    )


def run_m003_7_1_1_2_1_hardening(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
    _certificate_commit_hook: Callable[[Path, int], None] | None = None,
) -> dict[str, Any]:
    """Execute fail-closed M003.7.1.1.2.1 validation, S1/S2 parity & rollback-safe gate."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version="v1.6.1.1.2.1",
        require_git_index_verification=require_git_index_verification,
        fail_on_reconciliation_failure=fail_on_reconciliation_failure,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
        mode=mode,
        _certificate_commit_hook=_certificate_commit_hook,
    )


def run_m003_7_1_1_2_4_hardening(
    *,
    repo_root: Path = Path("."),
    bootstrap_resamples: int = 2000,
    bootstrap_seed: int = 20261217,
    confidence_level: float = 0.95,
    min_clusters_for_inference: int = 30,
    require_git_index_verification: bool = True,
    fail_on_reconciliation_failure: bool = True,
    include_historical_pins: bool = True,
    prepare_uncommitted_outputs: bool = False,
    diagnostic_only: bool = False,
    mode: Literal["verify", "diagnostic", "prepare"] | None = None,
    _certificate_commit_hook: Callable[[Path, int], None] | None = None,
) -> dict[str, Any]:
    """Execute fail-closed M003.7.1.1.2.4 cross-platform validation & rollback-safe gate."""
    return _run_hardening_pipeline(
        repo_root=repo_root,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        confidence_level=confidence_level,
        min_clusters_for_inference=min_clusters_for_inference,
        output_version="v1.6.1.1.2.4",
        require_git_index_verification=require_git_index_verification,
        fail_on_reconciliation_failure=fail_on_reconciliation_failure,
        include_historical_pins=include_historical_pins,
        prepare_uncommitted_outputs=prepare_uncommitted_outputs,
        diagnostic_only=diagnostic_only,
        mode=mode,
        _certificate_commit_hook=_certificate_commit_hook,
    )

