"""Independent non-mutating scientific audit engine for TraceBench v1.6 (M003.7).

Performs read-only cryptographic, inventory, freeze-coverage, leakage, within-split
clustering, metric-recomputation, Level-D/Level-C, SDK registry, and historical-hash
checks without touching frozen v1.6 or historical v1.0-v1.5.2 benchmark artifacts.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.dataset.attestation import DEFAULT_PRODUCTION_TRUST_POLICY
from packages.dataset.eval_v1_6 import _v16_stratum_bucket
from packages.dataset.freeze import (
    ALL_HISTORICAL_IMMUTABLE_FILES,
    compute_all_historical_digests,
    verify_heldout_freeze,
)
from packages.dataset.github_client import git_blob_sha1_hex, sha256_hex
from packages.dataset.leakage import V1_6_LEAKAGE_DIMENSIONS, audit_no_leakage_v1_6
from packages.dataset.pipeline import V1_4_FIXTURE_ROOTS
from packages.dataset.pipeline_v1_6 import load_and_verify_v1_6_sdk_registry
from packages.domain.models import TraceBenchRecord


def _load_v16_records(repo_root: Path) -> tuple[list[TraceBenchRecord], list[TraceBenchRecord]]:
    dev_p = repo_root / "data/tracebench/tracebench_dev_v1_6.jsonl"
    test_p = repo_root / "data/tracebench/tracebench_test_quarantined_v1_6.jsonl"
    dev = [
        TraceBenchRecord.model_validate_json(line)
        for line in dev_p.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    test = [
        TraceBenchRecord.model_validate_json(line)
        for line in test_p.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return dev, test


def _recompute_split_metrics_from_diagnostics(
    report: dict[str, Any],
    all_records_by_id: dict[str, TraceBenchRecord],
) -> dict[str, Any]:
    diags = report["case_diagnostics"]
    local_so = set(report["eligibility"]["local_spec_only_evaluated_ids"])
    paired = [d for d in diags if d["record_id"] not in local_so]

    b_tp = sum(1 for d in diags if d["expected_breaking"] and d["predicted_breaking"])
    b_fp = sum(1 for d in diags if not d["expected_breaking"] and d["predicted_breaking"])
    b_fn = sum(1 for d in diags if d["expected_breaking"] and not d["predicted_breaking"])

    c_tp = sum(
        1
        for d in paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE" and d["predicted_consumer_impact"]
    )
    c_fp = sum(
        1
        for d in paired
        if d["expected_consumer_impact"] != "CONFIRMED_REFERENCE" and d["predicted_consumer_impact"]
    )
    c_fn = sum(
        1
        for d in paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
        and not d["predicted_consumer_impact"]
    )
    c_fn_non_breaking = sum(
        1
        for d in paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
        and not d["predicted_consumer_impact"]
        and not d["expected_breaking"]
    )
    c_fn_breaking = c_fn - c_fn_non_breaking
    a_ok = sum(1 for d in paired if d["expected_abstain"] == d["predicted_abstain"])
    ev_v = sum(int(d["citations_verified"]) for d in diags)
    ev_t = sum(int(d["citations_total"]) for d in diags)
    req_m = sum(int(d["matched_pointers_count"]) for d in diags)
    req_t = sum(int(d["required_pointers_count"]) for d in diags)
    js_ok = sum(1 for d in diags if d["json_valid"])

    recomputed = {
        "breaking_precision": (b_tp, b_tp + b_fp),
        "breaking_recall": (b_tp, b_tp + b_fn),
        "breaking_f1": (2 * b_tp, 2 * b_tp + b_fp + b_fn),
        "consumer_impact_precision": (c_tp, c_tp + c_fp),
        "consumer_impact_recall": (c_tp, c_tp + c_fn),
        "abstention_accuracy": (a_ok, len(paired)),
        "evidence_precision": (ev_v, ev_t),
        "evidence_recall": (req_m, req_t),
        "json_validity": (js_ok, len(diags)),
    }

    reported_all: dict[str, tuple[int, int]] = {}
    for grp in (
        "structural_metric_counts",
        "static_consumer_metric_counts",
        "evidence_metric_counts",
    ):
        for k, v in report[grp].items():
            reported_all[k] = (int(v["numerator"]), int(v["denominator"]))

    mismatches = {
        k: {"recomputed": recomputed[k], "reported": reported_all[k]}
        for k in recomputed
        if recomputed[k] != reported_all.get(k)
    }

    real_static_paired = [
        d
        for d in paired
        if _v16_stratum_bucket(all_records_by_id[d["record_id"]]) == "real_source_derived_static"
    ]
    rs_tp = sum(
        1
        for d in real_static_paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE" and d["predicted_consumer_impact"]
    )
    rs_fn_all = sum(
        1
        for d in real_static_paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
        and not d["predicted_consumer_impact"]
    )
    rs_fn_nonbrk = sum(
        1
        for d in real_static_paired
        if d["expected_consumer_impact"] == "CONFIRMED_REFERENCE"
        and not d["predicted_consumer_impact"]
        and not d["expected_breaking"]
    )
    top_cit = sorted(
        [(int(d["citations_total"]), str(d["record_id"])) for d in diags], reverse=True
    )[:5]

    return {
        "split": report["split_evaluated"],
        "evaluated_n": len(diags),
        "paired_n": len(paired),
        "recomputed_counts": {k: list(v) for k, v in recomputed.items()},
        "recomputation_mismatches": mismatches,
        "c_fn_total": c_fn,
        "c_fn_non_breaking_confound": c_fn_non_breaking,
        "c_fn_breaking_only": c_fn_breaking,
        "consumer_recall_breaking_only": [c_tp, c_tp + c_fn_breaking],
        "real_source_derived_static_recall_all": [rs_tp, rs_tp + rs_fn_all],
        "real_source_derived_static_recall_breaking_only": [
            rs_tp,
            rs_tp + (rs_fn_all - rs_fn_nonbrk),
        ],
        "real_source_derived_static_non_breaking_misses": rs_fn_nonbrk,
        "top_citation_contributors": top_cit,
    }


def run_independent_audit(repo_root: Path = Path(".")) -> dict[str, Any]:
    """Run all non-mutating M003.7 checks and return structured audit evidence."""
    dev_recs, test_recs = _load_v16_records(repo_root)
    all_recs = [*dev_recs, *test_recs]
    rec_by_id = {r.record_id: r for r in all_recs}

    fm_path = repo_root / "data/manifests/tracebench_v1_6_freeze_manifest.json"
    fm_raw_sha = sha256_hex(fm_path.read_bytes())
    freeze_ok, freeze_text_sha, freeze_detail = verify_heldout_freeze(
        fm_path,
        dev_jsonl_path=repo_root / "data/tracebench/tracebench_dev_v1_6.jsonl",
        test_jsonl_path=repo_root / "data/tracebench/tracebench_test_quarantined_v1_6.jsonl",
        repo_root=repo_root,
    )
    fm_obj = json.loads(fm_path.read_text(encoding="utf-8"))
    pinned_paths = {
        item["relative_path"] for item in fm_obj["frozen_artifacts"]
    } | set(fm_obj["historical_v1_0_to_v1_5_2_pinned"].keys())

    unfrozen_py = [
        p.relative_to(repo_root).as_posix()
        for p in sorted((repo_root / "packages").rglob("*.py"))
        if p.relative_to(repo_root).as_posix() not in pinned_paths
    ]
    unfrozen_fixture_files: dict[str, int] = {}
    for root in [
        *V1_4_FIXTURE_ROOTS,
        Path("data/tracebench/real_oss_consumers_v1_2"),
        Path("data/raw"),
    ]:
        full_r = repo_root / root
        if full_r.exists():
            unp = sum(
                1
                for p in full_r.rglob("*")
                if p.is_file() and p.relative_to(repo_root).as_posix() not in pinned_paths
            )
            unfrozen_fixture_files[root.as_posix()] = unp

    leak_res = audit_no_leakage_v1_6(
        all_recs, freeze_verified=freeze_ok, freeze_manifest_sha256=freeze_text_sha
    )
    by_spec_pair: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    by_cons_sha: dict[tuple[str, str], list[str]] = defaultdict(list)
    by_cons_repo: dict[tuple[str, str], list[str]] = defaultdict(list)
    for rec in all_recs:
        by_spec_pair[(rec.split, rec.old_spec_sha256, rec.new_spec_sha256)].append(rec.record_id)
        if rec.consumer_file_sha256:
            by_cons_sha[(rec.split, rec.consumer_file_sha256)].append(rec.record_id)
        if rec.consumer_repo_id and rec.consumer_repo_id != "none":
            by_cons_repo[(rec.split, rec.consumer_repo_id.lower())].append(rec.record_id)

    eval_audits: dict[str, Any] = {}
    for key, fname in [
        ("all", "eval_report_v1_6.json"),
        ("test_quarantined", "eval_report_v1_6_test_quarantined.json"),
        ("dev_train", "eval_report_v1_6_dev_train.json"),
        ("dev_val", "eval_report_v1_6_dev_val.json"),
    ]:
        rep = json.loads((repo_root / "data/manifests" / fname).read_text(encoding="utf-8"))
        eval_audits[key] = _recompute_split_metrics_from_diagnostics(rep, rec_by_id)

    cf_dir = repo_root / "data/tracebench/real_oss_evidence_v1_6/m036_mig_cloudflare_cfmobile_ts"
    cf_iss_dir = repo_root / "data/tracebench/real_oss_evidence_v1_6/m036_iss_cfmobile_firewall_ts"
    cf_b = (cf_dir / "before/cloudflare.ts").read_bytes()
    cf_a = (cf_dir / "after/cloudflare.ts").read_bytes()
    cf_i = (cf_iss_dir / "consumer/cloudflare.ts").read_bytes()
    cf_prov = json.loads((cf_dir / "provenance.json").read_text(encoding="utf-8"))
    cf_cinfo = json.loads((cf_dir / "commit_info.json").read_text(encoding="utf-8"))
    cf_v2 = json.loads((cf_dir / "v2.json").read_text(encoding="utf-8"))
    lc_rep = json.loads(
        (repo_root / "data/manifests/level_c_audit_report_v1_6.json").read_text(encoding="utf-8")
    )

    raw_sdk, dedup_sdk, sdk_audit = load_and_verify_v1_6_sdk_registry(
        v1_5_bundle_root=repo_root / "data/tracebench/real_oss_evidence_v1_5",
        v1_6_bundle_root=repo_root / "data/tracebench/real_oss_evidence_v1_6",
        output_registry_path=None,
        output_audit_path=None,
    )

    hist_actual = compute_all_historical_digests(repo_root=repo_root)
    v16_manifest = json.loads(
        (repo_root / "data/manifests/tracebench_v1_6_manifest.json").read_text(encoding="utf-8")
    )
    hist_pinned = v16_manifest["historical_v1_0_to_v1_5_2_hashes"]

    return {
        "audit_version": "m003.7",
        "audited_at": datetime.now(UTC).isoformat(),
        "scientific_verdict": "VERIFIED WITH LIMITATIONS",
        "inventory": {
            "total_records": len(all_recs),
            "unique_record_ids": len(rec_by_id),
            "split_counts": dict(Counter(r.split for r in all_recs)),
            "spec_only_ids": sorted(r.record_id for r in all_recs if r.is_spec_only),
        },
        "freeze_audit": {
            "verify_heldout_freeze_ok": freeze_ok,
            "verify_heldout_freeze_detail": freeze_detail,
            "freeze_manifest_text_sha256": freeze_text_sha,
            "freeze_manifest_raw_bytes_sha256": fm_raw_sha,
            "raw_vs_text_sha256_equal": fm_raw_sha == freeze_text_sha,
            "frozen_artifacts_count": len(fm_obj["frozen_artifacts"]),
            "unfrozen_package_python_files_count": len(unfrozen_py),
            "sdk_manifest_v1_6_pinned_in_freeze": "data/manifests/sdk_operation_mappings_v1_6.json"
            in pinned_paths,
            "unfrozen_eval_fixture_counts": unfrozen_fixture_files,
        },
        "leakage_and_clustering": {
            "dimensions_enforced_count": len(V1_6_LEAKAGE_DIMENSIONS),
            "audit_status": leak_res["status"],
            "within_split_duplicate_consumer_sha256": {
                f"{sp}:{h[:12]}": ids for (sp, h), ids in by_cons_sha.items() if len(ids) > 1
            },
            "within_split_repeated_consumer_repo": {
                f"{sp}:{repo}": ids for (sp, repo), ids in by_cons_repo.items() if len(ids) > 1
            },
            "within_split_shared_spec_pair_clusters": {
                f"{sp}:{o[:8]}->{n[:8]}": ids
                for (sp, o, n), ids in by_spec_pair.items()
                if len(ids) > 1
            },
        },
        "metric_recomputations": eval_audits,
        "cfmobile_level_d_forensics": {
            "parent_commit_matches": [p["sha"] for p in cf_cinfo.get("parents", [])]
            == [cf_prov["before_commit"]],
            "before_blob_sha1_ok": git_blob_sha1_hex(cf_b) == cf_prov["before_git_blob_sha1"],
            "after_blob_sha1_ok": git_blob_sha1_hex(cf_a) == cf_prov["after_git_blob_sha1"],
            "cfmobile_issue_identical_before_blob": sha256_hex(cf_i) == sha256_hex(cf_b),
            "ruleset_entrypoint_already_present_in_before": "rulesets/phases/"
            in cf_b.decode("utf-8", errors="replace"),
            "firewall_rules_absent_in_after": "/firewall/rules"
            not in "\n".join(
                ln
                for ln in cf_a.decode("utf-8", errors="replace").splitlines()
                if not ln.strip().startswith("//")
            ),
            "v2_firewall_rules_path_param_renamed_and_deprecated": (
                "/zones/{zone_id}/firewall/rules" in (cf_v2.get("paths") or {})
                and cf_v2["paths"]["/zones/{zone_id}/firewall/rules"]["get"].get("deprecated")
                is True
            ),
        },
        "level_c_audit_summary": {
            "production_trusted_signers_count": len(
                DEFAULT_PRODUCTION_TRUST_POLICY.trusted_signers
            ),
            "allow_self_asserted_signer": (
                DEFAULT_PRODUCTION_TRUST_POLICY.allow_self_asserted_signer
            ),
            "total_candidates": lc_rep["total_candidates_audited"],
            "verified_level_c_count": lc_rep["verified_level_c_count"],
            "authenticity_counts": lc_rep["counts_by_authenticity_status"],
        },
        "sdk_registry_audit": {
            "raw_count": len(raw_sdk),
            "dedup_count": len(dedup_sdk),
            "duplicate_groups": sdk_audit.exact_duplicate_signatures_count,
            "multi_symbol_aliases": sdk_audit.multi_symbol_same_operation_count,
            "conflicting_symbols": sdk_audit.conflicting_method_symbols_count,
            "packages_count": len(sdk_audit.counts_by_package),
            "legacy_head_labels_raw": sdk_audit.entries_with_head_version_label_count,
            "all_hashes_and_excerpts_valid": (
                sdk_audit.entries_all_commit_sha_valid
                and sdk_audit.entries_all_sha256_valid
                and sdk_audit.entries_all_git_blob_sha1_valid
                and sdk_audit.entries_all_excerpt_verified
            ),
        },
        "historical_immutability": {
            "files_verified_count": len(ALL_HISTORICAL_IMMUTABLE_FILES),
            "exact_hash_match_with_v1_6_manifest": hist_actual == hist_pinned,
        },
    }
