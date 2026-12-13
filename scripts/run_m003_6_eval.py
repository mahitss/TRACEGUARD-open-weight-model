"""Build TraceBench v1.6, freeze held-out split, run 24-dim leakage & blind evaluation."""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.eval_v1_6 import evaluate_v1_6_pipeline  # noqa: E402
from packages.dataset.pipeline_v1_6 import build_tracebench_v1_6  # noqa: E402


def main() -> int:
    built = build_tracebench_v1_6()
    dev_all = built["dev_records"]
    dev_train = [r for r in dev_all if r.split == "dev_train"]
    dev_val = [r for r in dev_all if r.split == "dev_val"]
    test_recs = built["test_records"]
    all_records = built["all_records"]

    src_hashes = dict(built["manifest"].get("historical_v1_0_to_v1_5_2_hashes") or {})
    sdk_reg = built["sdk_registry"]
    sdk_counts = dict(Counter(e.verification_status.value for e in sdk_reg))
    manifests = Path("data/manifests")
    freeze_path = manifests / "tracebench_v1_6_freeze_manifest.json"

    spec_cache: dict[tuple[str, str], tuple[Any, Any, Any, Any, Any]] = {}
    case_cache: dict[str, dict[str, Any]] = {}
    reports: dict[str, Any] = {}

    for split_name, subset, out_name in [
        ("all", all_records, "eval_report_v1_6.json"),
        ("dev_train", dev_train, "eval_report_v1_6_dev_train.json"),
        ("dev_val", dev_val, "eval_report_v1_6_dev_val.json"),
        ("test_quarantined", test_recs, "eval_report_v1_6_test_quarantined.json"),
    ]:
        res = evaluate_v1_6_pipeline(
            subset,
            sdk_registry=sdk_reg,
            sdk_counts=sdk_counts,
            level_d_report=built["level_d_report"],
            level_d_split_map=built["level_d_split_map"],
            level_c_report=built["level_c_report"],
            level_c_split_map=built["level_c_split_map"],
            dataset_quality=built["dataset_quality"] if split_name == "all" else None,
            split_name=split_name,
            freeze_manifest_path=freeze_path,
            source_manifest_hashes=src_hashes,
            _spec_cache=spec_cache,
            _case_cache=case_cache,
        )
        rep = res["eval_report"]
        (manifests / out_name).write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")
        if split_name == "all":
            (manifests / "evaluation_eligibility_v1_6.json").write_text(
                res["eligibility_report"].model_dump_json(indent=2) + "\n", encoding="utf-8"
            )
        reports[split_name] = rep

    test_rep = reports["test_quarantined"]
    all_rep = reports["all"]
    cross_prov = built["cross_prov_report"]
    sdk_audit = built["sdk_audit"]
    ld_rep = built["level_d_report"]
    lc_rep = built["level_c_report"]

    readiness = {
        "report_version": "v1.6",
        "generated_at": datetime.now(UTC).isoformat(),
        "model_training_gate": "NO-GO / FROZEN",
        "recommended_inference_mode": "DeterministicOnlyProvider",
        "budget_spent_inr": 0,
        "verdict_outcome": test_rep.readiness_verdict,
        "freeze_verified": test_rep.freeze_verified,
        "freeze_manifest_sha256": test_rep.freeze_manifest_sha256,
        "leakage_dimensions_count": built["leak_report"].get("dimensions_count"),
        "leakage_audit_status": built["leak_report"].get("status"),
        "providers_evaluated_count": cross_prov.providers_evaluated_count,
        "providers_with_consumers_count": cross_prov.providers_with_verified_consumers_count,
        "providers_in_test_quarantined": cross_prov.providers_in_test_quarantined,
        "providers_with_verified_level_d": cross_prov.providers_with_level_d_migrations,
        "providers_with_verified_level_c": cross_prov.providers_with_level_c_breakages,
        "provider_disjoint_across_splits": cross_prov.provider_disjoint_across_splits,
        "sdk_raw_entries_audited": sdk_audit.total_mappings_inspected,
        "sdk_deduplicated_entries": len(sdk_reg),
        "sdk_exact_duplicates_found": sdk_audit.exact_duplicate_signatures_count,
        "sdk_conflicting_symbols_found": sdk_audit.conflicting_method_symbols_count,
        "level_d_total_audited": ld_rep.total_candidates_audited,
        "level_d_total_confirmed": ld_rep.confirmed_migrations_count,
        "level_c_total_audited": lc_rep.total_candidates_audited,
        "level_c_total_verified": lc_rep.verified_level_c_count,
        "held_out_test_quarantined_summary": {
            "total_records": test_rep.total_records,
            "level_d_metrics": {
                k: v.model_dump(mode="json")
                for k, v in test_rep.split_scoped_level_d_metrics.items()
            },
            "level_c_metrics": {
                k: v.model_dump(mode="json")
                for k, v in test_rep.split_scoped_level_c_metrics.items()
            },
            "stratum_metrics": {
                sname: {
                    mk: mv.model_dump(mode="json")
                    for mk, mv in mvals.items()
                }
                for sname, mvals in test_rep.stratum_headline_metrics.items()
                if test_rep.cohort_breakdown[sname].total_records > 0
            },
            "provider_metrics": {
                pname: {
                    "total_records": pc.total_records,
                    "breaking_precision": pc.structural_metric_counts[
                        "breaking_precision"
                    ].model_dump(mode="json"),
                    "breaking_recall": pc.structural_metric_counts["breaking_recall"].model_dump(
                        mode="json"
                    ),
                    "consumer_impact_precision": pc.static_consumer_metric_counts[
                        "consumer_impact_precision"
                    ].model_dump(mode="json"),
                    "consumer_impact_recall": pc.static_consumer_metric_counts[
                        "consumer_impact_recall"
                    ].model_dump(mode="json"),
                    "abstention_accuracy": pc.static_consumer_metric_counts[
                        "abstention_accuracy"
                    ].model_dump(mode="json"),
                }
                for pname, pc in test_rep.provider_breakdown.items()
            },
        },
        "all_split_stratum_counts": {
            sname: sc.total_records for sname, sc in all_rep.cohort_breakdown.items()
        },
        "blocking_gaps": [
            (
                f"Level-C observed breakage verification remains {lc_rep.verified_level_c_count}/"
                f"{lc_rep.total_candidates_audited}: no independently governed third-party capture "
                "signer trust root exists under DEFAULT_PRODUCTION_TRUST_POLICY (Rs 0 budget)."
            ),
            (
                "Cross-provider OpenAPI vs runtime spec lag demonstrated cleanly on both Slack "
                "(2021 archived specs) and Cloudflare (CF_2026 retains deprecated=True while live "
                "API returns 410)."
            ),
            (
                "Training remains NO-GO / FROZEN: held-out real empirical per-provider "
                "sample sizes stay N<30."
            ),
        ],
    }
    (manifests / "m003_6_readiness_report.json").write_text(
        json.dumps(readiness, indent=2) + "\n", encoding="utf-8"
    )

    print(
        json.dumps(
            {
                "status": "OK",
                "freeze_sha256": test_rep.freeze_manifest_sha256[:16],
                "leakage_dims": built["leak_report"].get("dimensions_count"),
                "sdk_raw": sdk_audit.total_mappings_inspected,
                "sdk_dedup": len(sdk_reg),
                "sdk_dups": sdk_audit.exact_duplicate_signatures_count,
                "level_d_all": (
                    f"{ld_rep.confirmed_migrations_count}/{ld_rep.total_candidates_audited}"
                ),
                "level_d_test": (
                    f"{test_rep.split_scoped_level_d_metrics['confirmed_migration_rate'].numerator}"
                    f"/{test_rep.split_scoped_level_d_metrics['confirmed_migration_rate'].denominator}"
                ),
                "level_c_all": f"{lc_rep.verified_level_c_count}/{lc_rep.total_candidates_audited}",
                "test_providers": list(test_rep.provider_breakdown.keys()),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
