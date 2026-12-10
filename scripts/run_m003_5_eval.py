"""Build TraceBench v1.5 offline and run M003.5 Level-C/D + SDK + Cohort evaluation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.eval_v1_5 import evaluate_v1_5_pipeline  # noqa: E402
from packages.dataset.pipeline_v1_5 import build_tracebench_v1_5  # noqa: E402


def main() -> int:
    built = build_tracebench_v1_5()
    dev_records = built["dev_records"]
    test_records = built["test_records"]
    all_records = dev_records + test_records
    src_hashes = built["manifest"].get("source_manifest_hashes") or {}

    manifests = Path("data/manifests")
    spec_cache: dict[tuple[str, str], tuple[Any, Any, Any, Any, Any]] = {}
    case_cache: dict[str, dict[str, Any]] = {}
    for split_name, subset, out_name in [
        ("all", all_records, "semantic_impact_eval_report_v1_5.json"),
        ("dev", dev_records, "semantic_impact_eval_report_v1_5_dev.json"),
        ("test_quarantined", test_records, "semantic_impact_eval_report_v1_5_test.json"),
    ]:
        res = evaluate_v1_5_pipeline(
            subset,
            sdk_registry=built["sdk_registry"],
            sdk_counts=built["sdk_counts"],
            level_d_report=built["level_d_report"],
            level_c_report=built["level_c_report"],
            dataset_quality=built["dataset_quality"] if split_name == "all" else None,
            split_name=split_name,
            source_manifest_hashes=src_hashes,
            _spec_cache=spec_cache,
            _case_cache=case_cache,
        )
        (manifests / out_name).write_text(
            res["eval_report"].model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
        if split_name == "all":
            (manifests / "evaluation_eligibility_v1_5.json").write_text(
                res["eligibility_report"].model_dump_json(indent=2) + "\n", encoding="utf-8"
            )
            rep = res["eval_report"]
            print(
                json.dumps(
                    {
                        "total_records": rep.total_records,
                        "structural": rep.structural_rules_metrics,
                        "static_consumer": rep.static_consumer_metrics,
                        "evidence": rep.evidence_metrics,
                        "level_d": {
                            k: (v.numerator, v.denominator, v.value)
                            for k, v in rep.level_d_evaluation_metrics.items()
                        },
                        "level_c": {
                            k: (v.numerator, v.denominator, v.value)
                            for k, v in rep.level_c_evaluation_metrics.items()
                        },
                        "sdk": {
                            k: (v.numerator, v.denominator, v.value)
                            for k, v in rep.sdk_mapping_metrics.items()
                        },
                    },
                    indent=2,
                )
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
