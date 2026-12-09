"""Build TraceBench v1.4 and compute M003.4 semantic compatibility reports offline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from packages.dataset.pipeline import build_tracebench_v1_4_corpus
from packages.dataset.semantic_eval import evaluate_semantic_compatibility_pipeline
from packages.domain.models import (
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    TraceBenchRecord,
)


def _load_records(path: Path) -> list[TraceBenchRecord]:
    if not path.exists():
        return []
    return [
        TraceBenchRecord.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _load_candidates(path: Path) -> list[MiningCandidateOutcome]:
    if not path.exists():
        return []
    return [
        MiningCandidateOutcome.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> None:
    manifest = build_tracebench_v1_4_corpus()
    source_hashes = dict(manifest.get("source_manifest_hashes") or {})
    mig_path = Path("data/manifests/migration_evidence_audit_v1_2_1.json")
    mig_audit = (
        MigrationEvidenceAuditReport.model_validate_json(mig_path.read_text(encoding="utf-8"))
        if mig_path.exists()
        else None
    )
    candidates = _load_candidates(Path("data/manifests/real_consumer_candidates_v1_2.jsonl"))
    dev_recs = _load_records(Path("data/tracebench/tracebench_dev_v1_4.jsonl"))
    test_recs = _load_records(Path("data/tracebench/tracebench_test_quarantined_v1_4.jsonl"))

    split_specs = [
        ("all", dev_recs + test_recs, Path("data/manifests/semantic_impact_eval_report_v1_4.json")),
        ("dev", dev_recs, Path("data/manifests/semantic_impact_eval_report_v1_4_dev.json")),
        ("test", test_recs, Path("data/manifests/semantic_impact_eval_report_v1_4_test.json")),
    ]
    summary: dict[str, Any] = {
        "dataset_version": "v1.4",
        "splits": {},
    }
    for split_name, recs, out_path in split_specs:
        bundle = evaluate_semantic_compatibility_pipeline(
            recs,
            split_name=split_name,
            candidate_outcomes=candidates,
            migration_audit=mig_audit,
            source_manifest_hashes=source_hashes,
        )
        rep = bundle["eval_report"]
        out_path.write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")

        if split_name == "all":
            Path("data/manifests/evaluation_eligibility_v1_4.json").write_text(
                bundle["eligibility_report"].model_dump_json(indent=2) + "\n",
                encoding="utf-8",
            )
            Path("data/manifests/schema_compatibility_audit_v1_4.json").write_text(
                json.dumps(bundle["schema_audit"], indent=2) + "\n",
                encoding="utf-8",
            )
            Path("data/manifests/request_resolution_audit_v1_4.json").write_text(
                json.dumps(bundle["request_audit"], indent=2) + "\n",
                encoding="utf-8",
            )
            Path("data/manifests/response_usage_audit_v1_4.json").write_text(
                json.dumps(bundle["response_audit"], indent=2) + "\n",
                encoding="utf-8",
            )
            Path("data/manifests/evidence_graph_audit_v1_4.json").write_text(
                json.dumps(bundle["evidence_audit"], indent=2) + "\n",
                encoding="utf-8",
            )

        summary["splits"][split_name] = {
            "evaluated": rep.total_records,
            "skipped": rep.skipped_unpaired_records,
            "structural": {
                k: v.model_dump(mode="json") for k, v in rep.structural_metric_counts.items()
            },
            "semantic": {
                k: v.model_dump(mode="json") for k, v in rep.semantic_compatibility_metrics.items()
            },
            "evidence": {
                k: v.model_dump(mode="json") for k, v in rep.evidence_metric_counts.items()
            },
            "v1_3_vs_v1_4_comparison": rep.v1_3_vs_v1_4_comparison,
        }

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
