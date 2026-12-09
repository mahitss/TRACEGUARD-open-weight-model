"""Build TraceBench v1.3 and compute operation-level evaluation reports offline."""

from __future__ import annotations

import json
from pathlib import Path

from packages.dataset.eval_harness import evaluate_operation_level_pipeline
from packages.dataset.pipeline import build_tracebench_v1_3_corpus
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
    manifest = build_tracebench_v1_3_corpus()
    source_hashes = dict(manifest.get("source_manifest_hashes") or {})
    mig_path = Path("data/manifests/migration_evidence_audit_v1_2_1.json")
    mig_audit = (
        MigrationEvidenceAuditReport.model_validate_json(mig_path.read_text(encoding="utf-8"))
        if mig_path.exists()
        else None
    )
    candidates = _load_candidates(Path("data/manifests/real_consumer_candidates_v1_2.jsonl"))
    dev_recs = _load_records(Path("data/tracebench/tracebench_dev_v1_3.jsonl"))
    test_recs = _load_records(Path("data/tracebench/tracebench_test_quarantined_v1_3.jsonl"))

    split_specs = [
        ("all", dev_recs + test_recs, Path("data/manifests/operation_level_eval_report_v1_3.json")),
        ("dev", dev_recs, Path("data/manifests/operation_level_eval_report_v1_3_dev.json")),
        ("test", test_recs, Path("data/manifests/operation_level_eval_report_v1_3_test.json")),
    ]
    summary: dict[str, object] = {
        "dataset_version": "v1.3",
        "splits": {},
    }
    for split_name, recs, out_path in split_specs:
        rep, match_audit = evaluate_operation_level_pipeline(
            recs,
            split_name=split_name,
            candidate_outcomes=candidates,
            migration_audit=mig_audit,
            source_manifest_hashes=source_hashes,
        )
        out_path.write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")
        if split_name == "all":
            if rep.eligibility is not None:
                Path("data/manifests/evaluation_eligibility_v1_3.json").write_text(
                    rep.eligibility.model_dump_json(indent=2) + "\n",
                    encoding="utf-8",
                )
            Path("data/manifests/operation_matching_audit_v1_3.json").write_text(
                match_audit.model_dump_json(indent=2) + "\n",
                encoding="utf-8",
            )
        summary_splits = summary["splits"]
        assert isinstance(summary_splits, dict)
        summary_splits[split_name] = {
            "evaluated": rep.total_records,
            "skipped": rep.skipped_unpaired_records,
            "structural": rep.structural_rules_metrics,
            "static": rep.static_consumer_metrics,
            "evidence": rep.evidence_metrics,
            "operation_metrics": {
                k: v.model_dump(mode="json")
                for k, v in rep.operation_level_consumer_metrics.items()
            },
            "migration_metrics": {
                k: v.model_dump(mode="json")
                for k, v in rep.migration_evaluation_metrics.items()
            },
            "path_vs_operation": rep.path_vs_operation_comparison,
        }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
