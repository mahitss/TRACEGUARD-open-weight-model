"""Run M003.2.1 migration evidence audit and recompute TraceBench v1.2.1 reports cleanly."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from packages.dataset.eval_harness import evaluate_v1_2_1_pipeline
from packages.dataset.pipeline import build_tracebench_v1_2_1_corpus
from packages.domain.models import (
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    TraceBenchRecord,
)


def _load_jsonl(path: Path) -> list[TraceBenchRecord]:
    if not path.exists():
        return []
    return [
        TraceBenchRecord.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _load_candidate_outcomes(path: Path) -> list[MiningCandidateOutcome]:
    if not path.exists():
        return []
    return [
        MiningCandidateOutcome.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Re-audit v1.2 migrations and compute remediated v1.2.1 reports."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Refresh upstream spec pairs/licenses live (default is offline reproducible).",
    )
    args = parser.parse_args()

    manifest = build_tracebench_v1_2_1_corpus(
        fetch_upstream=args.live,
        verify_licenses_live=args.live,
    )
    mig_audit = MigrationEvidenceAuditReport.model_validate(manifest["migration_audit"])
    candidate_outcomes = _load_candidate_outcomes(
        Path("data/manifests/real_consumer_candidates_v1_2.jsonl")
    )
    dev_recs = _load_jsonl(Path("data/tracebench/tracebench_dev_v1_2_1.jsonl"))
    test_recs = _load_jsonl(Path("data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl"))

    split_specs = [
        ("all", dev_recs + test_recs, Path("data/manifests/baseline_eval_report_v1_2_1.json")),
        ("dev", dev_recs, Path("data/manifests/baseline_eval_report_v1_2_1_dev.json")),
        ("test", test_recs, Path("data/manifests/baseline_eval_report_v1_2_1_test.json")),
    ]
    summary: dict[str, object] = {
        "dataset_version": "v1.2.1",
        "migration_audit_counts": {
            "total_audited": mig_audit.total_migration_candidates_audited,
            "confirmed": mig_audit.confirmed_migrations_count,
            "downgraded": mig_audit.downgraded_count,
            "rejected": mig_audit.rejected_count,
            "uncertain": mig_audit.uncertain_count,
            "possible_migrations": mig_audit.possible_migrations_count,
        },
        "splits": {},
    }
    for split_name, recs, out_path in split_specs:
        rep = evaluate_v1_2_1_pipeline(
            recs,
            split_name=split_name,
            candidate_outcomes=candidate_outcomes,
            migration_audit=mig_audit,
        )
        out_path.write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")
        if split_name == "all" and rep.eligibility is not None:
            Path("data/manifests/evaluation_eligibility_v1_2_1.json").write_text(
                rep.eligibility.model_dump_json(indent=2) + "\n",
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
            "cohorts": {k: v.total_records for k, v in rep.cohort_breakdown.items()},
        }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
