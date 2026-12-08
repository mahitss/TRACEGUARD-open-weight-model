"""Run reproducible TraceBench v1.2 deterministic evaluation with cohort breakdown."""

from __future__ import annotations

import argparse
from pathlib import Path

from packages.dataset.eval_harness import evaluate_v1_2_pipeline
from packages.domain.models import MiningCandidateOutcome, TraceBenchRecord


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
    parser = argparse.ArgumentParser(description="Run reproducible TraceBench v1.2 evaluation.")
    parser.add_argument(
        "--split",
        choices=["all", "dev", "test"],
        default="all",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("data/manifests/baseline_eval_report_v1_2.json"),
    )
    parser.add_argument(
        "--eligibility-out",
        type=Path,
        default=None,
    )
    args = parser.parse_args()

    dev_recs = _load_jsonl(Path("data/tracebench/tracebench_dev_v1_2.jsonl"))
    test_recs = _load_jsonl(Path("data/tracebench/tracebench_test_quarantined_v1_2.jsonl"))
    candidate_outcomes = _load_candidate_outcomes(
        Path("data/manifests/real_consumer_candidates_v1_2.jsonl")
    )
    if args.split == "dev":
        records = dev_recs
    elif args.split == "test":
        records = test_recs
    else:
        records = dev_recs + test_recs

    report = evaluate_v1_2_pipeline(
        records,
        split_name=args.split,
        candidate_outcomes=candidate_outcomes,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    elig_out = args.eligibility_out
    if (
        elig_out is None
        and args.split == "all"
        and args.out == Path("data/manifests/baseline_eval_report_v1_2.json")
    ):
        elig_out = Path("data/manifests/evaluation_eligibility_v1_2.json")
    if elig_out is not None and report.eligibility is not None:
        elig_out.parent.mkdir(parents=True, exist_ok=True)
        elig_out.write_text(report.eligibility.model_dump_json(indent=2) + "\n", encoding="utf-8")

    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
