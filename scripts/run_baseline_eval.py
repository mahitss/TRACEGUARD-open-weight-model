"""Reproducible baseline evaluation script for TraceBench v1.1 (preserving v1.0 baseline)."""

from __future__ import annotations

import argparse
from pathlib import Path

from packages.dataset.eval_harness import evaluate_deterministic_pipeline
from packages.domain.models import TraceBenchRecord


def _load_jsonl(path: Path) -> list[TraceBenchRecord]:
    if not path.exists():
        return []
    return [
        TraceBenchRecord.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible TraceBench v1.1 evaluation.")
    parser.add_argument(
        "--split",
        choices=["all", "dev", "test"],
        default="all",
        help="Which TraceBench split to evaluate.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("data/manifests/baseline_eval_report_v1_1.json"),
        help=(
            "Output JSON report path (defaults to v1.1 report so M002 v1.0 baseline stays intact)."
        ),
    )
    parser.add_argument(
        "--eligibility-out",
        type=Path,
        default=None,
        help="Optional path to write standalone EvaluationEligibilityReport JSON.",
    )
    args = parser.parse_args()

    dev_recs = _load_jsonl(Path("data/tracebench/tracebench_dev.jsonl"))
    test_recs = _load_jsonl(Path("data/tracebench/tracebench_test_quarantined.jsonl"))

    if args.split == "dev":
        records = dev_recs
    elif args.split == "test":
        records = test_recs
    else:
        records = dev_recs + test_recs

    report = evaluate_deterministic_pipeline(records, split_name=args.split)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    elig_out = args.eligibility_out
    if (
        elig_out is None
        and args.split == "all"
        and args.out == Path("data/manifests/baseline_eval_report_v1_1.json")
    ):
        elig_out = Path("data/manifests/evaluation_eligibility_v1_1.json")
    if elig_out is not None and report.eligibility is not None:
        elig_out.parent.mkdir(parents=True, exist_ok=True)
        elig_out.write_text(report.eligibility.model_dump_json(indent=2) + "\n", encoding="utf-8")

    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
