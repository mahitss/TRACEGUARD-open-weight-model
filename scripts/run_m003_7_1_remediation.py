"""CLI runner for M003.7.1 Benchmark Integrity Remediation (R1-R6)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.remediation_v1_6_1 import run_m003_7_1_remediation  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute M003.7.1 remediation pipeline producing v1.6.1 artifacts cleanly."
    )
    parser.add_argument(
        "--reuse-predictions",
        action="store_true",
        help="Reuse existing predictions_v1_6_1_frozen_baseline.json if present.",
    )
    args = parser.parse_args()
    out = run_m003_7_1_remediation(
        repo_root=ROOT,
        reuse_existing_predictions=args.reuse_predictions,
    )
    audit = out["manifest_completeness_audit"]
    summary = out["summary"]
    print(
        json.dumps(
            {
                "completeness_passed": audit["completeness_passed"],
                "expected_file_count": audit["expected_file_count"],
                "discovered_file_count": audit["discovered_file_count"],
                "hashed_file_count": audit["hashed_file_count"],
                "r5_parity_verified": out["r5_independent_eval"]["all_reference_parity_verified"],
                "model_training_gate": summary["model_training_gate"],
                "m003_8_status": summary["m003_8_status"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
