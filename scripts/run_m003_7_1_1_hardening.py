"""CLI runner for M003.7.1.1 Statistical Validity & Evaluator Integrity Hardening."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.remediation_v1_6_1 import run_m003_7_1_1_hardening  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute M003.7.1.1 cluster bootstrap, strict validation & Git reconciliation."
    )
    parser.add_argument("--bootstrap-resamples", type=int, default=2000)
    parser.add_argument("--bootstrap-seed", type=int, default=20261217)
    args = parser.parse_args()
    out = run_m003_7_1_1_hardening(
        repo_root=ROOT,
        bootstrap_resamples=args.bootstrap_resamples,
        bootstrap_seed=args.bootstrap_seed,
    )
    live_rec = out["reconciliation_bundle"]["live_v1_6_1_1_reconciliation"]
    comp = out["v1611_completeness"]
    print(
        json.dumps(
            {
                "v1611_completeness_passed": comp["completeness_passed"],
                "v1611_expected_files": comp["expected_file_count"],
                "s2_strict_validation": out["s2_independent_eval"]["input_schema_validation"],
                "s2_parity_verified": out["s2_independent_eval"]["all_reference_parity_verified"],
                "live_reconciliation_passed": live_rec["reconciliation_passed"],
                "live_reconciliation_reasons": live_rec["failure_reasons"],
                "git_tracked_in_scope": live_rec["git_tracked_in_declared_scopes_count"],
                "git_tracked_outside_scope": live_rec["git_tracked_outside_declared_scopes_count"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
