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
from packages.domain.errors import TraceGuardError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute fail-closed M003.7.1.1+ cluster bootstrap, validation & Git gate."
    )
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--bootstrap-resamples", type=int, default=2000)
    parser.add_argument("--bootstrap-seed", type=int, default=20261217)
    args = parser.parse_args()
    try:
        out = run_m003_7_1_1_hardening(
            repo_root=args.repo_root.resolve(),
            bootstrap_resamples=args.bootstrap_resamples,
            bootstrap_seed=args.bootstrap_seed,
        )
    except Exception as exc:
        err = {
            "verification_status": "FAIL",
            "reconciliation_passed": False,
            "error_type": type(exc).__name__,
            "error_message": str(exc),
            "details": exc.details if isinstance(exc, TraceGuardError) else {},
        }
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    live_rec = out["reconciliation_bundle"]["live_reconciliation"]
    comp = out["manifest_completeness_audit"]
    passed = (
        out["verification_status"] == "PASS"
        and out["reconciliation_passed"] is True
        and comp["completeness_passed"] is True
    )
    print(
        json.dumps(
            {
                "output_version": out["output_version"],
                "verification_status": out["verification_status"],
                "completeness_passed": comp["completeness_passed"],
                "expected_files": comp["expected_file_count"],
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
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
