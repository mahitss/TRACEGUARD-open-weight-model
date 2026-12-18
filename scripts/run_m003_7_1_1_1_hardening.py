"""CLI runner for M003.7.1.1.1 Validation Boundary & Git Index Content Integrity."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.remediation_v1_6_1 import (  # noqa: E402
    reconcile_v1_6_1_1_2_1_only,
    run_m003_7_1_1_1_hardening,
)
from packages.domain.errors import TraceGuardError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Execute M003.7.1.1.1+ strict validation-boundary, S1 bootstrap, "
            "and fail-closed Git-index blob reconciliation."
        )
    )
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--bootstrap-resamples", type=int, default=2000)
    parser.add_argument("--bootstrap-seed", type=int, default=20261217)
    parser.add_argument("--confidence-level", type=float, default=0.95)
    parser.add_argument("--min-clusters-for-inference", type=int, default=30)
    parser.add_argument(
        "--reconcile-only",
        action="store_true",
        help="Run fail-closed S3 Git-index blob reconciliation against current freeze manifest.",
    )
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()

    try:
        if args.reconcile_only:
            bundle = reconcile_v1_6_1_1_2_1_only(
                repo_root=repo_root, fail_on_disagreement=True
            )
            live_rec = bundle["live_reconciliation"]
            passed = (
                bundle["verification_status"] == "PASS"
                and live_rec["reconciliation_passed"] is True
                and live_rec["git_index_content_verified"] is True
            )
            print(
                json.dumps(
                    {
                        "mode": "reconcile_only",
                        "audit_version": bundle["audit_version"],
                        "verification_status": bundle["verification_status"],
                        "git_index_content_verified": live_rec["git_index_content_verified"],
                        "git_index_blobs_hashed": live_rec["git_index_blobs_hashed_count"],
                        "working_tree_files_hashed": live_rec["working_tree_files_hashed_count"],
                        "reconciliation_passed": live_rec["reconciliation_passed"],
                        "failure_reasons": live_rec["failure_reasons"],
                        "git_tracked_in_scope": live_rec["git_tracked_in_declared_scopes_count"],
                        "git_tracked_outside_scope": live_rec[
                            "git_tracked_outside_declared_scopes_count"
                        ],
                    },
                    indent=2,
                )
            )
            return 0 if passed else 1

        out = run_m003_7_1_1_1_hardening(
            repo_root=repo_root,
            bootstrap_resamples=args.bootstrap_resamples,
            bootstrap_seed=args.bootstrap_seed,
            confidence_level=args.confidence_level,
            min_clusters_for_inference=args.min_clusters_for_inference,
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
                "execution_sequence": out["execution_sequence"],
                "completeness_passed": comp["completeness_passed"],
                "expected_files": comp["expected_file_count"],
                "s2_strict_validation": out["s2_independent_eval"]["input_schema_validation"],
                "s2_parity_verified": out["s2_independent_eval"]["all_reference_parity_verified"],
                "git_index_content_verified": live_rec["git_index_content_verified"],
                "git_index_blobs_hashed": live_rec["git_index_blobs_hashed_count"],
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
