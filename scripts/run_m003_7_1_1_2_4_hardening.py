"""Fail-closed CLI runner for M003.7.1.1.2.4 Cross-Platform Reproducibility & Gate Integrity."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.remediation_v1_6_1 import (  # noqa: E402
    prepare_v1_6_1_1_2_4_freeze_inputs,
    reconcile_v1_6_1_1_2_4_only,
    run_m003_7_1_1_2_4_hardening,
)
from packages.domain.errors import TraceGuardError  # noqa: E402


def _emit_error(exc: Exception) -> int:
    payload: dict[str, Any] = {
        "verification_status": "FAIL",
        "reconciliation_passed": False,
        "certificates_published": False,
        "error_type": type(exc).__name__,
        "error_message": str(exc),
    }
    if isinstance(exc, TraceGuardError):
        payload["error_code"] = exc.code
        payload["details"] = exc.details
        if isinstance(exc.details.get("verification_status"), str):
            payload["verification_status"] = exc.details["verification_status"]
        if "rollback_executed" in exc.details:
            payload["rollback_executed"] = exc.details["rollback_executed"]
        if "rolled_back_paths" in exc.details:
            payload["rolled_back_paths"] = exc.details["rolled_back_paths"]
    print(json.dumps(payload, indent=2), file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Execute fail-closed M003.7.1.1.2.4 cross-platform verification gates & reconciliation."
        )
    )
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--bootstrap-resamples", type=int, default=2000)
    parser.add_argument("--bootstrap-seed", type=int, default=20261217)
    parser.add_argument("--confidence-level", type=float, default=0.95)
    parser.add_argument("--min-clusters-for-inference", type=int, default=30)
    parser.add_argument(
        "--prepare",
        action="store_true",
        help="Stage uncommitted v1.6.1.1.2.4 inputs & freeze manifest (returns NOT_VERIFIED).",
    )
    parser.add_argument(
        "--reconcile-only",
        action="store_true",
        help="Run fail-closed S3 Git-index blob reconciliation on v1.6.1.1.2.4 manifest.",
    )
    parser.add_argument(
        "--diagnostic-only",
        action="store_true",
        help=(
            "Non-throwing diagnostic inspection: rolls back all temporary candidate artifacts, "
            "publishes zero certificates, and exits 0 only on PASS."
        ),
    )
    parser.add_argument(
        "--skip-git-verification",
        action="store_true",
        help=(
            "Disable Git-index verification (rolls back artifacts, produces NOT_VERIFIED, exit 1)."
        ),
    )
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()
    require_git = not args.skip_git_verification

    if sum(bool(x) for x in (args.prepare, args.reconcile_only, args.diagnostic_only)) > 1:
        print(
            json.dumps(
                {
                    "verification_status": "FAIL",
                    "error_type": "InvalidArguments",
                    "error_message": (
                        "Choose at most one of --prepare, --reconcile-only, or --diagnostic-only."
                    ),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    try:
        if args.prepare:
            if args.skip_git_verification:
                print(
                    json.dumps(
                        {
                            "verification_status": "NOT_VERIFIED",
                            "error_type": "InvalidArguments",
                            "error_message": (
                                "--prepare already skips Git reconciliation until commit."
                            ),
                        },
                        indent=2,
                    ),
                    file=sys.stderr,
                )
                return 1
            prep = prepare_v1_6_1_1_2_4_freeze_inputs(
                repo_root=repo_root,
                bootstrap_resamples=args.bootstrap_resamples,
                bootstrap_seed=args.bootstrap_seed,
                confidence_level=args.confidence_level,
                min_clusters_for_inference=args.min_clusters_for_inference,
            )
            print(
                json.dumps(
                    {
                        "mode": "prepare",
                        "output_version": prep["output_version"],
                        "verification_status": prep["verification_status"],
                        "reconciliation_passed": prep["reconciliation_passed"],
                        "certificates_published": prep["certificates_published"],
                        "execution_sequence": prep["execution_sequence"],
                        "completeness_passed": prep["manifest_completeness_audit"][
                            "completeness_passed"
                        ],
                    },
                    indent=2,
                )
            )
            return 2

        if args.reconcile_only:
            bundle = reconcile_v1_6_1_1_2_4_only(
                repo_root=repo_root,
                require_git_index_verification=require_git,
                fail_on_disagreement=True,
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
                        "certificates_published": bundle.get("certificates_published", False),
                        "path_inventory_verified": live_rec["path_inventory_verified"],
                        "git_index_content_verified": live_rec["git_index_content_verified"],
                        "working_tree_content_verified": live_rec[
                            "working_tree_content_verified"
                        ],
                        "manifest_content_verified": live_rec["manifest_content_verified"],
                        "git_index_blobs_hashed": live_rec["git_index_blobs_hashed_count"],
                        "working_tree_files_hashed": live_rec["working_tree_files_hashed_count"],
                        "reconciliation_passed": live_rec["reconciliation_passed"],
                        "failure_reasons": live_rec["failure_reasons"],
                    },
                    indent=2,
                )
            )
            return 0 if passed else 1

        out = run_m003_7_1_1_2_4_hardening(
            repo_root=repo_root,
            bootstrap_resamples=args.bootstrap_resamples,
            bootstrap_seed=args.bootstrap_seed,
            confidence_level=args.confidence_level,
            min_clusters_for_inference=args.min_clusters_for_inference,
            require_git_index_verification=require_git,
            fail_on_reconciliation_failure=True,
            diagnostic_only=args.diagnostic_only,
        )
    except Exception as exc:
        return _emit_error(exc)

    live_rec = out["reconciliation_bundle"]["live_reconciliation"]
    comp = out["manifest_completeness_audit"]
    gate_ok = (
        out["verification_status"] == "PASS"
        and out["reconciliation_passed"] is True
        and comp["completeness_passed"] is True
    )
    print(
        json.dumps(
            {
                "mode": out["mode"],
                "output_version": out["output_version"],
                "verification_status": out["verification_status"],
                "git_index_verification_status": out["git_index_verification_status"],
                "certificates_published": out["certificates_published"],
                "rollback_executed": out["rollback_executed"],
                "rolled_back_paths": out["rolled_back_paths"],
                "execution_sequence": out["execution_sequence"],
                "completeness_passed": comp["completeness_passed"],
                "expected_files": comp["expected_file_count"],
                "s2_parity_verified": out["s2_independent_eval"]["all_reference_parity_verified"],
                "git_index_content_verified": live_rec["git_index_content_verified"],
                "reconciliation_passed": live_rec["reconciliation_passed"],
                "failure_reasons": live_rec["failure_reasons"],
            },
            indent=2,
        )
    )
    return 0 if gate_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
