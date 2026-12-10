"""Reproducible M003.5 candidate discovery and offline bundle verification CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.candidate_discovery import (  # noqa: E402
    DiscoveryTaskSpec,
    run_bounded_candidate_discovery,
)
from packages.dataset.github_client import ResilientGitHubClient  # noqa: E402
from packages.dataset.pipeline_v1_5 import build_tracebench_v1_5  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="M003.5 real OSS evidence acquisition & verification"
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Optionally query GitHub API (token optional) for bounded candidate discovery.",
    )
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=30,
        help="Maximum discovery candidates before stopping cleanly.",
    )
    args = parser.parse_args(argv)

    built = build_tracebench_v1_5()
    summary_out: dict[str, object] = {
        "offline_verification": {
            "total_records": len(built["dev_records"]) + len(built["test_records"]),
            "sdk_mappings": len(built["sdk_registry"]),
            "level_d_confirmed": built["level_d_report"].confirmed_migrations_count,
            "level_c_verified": built["level_c_report"].verified_level_c_count,
            "leakage_passed": built["leakage_report"].get("status") == "PASS",
        }
    }

    if args.online:
        client = ResilientGitHubClient(
            cache_dir=Path("data/raw/m003_5_cache"),
            max_retries=2,
            timeout_seconds=15.0,
            allow_gh_cli_token=True,
        )
        try:
            tasks = [
                DiscoveryTaskSpec(
                    api_family_id="stripe_billing",
                    api_spec_repository="stripe/openapi",
                    sdk_source_repository="stripe/stripe-node",
                    commit_queries=["createUsageRecord meterEvents stripe"],
                    issue_queries=['"No such endpoint" stripe in:body language:TypeScript'],
                    per_query_limit=5,
                ),
                DiscoveryTaskSpec(
                    api_family_id="slack_web_channels_v2",
                    api_spec_repository="slackapi/slack-api-specs",
                    sdk_source_repository="os/slacker",
                    issue_queries=['"method_deprecated" "channels." created:>2020-10-07'],
                    per_query_limit=5,
                ),
            ]
            disc = run_bounded_candidate_discovery(
                client,
                tasks=tasks,
                max_candidates_total=args.max_candidates,
                pause_seconds_between_search=1.5,
            )
            out_p = Path("data/manifests/discovery_candidates_v1_5.json")
            out_p.write_text(disc.model_dump_json(indent=2) + "\n", encoding="utf-8")
            summary_out["online_discovery"] = {
                "total": disc.total_candidates_discovered,
                "accepted": disc.accepted_count,
                "rejected": disc.rejected_count,
                "rate_limited_stopped": disc.rate_limited_stopped,
            }
        finally:
            client.close()

    print(json.dumps(summary_out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
