"""Reproducible real OSS consumer discovery and provenance-first mining script (M003.2)."""

from __future__ import annotations

import argparse
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.dataset.leakage import compute_near_duplicate_fingerprint
from packages.dataset.miner import (
    CandidateTarget,
    GhCliGitHubClient,
    MiningTaskSpec,
    collect_and_verify_candidate,
    discover_candidates_from_github,
    prepare_spec_task_context,
    sha256_hex,
    write_mining_artifacts,
)
from packages.domain.config import get_settings
from packages.domain.models import (
    MiningCandidateOutcome,
    RealConsumerBenchmarkRecord,
    ReferenceStatus,
)


def _resolve_sha(client: GhCliGitHubClient, repo: str, ref: str) -> str:
    payload = client.get_json(f"repos/{repo}/commits/{ref}")
    return str(payload["sha"]).strip().lower()


def _build_tasks(
    client: GhCliGitHubClient,
) -> list[tuple[MiningTaskSpec, list[str], list[str], list[CandidateTarget]]]:
    stripe_1600 = _resolve_sha(client, "stripe/openapi", "v1600")
    stripe_1700 = _resolve_sha(client, "stripe/openapi", "v1700")
    stripe_1800 = _resolve_sha(client, "stripe/openapi", "v1800")
    stripe_2603 = _resolve_sha(client, "stripe/openapi", "v2603")
    twilio_old = _resolve_sha(client, "twilio/twilio-oai", "2.0.0")
    twilio_new = _resolve_sha(client, "twilio/twilio-oai", "2.12.0")
    resend_old = _resolve_sha(client, "resend/resend-openapi", "v1.1.0")
    resend_new = _resolve_sha(client, "resend/resend-openapi", "v1.5.0")
    figma_old = _resolve_sha(client, "figma/rest-api-spec", "v0.41.0")
    figma_new = _resolve_sha(client, "figma/rest-api-spec", "v0.47.0")
    gh_old = _resolve_sha(client, "github/rest-api-description", "v1.1.4")
    gh_new = _resolve_sha(client, "github/rest-api-description", "v2.1.0")
    disc_old = _resolve_sha(client, "discord/discord-api-spec", "a5df5eb81ff1")
    disc_new = _resolve_sha(client, "discord/discord-api-spec", "654230017d4f")

    return [
        (
            MiningTaskSpec(
                family_id="stripe_usage_billing_v1",
                api_provider="stripe",
                api_spec_repository="stripe/openapi",
                api_spec_commit_old=stripe_1600,
                api_spec_commit_new=stripe_1700,
                api_spec_file_old="openapi/spec3.sdk.json",
                api_spec_file_new="openapi/spec3.sdk.json",
                target_paths=[
                    "/v1/subscription_items/{subscription_item}/usage_records",
                    "/v1/billing/meter_events",
                ],
                evolution_category="removed_endpoint_with_migration",
                default_split="dev_train",
                description="Stripe OpenAPI v1600->v1700 removed legacy usage_records endpoint.",
            ),
            [
                '"/v1/subscription_items/" "usage_records" language:Python',
                '"/v1/subscription_items/" "usage_records" language:TypeScript',
                '"/v1/subscription_items/" "usage_records" language:JavaScript',
            ],
            [
                '"usage_records" "meter_events"',
            ],
            [
                CandidateTarget(
                    record_id="m032_mig_stripe_wplevy_dottiedeeds_js",
                    family_id="stripe_usage_billing_v1",
                    consumer_repository="WPLEVY/dottiedeeds",
                    consumer_file_path="stripe-worker.js",
                    migration_commit="c69299f6be88a55c16ba1b36cb9b31291ff47116",
                    expected_consumer_impact_override=ReferenceStatus.POSSIBLE_REFERENCE,
                ),
            ],
        ),
        (
            MiningTaskSpec(
                family_id="stripe_invoices_upcoming_v1",
                api_provider="stripe",
                api_spec_repository="stripe/openapi",
                api_spec_commit_old=stripe_1600,
                api_spec_commit_new=stripe_1700,
                api_spec_file_old="openapi/spec3.sdk.json",
                api_spec_file_new="openapi/spec3.sdk.json",
                target_paths=[
                    "/v1/invoices/upcoming",
                    "/v1/invoices/create_preview",
                ],
                evolution_category="removed_endpoint",
                default_split="dev_train",
                description="Stripe OpenAPI v1600->v1700 removed /v1/invoices/upcoming.",
            ),
            [
                '"/v1/invoices/upcoming" language:TypeScript',
                '"/v1/invoices/upcoming" language:Python',
                '"/v1/invoices/upcoming" language:JavaScript',
            ],
            [
                '"invoices/upcoming" "create_preview" OR "removed"',
            ],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="stripe_payments_core_v1",
                api_provider="stripe",
                api_spec_repository="stripe/openapi",
                api_spec_commit_old=stripe_1800,
                api_spec_commit_new=stripe_2603,
                api_spec_file_old="openapi/spec3.sdk.json",
                api_spec_file_new="openapi/spec3.sdk.json",
                target_paths=[
                    "/v1/payment_intents",
                    "/v1/charges",
                    "/v1/customers",
                ],
                evolution_category="payment_api_schema_evolution",
                default_split="dev_train",
                description="Stripe OpenAPI v1800->v2603 payment_intents/charges/customers delta.",
            ),
            [
                '"https://api.stripe.com/v1/payment_intents" language:TypeScript',
                '"https://api.stripe.com/v1/charges" language:Python',
                '"https://api.stripe.com/v1/charges" language:JavaScript',
                '"https://api.stripe.com/v1/customers" language:Python',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="twilio_core_messages_v2010",
                api_provider="twilio",
                api_spec_repository="twilio/twilio-oai",
                api_spec_commit_old=twilio_old,
                api_spec_commit_new=twilio_new,
                api_spec_file_old="spec/json/twilio_api_v2010.json",
                api_spec_file_new="spec/json/twilio_api_v2010.json",
                target_paths=[
                    "/2010-04-01/Accounts/{AccountSid}/Messages.json",
                    "/2010-04-01/Accounts.json",
                ],
                evolution_category="type_narrowing_or_change",
                default_split="dev_train",
                description="Twilio v2010 OpenAPI 2.0.0->2.12.0 request/response evolution.",
            ),
            [
                '"/2010-04-01/Accounts" "/Messages.json" language:Python',
                '"/2010-04-01/Accounts" "/Messages.json" language:TypeScript',
                '"/2010-04-01/Accounts" "/Messages.json" language:JavaScript',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="resend_emails_v1",
                api_provider="resend",
                api_spec_repository="resend/resend-openapi",
                api_spec_commit_old=resend_old,
                api_spec_commit_new=resend_new,
                api_spec_file_old="resend.yaml",
                api_spec_file_new="resend.yaml",
                target_paths=["/emails", "/emails/batch", "/domains"],
                evolution_category="email_api_evolution",
                default_split="dev_train",
                description="Resend OpenAPI v1.1.0->v1.5.0 sliced /emails and /domains delta.",
            ),
            [
                '"https://api.resend.com/emails" language:Python',
                '"https://api.resend.com/emails" language:TypeScript',
                '"https://api.resend.com/emails" language:JavaScript',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="figma_variables_rest_v1",
                api_provider="figma",
                api_spec_repository="figma/rest-api-spec",
                api_spec_commit_old=figma_old,
                api_spec_commit_new=figma_new,
                api_spec_file_old="openapi/openapi.yaml",
                api_spec_file_new="openapi/openapi.yaml",
                target_paths=[
                    "/v1/files/{file_key}/variables/local",
                ],
                evolution_category="enum_or_oneof_breaking",
                default_split="dev_val",
                description="Figma OpenAPI v0.41.0->v0.47.0 breaking variables/local enum/oneOf.",
            ),
            [
                '"/variables/local" "api.figma.com" language:TypeScript',
            ],
            [
            ],
            [
                CandidateTarget(
                    record_id="m032_figma_unused_icons_control_ts",
                    family_id="figma_variables_rest_v1",
                    consumer_repository="primer/react",
                    consumer_file_path="packages/react/script/figma-connect-icons.ts",
                    is_negative_unused_control=True,
                ),
            ],
        ),
        (
            MiningTaskSpec(
                family_id="figma_files_uncertain_v1",
                api_provider="figma",
                api_spec_repository="figma/rest-api-spec",
                api_spec_commit_old=figma_old,
                api_spec_commit_new=figma_new,
                api_spec_file_old="openapi/openapi.yaml",
                api_spec_file_new="openapi/openapi.yaml",
                target_paths=[
                    "/v1/files/{file_key}",
                    "/v1/files/{file_key}/nodes",
                ],
                evolution_category="uncertain_response_evolution",
                default_split="dev_val",
                description="Figma OpenAPI v0.41.0->v0.47.0 UNCERTAIN schema changes.",
            ),
            [
                '"https://api.figma.com/v1/files/" language:TypeScript',
                '"api.figma.com/v1/files" language:Python',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="github_audit_log_real_v1",
                api_provider="github",
                api_spec_repository="github/rest-api-description",
                api_spec_commit_old=gh_old,
                api_spec_commit_new=gh_new,
                api_spec_file_old="descriptions/api.github.com/dereferenced/api.github.com.deref.json",
                api_spec_file_new="descriptions/api.github.com/dereferenced/api.github.com.deref.json",
                target_paths=["/orgs/{org}/audit-log"],
                evolution_category="removed_endpoint",
                default_split="test_quarantined",
                description="GitHub REST v1.1.4->v2.1.0 removed GET /orgs/{org}/audit-log.",
            ),
            [
                '"/orgs/" "audit-log" language:TypeScript',
                '"/orgs/" "audit-log" language:JavaScript',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="github_codespaces_real_v1",
                api_provider="github",
                api_spec_repository="github/rest-api-description",
                api_spec_commit_old=gh_old,
                api_spec_commit_new=gh_new,
                api_spec_file_old="descriptions/api.github.com/dereferenced/api.github.com.deref.json",
                api_spec_file_new="descriptions/api.github.com/dereferenced/api.github.com.deref.json",
                target_paths=["/repos/{owner}/{repo}/codespaces/machines"],
                evolution_category="enum_or_response_breaking",
                default_split="test_quarantined",
                description="GitHub REST v1.1.4->v2.1.0 codespaces machines enum evolution.",
            ),
            [
                '"codespaces/machines" language:TypeScript',
                '"codespaces/machines" language:Python',
                '"codespaces/machines" language:JavaScript',
            ],
            [],
            [],
        ),
        (
            MiningTaskSpec(
                family_id="discord_messages_real_v10",
                api_provider="discord",
                api_spec_repository="discord/discord-api-spec",
                api_spec_commit_old=disc_old,
                api_spec_commit_new=disc_new,
                api_spec_file_old="specs/openapi.json",
                api_spec_file_new="specs/openapi.json",
                target_paths=[
                    "/channels/{channel_id}/messages",
                    "/channels/{channel_id}/messages/{message_id}",
                ],
                evolution_category="response_property_became_optional",
                default_split="test_quarantined",
                description="Discord OpenAPI 3.1 response-property-became-optional evolution.",
            ),
            [
                '"discord.com/api/v10/channels" "/messages" language:TypeScript',
                '"discord.com/api/v10/channels" "/messages" language:Python',
                '"discord.com/api/v10/channels" "/messages" language:JavaScript',
            ],
            [],
            [],
        ),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Mine verified real OSS consumer records for v1.2.")  # noqa: E501
    parser.add_argument("--per-query", type=int, default=6)
    parser.add_argument("--max-per-family", type=int, default=8)
    args = parser.parse_args()

    cache = Path("data/raw/m003_2_cache")
    output_dir = Path("data/tracebench/real_oss_consumers_v1_2")
    client = GhCliGitHubClient(cache_dir=cache)
    cfg = get_settings().model_copy(
        update={"max_spec_bytes": 60_000_000, "max_yaml_nodes": 5_000_000}
    )

    spec_cache: dict[tuple[str, str, str], bytes] = {}
    accepted: list[RealConsumerBenchmarkRecord] = []
    outcomes: list[MiningCandidateOutcome] = []
    seen_repo_split: dict[str, str] = {}
    seen_file_hashes: set[str] = set()
    seen_near_dups: set[str] = set()

    for spec_task, code_qs, commit_qs, manual_cands in _build_tasks(client):
        old_key = (
            spec_task.api_spec_repository,
            spec_task.api_spec_commit_old,
            spec_task.api_spec_file_old,
        )
        new_key = (
            spec_task.api_spec_repository,
            spec_task.api_spec_commit_new,
            spec_task.api_spec_file_new,
        )
        if old_key not in spec_cache:
            spec_cache[old_key] = client.fetch_file_bytes(*old_key)
        if new_key not in spec_cache:
            spec_cache[new_key] = client.fetch_file_bytes(*new_key)

        old_full = spec_cache[old_key]
        new_full = spec_cache[new_key]
        print(
            f"TASK [{spec_task.default_split}] {spec_task.family_id} slicing specs...",
            flush=True,
        )
        prepared_ctx = prepare_spec_task_context(
            client,
            spec_task=spec_task,
            old_spec_full_bytes=old_full,
            new_spec_full_bytes=new_full,
            settings=cfg,
        )
        print(
            f"  sliced ok (diff changes={len(prepared_ctx.diff.changes)}, "
            f"brk={prepared_ctx.diff.breaking_count})",
            flush=True,
        )

        blocked = {r for r, sp in seen_repo_split.items() if sp != spec_task.default_split}
        discovered, pre_outcomes = discover_candidates_from_github(
            client,
            family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            code_queries=code_qs,
            commit_queries=commit_qs,
            per_query_limit=args.per_query,
            excluded_repos=blocked,
        )
        outcomes.extend(pre_outcomes)

        all_candidates = list(manual_cands) + discovered
        fam_accepted = 0
        for cand in all_candidates:
            if fam_accepted >= args.max_per_family:
                break
            r_low = cand.consumer_repository.lower()
            prev_sp = seen_repo_split.get(r_low)
            if prev_sp is not None and prev_sp != spec_task.default_split:
                outcomes.append(
                    MiningCandidateOutcome(
                        candidate_id=cand.record_id,
                        api_family_id=spec_task.family_id,
                        api_spec_repository=spec_task.api_spec_repository,
                        consumer_repository=cand.consumer_repository,
                        consumer_file_path=cand.consumer_file_path,
                        outcome="QUARANTINED_LEAKAGE_RISK",
                        reason=f"Consumer repo already assigned to split '{prev_sp}'",
                        checked_at=datetime.now(UTC).isoformat(),
                    )
                )
                continue

            rec, outcome = collect_and_verify_candidate(
                client,
                spec_task=spec_task,
                candidate=cand,
                old_spec_full_bytes=old_full,
                new_spec_full_bytes=new_full,
                output_dir=output_dir,
                prepared=prepared_ctx,
                settings=cfg,
            )
            if rec is None:
                outcomes.append(outcome)
                continue

            excerpt_text = Path(rec.excerpt_file_path).read_text(encoding="utf-8")
            nd_fp = compute_near_duplicate_fingerprint(excerpt_text)
            if (
                rec.consumer_file_sha256 in seen_file_hashes
                or nd_fp in seen_near_dups
            ):
                outcomes.append(
                    MiningCandidateOutcome(
                        candidate_id=cand.record_id,
                        api_family_id=spec_task.family_id,
                        api_spec_repository=spec_task.api_spec_repository,
                        consumer_repository=cand.consumer_repository,
                        consumer_file_path=cand.consumer_file_path,
                        consumer_commit=rec.consumer_commit,
                        license_spdx=rec.license_spdx,
                        outcome="QUARANTINED_LEAKAGE_RISK",
                        reason="Duplicate or near-duplicate consumer snippet hash detected",
                        checked_at=datetime.now(UTC).isoformat(),
                    )
                )
                # Remove duplicate directory created by collector
                shutil.rmtree(output_dir / rec.record_id, ignore_errors=True)
                continue

            seen_repo_split[r_low] = spec_task.default_split
            seen_file_hashes.add(rec.consumer_file_sha256)
            seen_near_dups.add(nd_fp)
            accepted.append(rec)
            outcomes.append(outcome)
            fam_accepted += 1
            print(
                f"ACCEPTED [{spec_task.default_split}] {rec.record_id}: "
                f"{rec.consumer_repository}@{rec.consumer_commit[:10]} ({rec.consumer_language}, "
                f"{rec.license_spdx}, {rec.ground_truth_status.value})",
                flush=True,
            )

    write_mining_artifacts(accepted=accepted, outcomes=outcomes)
    summary: dict[str, Any] = {
        "discovered_total": len(outcomes),
        "accepted": len(accepted),
        "rejected_or_quarantined": len(outcomes) - len(accepted),
        "cache_sha": sha256_hex(b"".join(r.excerpt_sha256.encode() for r in accepted)),
    }
    print("MINING SUMMARY:", summary)


if __name__ == "__main__":
    main()
