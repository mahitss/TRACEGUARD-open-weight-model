"""TraceBench v1.6 cross-provider dataset builder, Level-C/D & SDK audits, and readiness gate."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from packages.contracts.normalizer import normalize_exact_path, normalize_path_template
from packages.dataset.attestation import DEFAULT_PRODUCTION_TRUST_POLICY
from packages.dataset.audit_v1_5_1 import (
    DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    run_level_c_audit_v1_5_2,
)
from packages.dataset.freeze import (
    build_heldout_freeze_manifest,
    compute_all_historical_digests,
    verify_heldout_freeze,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.leakage import audit_no_leakage_v1_6, compute_dataset_quality_summary
from packages.dataset.level_c_verifier import LevelCAuditReport, verify_level_c_breakage
from packages.dataset.level_d_verifier import (
    LevelDAuditV2Report,
    LevelDCandidateInput,
    verify_level_d_migration_strict,
)
from packages.dataset.pipeline_v1_5 import (
    DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    _load_jsonl_records,
    load_and_verify_bundled_sdk_registry,
)
from packages.dataset.pipeline_v1_5 import (
    _build_level_d_candidates as _build_v15_level_d_candidates,
)
from packages.dataset.pipeline_v1_5 import (
    _make_bundle_fetchers as _make_v15_fetchers,
)
from packages.dataset.sdk_registry import (
    audit_sdk_registry_v1_6,
    build_sdk_mapping_registry,
    deduplicate_sdk_registry_entries,
    extract_slack_node_sdk_ts,
    extract_slack_python_sdk_py,
    extract_stainless_sdk_entries,
)
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureTrustPolicy,
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    CrossProviderAuditEntry,
    CrossProviderAuditReport,
    EmpiricalEvidenceLevel,
    ExecutionOracleStatus,
    FailureArtifactKind,
    GroundTruthEvidence,
    GroundTruthStatus,
    LevelCArtifactProvenance,
    LevelCBreakageCandidate,
    LevelCBreakageVerificationResult,
    MigrationAuditEntry,
    MigrationMapping,
    OperationIdentity,
    ProvenanceAttribute,
    ReferenceStatus,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    SdkRegistryAuditV16Report,
    SourceBlobProvenance,
    SpecOriginClassification,
    TraceBenchRecord,
)

DEFAULT_V1_6_REAL_EVIDENCE_ROOT = Path("data/tracebench/real_oss_evidence_v1_6")

_V15_LEVEL_D_SPLIT_BY_RECORD: dict[str, Literal["dev_train", "dev_val", "test_quarantined"]] = {
    "m032_mig_stripe_wplevy_dottiedeeds_js": "dev_train",
    "m035_mig_stripe_revealui_ts": "dev_train",
    "m035_mig_stripe_animclaw_ts": "dev_train",
    "m035_mig_stripe_agentpayments_js": "dev_train",
    "m035_mig_stripe_eventflow_js": "dev_train",
    "m035_mig_stripe_languagestory_ts": "dev_train",
    "m035_mig_stripe_nemoguardian_partial_py": "dev_train",
    "m035_mig_github_austenstone_action_ts": "test_quarantined",
    "m035_mig_github_ziku_refactor_ts": "test_quarantined",
    "m035_mig_github_woocommerce_automations_js": "test_quarantined",
}

_V16_MIGRATION_SPECS: tuple[dict[str, Any], ...] = (
    {
        "record_id": "m036_mig_openai_creador_js",
        "split": "dev_val",
        "api_family_id": "openai_responses_v1",
        "provider_id": "openai",
        "consumer_language": "javascript",
        "sdk_package_name": "openai",
        "sdk_version": "2026-12-12-pinned",
        "old_method": "POST",
        "old_path": "/threads/{thread_id}/runs",
        "new_method": "POST",
        "new_path": "/responses",
        "mapping_id": "migmap_openai_threads_runs_to_responses",
        "evolution_category": "deprecated_surface_with_replacement",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": "MIT OpenAI consumer migrating beta.threads.runs.create to responses.create.",
    },
    {
        "record_id": "m036_mig_slack_bobbit_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "sdk_package_name": "",
        "sdk_version": "",
        "old_method": "GET",
        "old_path": "/channels.list",
        "new_method": "GET",
        "new_path": "/conversations.list",
        "mapping_id": "migmap_slack_channels_list_to_conversations_list",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "MIT Slack Python consumer migrating HTTP /api/channels.list "
            "to /api/conversations.list."
        ),
    },
    {
        "record_id": "m036_mig_slack_machine_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "sdk_package_name": "slack-sdk",
        "sdk_version": "v3.51.0",
        "old_method": "POST",
        "old_path": "/im.open",
        "new_method": "POST",
        "new_path": "/conversations.open",
        "mapping_id": "migmap_slack_im_open_to_conversations_open",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "MIT Slack Python SDK consumer migrating web_client.im_open to conversations_open."
        ),
    },
    {
        "record_id": "m036_mig_slack_botkit_ts",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "typescript",
        "sdk_package_name": "@slack/web-api",
        "sdk_version": "6.7.2-2022-04-04",
        "old_method": "POST",
        "old_path": "/im.open",
        "new_method": "POST",
        "new_path": "/conversations.open",
        "mapping_id": "migmap_slack_node_im_open_to_conversations_open",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "MIT Slack TypeScript Botkit adapter migrating api.im.open to api.conversations.open."
        ),
    },
    {
        "record_id": "m036_mig_slack_greetingslack_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "sdk_package_name": "",
        "sdk_version": "",
        "old_method": "POST",
        "old_path": "/im.open",
        "new_method": "POST",
        "new_path": "/conversations.open",
        "mapping_id": "migmap_slack_http_im_open_to_conversations_open",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": True,
        "notes": (
            "MIT Python HTTP consumer called GET https://slack.com/api/im.open whereas Swagger "
            "spec declares POST /im.open, testing strict (method, path) operation fidelity."
        ),
    },
    {
        "record_id": "m036_mig_slack_irslackd_js",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "javascript",
        "sdk_package_name": "",
        "sdk_version": "",
        "old_method": "GET",
        "old_path": "/channels.history",
        "new_method": "GET",
        "new_path": "/conversations.history",
        "mapping_id": "migmap_slack_channels_history_to_conversations_history",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.POSSIBLE_REFERENCE,
        "expected_abstain": True,
        "notes": (
            "Apache-2.0 JS consumer uses custom wrapper apiCallOrThrow('channels.history'); "
            "frozen deterministic analyzer treats custom wrapper string argument conservatively."
        ),
    },
    {
        "record_id": "m036_mig_cloudflare_cfmobile_ts",
        "split": "test_quarantined",
        "api_family_id": "cloudflare_zones_firewall_v1",
        "provider_id": "cloudflare",
        "consumer_language": "typescript",
        "sdk_package_name": "",
        "sdk_version": "",
        "old_method": "GET",
        "old_path": "/zones/{zone_identifier}/firewall/rules",
        "new_method": "GET",
        "new_path": "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
        "mapping_id": "migmap_cloudflare_firewall_rules_to_rulesets",
        "evolution_category": "retired_410_endpoint_with_spec_lag",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "MIT Cloudflare TS consumer (PR #14 + Issue #9) migrating /zones/{id}/firewall/rules "
            "(runtime 410 Gone, OpenAPI deprecated=True spec lag) to Rulesets API."
        ),
    },
)

_PROVIDER_CATALOG_METADATA: tuple[dict[str, Any], ...] = (
    {
        "provider_id": "stripe",
        "spec_repository": "stripe/openapi",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": [
            "d4ef91673b29a5cd3c2c6dfd54cee23a646592c4",
            "7998bbf1cd3172e07d7a4ee2060d8f5e2bfa30fa",
            "9db020d19b15e8c28a5d8a93f97496b2de3f3a9d",
            "3ecf9b6dc63943c297ebfb3e74de0f988cd8b1b1",
        ],
        "sdk_repositories": ["stripe/stripe-node", "stripe/stripe-python"],
        "sdk_license_spdx": ["MIT", "MIT"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "Only provider with pre-existing Level-D migrations in dev_train "
                "(6 cases across 2 operation transitions)."
            ),
        ],
    },
    {
        "provider_id": "resend",
        "spec_repository": "resend/resend-openapi",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": ["587492e8244c"],
        "sdk_repositories": ["resend/resend-python"],
        "sdk_license_spdx": ["MIT"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "Static non-breaking POST /emails consumers only; zero Level-C or Level-D "
                "transitions verified."
            ),
        ],
    },
    {
        "provider_id": "twilio",
        "spec_repository": "twilio/twilio-oai",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": ["67eef840d693"],
        "sdk_repositories": ["twilio/twilio-python", "twilio/twilio-node"],
        "sdk_license_spdx": ["MIT", "MIT"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            "Dev_val schema/path evolutions and static consumers; zero Level-D migrations."
        ],
    },
    {
        "provider_id": "figma",
        "spec_repository": "figma/rest-api-spec",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": [],
        "sdk_repositories": [],
        "sdk_license_spdx": [],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": ["Static and uncertain dev_val extracts only."],
    },
    {
        "provider_id": "openai",
        "spec_repository": "openai/openai-openapi",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": [
            "9ce93317c4cf",
            "0c432eb66fd0",
            "213863160cc57c3a8d8d0a4d09be47a0e29eb1f0",
            "f74d8bb259ed00e106cf40f55e9f43cb971e5078",
        ],
        "sdk_repositories": ["openai/openai-python", "openai/openai-node"],
        "sdk_license_spdx": ["Apache-2.0", "Apache-2.0"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "M003.6 dev_val Assistants->Responses consumer tracks deprecation migration "
                "where /threads/{id}/runs remains unremoved in OpenAPI."
            ),
        ],
    },
    {
        "provider_id": "github",
        "spec_repository": "github/rest-api-description",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": ["c8142ac6c70b", "0c949b6ae5e6"],
        "sdk_repositories": ["octokit/plugin-rest-endpoint-methods.js"],
        "sdk_license_spdx": ["MIT"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "Quarantined test_quarantined provider; 3 candidate refactor commits correctly "
                "failed strict Level-D migration checks, 1 Level-C candidate rejected."
            ),
        ],
    },
    {
        "provider_id": "discord",
        "spec_repository": "discord/discord-api-spec",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": ["a69cfd5c2ff1"],
        "sdk_repositories": [],
        "sdk_license_spdx": [],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": ["Static breaking-spec consumer coverage in test_quarantined only."],
    },
    {
        "provider_id": "slack",
        "spec_repository": "slackapi/slack-api-specs",
        "spec_license_spdx": "MIT",
        "spec_commit_pins": [
            "3f1e8b4a03855cb29cffbfcaf60195e5867780ea",
            "bc08db49625620c102f8b0cc6eb9fc023ee6601e",
        ],
        "sdk_repositories": ["slackapi/python-slack-sdk", "slackapi/node-slack-sdk", "os/slacker"],
        "sdk_license_spdx": ["MIT", "MIT", "Apache-2.0"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "Upstream slackapi/slack-api-specs archived Sept 2021; historical Level-C "
                "archives remain UNAUTHENTICATED without trusted capture signer."
            ),
        ],
    },
    {
        "provider_id": "cloudflare",
        "spec_repository": "cloudflare/api-schemas",
        "spec_license_spdx": "BSD-3-Clause",
        "spec_commit_pins": [
            "66a429006fcf6bef6c2d2be78d2d7dd98d3589bf",
            "2a1696ffbef3d6e10d9ef689ee99bb3262e3900b",
        ],
        "sdk_repositories": ["cloudflare/cloudflare-python", "cloudflare/cloudflare-typescript"],
        "sdk_license_spdx": ["Apache-2.0", "Apache-2.0"],
        "availability_status": "VERIFIED_SPEC_AND_CONSUMERS",
        "limitations": [
            (
                "Cloudflare OpenAPI retains /zones/{zone_id}/firewall/rules as deprecated=True "
                "while live API returns 410 Gone (spec lag demonstrated in CFMobile Issue #9)."
            ),
        ],
    },
    {
        "provider_id": "anthropic",
        "spec_repository": "",
        "spec_license_spdx": "",
        "spec_commit_pins": [],
        "sdk_repositories": [
            "anthropics/anthropic-sdk-python",
            "anthropics/anthropic-sdk-typescript",
        ],
        "sdk_license_spdx": ["Apache-2.0", "Apache-2.0"],
        "availability_status": "EXCLUDED_NO_PUBLIC_OPENAPI_SPEC",
        "limitations": [
            (
                "Inspected all 84 public anthropics/* GitHub repositories: no public OpenAPI "
                "specification repo exists (private/unbundled Stainless spec)."
            ),
        ],
    },
    {
        "provider_id": "shopify",
        "spec_repository": "",
        "spec_license_spdx": "",
        "spec_commit_pins": [],
        "sdk_repositories": ["Shopify/shopify-api-js"],
        "sdk_license_spdx": ["MIT"],
        "availability_status": "EXCLUDED_ARCHIVED_REST",
        "limitations": [
            (
                "Shopify/shopify-api-js archived 2024-04-11; shopify-api-python 404; platform "
                "centered on GraphQL Admin API without OpenAPI REST spec repo."
            ),
        ],
    },
    {
        "provider_id": "linear",
        "spec_repository": "",
        "spec_license_spdx": "",
        "spec_commit_pins": [],
        "sdk_repositories": ["linear/linear"],
        "sdk_license_spdx": ["MIT"],
        "availability_status": "EXCLUDED_GRAPHQL_ONLY",
        "limitations": ["GraphQL-only SDK monorepo without OpenAPI REST contract specification."],
    },
)


def _normalize_v15_split_in_record(rec: TraceBenchRecord) -> TraceBenchRecord:
    """Align split inconsistencies inside historical records cleanly for v1.6."""
    return rec.model_copy(update={"dataset_version": "v1.6"})


def load_and_verify_v1_6_sdk_registry(
    *,
    v1_5_bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    v1_6_bundle_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    output_registry_path: Path | None = Path("data/manifests/sdk_operation_mappings_v1_6.json"),
    output_audit_path: Path | None = Path("data/manifests/sdk_registry_audit_v1_6.json"),
) -> tuple[
    list[SdkOperationMappingEntry], list[SdkOperationMappingEntry], SdkRegistryAuditV16Report
]:
    """Build deduplicated v1.6 SDK registry + comprehensive Workstream D audit report."""
    v15_raw_entries, _ = load_and_verify_bundled_sdk_registry(
        v1_5_bundle_root, output_manifest_path=None
    )

    sdk_dir = v1_6_bundle_root / "_sdk_sources"
    man_p = sdk_dir / "sdk_sources_manifest_v1_6.json"
    v16_new_entries: list[SdkOperationMappingEntry] = []

    if man_p.exists():
        man = json.loads(man_p.read_text(encoding="utf-8"))
        # Optional pinned Slack spec for HTTP method lookup on @slack/web-api bindApiCall
        slack_spec_path = v1_6_bundle_root / "m036_mig_slack_botkit_ts" / "v1.json"
        slack_spec_doc = (
            json.loads(slack_spec_path.read_text(encoding="utf-8"))
            if slack_spec_path.exists()
            else None
        )
        for src in man.get("sources", []):
            lp = sdk_dir / str(src["local_file"])
            if not lp.exists():
                continue
            raw_b = lp.read_bytes()
            kind = str(src["extractor_kind"])
            csha = str(src["commit_sha"])
            ver = str(src["sdk_version_label"])
            fpath = str(src["file_path"])
            repo = str(src["repo_slug"])
            if kind == "slack_python_sdk":
                v16_new_entries.extend(
                    extract_slack_python_sdk_py(
                        raw_b,
                        source_commit_sha=csha,
                        source_file_path=fpath,
                        sdk_version=ver,
                        source_repository=repo,
                    )
                )
            elif kind == "slack_node_sdk":
                v16_new_entries.extend(
                    extract_slack_node_sdk_ts(
                        raw_b,
                        source_commit_sha=csha,
                        source_file_path=fpath,
                        sdk_version=ver,
                        source_repository=repo,
                        slack_openapi_doc=slack_spec_doc,
                    )
                )
            elif kind == "stainless_python":
                is_cf = "cloudflare" in repo
                v16_new_entries.extend(
                    extract_stainless_sdk_entries(
                        raw_b,
                        language="python",
                        sdk_package_name="cloudflare" if is_cf else "openai",
                        sdk_ecosystem="pypi",
                        sdk_version=ver,
                        api_family_id=(
                            "cloudflare_zones_firewall_v1" if is_cf else "openai_responses_v1"
                        ),
                        source_repository=repo,
                        source_commit_sha=csha,
                        source_file_path=fpath,
                        resource_prefix="cloudflare.rulesets" if is_cf else "openai.responses",
                    )
                )
            elif kind == "stainless_ts":
                is_cf = "cloudflare" in repo
                v16_new_entries.extend(
                    extract_stainless_sdk_entries(
                        raw_b,
                        language="typescript",
                        sdk_package_name="cloudflare" if is_cf else "openai",
                        sdk_ecosystem="npm",
                        sdk_version=ver,
                        api_family_id=(
                            "cloudflare_zones_firewall_v1" if is_cf else "openai_responses_v1"
                        ),
                        source_repository=repo,
                        source_commit_sha=csha,
                        source_file_path=fpath,
                        resource_prefix="cloudflare.rulesets" if is_cf else "openai.responses",
                    )
                )

    combined_raw = [*v15_raw_entries, *v16_new_entries]
    combined_built, _ = build_sdk_mapping_registry(combined_raw)
    deduped_entries, _dup_info = deduplicate_sdk_registry_entries(combined_built)
    dedup_counts: dict[str, int] = {s.value: 0 for s in SdkMappingStatus}
    for e in deduped_entries:
        dedup_counts[e.verification_status.value] = (
            dedup_counts.get(e.verification_status.value, 0) + 1
        )

    reg_path = output_registry_path or Path("data/manifests/sdk_operation_mappings_v1_6.json")
    if output_registry_path is not None:
        reg_path.parent.mkdir(parents=True, exist_ok=True)
        reg_payload = {
            "registry_version": "v1.6",
            "generated_at": datetime.now(UTC).isoformat(),
            "total_mappings_raw_before_dedup": len(combined_built),
            "total_mappings": len(deduped_entries),
            "counts_by_status": dedup_counts,
            "migration_claim_disclaimer": (
                "SDK mapping entries are static code-to-spec bindings only and MUST NOT be counted "
                "as independent API migration observations."
            ),
            "entries": [e.model_dump(mode="json") for e in deduped_entries],
        }
        reg_path.write_text(json.dumps(reg_payload, indent=2) + "\n", encoding="utf-8")

    # Audit BOTH raw combined list (capturing exact duplicates) and deduplicated integrity
    audit_report = audit_sdk_registry_v1_6(
        combined_built,
        source_manifests=[
            v1_5_bundle_root / "_sdk_sources" / "sdk_sources_manifest.json",
            sdk_dir / "sdk_sources_manifest_v1_6.json",
        ],
        sdk_source_dirs=[
            v1_5_bundle_root / "_sdk_sources",
            sdk_dir,
        ],
        registry_manifest_path=reg_path,
        output_path=output_audit_path,
    )
    return combined_built, deduped_entries, audit_report


def _build_v16_level_d_candidates(bundle_root: Path) -> list[LevelDCandidateInput]:
    candidates: list[LevelDCandidateInput] = []
    for spec in _V16_MIGRATION_SPECS:
        cid = str(spec["record_id"])
        cdir = bundle_root / cid
        prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
        v1_dict = json.loads((cdir / "v1.json").read_text(encoding="utf-8"))
        v2_dict = json.loads((cdir / "v2.json").read_text(encoding="utf-8"))
        b_bytes = (cdir / "before" / prov["basename"]).read_bytes()
        a_bytes = (cdir / "after" / prov["basename"]).read_bytes()
        mapping = MigrationMapping(
            mapping_id=str(spec["mapping_id"]),
            old_api_family=str(spec["api_family_id"]),
            new_api_family=str(spec["api_family_id"]),
            old_operation_method=str(spec["old_method"]),
            old_operation_path=str(spec["old_path"]),
            new_operation_method=str(spec["new_method"]),
            new_operation_path=str(spec["new_path"]),
            evidence_source=(
                f"GitHub commit {prov['after_commit']} in {prov['consumer_repository']} + "
                f"{prov['api_spec_repository']} ({prov['api_spec_commit_old'][:12]}->"
                f"{prov['api_spec_commit_new'][:12]})"
            ),
            verification_status="UNVERIFIED",
        )
        candidates.append(
            LevelDCandidateInput(
                record_id=cid,
                source_artifact=f"data/tracebench/real_oss_evidence_v1_6/{cid}",
                api_family_id=str(spec["api_family_id"]),
                consumer_repository=str(prov["consumer_repository"]),
                before_commit=str(prov["before_commit"]),
                migration_commit=str(prov["after_commit"]),
                file_path=str(prov["file_path"]),
                after_file_path=str(prov["file_path"]),
                consumer_language=spec["consumer_language"],
                before_file_sha256=sha256_hex(b_bytes),
                after_file_sha256=sha256_hex(a_bytes),
                expected_before_git_blob_sha1=str(prov["before_git_blob_sha1"]),
                expected_after_git_blob_sha1=str(prov["after_git_blob_sha1"]),
                migration_evidence_url=(
                    f"https://github.com/{prov['consumer_repository']}/commit/{prov['after_commit']}"
                ),
                migration_mapping=mapping,
                old_spec_dict=v1_dict if isinstance(v1_dict, dict) else {},
                new_spec_dict=v2_dict if isinstance(v2_dict, dict) else {},
                sdk_package_name=str(spec["sdk_package_name"]),
                sdk_version=str(spec["sdk_version"]),
            )
        )
    return candidates


def _make_v16_fetchers(
    bundle_root: Path,
) -> tuple[Any, Any]:
    return _make_v15_fetchers(bundle_root)


def run_level_d_audit_v1_6(
    *,
    v1_5_bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    v1_6_bundle_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    sdk_registry: list[SdkOperationMappingEntry],
    output_path: Path | None = Path("data/manifests/level_d_v2_audit_report_v1_6.json"),
) -> tuple[LevelDAuditV2Report, dict[str, str]]:
    """Run strict Level-D v2 across v1.5 (10) + v1.6 cross-provider (7) candidates."""
    v15_cands = _build_v15_level_d_candidates(v1_5_bundle_root)
    b15_fetch, c15_fetch = _make_v15_fetchers(v1_5_bundle_root)

    v16_cands = _build_v16_level_d_candidates(v1_6_bundle_root)
    b16_fetch, c16_fetch = _make_v16_fetchers(v1_6_bundle_root)

    entries: list[MigrationAuditEntry] = []
    buckets: Counter[str] = Counter()
    split_map: dict[str, str] = dict(_V15_LEVEL_D_SPLIT_BY_RECORD)

    for mc in v15_cands:
        entry, bucket = verify_level_d_migration_strict(
            mc,
            blob_fetcher=b15_fetch,
            commit_info_fetcher=c15_fetch,
            sdk_registry=sdk_registry,
            require_authenticated_cache=True,
        )
        entries.append(entry)
        buckets[bucket] += 1

    spec_by_id = {str(s["record_id"]): s for s in _V16_MIGRATION_SPECS}
    for mc in v16_cands:
        split_map[mc.record_id] = str(spec_by_id[mc.record_id]["split"])
        entry, bucket = verify_level_d_migration_strict(
            mc,
            blob_fetcher=b16_fetch,
            commit_info_fetcher=c16_fetch,
            sdk_registry=sdk_registry,
            require_authenticated_cache=True,
        )
        entries.append(entry)
        buckets[bucket] += 1

    report = LevelDAuditV2Report(
        audit_version="v1.6",
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=len(entries),
        confirmed_migrations_count=buckets["CONFIRMED"],
        downgraded_count=buckets["DOWNGRADED"],
        rejected_count=buckets["REJECTED"],
        uncertain_count=buckets["UNCERTAIN"],
        incomplete_count=buckets["INCOMPLETE"],
        source_retrieval_failures_count=buckets["RETRIEVAL_FAILURE"],
        partial_migration_count=sum(1 for e in entries if e.is_partial_migration),
        entries=entries,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report, split_map


def run_level_c_audit_v1_6(
    *,
    v1_5_bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    v1_6_bundle_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    auth_cache_dir: Path = DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    output_path: Path | None = Path("data/manifests/level_c_audit_report_v1_6.json"),
) -> tuple[LevelCAuditReport, dict[str, str]]:
    """Audit all 4 legacy Level-C candidates plus new Cloudflare Issue #9 without fake signers."""
    legacy_report, _ = run_level_c_audit_v1_5_2(
        bundle_root=v1_5_bundle_root,
        auth_cache_dir=auth_cache_dir,
        trust_policy=trust_policy,
        output_path=None,
    )
    results: list[LevelCBreakageVerificationResult] = list(legacy_report.entries)
    split_map: dict[str, str] = {e.candidate_id: "test_quarantined" for e in legacy_report.entries}

    # Audit CFMobile Issue #9 honestly under DEFAULT_PRODUCTION_TRUST_POLICY
    # (offline -> UNAUTHENTICATED)
    cdir = v1_6_bundle_root / "m036_iss_cfmobile_firewall_ts"
    if cdir.exists():
        prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
        art = json.loads((cdir / "issue_artifact.json").read_text(encoding="utf-8"))
        excerpt = (cdir / "issue_excerpt.txt").read_text(encoding="utf-8")
        v1_dict = json.loads((cdir / "v1.json").read_text(encoding="utf-8"))
        v2_dict = json.loads((cdir / "v2.json").read_text(encoding="utf-8"))
        cons_src = (cdir / "consumer" / prov["basename"]).read_text(
            encoding="utf-8", errors="replace"
        )
        op_m = "GET"
        op_p = "/zones/{zone_identifier}/firewall/rules"
        norm_p = normalize_path_template(normalize_exact_path(op_p))
        op = OperationIdentity(
            method=op_m, path=op_p, normalized_path=norm_p, canonical_key=f"{op_m} {norm_p}"
        )
        # Honest offline state: archived excerpt without independent third-party capture attestation
        unatt_prov = LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=str(prov["consumer_repository"]),
            artifact_type=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
            artifact_url=str(art["html_url"]),
            canonical_api_url="https://api.github.com/repos/imtaqin/CFMobile/issues/9",
            retrieval_method="offline_unattested_bundle",
            retrieval_timestamp=str(art.get("comment_created_at") or art["created_at"]),
            excerpt_sha256=sha256_hex(excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason=(
                "Live GitHub Issue #9 comment reports 410 firewallrules.api.deprecated after "
                "spec deprecation, but no independently governed offline capture trust anchor "
                "exists under DEFAULT_PRODUCTION_TRUST_POLICY (trusted_signers=[])."
            ),
        )
        cand_cf = LevelCBreakageCandidate(
            candidate_id="c_m036_iss_cfmobile_firewall_ts",
            record_id="m036_iss_cfmobile_firewall_ts",
            api_family_id="cloudflare_zones_firewall_v1",
            old_api_spec_repository=str(prov["api_spec_repository"]),
            old_api_spec_commit=str(prov["api_spec_commit_old"]),
            old_spec_sha256=sha256_hex((cdir / "v1.json").read_bytes()),
            new_api_spec_commit=str(prov["api_spec_commit_new"]),
            new_spec_sha256=sha256_hex((cdir / "v2.json").read_bytes()),
            consumer_repository=str(prov["consumer_repository"]),
            consumer_commit=str(prov["commit_sha"]),
            consumer_file_path=str(prov["file_path"]),
            consumer_file_sha256=str(prov["content_sha256"]),
            consumer_language="typescript",
            affected_operation=op,
            failure_artifact_kind=FailureArtifactKind.RUNTIME_ERROR_ISSUE,
            failure_artifact_url=str(art["html_url"]),
            failure_artifact_repo=str(prov["consumer_repository"]),
            failure_artifact_title=str(art["title"]),
            failure_artifact_excerpt=excerpt,
            failure_artifact_sha256=str(art["artifact_sha256"]),
            failure_artifact_timestamp=str(art.get("comment_created_at") or art["created_at"]),
            api_release_timestamp="2023-08-31T22:26:49Z",
            contract_change_evidence=(
                "Cloudflare /zones/{zone_id}/firewall/rules marked deprecated=True in CF_2026 "
                "and returns 410 Gone at runtime"
            ),
            causal_explanation=(
                "Mobile client GET /zones/${zoneId}/firewall/rules returned "
                "410 firewallrules.api.deprecated."
            ),
            artifact_provenance=unatt_prov,
            old_spec_dict=v1_dict,
            new_spec_dict=v2_dict,
            consumer_source_text=cons_src,
            is_provider_self_test=False,
            is_synthetic=False,
        )
        cf_res = verify_level_c_breakage(cand_cf, artifact_bytes=None, trust_policy=trust_policy)
        results.append(cf_res)
        split_map[cf_res.candidate_id] = "test_quarantined"

    kind_counts = Counter(r.failure_artifact_kind.value for r in results)
    auth_counts = Counter(r.authenticity_status.value for r in results)
    report = LevelCAuditReport(
        audit_version="v1.6",
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=len(results),
        verified_level_c_count=sum(
            1 for r in results if r.verification_outcome == "VERIFIED_LEVEL_C"
        ),
        downgraded_uncertain_count=sum(
            1 for r in results if r.verification_outcome == "DOWNGRADED_UNCERTAIN"
        ),
        rejected_count=sum(1 for r in results if r.verification_outcome == "REJECTED"),
        counts_by_artifact_kind=dict(sorted(kind_counts.items())),
        counts_by_authenticity_status={
            k.value: auth_counts.get(k.value, 0) for k in ArtifactAuthenticityStatus
        },
        entries=results,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report, split_map


def _build_v16_migration_record(
    spec: dict[str, Any],
    entry: MigrationAuditEntry,
    bundle_root: Path,
    *,
    sdk_registry: list[SdkOperationMappingEntry],
) -> TraceBenchRecord:
    """Build v1.6 record with ground-truth expectations set strictly from external provenance."""
    cid = str(spec["record_id"])
    cdir = bundle_root / cid
    prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
    v1_bytes = (cdir / "v1.json").read_bytes()
    v2_bytes = (cdir / "v2.json").read_bytes()
    v1_sha, v2_sha = sha256_hex(v1_bytes), sha256_hex(v2_bytes)

    is_confirmed = entry.verification_outcome == "CONFIRMED_MIGRATION"
    old_m = str(spec["old_method"]).upper()
    old_p = str(spec["old_path"])
    old_norm = normalize_path_template(normalize_exact_path(old_p))
    old_op = OperationIdentity(
        method=old_m, path=old_p, normalized_path=old_norm, canonical_key=f"{old_m} {old_norm}"
    )

    gt_status = (
        GroundTruthStatus.CONFIRMED_MIGRATION
        if is_confirmed
        else GroundTruthStatus.POSSIBLE_BREAKING
    )
    conf_lvl = ConfidenceLevel.HIGH if is_confirmed else ConfidenceLevel.MEDIUM
    label_prov: Literal[
        "real_source_static_verified",
        "real_source_breakage_verified",
        "real_source_migration_verified",
    ] = "real_source_migration_verified" if is_confirmed else "real_source_static_verified"
    emp_lvl = (
        EmpiricalEvidenceLevel.LEVEL_D_VERIFIED_MIGRATION
        if is_confirmed
        else EmpiricalEvidenceLevel.LEVEL_A_STATIC
    )
    old_ev = entry.old_operation_evidence or {}
    new_ev = entry.new_operation_evidence or {}
    b_start = old_ev.get("line_start")
    b_end = old_ev.get("line_end")
    a_start = new_ev.get("line_start")
    a_end = new_ev.get("line_end")
    b_text = (cdir / "before" / prov["basename"]).read_text(encoding="utf-8", errors="replace")
    a_text = (cdir / "after" / prov["basename"]).read_text(encoding="utf-8", errors="replace")

    def _slice_lines(txt: str, sl: Any, el: Any) -> str:
        if not isinstance(sl, int) or not isinstance(el, int) or sl < 1 or el < sl:
            return ""
        return "\n".join(txt.splitlines()[sl - 1 : el])

    sdk_ids = [entry.sdk_mapping_id_used] if entry.sdk_mapping_id_used else []
    sdk_statuses: list[SdkMappingStatus] = []
    if sdk_ids:
        id_map = {e.mapping_id: e.verification_status for e in sdk_registry}
        sdk_statuses = [id_map[sid] for sid in sdk_ids if sid in id_map]

    exp_breaking = bool(spec["expected_breaking"])
    raw_op_ptr = f"{old_m} {old_p}"
    req_ptrs = [raw_op_ptr, str(prov["basename"])] if exp_breaking else []

    mig_ver_status: Literal[
        "VERIFIED_STRICT_TRANSITION",
        "DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE",
        "REJECTED_INVALID_MIGRATION",
    ] = (
        "VERIFIED_STRICT_TRANSITION"
        if is_confirmed
        else (
            "REJECTED_INVALID_MIGRATION"
            if entry.verification_outcome == "REJECTED"
            else "DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE"
        )
    )

    ev = GroundTruthEvidence(
        level_a_structural_change=(
            f"Pinned {prov['api_spec_repository']} "
            f"{prov['api_spec_commit_old'][:12]}->{prov['api_spec_commit_new'][:12]}"
        ),
        level_b_consumer_impact=(
            f"Level-D verifier on {prov['file_path']}: old_refs={old_ev.get('matched_refs', 0)}, "
            f"new_refs={new_ev.get('matched_refs', 0)}, "
            f"old_absent_after={entry.old_operation_absent_after}"
        ),
        level_c_observed_breakage="",
        level_d_observed_migration=entry.reason,
        evidence_level_achieved="A_B_D_MIGRATION" if is_confirmed else "A_PLUS_B_STATIC",
        limitations=[
            "Static commit-level Level-D verification; third-party tests not executed.",
            "Scoped OpenAPI contract slice preserves full upstream spec SHA-256 digests.",
        ]
        if is_confirmed
        else [
            (
                "Downgraded from Level-D CONFIRMED_MIGRATION under strict verifier without "
                "relaxing rules."
            ),
            entry.reason,
        ],
        old_operation_method=old_m if is_confirmed else "",
        old_operation_path=old_p if is_confirmed else "",
        new_operation_method=str(spec["new_method"]) if is_confirmed else "",
        new_operation_path=str(spec["new_path"]) if is_confirmed else "",
        before_file_sha256=str(prov["before_sha256"]),
        after_file_sha256=str(prov["after_sha256"]),
        before_reference_line_start=b_start if isinstance(b_start, int) and is_confirmed else None,
        before_reference_line_end=b_end if isinstance(b_end, int) and is_confirmed else None,
        after_reference_line_start=a_start if isinstance(a_start, int) and is_confirmed else None,
        after_reference_line_end=a_end if isinstance(a_end, int) and is_confirmed else None,
        before_reference_excerpt=_slice_lines(b_text, b_start, b_end) if is_confirmed else "",
        after_reference_excerpt=_slice_lines(a_text, a_start, a_end) if is_confirmed else "",
        migration_mapping_id=entry.operation_mapping.mapping_id
        if is_confirmed and entry.operation_mapping
        else "",
        migration_verification_status=mig_ver_status,
        analysis_complete=is_confirmed,
    )
    cons_slug = str(prov["consumer_repository"]).lower()
    bfile_rel = f"data/tracebench/real_oss_evidence_v1_6/{cid}/before/{prov['basename']}"
    return TraceBenchRecord(
        dataset_version="v1.6",
        record_id=cid,
        split=spec["split"],
        api_family_id=str(spec["api_family_id"]),
        provider_id=str(spec["provider_id"]),
        license_spdx=str(prov["license_spdx"]),
        label_provenance=label_prov,
        provenance_attributes=[
            ProvenanceAttribute.REAL_SOURCE_DERIVED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ],
        is_synthetic=False,
        is_spec_only=False,
        spec_origin_classification=SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_classification=ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_notes=(
            f"Direct authenticated Git blob extract from {prov['consumer_repository']}@"
            f"{prov['before_commit']} -> {prov['after_commit']} ({prov['file_path']})"
        ),
        execution_evidence_scope="none",
        consumer_language=spec["consumer_language"],
        human_review_status="REVIEWED",
        evolution_category_tag=str(spec["evolution_category"]),
        uncertainty_reason="" if is_confirmed else entry.reason,
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_old']}"
        ),
        new_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_new']}"
        ),
        old_spec_sha256=v1_sha,
        new_spec_sha256=v2_sha,
        source_url=f"https://github.com/{prov['api_spec_repository']}",
        source_commit_sha=str(prov["api_spec_commit_new"]),
        source_retrieved_at="2026-12-12T21:30:00+00:00",
        consumer_repo_id=cons_slug,
        consumer_source_url=f"https://github.com/{prov['consumer_repository']}",
        consumer_commit_sha=str(prov["before_commit"]),
        consumer_license_spdx=str(prov["license_spdx"]),
        normalization_notes=(
            f"Full upstream specs: old_sha256={prov['api_spec_full_sha256_old'][:16]}, "
            f"new_sha256={prov['api_spec_full_sha256_new'][:16]}; scoped slices retained locally."
        ),
        expected_breaking=exp_breaking,
        expected_change_category=spec["expected_change_category"],
        expected_consumer_impact=spec["expected_consumer_impact"],
        expected_abstain=bool(spec["expected_abstain"]),
        required_evidence_pointers=req_ptrs,
        target_operations=[old_op],
        notes=str(spec["notes"]),
        api_spec_repository=str(prov["api_spec_repository"]),
        api_spec_commit_old=str(prov["api_spec_commit_old"]),
        api_spec_commit_new=str(prov["api_spec_commit_new"]),
        consumer_file_path=str(prov["file_path"]),
        consumer_file_sha256=str(prov["before_sha256"]),
        excerpt_file_path=bfile_rel,
        excerpt_sha256=str(prov["before_sha256"]),
        license_evidence_url=str(prov["license_evidence_url"]),
        attribution_notice=(
            f"Source: https://github.com/{prov['consumer_repository']} | "
            f"License: {prov['license_spdx']}"
        ),
        migration_commit=str(prov["after_commit"]),
        migration_evidence_url=(
            f"https://github.com/{prov['consumer_repository']}/commit/{prov['after_commit']}"
        ),
        migration_verification_status=mig_ver_status,
        migration_mapping_id=ev.migration_mapping_id,
        migration_mapping=entry.operation_mapping if is_confirmed else None,
        ground_truth_status=gt_status,
        ground_truth_evidence=ev,
        confidence_level=conf_lvl,
        empirical_evidence_level=emp_lvl,
        sdk_mapping_ids=sdk_ids,
        sdk_mapping_statuses=sdk_statuses,
        before_blob_provenance=entry.before_blob_provenance,
        after_blob_provenance=entry.after_blob_provenance,
    )


def _build_v16_static_serverkit_record(bundle_root: Path) -> TraceBenchRecord:
    cid = "m036_static_cloudflare_serverkit_py"
    cdir = bundle_root / cid
    prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
    v1_sha = sha256_hex((cdir / "v1.json").read_bytes())
    v2_sha = sha256_hex((cdir / "v2.json").read_bytes())
    op = OperationIdentity(
        method="GET",
        path="/zones/{zone_identifier}/firewall/rules",
        normalized_path="/zones/{param_1}/firewall/rules",
        canonical_key="GET /zones/{param_1}/firewall/rules",
    )
    cons_slug = str(prov["consumer_repository"]).lower()
    src_rel = f"data/tracebench/real_oss_evidence_v1_6/{cid}/consumer/{prov['basename']}"
    ev = GroundTruthEvidence(
        level_a_structural_change=(
            "Cloudflare /zones/{zone_id}/firewall/rules marked deprecated=True + security changed"
        ),
        level_b_consumer_impact=(
            "Consumer jhd3197/ServerKit calls client.list_rulesets(...) on Rulesets API "
            "and avoids deprecated firewall/rules"
        ),
        level_c_observed_breakage="",
        level_d_observed_migration="",
        evidence_level_achieved="A_PLUS_B_STATIC",
        limitations=[
            "Non-breaking / negative control for deprecated Cloudflare Firewall Rules migration."
        ],
        analysis_complete=True,
    )
    return TraceBenchRecord(
        dataset_version="v1.6",
        record_id=cid,
        split="test_quarantined",
        api_family_id="cloudflare_zones_firewall_v1",
        provider_id="cloudflare",
        license_spdx=str(prov["license_spdx"]),
        label_provenance="real_source_static_verified",
        provenance_attributes=[
            ProvenanceAttribute.REAL_SOURCE_DERIVED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ],
        is_synthetic=False,
        is_spec_only=False,
        spec_origin_classification=SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_classification=ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_notes=(
            f"Direct authenticated Git blob extract from {prov['consumer_repository']}@"
            f"{prov['commit_sha']} ({prov['file_path']})"
        ),
        execution_evidence_scope="none",
        consumer_language="python",
        human_review_status="REVIEWED",
        evolution_category_tag="unused_deprecated_endpoint_control",
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_old']}"
        ),
        new_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_new']}"
        ),
        old_spec_sha256=v1_sha,
        new_spec_sha256=v2_sha,
        source_url=f"https://github.com/{prov['api_spec_repository']}",
        source_commit_sha=str(prov["api_spec_commit_new"]),
        source_retrieved_at="2026-12-12T21:30:00+00:00",
        consumer_repo_id=cons_slug,
        consumer_source_url=f"https://github.com/{prov['consumer_repository']}",
        consumer_commit_sha=str(prov["commit_sha"]),
        consumer_license_spdx=str(prov["license_spdx"]),
        expected_breaking=False,
        expected_change_category=ChangeCategory.NON_BREAKING,
        expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
        expected_abstain=False,
        required_evidence_pointers=[],
        target_operations=[op],
        notes=(
            "MIT Cloudflare Python consumer using Rulesets API instead of retired Firewall Rules."
        ),
        api_spec_repository=str(prov["api_spec_repository"]),
        api_spec_commit_old=str(prov["api_spec_commit_old"]),
        api_spec_commit_new=str(prov["api_spec_commit_new"]),
        consumer_file_path=str(prov["file_path"]),
        consumer_file_sha256=str(prov["content_sha256"]),
        excerpt_file_path=src_rel,
        excerpt_sha256=str(prov["content_sha256"]),
        license_evidence_url=str(prov["license_evidence_url"]),
        attribution_notice=(
            f"Source: https://github.com/{prov['consumer_repository']} | "
            f"License: {prov['license_spdx']}"
        ),
        ground_truth_status=GroundTruthStatus.CONFIRMED_NON_BREAKING,
        ground_truth_evidence=ev,
        confidence_level=ConfidenceLevel.HIGH,
        empirical_evidence_level=EmpiricalEvidenceLevel.LEVEL_A_STATIC,
        before_blob_provenance=SourceBlobProvenance(
            repo_slug=str(prov["consumer_repository"]),
            commit_sha=str(prov["commit_sha"]),
            file_path=str(prov["file_path"]),
            git_blob_sha1=str(prov["git_blob_sha1"]),
            content_sha256=str(prov["content_sha256"]),
            byte_length=(cdir / "consumer" / prov["basename"]).stat().st_size,
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=True,
        ),
    )


def _build_v16_cf_issue_record(
    res: LevelCBreakageVerificationResult, bundle_root: Path
) -> TraceBenchRecord:
    cid = "m036_iss_cfmobile_firewall_ts"
    cdir = bundle_root / cid
    prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
    v1_sha = sha256_hex((cdir / "v1.json").read_bytes())
    v2_sha = sha256_hex((cdir / "v2.json").read_bytes())
    op = OperationIdentity(
        method="GET",
        path="/zones/{zone_identifier}/firewall/rules",
        normalized_path="/zones/{param_1}/firewall/rules",
        canonical_key="GET /zones/{param_1}/firewall/rules",
    )
    cons_slug = str(prov["consumer_repository"]).lower()
    src_rel = f"data/tracebench/real_oss_evidence_v1_6/{cid}/consumer/{prov['basename']}"
    is_lvl_c = res.verification_outcome == "VERIFIED_LEVEL_C"
    ev = GroundTruthEvidence(
        level_a_structural_change=(
            "Cloudflare /zones/{zone_id}/firewall/rules marked deprecated=True + security change"
        ),
        level_b_consumer_impact="CFMobile calls GET /zones/${zoneId}/firewall/rules",
        level_c_observed_breakage=res.rejection_or_downgrade_reason,
        level_d_observed_migration="",
        evidence_level_achieved="A_B_C_BREAKAGE" if is_lvl_c else "A_PLUS_B_STATIC",
        limitations=[res.rejection_or_downgrade_reason],
        analysis_complete=is_lvl_c,
    )
    return TraceBenchRecord(
        dataset_version="v1.6",
        record_id=cid,
        split="test_quarantined",
        api_family_id="cloudflare_zones_firewall_v1",
        provider_id="cloudflare",
        license_spdx=str(prov["license_spdx"]),
        label_provenance=(
            "real_source_breakage_verified" if is_lvl_c else "real_source_static_verified"
        ),
        provenance_attributes=[
            ProvenanceAttribute.REAL_SOURCE_DERIVED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ],
        is_synthetic=False,
        is_spec_only=False,
        spec_origin_classification=SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_classification=ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_notes=(
            f"Issue audit {res.failure_artifact_url} linked to "
            f"{prov['consumer_repository']}@{prov['commit_sha']}"
        ),
        execution_evidence_scope="none",
        consumer_language="typescript",
        human_review_status="REVIEWED",
        evolution_category_tag="observed_breakage_audit",
        uncertainty_reason="" if is_lvl_c else res.rejection_or_downgrade_reason,
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_old']}"
        ),
        new_spec_uri=(
            f"https://github.com/{prov['api_spec_repository']}/blob/{prov['api_spec_commit_new']}"
        ),
        old_spec_sha256=v1_sha,
        new_spec_sha256=v2_sha,
        source_url=f"https://github.com/{prov['api_spec_repository']}",
        source_commit_sha=str(prov["api_spec_commit_new"]),
        source_retrieved_at="2026-12-12T21:30:00+00:00",
        consumer_repo_id=cons_slug,
        consumer_source_url=f"https://github.com/{prov['consumer_repository']}",
        consumer_commit_sha=str(prov["commit_sha"]),
        consumer_license_spdx=str(prov["license_spdx"]),
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        required_evidence_pointers=["GET /zones/{zone_identifier}/firewall/rules", "cloudflare.ts"],
        target_operations=[op],
        notes=(
            "Live Issue #9 runtime 410 report; stays UNAUTHENTICATED/LEVEL_B offline under "
            "DEFAULT_PRODUCTION_TRUST_POLICY."
        ),
        api_spec_repository=str(prov["api_spec_repository"]),
        api_spec_commit_old=str(prov["api_spec_commit_old"]),
        api_spec_commit_new=str(prov["api_spec_commit_new"]),
        consumer_file_path=str(prov["file_path"]),
        consumer_file_sha256=str(prov["content_sha256"]),
        excerpt_file_path=src_rel,
        excerpt_sha256=str(prov["content_sha256"]),
        license_evidence_url=str(prov["license_evidence_url"]),
        attribution_notice=(
            f"Source: https://github.com/{prov['consumer_repository']} | "
            f"License: {prov['license_spdx']}"
        ),
        ground_truth_status=(
            GroundTruthStatus.CONFIRMED_BREAKING
            if is_lvl_c
            else GroundTruthStatus.POSSIBLE_BREAKING
        ),
        ground_truth_evidence=ev,
        confidence_level=ConfidenceLevel.HIGH if is_lvl_c else ConfidenceLevel.MEDIUM,
        empirical_evidence_level=(
            EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE
            if is_lvl_c
            else EmpiricalEvidenceLevel.LEVEL_B_CORRELATED
        ),
        level_c_verification=res,
        before_blob_provenance=SourceBlobProvenance(
            repo_slug=str(prov["consumer_repository"]),
            commit_sha=str(prov["commit_sha"]),
            file_path=str(prov["file_path"]),
            git_blob_sha1=str(prov["git_blob_sha1"]),
            content_sha256=str(prov["content_sha256"]),
            byte_length=(cdir / "consumer" / prov["basename"]).stat().st_size,
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=True,
        ),
    )


def build_cross_provider_audit_v1_6(
    records: list[TraceBenchRecord],
    *,
    output_path: Path | None = Path("data/manifests/cross_provider_evidence_audit_v1_6.json"),
) -> CrossProviderAuditReport:
    """Summarize provider diversity, license provenance, and split isolation across 12 providers."""
    by_prov: dict[str, list[TraceBenchRecord]] = defaultdict(list)
    for rec in records:
        if not rec.is_synthetic:
            pid = rec.provider_id.strip().lower() or "unknown"
            by_prov[pid].append(rec)

    entries: list[CrossProviderAuditEntry] = []
    test_providers: list[str] = []
    lvl_d_providers: list[str] = []
    lvl_c_providers: list[str] = []
    split_overlap = False

    for meta in _PROVIDER_CATALOG_METADATA:
        pid = str(meta["provider_id"])
        recs = by_prov.get(pid, [])
        splits = sorted({str(r.split) for r in recs})
        if len(splits) > 1:
            split_overlap = True
        if "test_quarantined" in splits:
            test_providers.append(pid)
        lvl_d = sum(
            1 for r in recs if r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
        )
        lvl_c = sum(
            1
            for r in recs
            if r.level_c_verification is not None
            and r.level_c_verification.verification_outcome == "VERIFIED_LEVEL_C"
        )
        if lvl_d > 0:
            lvl_d_providers.append(pid)
        if lvl_c > 0:
            lvl_c_providers.append(pid)

        authored_n = sum(
            1
            for r in recs
            if r.consumer_origin_classification
            == ConsumerOriginClassification.AUTHORED_PATTERN_MODELED_ON_SOURCE
        )
        uncertain_n = sum(
            1
            for r in recs
            if r.ground_truth_status in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED)
        )
        static_real_n = sum(
            1
            for r in recs
            if r.consumer_origin_classification
            in (
                ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
                ConsumerOriginClassification.ADAPTED_SOURCE_DERIVED,
            )
            and r.ground_truth_status
            not in (
                GroundTruthStatus.CONFIRMED_MIGRATION,
                GroundTruthStatus.UNCERTAIN,
                GroundTruthStatus.UNVERIFIED,
            )
        )
        mutable_head = sum(
            1
            for r in recs
            if r.api_spec_commit_old.upper() == "HEAD" or r.api_spec_commit_new.upper() == "HEAD"
        )
        entries.append(
            CrossProviderAuditEntry(
                provider_id=pid,
                spec_repository=str(meta["spec_repository"]),
                spec_license_spdx=str(meta["spec_license_spdx"]),
                spec_commit_pins=list(meta["spec_commit_pins"]),
                sdk_repositories=list(meta["sdk_repositories"]),
                sdk_license_spdx=list(meta["sdk_license_spdx"]),
                split_assignments=splits,
                availability_status=meta["availability_status"],
                consumer_records_count=len(recs),
                verified_level_d_count=lvl_d,
                verified_level_c_count=lvl_c,
                real_source_static_count=static_real_n,
                authored_pattern_count=authored_n,
                uncertain_count=uncertain_n,
                mutable_head_refs_detected=mutable_head,
                limitations=list(meta["limitations"]),
            )
        )

    rep = CrossProviderAuditReport(
        audit_version="v1.6",
        generated_at=datetime.now(UTC).isoformat(),
        providers_evaluated_count=len(entries),
        providers_with_verified_consumers_count=sum(
            1 for e in entries if e.consumer_records_count > 0
        ),
        providers_in_test_quarantined=sorted(test_providers),
        providers_with_level_d_migrations=sorted(lvl_d_providers),
        providers_with_level_c_breakages=sorted(lvl_c_providers),
        provider_disjoint_across_splits=not split_overlap,
        providers=entries,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rep.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return rep


def build_tracebench_v1_6(
    *,
    v1_5_bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    v1_6_bundle_root: Path = DEFAULT_V1_6_REAL_EVIDENCE_ROOT,
    output_tracebench_dir: Path = Path("data/tracebench"),
    output_manifests_dir: Path = Path("data/manifests"),
) -> dict[str, Any]:
    """Construct TraceBench v1.6 splits, freeze held-out data, and verify 24-dim isolation."""
    hist_hashes = compute_all_historical_digests()
    output_tracebench_dir.mkdir(parents=True, exist_ok=True)
    output_manifests_dir.mkdir(parents=True, exist_ok=True)

    raw_sdk, sdk_registry, sdk_audit = load_and_verify_v1_6_sdk_registry(
        v1_5_bundle_root=v1_5_bundle_root,
        v1_6_bundle_root=v1_6_bundle_root,
        output_registry_path=output_manifests_dir / "sdk_operation_mappings_v1_6.json",
        output_audit_path=output_manifests_dir / "sdk_registry_audit_v1_6.json",
    )

    level_d_report, level_d_split_map = run_level_d_audit_v1_6(
        v1_5_bundle_root=v1_5_bundle_root,
        v1_6_bundle_root=v1_6_bundle_root,
        sdk_registry=sdk_registry,
        output_path=output_manifests_dir / "level_d_v2_audit_report_v1_6.json",
    )
    level_c_report, level_c_split_map = run_level_c_audit_v1_6(
        v1_5_bundle_root=v1_5_bundle_root,
        v1_6_bundle_root=v1_6_bundle_root,
        output_path=output_manifests_dir / "level_c_audit_report_v1_6.json",
    )

    v15_dev = [
        _normalize_v15_split_in_record(r)
        for r in _load_jsonl_records(Path("data/tracebench/tracebench_dev_v1_5.jsonl"))
    ]
    v15_test = [
        _normalize_v15_split_in_record(r)
        for r in _load_jsonl_records(Path("data/tracebench/tracebench_test_quarantined_v1_5.jsonl"))
    ]

    entry_by_id = {e.record_id: e for e in level_d_report.entries}
    new_dev_val: list[TraceBenchRecord] = []
    new_test: list[TraceBenchRecord] = []
    for spec in _V16_MIGRATION_SPECS:
        rec = _build_v16_migration_record(
            spec,
            entry_by_id[str(spec["record_id"])],
            v1_6_bundle_root,
            sdk_registry=sdk_registry,
        )
        if rec.split == "test_quarantined":
            new_test.append(rec)
        else:
            new_dev_val.append(rec)

    new_test.append(_build_v16_static_serverkit_record(v1_6_bundle_root))
    cf_iss_res = next(
        (r for r in level_c_report.entries if r.candidate_id == "c_m036_iss_cfmobile_firewall_ts"),
        None,
    )
    if cf_iss_res is not None:
        # Note: imtaqin/CFMobile also appears in m036_mig_cloudflare_cfmobile_ts
        # (same split test_quarantined)
        new_test.append(_build_v16_cf_issue_record(cf_iss_res, v1_6_bundle_root))

    dev_records = [*v15_dev, *new_dev_val]
    test_records = [*v15_test, *new_test]
    all_records = [*dev_records, *test_records]

    dev_path = output_tracebench_dir / "tracebench_dev_v1_6.jsonl"
    test_path = output_tracebench_dir / "tracebench_test_quarantined_v1_6.jsonl"
    dev_path.write_text(
        "\n".join(r.model_dump_json() for r in dev_records) + "\n", encoding="utf-8"
    )
    test_path.write_text(
        "\n".join(r.model_dump_json() for r in test_records) + "\n", encoding="utf-8"
    )

    # STEP 4: Freeze held-out split BEFORE leakage audit or evaluation!
    freeze_path = output_manifests_dir / "tracebench_v1_6_freeze_manifest.json"
    freeze_manifest = build_heldout_freeze_manifest(
        dev_jsonl_path=dev_path,
        test_jsonl_path=test_path,
        bundle_v1_6_root=v1_6_bundle_root,
        bundle_v1_5_root=v1_5_bundle_root,
        output_path=freeze_path,
    )
    freeze_ok, freeze_sha, _ = verify_heldout_freeze(
        freeze_path,
        dev_jsonl_path=dev_path,
        test_jsonl_path=test_path,
    )

    # STEP 5: Run 24-dimension leakage audit with verified freeze
    leak_report = audit_no_leakage_v1_6(
        all_records,
        freeze_verified=freeze_ok,
        freeze_manifest_sha256=freeze_sha,
    )
    leak_path = output_manifests_dir / "leakage_audit_v1_6.json"
    leak_path.write_text(json.dumps(leak_report, indent=2) + "\n", encoding="utf-8")

    cross_prov_report = build_cross_provider_audit_v1_6(
        all_records,
        output_path=output_manifests_dir / "cross_provider_evidence_audit_v1_6.json",
    )

    dq = compute_dataset_quality_summary(all_records, dataset_version="v1.6")
    dq_path = output_manifests_dir / "dataset_quality_v1_6.json"
    dq_path.write_text(dq.model_dump_json(indent=2) + "\n", encoding="utf-8")

    v16_manifest = {
        "dataset_version": "v1.6",
        "generated_at": datetime.now(UTC).isoformat(),
        "total_records": len(all_records),
        "dev_records": len(dev_records),
        "dev_train_records": sum(1 for r in dev_records if r.split == "dev_train"),
        "dev_val_records": sum(1 for r in dev_records if r.split == "dev_val"),
        "test_quarantined_records": len(test_records),
        "providers_total": cross_prov_report.providers_evaluated_count,
        "providers_with_consumers": cross_prov_report.providers_with_verified_consumers_count,
        "providers_with_level_d_migrations": (
            cross_prov_report.providers_with_level_d_migrations
        ),
        "providers_with_level_c_breakages": cross_prov_report.providers_with_level_c_breakages,
        "level_d_confirmed_migrations": level_d_report.confirmed_migrations_count,
        "level_c_observed_breakages": level_c_report.verified_level_c_count,
        "sdk_raw_inspected": len(raw_sdk),
        "sdk_deduplicated_total": len(sdk_registry),
        "freeze_manifest_sha256": freeze_sha,
        "leakage_dimensions_count": leak_report.get("dimensions_count"),
        "leakage_audit_status": leak_report.get("status"),
        "historical_v1_0_to_v1_5_2_hashes": hist_hashes,
        "model_training_gate": "NO-GO / FROZEN",
    }
    man_path = output_manifests_dir / "tracebench_v1_6_manifest.json"
    man_path.write_text(json.dumps(v16_manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "manifest": v16_manifest,
        "dev_records": dev_records,
        "test_records": test_records,
        "all_records": all_records,
        "sdk_raw": raw_sdk,
        "sdk_registry": sdk_registry,
        "sdk_audit": sdk_audit,
        "level_d_report": level_d_report,
        "level_d_split_map": level_d_split_map,
        "level_c_report": level_c_report,
        "level_c_split_map": level_c_split_map,
        "freeze_manifest": freeze_manifest,
        "freeze_sha": freeze_sha,
        "leak_report": leak_report,
        "cross_prov_report": cross_prov_report,
        "dataset_quality": dq,
    }
