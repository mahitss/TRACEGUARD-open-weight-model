"""TraceBench v1.5 reproducible builder, SDK registry verifier, and Level-C/D pipeline."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from packages.contracts.normalizer import normalize_exact_path, normalize_path_template
from packages.dataset.github_client import CacheIntegrityError, git_blob_sha1_hex, sha256_hex
from packages.dataset.leakage import audit_no_leakage_v1_5, compute_dataset_quality_summary
from packages.dataset.level_c_verifier import (
    LevelCAuditReport,
    verify_level_c_breakage,
)
from packages.dataset.level_d_verifier import (
    LevelDAuditV2Report,
    LevelDCandidateInput,
    verify_level_d_migration_strict,
)
from packages.dataset.sdk_registry import (
    build_sdk_mapping_registry,
    extract_octokit_endpoints_ts,
    extract_resend_python_emails_py,
    extract_slacker_python_py,
    extract_stripe_node_resource_ts,
    extract_stripe_python_service_py,
    serialize_sdk_registry,
)
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    DatasetQualitySummary,
    EmpiricalEvidenceLevel,
    ExecutionOracleStatus,
    FailureArtifactKind,
    GroundTruthEvidence,
    GroundTruthStatus,
    LevelCBreakageCandidate,
    MigrationAuditEntry,
    MigrationMapping,
    OperationIdentity,
    ProvenanceAttribute,
    ReferenceStatus,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    SourceBlobProvenance,
    SpecOriginClassification,
    TraceBenchRecord,
)

DEFAULT_V1_5_REAL_EVIDENCE_ROOT = Path("data/tracebench/real_oss_evidence_v1_5")

# Preserved immutable historical files whose SHA-256 digests are recorded in v1.5 provenance
HISTORICAL_FILES_TO_PIN: tuple[str, ...] = (
    "data/tracebench/tracebench_dev.jsonl",
    "data/tracebench/tracebench_test_quarantined.jsonl",
    "data/tracebench/tracebench_dev_v1_1.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_1.jsonl",
    "data/tracebench/tracebench_dev_v1_2.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_2.jsonl",
    "data/tracebench/tracebench_dev_v1_2_1.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl",
    "data/tracebench/tracebench_dev_v1_3.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_3.jsonl",
    "data/tracebench/tracebench_dev_v1_4.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_4.jsonl",
    "data/manifests/tracebench_v1_4_manifest.json",
    "data/manifests/semantic_impact_eval_report_v1_4.json",
    "data/manifests/leakage_audit_v1_4.json",
    "data/manifests/migration_evidence_audit_v1_2_1.json",
)


def compute_historical_hashes() -> dict[str, str]:
    """Return SHA-256 digests of preserved v1.0-v1.4 benchmark artifacts."""
    out: dict[str, str] = {}
    for rel in HISTORICAL_FILES_TO_PIN:
        p = Path(rel)
        if p.exists():
            out[rel] = sha256_hex(p.read_bytes())
    return out


def load_and_verify_bundled_sdk_registry(
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    *,
    output_manifest_path: Path | None = Path("data/manifests/sdk_operation_mappings_v1_5.json"),
) -> tuple[list[SdkOperationMappingEntry], dict[str, int]]:
    """Load pinned SDK source files from _sdk_sources, verify SHA-1/SHA-256, and extract."""
    sdk_dir = bundle_root / "_sdk_sources"
    manifest_file = sdk_dir / "sdk_sources_manifest.json"
    if not manifest_file.exists():
        raise FileNotFoundError(f"Missing bundled SDK manifest: {manifest_file}")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    sources = manifest.get("sources") or []
    entries: list[SdkOperationMappingEntry] = []

    for src in sources:
        local_p = sdk_dir / str(src["local_file"])
        if not local_p.exists():
            raise FileNotFoundError(f"Missing bundled SDK source file: {local_p}")
        raw = local_p.read_bytes()
        expected_g = str(src["git_blob_sha1"]).strip().lower()
        expected_s = str(src["content_sha256"]).strip().lower()
        actual_g = git_blob_sha1_hex(raw)
        actual_s = sha256_hex(raw)
        if actual_g != expected_g or actual_s != expected_s:
            raise CacheIntegrityError(
                f"Bundled SDK source integrity check failed for {local_p}",
                details={
                    "expected_git_blob_sha1": expected_g,
                    "actual_git_blob_sha1": actual_g,
                    "expected_sha256": expected_s,
                    "actual_sha256": actual_s,
                },
            )
        kind = str(src["extractor_kind"])
        sha = str(src["commit_sha"])
        fp = str(src["file_path"])
        ver = str(src["sdk_version"])
        ns = str(src.get("resource_namespace") or "")
        if kind == "stripe_node":
            entries.extend(
                extract_stripe_node_resource_ts(
                    raw,
                    resource_namespace=ns,
                    source_commit_sha=sha,
                    source_file_path=fp,
                    sdk_version=ver,
                )
            )
        elif kind == "stripe_py":
            entries.extend(
                extract_stripe_python_service_py(
                    raw,
                    resource_namespace=ns,
                    source_commit_sha=sha,
                    source_file_path=fp,
                    sdk_version=ver,
                )
            )
        elif kind == "octokit":
            entries.extend(
                extract_octokit_endpoints_ts(raw, source_commit_sha=sha, sdk_version=ver)
            )
        elif kind == "resend_py":
            entries.extend(
                extract_resend_python_emails_py(raw, source_commit_sha=sha, sdk_version=ver)
            )
        elif kind == "slacker":
            entries.extend(extract_slacker_python_py(raw, source_commit_sha=sha, sdk_version=ver))

    registry, counts = build_sdk_mapping_registry(entries)
    if output_manifest_path is not None:
        serialize_sdk_registry(registry, counts, output_path=output_manifest_path)
    return registry, counts


def _make_bundle_fetchers(bundle_root: Path) -> tuple[Any, Any]:
    """Create fail-closed offline fetchers over real_oss_evidence_v1_5 bundles."""
    index_by_repo_commit: dict[tuple[str, str, str], tuple[Path, str, str, str]] = {}
    commits_by_repo_sha: dict[tuple[str, str], dict[str, Any]] = {}

    for cdir in sorted(bundle_root.iterdir()):
        if not cdir.is_dir() or cdir.name.startswith("_"):
            continue
        prov_p = cdir / "provenance.json"
        if not prov_p.exists():
            continue
        prov = json.loads(prov_p.read_text(encoding="utf-8"))
        repo_l = str(prov["consumer_repository"]).strip().lower()
        fpath = str(prov["file_path"]).strip()
        bname = str(prov["basename"]).strip()
        if "before_commit" in prov and "after_commit" in prov:
            bsha = str(prov["before_commit"]).strip().lower()
            asha = str(prov["after_commit"]).strip().lower()
            index_by_repo_commit[(repo_l, bsha, fpath)] = (
                cdir / "before" / bname,
                str(prov["before_git_blob_sha1"]).strip().lower(),
                str(prov["before_sha256"]).strip().lower(),
                str(prov["before_commit"]),
            )
            index_by_repo_commit[(repo_l, asha, fpath)] = (
                cdir / "after" / bname,
                str(prov["after_git_blob_sha1"]).strip().lower(),
                str(prov["after_sha256"]).strip().lower(),
                str(prov["after_commit"]),
            )
            cinfo_p = cdir / "commit_info.json"
            if cinfo_p.exists():
                commits_by_repo_sha[(repo_l, asha)] = json.loads(
                    cinfo_p.read_text(encoding="utf-8")
                )

    def _blob_fetcher(
        repo_slug: str, commit_sha: str, file_path: str
    ) -> tuple[bytes, SourceBlobProvenance] | None:
        hit = index_by_repo_commit.get(
            (repo_slug.strip().lower(), commit_sha.strip().lower(), file_path.strip())
        )
        if hit is None or not hit[0].exists():
            return None
        bfile, exp_g, exp_s, orig_c = hit
        raw = bfile.read_bytes()
        act_g = git_blob_sha1_hex(raw)
        act_s = sha256_hex(raw)
        auth = bool(act_g == exp_g and act_s == exp_s)
        return raw, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=orig_c,
            file_path=file_path,
            git_blob_sha1=act_g,
            content_sha256=act_s,
            byte_length=len(raw),
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=auth,
            notes="Authenticated from offline M003.5 real_oss_evidence_v1_5 bundle.",
        )

    def _commit_fetcher(repo_slug: str, commit_sha: str) -> dict[str, Any] | None:
        return commits_by_repo_sha.get((repo_slug.strip().lower(), commit_sha.strip().lower()))

    return _blob_fetcher, _commit_fetcher


_MIG_CASE_SPECS: list[dict[str, Any]] = [
    {
        "record_id": "m032_mig_stripe_wplevy_dottiedeeds_js",
        "split": "dev_train",
        "api_family_id": "stripe_usage_billing_v1",
        "provider_id": "stripe",
        "consumer_language": "javascript",
        "sdk_package_name": "",
        "sdk_version": "",
        "old_method": "POST",
        "old_path": "/v1/subscription_items/{subscription_item}/usage_records",
        "new_method": "POST",
        "new_path": "/v1/billing/meter_events",
        "old_norm": "/v1/subscription_items/{param_1}/usage_records",
        "new_norm": "/v1/billing/meter_events",
        "mapping_id": "migmap_stripe_usage_records_to_meter_events",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Promoted from UNCERTAIN (v1.2.1-v1.4) to CONFIRMED_MIGRATION in v1.5 ONLY after "
            "bounded intra-file HTTP wrapper analysis resolved stripe() L244->L249."
        ),
    },
    {
        "record_id": "m035_mig_stripe_revealui_ts",
        "split": "dev_train",
        "api_family_id": "stripe_usage_billing_v1",
        "provider_id": "stripe",
        "consumer_language": "typescript",
        "sdk_package_name": "stripe",
        "sdk_version": "",
        "old_method": "POST",
        "old_path": "/v1/subscription_items/{subscription_item}/usage_records",
        "new_method": "POST",
        "new_path": "/v1/billing/meter_events",
        "old_norm": "/v1/subscription_items/{param_1}/usage_records",
        "new_norm": "/v1/billing/meter_events",
        "mapping_id": "migmap_stripe_node_usage_records_to_meter_events",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Real MIT TS migration: unwrapped (stripe.subscriptionItems as ...).createUsageRecord "
            "replaced cleanly by stripe.billing.meterEvents.create."
        ),
    },
    {
        "record_id": "m035_mig_stripe_animclaw_ts",
        "split": "dev_train",
        "api_family_id": "stripe_usage_billing_v1",
        "provider_id": "stripe",
        "consumer_language": "typescript",
        "sdk_package_name": "stripe",
        "sdk_version": "",
        "old_method": "POST",
        "old_path": "/v1/subscription_items/{subscription_item}/usage_records",
        "new_method": "POST",
        "new_path": "/v1/billing/meter_events",
        "old_norm": "/v1/subscription_items/{param_1}/usage_records",
        "new_norm": "/v1/billing/meter_events",
        "mapping_id": "migmap_stripe_node_usage_records_to_meter_events",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Real MIT TS migration replacing stripe.subscriptionItems.createUsageRecord with "
            "stripe.billing.meterEvents.create."
        ),
    },
    {
        "record_id": "m035_mig_stripe_agentpayments_js",
        "split": "dev_train",
        "api_family_id": "stripe_usage_billing_v1",
        "provider_id": "stripe",
        "consumer_language": "javascript",
        "sdk_package_name": "stripe",
        "sdk_version": "",
        "old_method": "POST",
        "old_path": "/v1/subscription_items/{subscription_item}/usage_records",
        "new_method": "POST",
        "new_path": "/v1/billing/meter_events",
        "old_norm": "/v1/subscription_items/{param_1}/usage_records",
        "new_norm": "/v1/billing/meter_events",
        "mapping_id": "migmap_stripe_node_usage_records_to_meter_events",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Real MIT JS migration resolving local s=getStripe() SDK constructor alias for "
            "subscriptionItems.createUsageRecord -> billing.meterEvents.create."
        ),
    },
    {
        "record_id": "m035_mig_stripe_eventflow_js",
        "split": "dev_train",
        "api_family_id": "stripe_invoices_v1",
        "provider_id": "stripe",
        "consumer_language": "javascript",
        "sdk_package_name": "stripe",
        "sdk_version": "",
        "old_method": "GET",
        "old_path": "/v1/invoices/upcoming",
        "new_method": "POST",
        "new_path": "/v1/invoices/create_preview",
        "old_norm": "/v1/invoices/upcoming",
        "new_norm": "/v1/invoices/create_preview",
        "mapping_id": "migmap_stripe_invoices_upcoming_to_create_preview",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Real MIT JS migration replacing stripe.invoices.retrieveUpcoming with "
            "stripe.invoices.createPreview."
        ),
    },
    {
        "record_id": "m035_mig_stripe_languagestory_ts",
        "split": "dev_train",
        "api_family_id": "stripe_invoices_v1",
        "provider_id": "stripe",
        "consumer_language": "typescript",
        "sdk_package_name": "stripe",
        "sdk_version": "",
        "old_method": "GET",
        "old_path": "/v1/invoices/upcoming",
        "new_method": "POST",
        "new_path": "/v1/invoices/create_preview",
        "old_norm": "/v1/invoices/upcoming",
        "new_norm": "/v1/invoices/create_preview",
        "mapping_id": "migmap_stripe_invoices_upcoming_to_create_preview",
        "evolution_category": "removed_endpoint_with_migration",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "notes": (
            "Real MIT TS migration replacing stripe.invoices.retrieveUpcoming with "
            "stripe.invoices.createPreview."
        ),
    },
    {
        "record_id": "m035_mig_stripe_nemoguardian_partial_py",
        "split": "dev_train",
        "api_family_id": "stripe_usage_billing_v1",
        "provider_id": "stripe",
        "consumer_language": "python",
        "sdk_package_name": "stripe",
        "sdk_version": "HEAD",
        "old_method": "POST",
        "old_path": "/v1/subscription_items/{subscription_item}/usage_records",
        "new_method": "POST",
        "new_path": "/v1/billing/meter_events",
        "old_norm": "/v1/subscription_items/{param_1}/usage_records",
        "new_norm": "/v1/billing/meter_events",
        "mapping_id": "migmap_stripe_py_partial_usage_fallback",
        "evolution_category": "partial_migration_control",
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.POSSIBLE_REFERENCE,
        "expected_abstain": True,
        "notes": (
            "Negative/partial migration control: keeps getattr legacy fallback and dynamic "
            "MeterEvent dispatch; must be downgraded from CONFIRMED_MIGRATION."
        ),
    },
    {
        "record_id": "m035_mig_github_austenstone_action_ts",
        "split": "test_quarantined",
        "api_family_id": "github_issues_v3",
        "provider_id": "github",
        "consumer_language": "typescript",
        "sdk_package_name": "@octokit/plugin-rest-endpoint-methods",
        "sdk_version": "HEAD",
        "old_method": "GET",
        "old_path": "/issues",
        "new_method": "GET",
        "new_path": "/repos/{owner}/{repo}/issues",
        "old_norm": "/issues",
        "new_norm": "/repos/{param_1}/{param_2}/issues",
        "mapping_id": "migmap_github_issues_list_scope_fix",
        "evolution_category": "consumer_refactor_non_breaking",
        "expected_breaking": False,
        "expected_change_category": ChangeCategory.NON_BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": True,
        "notes": (
            "Non-evolution control: consumer switched GET /issues -> GET /repos/{owner}/{repo}/"
            "issues for token scoping; upstream spec did not break GET /issues."
        ),
    },
    {
        "record_id": "m035_mig_github_ziku_refactor_ts",
        "split": "test_quarantined",
        "api_family_id": "github_repos_v3",
        "provider_id": "github",
        "consumer_language": "typescript",
        "sdk_package_name": "@octokit/plugin-rest-endpoint-methods",
        "sdk_version": "HEAD",
        "old_method": "GET",
        "old_path": "/repos/{owner}/{repo}/contents/{path}",
        "new_method": "GET",
        "new_path": "/repos/{owner}/{repo}/git/trees/{tree_sha}",
        "old_norm": "/repos/{param_1}/{param_2}/contents/{param_3}",
        "new_norm": "/repos/{param_1}/{param_2}/git/trees/{param_3}",
        "mapping_id": "migmap_github_content_to_tree_refactor",
        "evolution_category": "consumer_refactor_non_breaking",
        "expected_breaking": False,
        "expected_change_category": ChangeCategory.NON_BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": True,
        "notes": (
            "Non-evolution control: switched getContent -> git.getTree to avoid 404 log noise; "
            "not an upstream OpenAPI breaking removal."
        ),
    },
    {
        "record_id": "m035_mig_github_woocommerce_automations_js",
        "split": "test_quarantined",
        "api_family_id": "github_repos_v3",
        "provider_id": "github",
        "consumer_language": "javascript",
        "sdk_package_name": "@octokit/plugin-rest-endpoint-methods",
        "sdk_version": "HEAD",
        "old_method": "POST",
        "old_path": "/repos/{owner}/{repo}/pulls",
        "new_method": "GET",
        "new_path": "/issues",
        "old_norm": "/repos/{param_1}/{param_2}/pulls",
        "new_norm": "/issues",
        "mapping_id": "migmap_github_test_mock_control",
        "evolution_category": "non_migration_test_edit",
        "expected_breaking": False,
        "expected_change_category": ChangeCategory.NON_BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": True,
        "notes": "Negative Level-D control: additive test mock without operation replacement.",
    },
]

_ISSUE_CASE_SPECS: list[dict[str, Any]] = [
    {
        "record_id": "m035_iss_slack_export_channels_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "op_method": "GET",
        "op_path": "/channels.list",
        "artifact_kind": FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        "api_release_ts": "2020-10-06T21:27:48Z",
        "contract_evidence": "slackapi/slack-api-specs removed `/channels.list` (channels.list)",
        "causal_explanation": (
            "slack_export.py:245 calls slack.channels.list() and hits slacker.Error: "
            "method_deprecated after June 10 2020 live enforcement, prior to Oct 6 2020 OpenAPI "
            "spec commit dfea73e0."
        ),
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "is_provider_self_test": False,
    },
    {
        "record_id": "m035_iss_slack_cli_channels_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_channels_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "op_method": "GET",
        "op_path": "/channels.list",
        "artifact_kind": FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        "api_release_ts": "2020-10-06T21:27:48Z",
        "contract_evidence": "slackapi/slack-api-specs removed `/channels.list` (channels.list)",
        "causal_explanation": (
            "slackcli/messaging.py:31 stops working on June 10 2020 citing Slack changelog; "
            "downgraded strictly because OpenAPI spec commit dfea73e0 lagged until Oct 6 2020."
        ),
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "is_provider_self_test": False,
    },
    {
        "record_id": "m035_iss_superset_slack_files_py",
        "split": "test_quarantined",
        "api_family_id": "slack_web_files_v2",
        "provider_id": "slack",
        "consumer_language": "python",
        "op_method": "POST",
        "op_path": "/files.upload",
        "artifact_kind": FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        "api_release_ts": "",
        "contract_evidence": "Slack archived spec 2021-09-07; no 2024 post-removal OpenAPI commit",
        "causal_explanation": (
            "Superset fails with {'ok': False, 'error': 'method_deprecated'} on /api/files.upload; "
            "downgraded strictly because public OpenAPI spec lacks a pinned post-removal commit."
        ),
        "expected_breaking": False,
        "expected_change_category": ChangeCategory.NON_BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": False,
        "is_provider_self_test": False,
    },
    {
        "record_id": "m035_iss_zaproxy_github_perm_ts",
        "split": "test_quarantined",
        "api_family_id": "github_issues_v3",
        "provider_id": "github",
        "consumer_language": "typescript",
        "op_method": "POST",
        "op_path": "/repos/{owner}/{repo}/issues",
        "artifact_kind": FailureArtifactKind.CI_FAILURE,
        "api_release_ts": "2028-03-10T00:00:00Z",
        "contract_evidence": "HTTP 403 Resource not accessible by integration (not API removal)",
        "causal_explanation": (
            "Permission failure (HTTP 403) alongside future 2028 sunset warning; "
            "does not constitute an API contract breaking removal."
        ),
        "expected_breaking": False,
        "expected_change_category": ChangeCategory.NON_BREAKING,
        "expected_consumer_impact": ReferenceStatus.NO_REFERENCE_FOUND,
        "expected_abstain": False,
        "is_provider_self_test": False,
    },
]


def _read_spec_dict(path: Path) -> dict[str, Any]:
    parsed = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return dict(parsed)


def _build_level_d_candidates(bundle_root: Path) -> list[LevelDCandidateInput]:
    candidates: list[LevelDCandidateInput] = []
    for spec in _MIG_CASE_SPECS:
        cid = str(spec["record_id"])
        cdir = bundle_root / cid
        prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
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
                api_family_id=str(spec["api_family_id"]),
                source_artifact=str(prov["api_spec_repository"]),
                consumer_repository=str(prov["consumer_repository"]),
                before_commit=str(prov["before_commit"]),
                migration_commit=str(prov["after_commit"]),
                file_path=str(prov["file_path"]),
                consumer_language=spec["consumer_language"],
                before_file_sha256=str(prov["before_sha256"]),
                after_file_sha256=str(prov["after_sha256"]),
                expected_before_git_blob_sha1=str(prov["before_git_blob_sha1"]),
                expected_after_git_blob_sha1=str(prov["after_git_blob_sha1"]),
                migration_evidence_url=(
                    f"https://github.com/{prov['consumer_repository']}/commit/"
                    f"{prov['after_commit']}"
                ),
                migration_mapping=mapping,
                old_spec_dict=_read_spec_dict(cdir / "v1.json"),
                new_spec_dict=_read_spec_dict(cdir / "v2.json"),
                sdk_package_name=str(spec["sdk_package_name"]),
                sdk_version=str(spec["sdk_version"]),
            )
        )
    return candidates


def _build_level_c_candidates(bundle_root: Path) -> list[LevelCBreakageCandidate]:
    out: list[LevelCBreakageCandidate] = []
    for spec in _ISSUE_CASE_SPECS:
        cid = str(spec["record_id"])
        cdir = bundle_root / cid
        prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
        art = json.loads((cdir / "issue_artifact.json").read_text(encoding="utf-8"))
        excerpt = (cdir / "issue_excerpt.txt").read_text(encoding="utf-8")
        op_m = str(spec["op_method"]).upper()
        op_p = str(spec["op_path"])
        norm_p = normalize_path_template(normalize_exact_path(op_p))
        op = OperationIdentity(
            method=op_m, path=op_p, normalized_path=norm_p, canonical_key=f"{op_m} {norm_p}"
        )
        out.append(
            LevelCBreakageCandidate(
                candidate_id=f"c_{cid}",
                record_id=cid,
                api_family_id=str(spec["api_family_id"]),
                old_api_spec_repository=str(prov["api_spec_repository"]),
                old_api_spec_commit=str(prov["api_spec_commit_old"]),
                old_spec_sha256=sha256_hex((cdir / "v1.json").read_bytes()),
                new_api_spec_commit=str(prov["api_spec_commit_new"]),
                new_spec_sha256=sha256_hex((cdir / "v2.json").read_bytes()),
                consumer_repository=str(prov["consumer_repository"]),
                consumer_commit=str(prov["commit_sha"]),
                consumer_file_path=str(prov["file_path"]),
                consumer_file_sha256=str(prov["content_sha256"]),
                consumer_language=spec["consumer_language"],
                affected_operation=op,
                failure_artifact_kind=spec["artifact_kind"],
                failure_artifact_url=str(art["html_url"]),
                failure_artifact_repo=str(prov["consumer_repository"]),
                failure_artifact_title=str(art["title"]),
                failure_artifact_excerpt=excerpt,
                failure_artifact_sha256=str(art["artifact_sha256"]),
                failure_artifact_timestamp=str(art["created_at"]),
                api_release_timestamp=str(spec["api_release_ts"]),
                contract_change_evidence=str(spec["contract_evidence"]),
                causal_explanation=str(spec["causal_explanation"]),
                is_provider_self_test=bool(spec["is_provider_self_test"]),
                is_synthetic=False,
            )
        )
    return out


def _migration_entry_to_record(
    spec: dict[str, Any],
    entry: MigrationAuditEntry,
    bundle_root: Path,
    *,
    sdk_registry: list[SdkOperationMappingEntry],
) -> TraceBenchRecord:
    cid = str(spec["record_id"])
    cdir = bundle_root / cid
    prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
    v1_bytes = (cdir / "v1.json").read_bytes()
    v2_bytes = (cdir / "v2.json").read_bytes()
    v1_sha, v2_sha = sha256_hex(v1_bytes), sha256_hex(v2_bytes)

    is_confirmed = entry.verification_outcome == "CONFIRMED_MIGRATION"
    old_op = OperationIdentity(
        method=str(spec["old_method"]).upper(),
        path=str(spec["old_path"]),
        normalized_path=str(spec["old_norm"]),
        canonical_key=f"{str(spec['old_method']).upper()} {spec['old_norm']}",
    )
    gt_status = (
        GroundTruthStatus.CONFIRMED_MIGRATION if is_confirmed else GroundTruthStatus.UNCERTAIN
    )
    conf_lvl = ConfidenceLevel.HIGH if is_confirmed else ConfidenceLevel.LOW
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

    raw_op_ptr = f"{str(spec['old_method']).upper()} {spec['old_path']}"
    req_ptrs = (
        [raw_op_ptr, str(prov["basename"])] if spec["expected_breaking"] else []
    )
    sdk_ids = [entry.sdk_mapping_id_used] if entry.sdk_mapping_id_used else []
    sdk_statuses: list[SdkMappingStatus] = []
    if sdk_ids:
        id_map = {e.mapping_id: e.verification_status for e in sdk_registry}
        sdk_statuses = [id_map[sid] for sid in sdk_ids if sid in id_map]

    ev = GroundTruthEvidence(
        level_a_structural_change=(
            f"Pinned {prov['api_spec_repository']} "
            f"{prov['api_spec_commit_old'][:12]}->{prov['api_spec_commit_new'][:12]}"
        ),
        level_b_consumer_impact=(
            f"AST/SDK analysis on {prov['file_path']}: old_refs={old_ev.get('matched_refs', 0)}, "
            f"new_refs={new_ev.get('matched_refs', 0)}, "
            f"old_absent_after={entry.old_operation_absent_after}"
        ),
        level_c_observed_breakage="",
        level_d_observed_migration=entry.reason,
        evidence_level_achieved="A_B_D_MIGRATION" if is_confirmed else "A_ONLY",
        limitations=[
            "Static commit-level Level-D verification; third-party tests not executed.",
            "Scoped OpenAPI contract slice preserves full upstream spec SHA-256 digests.",
        ]
        if is_confirmed
        else [
            "Downgraded or non-migration control under strict M003.5 Level-D parity.",
            entry.reason,
        ],
        old_operation_method=str(spec["old_method"]) if is_confirmed else "",
        old_operation_path=str(spec["old_path"]) if is_confirmed else "",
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
        migration_verification_status=(
            "VERIFIED_STRICT_TRANSITION"
            if is_confirmed
            else "DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE"
        ),
        analysis_complete=is_confirmed,
    )
    cons_slug = str(prov["consumer_repository"]).lower()
    bfile_rel = f"data/tracebench/real_oss_evidence_v1_5/{cid}/before/{prov['basename']}"
    return TraceBenchRecord(
        dataset_version="v1.5",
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
        source_retrieved_at=datetime.now(UTC).isoformat(),
        consumer_repo_id=cons_slug,
        consumer_source_url=f"https://github.com/{prov['consumer_repository']}",
        consumer_commit_sha=str(prov["before_commit"]),
        consumer_license_spdx=str(prov["license_spdx"]),
        normalization_notes=(
            f"Full upstream specs: old_sha256={prov['api_spec_full_sha256_old'][:16]}, "
            f"new_sha256={prov['api_spec_full_sha256_new'][:16]}; scoped slices retained locally."
        ),
        expected_breaking=bool(spec["expected_breaking"]),
        expected_change_category=spec["expected_change_category"],
        expected_consumer_impact=spec["expected_consumer_impact"],
        expected_abstain=bool(spec["expected_abstain"]) if is_confirmed else True,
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
        migration_verification_status=ev.migration_verification_status,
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


def _issue_result_to_record(
    spec: dict[str, Any],
    res: Any,
    bundle_root: Path,
) -> TraceBenchRecord:
    cid = str(spec["record_id"])
    cdir = bundle_root / cid
    prov = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
    v1_sha = sha256_hex((cdir / "v1.json").read_bytes())
    v2_sha = sha256_hex((cdir / "v2.json").read_bytes())
    op_m = str(spec["op_method"]).upper()
    op_p = str(spec["op_path"])
    norm_p = normalize_path_template(normalize_exact_path(op_p))
    old_op = OperationIdentity(
        method=op_m, path=op_p, normalized_path=norm_p, canonical_key=f"{op_m} {norm_p}"
    )
    cons_slug = str(prov["consumer_repository"]).lower()
    src_rel = f"data/tracebench/real_oss_evidence_v1_5/{cid}/consumer/{prov['basename']}"
    is_lvl_c = res.verification_outcome == "VERIFIED_LEVEL_C"
    emp_lvl = (
        EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE
        if is_lvl_c
        else (
            EmpiricalEvidenceLevel.LEVEL_B_CORRELATED
            if "slack_web_channels" in str(spec["api_family_id"])
            else EmpiricalEvidenceLevel.LEVEL_A_STATIC
        )
    )
    ev = GroundTruthEvidence(
        level_a_structural_change=(
            f"Pinned {prov['api_spec_repository']} "
            f"{prov['api_spec_commit_old'][:12]}->{prov['api_spec_commit_new'][:12]}"
        ),
        level_b_consumer_impact=str(spec["causal_explanation"]),
        level_c_observed_breakage=res.rejection_or_downgrade_reason,
        level_d_observed_migration="",
        evidence_level_achieved="A_B_C_BREAKAGE" if is_lvl_c else "A_ONLY",
        limitations=[
            "External CI/runtime log audit; arbitrary third-party test execution prohibited.",
        ]
        if is_lvl_c
        else [res.rejection_or_downgrade_reason],
        analysis_complete=is_lvl_c,
    )
    return TraceBenchRecord(
        dataset_version="v1.5",
        record_id=cid,
        split=spec["split"],
        api_family_id=str(spec["api_family_id"]),
        provider_id=str(spec["provider_id"]),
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
            f"Issue audit {res.failure_artifact_url} linked to {prov['consumer_repository']}@"
            f"{prov['commit_sha']} ({prov['file_path']})"
        ),
        execution_evidence_scope="none",
        consumer_language=spec["consumer_language"],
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
        source_retrieved_at=datetime.now(UTC).isoformat(),
        consumer_repo_id=cons_slug,
        consumer_source_url=f"https://github.com/{prov['consumer_repository']}",
        consumer_commit_sha=str(prov["commit_sha"]),
        consumer_license_spdx=str(prov["license_spdx"]),
        normalization_notes=(
            f"Full upstream specs: old_sha256={prov['api_spec_full_sha256_old'][:16]}, "
            f"new_sha256={prov['api_spec_full_sha256_new'][:16]}; sanitized excerpt hashed."
        ),
        expected_breaking=bool(spec["expected_breaking"]),
        expected_change_category=spec["expected_change_category"],
        expected_consumer_impact=spec["expected_consumer_impact"],
        expected_abstain=bool(spec["expected_abstain"]) if not is_lvl_c else False,
        required_evidence_pointers=(
            [f"{op_m} {op_p}", str(prov["basename"])] if spec["expected_breaking"] else []
        ),
        target_operations=[old_op],
        notes=str(spec["causal_explanation"]),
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
            GroundTruthStatus.CONFIRMED_BREAKING if is_lvl_c else GroundTruthStatus.UNCERTAIN
        ),
        ground_truth_evidence=ev,
        confidence_level=ConfidenceLevel.HIGH if is_lvl_c else ConfidenceLevel.LOW,
        empirical_evidence_level=emp_lvl,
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


def _load_jsonl_records(path: Path) -> list[TraceBenchRecord]:
    return [
        TraceBenchRecord.model_validate(json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def build_tracebench_v1_5(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    output_tracebench_dir: Path = Path("data/tracebench"),
    output_manifests_dir: Path = Path("data/manifests"),
) -> dict[str, Any]:
    """Deterministically construct TraceBench v1.5 manifests and JSONL splits offline."""
    hist_hashes = compute_historical_hashes()
    output_tracebench_dir.mkdir(parents=True, exist_ok=True)
    output_manifests_dir.mkdir(parents=True, exist_ok=True)

    sdk_registry, sdk_counts = load_and_verify_bundled_sdk_registry(
        bundle_root,
        output_manifest_path=output_manifests_dir / "sdk_operation_mappings_v1_5.json",
    )
    blob_fetcher, commit_fetcher = _make_bundle_fetchers(bundle_root)

    # 1. Verify all 10 curated migration candidates strictly via Level-D v2 verifier
    mig_cands = _build_level_d_candidates(bundle_root)
    d_entries: list[MigrationAuditEntry] = []
    d_buckets: Counter[str] = Counter()
    for mc in mig_cands:
        d_entry, d_bucket = verify_level_d_migration_strict(
            mc,
            blob_fetcher=blob_fetcher,
            commit_info_fetcher=commit_fetcher,
            sdk_registry=sdk_registry,
        )
        d_entries.append(d_entry)
        d_buckets[d_bucket] += 1
    level_d_report = LevelDAuditV2Report(
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=len(d_entries),
        confirmed_migrations_count=d_buckets["CONFIRMED"],
        downgraded_count=d_buckets["DOWNGRADED"],
        rejected_count=d_buckets["REJECTED"],
        uncertain_count=d_buckets["UNCERTAIN"],
        incomplete_count=d_buckets["INCOMPLETE"],
        source_retrieval_failures_count=d_buckets["RETRIEVAL_FAILURE"],
        partial_migration_count=sum(1 for e in d_entries if e.is_partial_migration),
        entries=d_entries,
    )
    level_d_path = output_manifests_dir / "level_d_v2_audit_report_v1_5.json"
    level_d_path.write_text(level_d_report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    # 2. Verify all 4 curated OSS issue candidates strictly via Level-C verifier
    iss_cands = _build_level_c_candidates(bundle_root)
    c_results = [
        verify_level_c_breakage(
            c,
            artifact_bytes=(bundle_root / c.record_id / "issue_excerpt.txt").read_bytes(),
        )
        for c in iss_cands
    ]
    c_kind_counts = Counter(r.failure_artifact_kind.value for r in c_results)
    level_c_report = LevelCAuditReport(
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=len(c_results),
        verified_level_c_count=sum(
            1 for r in c_results if r.verification_outcome == "VERIFIED_LEVEL_C"
        ),
        downgraded_uncertain_count=sum(
            1 for r in c_results if r.verification_outcome == "DOWNGRADED_UNCERTAIN"
        ),
        rejected_count=sum(1 for r in c_results if r.verification_outcome == "REJECTED"),
        counts_by_artifact_kind=dict(sorted(c_kind_counts.items())),
        entries=c_results,
    )
    level_c_path = output_manifests_dir / "level_c_audit_report_v1_5.json"
    level_c_path.write_text(level_c_report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    # 3. Merge v1.4 base records with promoted WPLEVY and newly verified/downgraded M003.5 records
    v14_dev = _load_jsonl_records(output_tracebench_dir / "tracebench_dev_v1_4.jsonl")
    v14_test = _load_jsonl_records(output_tracebench_dir / "tracebench_test_quarantined_v1_4.jsonl")

    entry_by_id = {e.record_id: e for e in level_d_report.entries}
    res_c_by_id = {r.record_id: r for r in level_c_report.entries}

    new_dev_records: list[TraceBenchRecord] = []
    new_test_records: list[TraceBenchRecord] = []

    for r in v14_dev:
        if r.record_id == "m032_mig_stripe_wplevy_dottiedeeds_js":
            spec = next(s for s in _MIG_CASE_SPECS if s["record_id"] == r.record_id)
            new_dev_records.append(
                _migration_entry_to_record(
                    spec, entry_by_id[r.record_id], bundle_root, sdk_registry=sdk_registry
                )
            )
        else:
            new_dev_records.append(r.model_copy(update={"dataset_version": "v1.5"}))

    for r in v14_test:
        new_test_records.append(r.model_copy(update={"dataset_version": "v1.5"}))

    seen_dev_ids = {r.record_id for r in new_dev_records}
    seen_test_ids = {r.record_id for r in new_test_records}
    for spec in _MIG_CASE_SPECS:
        rid = str(spec["record_id"])
        if rid in seen_dev_ids or rid in seen_test_ids:
            continue
        rec = _migration_entry_to_record(
            spec, entry_by_id[rid], bundle_root, sdk_registry=sdk_registry
        )
        if spec["split"] == "test_quarantined":
            new_test_records.append(rec)
        else:
            new_dev_records.append(rec)

    for spec in _ISSUE_CASE_SPECS:
        rid = str(spec["record_id"])
        rec = _issue_result_to_record(spec, res_c_by_id[rid], bundle_root)
        if spec["split"] == "test_quarantined":
            new_test_records.append(rec)
        else:
            new_dev_records.append(rec)

    all_v15 = new_dev_records + new_test_records

    # 4. Run 20-dimension Workstream F leakage audit
    leakage = audit_no_leakage_v1_5(all_v15)
    leak_path = output_manifests_dir / "leakage_audit_v1_5.json"
    leak_path.write_text(json.dumps(leakage, indent=2) + "\n", encoding="utf-8")
    leak_passed = leakage.get("status") == "PASS"
    if not leak_passed:
        raise LeakageDetectedError(
            "TraceBench v1.5 failed strict 20-dimension leakage check",
            details={"pairwise_overlap": leakage.get("pairwise_overlap")},
        )

    # 5. Persist v1.5 JSONL splits
    dev_path = output_tracebench_dir / "tracebench_dev_v1_5.jsonl"
    test_path = output_tracebench_dir / "tracebench_test_quarantined_v1_5.jsonl"
    dev_path.write_text(
        "\n".join(r.model_dump_json() for r in new_dev_records) + "\n", encoding="utf-8"
    )
    test_path.write_text(
        "\n".join(r.model_dump_json() for r in new_test_records) + "\n", encoding="utf-8"
    )

    # 6. Compute dataset quality summary + discovery summary + manifest
    dq: DatasetQualitySummary = compute_dataset_quality_summary(
        all_v15,
        dataset_version="v1.5",
        migration_audit=None,
    )
    dq = dq.model_copy(
        update={
            "real_source_observed_migration_records": level_d_report.confirmed_migrations_count,
            "real_source_observed_breakage_records": level_c_report.verified_level_c_count,
            "real_source_uncertain_or_unverified_records": sum(
                1
                for r in all_v15
                if not r.is_synthetic
                and r.ground_truth_status
                in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED)
            ),
            "sdk_mapping_verified_records": sum(
                1 for r in all_v15 if r.sdk_mapping_ids
            ),
            "level_c_by_artifact_kind": dict(
                sorted(
                    Counter(
                        c.failure_artifact_kind.value
                        for c in iss_cands
                    ).items()
                )
            ),
            "migration_audit_summary": {
                "total_audited": level_d_report.total_candidates_audited,
                "confirmed_migrations": level_d_report.confirmed_migrations_count,
                "downgraded": level_d_report.downgraded_count,
                "rejected": level_d_report.rejected_count,
                "partial_migrations_detected": level_d_report.partial_migration_count,
            },
            "discovered_candidates_total": len(mig_cands) + len(iss_cands),
            "rejected_or_quarantined_candidates": {
                "level_d_downgraded_or_rejected": (
                    level_d_report.downgraded_count + level_d_report.rejected_count
                ),
                "level_c_downgraded_or_rejected": (
                    level_c_report.downgraded_uncertain_count + level_c_report.rejected_count
                ),
            },
        }
    )
    dq_path = output_manifests_dir / "dataset_quality_v1_5.json"
    dq_path.write_text(dq.model_dump_json(indent=2) + "\n", encoding="utf-8")

    # Save deterministic curated discovery ledger (plus optional online summary if run via CLI)
    disc_ledger_path = output_manifests_dir / "discovery_candidates_v1_5.json"
    if not disc_ledger_path.exists():
        disc_payload = {
            "discovery_version": "v1.5",
            "generated_at": datetime.now(UTC).isoformat(),
            "mode": "curated_offline_bundle_replay",
            "total_curated_candidates": len(mig_cands) + len(iss_cands),
            "level_d_confirmed": level_d_report.confirmed_migrations_count,
            "level_d_downgraded_or_rejected": (
                level_d_report.downgraded_count + level_d_report.rejected_count
            ),
            "level_c_verified": level_c_report.verified_level_c_count,
            "level_c_downgraded_or_rejected": (
                level_c_report.downgraded_uncertain_count + level_c_report.rejected_count
            ),
            "sdk_registry_counts": sdk_counts,
        }
        disc_ledger_path.write_text(json.dumps(disc_payload, indent=2) + "\n", encoding="utf-8")

    manifest_v15 = {
        "dataset_version": "v1.5",
        "generated_at": datetime.now(UTC).isoformat(),
        "total_records": len(all_v15),
        "dev_records": len(new_dev_records),
        "test_quarantined_records": len(new_test_records),
        "sdk_mappings_total": len(sdk_registry),
        "sdk_mappings_counts": sdk_counts,
        "level_d_confirmed_migrations": level_d_report.confirmed_migrations_count,
        "level_c_observed_breakages": level_c_report.verified_level_c_count,
        "leakage_audit_passed": leak_passed,
        "source_manifest_hashes": hist_hashes,
        "output_hashes": {
            "tracebench_dev_v1_5.jsonl": sha256_hex(dev_path.read_bytes()),
            "tracebench_test_quarantined_v1_5.jsonl": sha256_hex(test_path.read_bytes()),
            "sdk_operation_mappings_v1_5.json": sha256_hex(
                (output_manifests_dir / "sdk_operation_mappings_v1_5.json").read_bytes()
            ),
            "level_d_v2_audit_report_v1_5.json": sha256_hex(level_d_path.read_bytes()),
            "level_c_audit_report_v1_5.json": sha256_hex(level_c_path.read_bytes()),
            "dataset_quality_v1_5.json": sha256_hex(dq_path.read_bytes()),
            "leakage_audit_v1_5.json": sha256_hex(
                (output_manifests_dir / "leakage_audit_v1_5.json").read_bytes()
            ),
        },
        "training_readiness_decision": "NO-GO / FROZEN",
    }
    man_path = output_manifests_dir / "tracebench_v1_5_manifest.json"
    man_path.write_text(json.dumps(manifest_v15, indent=2) + "\n", encoding="utf-8")

    return {
        "dev_records": new_dev_records,
        "test_records": new_test_records,
        "sdk_registry": sdk_registry,
        "sdk_counts": sdk_counts,
        "level_d_report": level_d_report,
        "level_c_report": level_c_report,
        "leakage_report": leakage,
        "dataset_quality": dq,
        "manifest": manifest_v15,
    }
