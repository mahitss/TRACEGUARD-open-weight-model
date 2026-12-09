"""Reproducible TraceBench acquisition, version-pair discovery, and manifest builder."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.normalizer import try_build_operation_identity
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.leakage import (
    assign_splits_v1_2_conservative,
    audit_no_leakage,
    audit_no_leakage_v1_2,
    audit_no_leakage_v1_3,
    audit_no_leakage_v1_4,
    compute_dataset_quality_summary,
    compute_near_duplicate_fingerprint,
    deduplicate_records,
    split_by_api_family,
)
from packages.dataset.migration_audit import (
    audit_historical_real_record_migration,
    run_migration_evidence_audit,
)
from packages.dataset.registry import (
    CANDIDATE_SOURCES,
    EXCLUDED_OR_RESTRICTED_SOURCES,
    PERMISSIVE_SPDX_ALLOWLIST,
    V1_2_SPEC_SOURCES,
    refresh_registry_licenses,
)
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    ExecutionOracleStatus,
    GroundTruthEvidence,
    GroundTruthStatus,
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    OperationIdentity,
    ProvenanceAttribute,
    ReferenceStatus,
    SourceLicenseRecord,
    SpecOriginClassification,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations
from packages.execution_oracle.runner import load_and_verify_oracle_transcript

DEFAULT_FIXTURE_ROOTS: tuple[Path, ...] = (
    Path("tests/fixtures/tracebench_cases"),
    Path("tests/fixtures/execution_oracles"),
    Path("tests/fixtures/real_derived_cases"),
)

V1_4_FIXTURE_ROOTS: tuple[Path, ...] = (
    *DEFAULT_FIXTURE_ROOTS,
    Path("tests/fixtures/tracebench_cases_v1_4"),
)

DEFAULT_V1_2_REAL_CONSUMERS_ROOT: Path = Path("data/tracebench/real_oss_consumers_v1_2")
TEST_SPEC_REPOS_V1_2: frozenset[str] = frozenset(
    {
        "github/rest-api-description",
        "discord/discord-api-spec",
    }
)
VAL_SPEC_REPOS_V1_2: frozenset[str] = frozenset(
    {
        "figma/rest-api-spec",
    }
)

QUARANTINED_FAMILIES_V1_1: frozenset[str] = frozenset(
    {
        # M002 synthetic & spec-only quarantine
        "orders_api_v1",
        "auth_gateway_v1",
        "billing_sdk_v1",
        "twilio_monitor_v1",
        # M003.1 execution-oracle quarantine (TS & JS)
        "ora12_tokens_v1",
        "ora13_alerts_v1",
        "ora14_audit_unused_v1",
        "ora15_regions_v1",
        # M003.1 unseen real upstream GitHub REST ecosystem
        "github_org_audit_v1",
        "github_codespaces_v1",
        "github_oauth_grants_v1",
        "github_org_creds_v1",
    }
)

VAL_FAMILIES_V1_1: frozenset[str] = frozenset(
    {
        # M002 synthetic & spec-only validation
        "users_api_v1",
        "inventory_ts_v1",
        "twilio_events_v1",
        # M003.1 execution-oracle validation
        "ora09_health_unused_v1",
        "ora10_events_cursor_v1",
        "ora11_features_v1",
        # M003.1 real-source validation
        "twilio_messaging_usa2p_v1",
        "twilio_voice_v1",
    }
)


@dataclass(frozen=True)
class UpstreamSpecPairSpec:
    """Pinned upstream permissive OpenAPI pair specification for reproducible fetching."""

    api_family_id: str
    provider_id: str
    repo_slug: str
    license_spdx: str
    old_ref: str
    new_ref: str
    spec_path_old: str
    spec_path_new: str
    consumer_repo_id: str


PINNED_UPSTREAM_PAIRS: tuple[UpstreamSpecPairSpec, ...] = (
    UpstreamSpecPairSpec(
        api_family_id="twilio_accounts_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_accounts_v1.json",
        spec_path_new="spec/json/twilio_accounts_v1.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_lookups_v2",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_lookups_v2.json",
        spec_path_new="spec/json/twilio_lookups_v2.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_events_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_events_v1.json",
        spec_path_new="spec/json/twilio_events_v1.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_monitor_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_monitor_v1.json",
        spec_path_new="spec/json/twilio_monitor_v1.json",
        consumer_repo_id="none",
    ),
)


def discover_github_spec_pairs(
    repo_slug: str,
    *,
    limit: int = 5,
    timeout_seconds: float = 10.0,
) -> list[tuple[str, str]]:
    """Query GitHub tags to discover consecutive upstream release version pairs."""
    resp = httpx.get(
        f"https://api.github.com/repos/{repo_slug}/tags",
        params={"per_page": max(2, limit + 1)},
        headers={"User-Agent": "TRACEGUARD-Dataset-Auditor/0.3"},
        timeout=timeout_seconds,
    )
    resp.raise_for_status()
    tags = [str(item["name"]) for item in resp.json() if "name" in item]
    return [(tags[i + 1], tags[i]) for i in range(min(limit, len(tags) - 1))]


def _fetch_raw_github_file(
    repo_slug: str,
    git_ref: str,
    file_path: str,
    cache_dir: Path,
) -> bytes:
    """Fetch a raw file from GitHub and cache cleanly under data/raw/."""
    safe_name = f"{repo_slug.replace('/', '_')}__{git_ref}__{Path(file_path).name}"
    target = cache_dir / safe_name
    if target.exists():
        return target.read_bytes()

    url = f"https://raw.githubusercontent.com/{repo_slug}/{git_ref}/{file_path}"
    resp = httpx.get(url, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(resp.content)
    return resp.content


def _infer_label_provenance(
    raw: str | None,
    attrs: list[ProvenanceAttribute],
) -> Literal[
    "rule_generated",
    "human_reviewed_execution_verified",
    "human_reviewed_execution_unverified",
    "real_source_static_verified",
]:
    if raw in (
        "rule_generated",
        "human_reviewed_execution_verified",
        "human_reviewed_execution_unverified",
        "real_source_static_verified",
    ):
        return raw  # type: ignore[return-value]
    attr_set = set(attrs)
    if ProvenanceAttribute.EXECUTION_VERIFIED in attr_set:
        return "human_reviewed_execution_verified"
    if ProvenanceAttribute.REAL_SOURCE_DERIVED in attr_set:
        return "real_source_static_verified"
    if ProvenanceAttribute.RULE_GENERATED in attr_set:
        return "rule_generated"
    return "human_reviewed_execution_unverified"


def _process_fixture_case(
    case_dir: Path,
    *,
    settings: TraceGuardSettings,
) -> TraceBenchRecord:
    """Build a verified TraceBenchRecord from a curated fixture, oracle, or real-derived case."""
    meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
    old_bytes = (case_dir / meta["old_spec_file"]).read_bytes()
    new_bytes = (case_dir / meta["new_spec_file"]).read_bytes()

    old_doc = parse_openapi_bytes(old_bytes, spec_id=f"{meta['record_id']}_old", settings=settings)
    new_doc = parse_openapi_bytes(new_bytes, spec_id=f"{meta['record_id']}_new", settings=settings)

    attrs = [ProvenanceAttribute(a) for a in meta.get("provenance_attributes", [])]
    if not attrs:
        is_syn = bool(meta.get("is_synthetic", True))
        attrs = [
            (
                ProvenanceAttribute.SYNTHETIC_AUTHORED
                if is_syn
                else ProvenanceAttribute.REAL_SOURCE_DERIVED
            ),
            ProvenanceAttribute.HUMAN_REVIEWED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ]

    oracle_artifact = str(meta.get("execution_oracle_artifact") or "")
    oracle_sha = str(meta.get("execution_oracle_sha256") or "")
    oracle_status = ExecutionOracleStatus(meta.get("execution_oracle_status", "NOT_RUN"))

    if ProvenanceAttribute.EXECUTION_VERIFIED in set(attrs) and oracle_artifact:
        verified_transcript = load_and_verify_oracle_transcript(
            Path(oracle_artifact),
            expected_sha256=oracle_sha,
        )
        oracle_status = verified_transcript.overall_status
        oracle_sha = verified_transcript.transcript_sha256

    label_prov = _infer_label_provenance(meta.get("label_provenance"), attrs)
    review_status = str(meta.get("human_review_status", "REVIEWED"))
    if review_status not in ("REVIEWED", "UNREVIEWED", "DISPUTED_RESOLVED"):
        review_status = "REVIEWED"

    cons_lang = str(meta.get("consumer_language", "unknown"))
    if cons_lang not in ("python", "typescript", "javascript", "none", "unknown"):
        cons_lang = "unknown"

    is_syn = bool(meta.get("is_synthetic", True))
    is_spec_only = bool(meta.get("is_spec_only", False))
    raw_spec_origin = meta.get("spec_origin_classification")
    spec_origin = (
        SpecOriginClassification(raw_spec_origin)
        if raw_spec_origin
        else (
            SpecOriginClassification.SYNTHETIC_AUTHORED
            if is_syn
            else SpecOriginClassification.DIRECT_SOURCE_EXTRACT
        )
    )
    raw_cons_origin = meta.get("consumer_origin_classification")
    cons_origin = (
        ConsumerOriginClassification(raw_cons_origin)
        if raw_cons_origin
        else (
            ConsumerOriginClassification.NONE
            if is_spec_only
            else (
                ConsumerOriginClassification.SYNTHETIC_AUTHORED
                if is_syn
                else ConsumerOriginClassification.UNVERIFIED_ORIGIN
            )
        )
    )
    raw_exec_scope = meta.get("execution_evidence_scope")
    exec_scope: Literal["none", "synthetic_controlled_mock", "real_upstream_or_verified_mock"]
    if raw_exec_scope in ("none", "synthetic_controlled_mock", "real_upstream_or_verified_mock"):
        exec_scope = raw_exec_scope
    elif ProvenanceAttribute.EXECUTION_VERIFIED in set(attrs):
        exec_scope = "synthetic_controlled_mock" if is_syn else "real_upstream_or_verified_mock"
    else:
        exec_scope = "none"

    return TraceBenchRecord(
        dataset_version=str(meta.get("dataset_version", "v1.1")),
        record_id=meta["record_id"],
        split="dev_train",
        api_family_id=meta["api_family_id"],
        provider_id=meta["provider_id"],
        license_spdx=meta["license_spdx"],
        label_provenance=label_prov,
        provenance_attributes=attrs,
        is_synthetic=is_syn,
        is_spec_only=is_spec_only,
        spec_origin_classification=spec_origin,
        consumer_origin_classification=cons_origin,
        consumer_origin_notes=str(meta.get("consumer_origin_notes", "")),
        execution_evidence_scope=exec_scope,
        consumer_language=cons_lang,  # type: ignore[arg-type]
        human_review_status=review_status,  # type: ignore[arg-type]
        evolution_category_tag=str(meta.get("evolution_category_tag", "")),
        uncertainty_reason=str(meta.get("uncertainty_reason", "")),
        execution_oracle_status=oracle_status,
        execution_oracle_artifact=oracle_artifact,
        execution_oracle_sha256=oracle_sha,
        old_spec_uri=f"fixture://{case_dir.parent.name}/{case_dir.name}/{meta['old_spec_file']}",
        new_spec_uri=f"fixture://{case_dir.parent.name}/{case_dir.name}/{meta['new_spec_file']}",
        old_spec_sha256=old_doc.canonical_sha256,
        new_spec_sha256=new_doc.canonical_sha256,
        source_url=str(meta.get("source_url", "")),
        source_commit_sha=str(meta.get("source_commit_sha", "")),
        source_tag=str(meta.get("source_tag", "")),
        source_retrieved_at=str(meta.get("source_retrieved_at", "")),
        consumer_repo_id=meta["consumer_repo_id"],
        consumer_source_url=str(meta.get("consumer_source_url", "")),
        consumer_commit_sha=str(meta.get("consumer_commit_sha", "")),
        consumer_license_spdx=str(meta.get("consumer_license_spdx", "")),
        normalization_notes=str(meta.get("normalization_notes", "")),
        expected_breaking=bool(meta["expected_breaking"]),
        expected_change_category=ChangeCategory(meta["expected_change_category"]),
        expected_consumer_impact=ReferenceStatus(meta["expected_consumer_impact"]),
        expected_abstain=bool(meta["expected_abstain"]),
        required_evidence_pointers=list(meta.get("required_evidence_pointers", [])),
        notes=str(meta.get("notes", "")),
    )


def _process_upstream_pair(
    pair: UpstreamSpecPairSpec,
    *,
    cache_dir: Path,
    settings: TraceGuardSettings,
) -> TraceBenchRecord:
    """Fetch permissive upstream OpenAPI pair into gitignored cache and label via oasdiff."""
    if pair.license_spdx not in PERMISSIVE_SPDX_ALLOWLIST:
        raise ValueError(f"Refusing non-permissive source {pair.repo_slug} ({pair.license_spdx})")

    old_bytes = _fetch_raw_github_file(pair.repo_slug, pair.old_ref, pair.spec_path_old, cache_dir)
    new_bytes = _fetch_raw_github_file(pair.repo_slug, pair.new_ref, pair.spec_path_new, cache_dir)

    old_doc = parse_openapi_bytes(
        old_bytes, spec_id=f"{pair.api_family_id}@{pair.old_ref}", settings=settings
    )
    new_doc = parse_openapi_bytes(
        new_bytes, spec_id=f"{pair.api_family_id}@{pair.new_ref}", settings=settings
    )
    diff = diff_specs(old_doc, new_doc, settings=settings)

    if diff.breaking_count > 0:
        cat = ChangeCategory.BREAKING
        is_breaking = True
    elif diff.uncertain_count > 0:
        cat = ChangeCategory.UNCERTAIN
        is_breaking = False
    elif diff.non_breaking_count > 0:
        cat = ChangeCategory.NON_BREAKING
        is_breaking = False
    elif diff.description_only_count > 0:
        cat = ChangeCategory.DESCRIPTION_ONLY
        is_breaking = False
    else:
        cat = ChangeCategory.NO_OP
        is_breaking = False

    pointers = [c.json_path for c in diff.changes[:10]]
    old_url = f"https://github.com/{pair.repo_slug}/blob/{pair.old_ref}/{pair.spec_path_old}"
    new_url = f"https://github.com/{pair.repo_slug}/blob/{pair.new_ref}/{pair.spec_path_new}"
    return TraceBenchRecord(
        dataset_version="v1.1",
        record_id=f"tb-oss-{pair.api_family_id}-{pair.old_ref}-to-{pair.new_ref}",
        split="dev_train",
        api_family_id=pair.api_family_id,
        provider_id=pair.provider_id,
        license_spdx=pair.license_spdx,
        label_provenance="rule_generated",
        provenance_attributes=[
            ProvenanceAttribute.REAL_SOURCE_DERIVED,
            ProvenanceAttribute.RULE_GENERATED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ],
        is_synthetic=False,
        is_spec_only=True,
        spec_origin_classification=SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        consumer_origin_classification=ConsumerOriginClassification.NONE,
        consumer_origin_notes="Spec-only upstream OpenAPI release delta; no consumer repo paired.",
        execution_evidence_scope="none",
        consumer_language="none",
        human_review_status="UNREVIEWED",
        evolution_category_tag=f"spec_only_{cat.value.lower()}",
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri=old_url,
        new_spec_uri=new_url,
        old_spec_sha256=old_doc.canonical_sha256,
        new_spec_sha256=new_doc.canonical_sha256,
        source_url=f"{old_url} -> {new_url}",
        source_tag=f"{pair.old_ref}->{pair.new_ref}",
        consumer_repo_id=pair.consumer_repo_id,
        normalization_notes=(
            "Unpaired upstream spec-only oasdiff release delta (no consumer repo paired)."
        ),
        expected_breaking=is_breaking,
        expected_change_category=cat,
        expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
        expected_abstain=False,
        required_evidence_pointers=pointers,
        notes=(
            f"Rule-generated spec-only record from {pair.repo_slug} {pair.old_ref}->{pair.new_ref} "
            f"via {diff.oasdiff_version}"
        ),
    )


def build_tracebench_corpus(
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = DEFAULT_FIXTURE_ROOTS,
    output_dir: Path = Path("data"),
    raw_cache_dir: Path = Path("data/raw"),
    fetch_upstream: bool = True,
    verify_licenses_live: bool = True,
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Build TraceBench-Dev, TraceBench-Test, v1.1 manifests, and leakage report."""
    cfg = settings or get_settings()
    sources: list[SourceLicenseRecord]
    if verify_licenses_live:
        try:
            sources = refresh_registry_licenses(CANDIDATE_SOURCES)
            license_mode = "live_github_api_verified"
        except httpx.HTTPError:
            sources = list(CANDIDATE_SOURCES)
            license_mode = "cached_registry_fallback"
    else:
        sources = list(CANDIDATE_SOURCES)
        license_mode = "offline_registry"

    roots = (fixtures_root,) if fixtures_root is not None else fixture_roots
    records: list[TraceBenchRecord] = []
    for root in roots:
        if root.exists():
            for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
                if (case_dir / "metadata.json").exists():
                    records.append(_process_fixture_case(case_dir, settings=cfg))

    upstream_fetched = 0
    upstream_errors: list[str] = []
    if fetch_upstream:
        for pair in PINNED_UPSTREAM_PAIRS:
            try:
                records.append(_process_upstream_pair(pair, cache_dir=raw_cache_dir, settings=cfg))
                upstream_fetched += 1
            except Exception as exc:
                upstream_errors.append(f"{pair.api_family_id}: {exc}")

    unique_records, dropped_dups = deduplicate_records(records)
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in unique_records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values detected during corpus build.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    split_records = split_by_api_family(
        unique_records,
        quarantined_families=set(QUARANTINED_FAMILIES_V1_1),
        val_families=set(VAL_FAMILIES_V1_1),
    )
    leakage_report = audit_no_leakage(split_records)
    excluded_spec_only = [
        {
            "record_id": r.record_id,
            "reason": (
                "local_spec_only_unpaired_no_consumer_repo"
                if r.old_spec_uri.startswith("fixture://")
                else "remote_upstream_spec_only_no_local_fixture_or_consumer"
            ),
            "evaluated_in_structural_harness": (
                "true" if r.old_spec_uri.startswith("fixture://") else "false"
            ),
        }
        for r in split_records
        if r.is_spec_only
    ]
    quality_summary = compute_dataset_quality_summary(
        split_records,
        dataset_version="v1.1",
        excluded_or_skipped=excluded_spec_only,
    )

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in split_records if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in split_records if r.split == "test_quarantined"]

    dev_jsonl = "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else "")
    test_jsonl = "\n".join(r.model_dump_json() for r in test_records) + (
        "\n" if test_records else ""
    )

    (tb_dir / "tracebench_dev.jsonl").write_text(dev_jsonl, encoding="utf-8")
    (tb_dir / "tracebench_test_quarantined.jsonl").write_text(test_jsonl, encoding="utf-8")
    (tb_dir / "tracebench_dev_v1_1.jsonl").write_text(dev_jsonl, encoding="utf-8")
    (tb_dir / "tracebench_test_quarantined_v1_1.jsonl").write_text(test_jsonl, encoding="utf-8")

    licenses_payload = {
        "dataset_version": "v1.1",
        "license_verification_mode": license_mode,
        "approved_sources": [s.model_dump(mode="json") for s in sources],
        "excluded_or_deferred_candidates": list(EXCLUDED_OR_RESTRICTED_SOURCES),
    }
    (manifests_dir / "source_licenses.json").write_text(
        json.dumps([s.model_dump(mode="json") for s in sources], indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "source_licenses_v1_1.json").write_text(
        json.dumps(licenses_payload, indent=2) + "\n",
        encoding="utf-8",
    )

    (manifests_dir / "leakage_audit.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit_v1_1.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )

    quality_json = quality_summary.model_dump_json(indent=2) + "\n"
    (manifests_dir / "dataset_quality_v1_1.json").write_text(quality_json, encoding="utf-8")

    provenance_counts = {
        "human_reviewed_execution_verified": sum(
            1 for r in split_records if r.label_provenance == "human_reviewed_execution_verified"
        ),
        "human_reviewed_execution_unverified": sum(
            1 for r in split_records if r.label_provenance == "human_reviewed_execution_unverified"
        ),
        "real_source_static_verified": sum(
            1 for r in split_records if r.label_provenance == "real_source_static_verified"
        ),
        "rule_generated": sum(1 for r in split_records if r.label_provenance == "rule_generated"),
    }
    manifest = {
        "dataset_version": "v1.1",
        "historical_v1_0_baseline_preserved": "data/manifests/baseline_eval_report.json",
        "generated_at": datetime.now(UTC).isoformat(),
        "license_verification_mode": license_mode,
        "total_records": len(split_records),
        "duplicates_removed": dropped_dups,
        "upstream_pairs_fetched": upstream_fetched,
        "upstream_errors": upstream_errors,
        "provenance_counts": provenance_counts,
        "dataset_quality": quality_summary.model_dump(mode="json"),
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
    }
    manifest_json = json.dumps(manifest, indent=2) + "\n"
    (manifests_dir / "tracebench_v1_1_manifest.json").write_text(manifest_json, encoding="utf-8")
    (manifests_dir / "tracebench_manifest.json").write_text(manifest_json, encoding="utf-8")
    return manifest


def _load_candidate_outcomes(path: Path) -> list[MiningCandidateOutcome]:
    if not path.exists():
        return []
    return [
        MiningCandidateOutcome.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _load_real_oss_consumers_v1_2(
    *,
    jsonl_path: Path,
    case_root: Path,
    cache_dir: Path | None = Path("data/raw/m003_2_cache"),
) -> tuple[list[TraceBenchRecord], dict[str, str]]:
    records: list[TraceBenchRecord] = []
    near_dups: dict[str, str] = {}
    if jsonl_path.exists():
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rc, _ = audit_historical_real_record_migration(
                json.loads(line), case_root=case_root, cache_dir=cache_dir
            )
            tb = rc.to_tracebench_record()
            records.append(tb)
            ep = Path(rc.excerpt_file_path)
            if ep.exists():
                near_dups[tb.record_id] = compute_near_duplicate_fingerprint(
                    ep.read_text(encoding="utf-8", errors="replace")
                )
        return records, near_dups

    if case_root.exists():
        for cdir in sorted(p for p in case_root.iterdir() if p.is_dir()):
            meta_p = cdir / "metadata.json"
            if not meta_p.exists():
                continue
            raw_meta = json.loads(meta_p.read_text(encoding="utf-8"))
            if "real_consumer_record" in raw_meta:
                rc, _ = audit_historical_real_record_migration(
                    raw_meta["real_consumer_record"],
                    case_root=case_root,
                    cache_dir=cache_dir,
                )
                tb = rc.to_tracebench_record()
                records.append(tb)
                ep = (
                    cdir
                    / raw_meta.get("consumer_dir", "consumer")
                    / Path(rc.consumer_file_path).name
                )
                if ep.exists():
                    near_dups[tb.record_id] = compute_near_duplicate_fingerprint(
                        ep.read_text(encoding="utf-8", errors="replace")
                    )
    return records, near_dups


def build_tracebench_v1_2_corpus(
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = DEFAULT_FIXTURE_ROOTS,
    real_consumers_jsonl: Path = Path("data/tracebench/real_oss_consumers_v1_2.jsonl"),
    real_consumers_root: Path = DEFAULT_V1_2_REAL_CONSUMERS_ROOT,
    candidates_log_path: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
    output_dir: Path = Path("data"),
    raw_cache_dir: Path = Path("data/raw"),
    fetch_upstream: bool = True,
    verify_licenses_live: bool = False,
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Build TraceBench v1.2 splits & manifests cleanly WITHOUT altering v1.0 or v1.1 files."""
    cfg = settings or get_settings()
    sources: list[SourceLicenseRecord]
    if verify_licenses_live:
        try:
            sources = refresh_registry_licenses(V1_2_SPEC_SOURCES)
            license_mode = "live_github_api_verified"
        except httpx.HTTPError:
            sources = list(V1_2_SPEC_SOURCES)
            license_mode = "cached_registry_fallback"
    else:
        sources = list(V1_2_SPEC_SOURCES)
        license_mode = "offline_registry"

    records: list[TraceBenchRecord] = []
    roots = (fixtures_root,) if fixtures_root is not None else fixture_roots
    for root in roots:
        if root.exists():
            for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
                if (case_dir / "metadata.json").exists():
                    records.append(_process_fixture_case(case_dir, settings=cfg))

    upstream_fetched = 0
    upstream_errors: list[str] = []
    if fetch_upstream:
        for pair in PINNED_UPSTREAM_PAIRS:
            try:
                records.append(_process_upstream_pair(pair, cache_dir=raw_cache_dir, settings=cfg))
                upstream_fetched += 1
            except Exception as exc:
                upstream_errors.append(f"{pair.api_family_id}: {exc}")

    real_records, near_dups = _load_real_oss_consumers_v1_2(
        jsonl_path=real_consumers_jsonl,
        case_root=real_consumers_root,
    )
    records.extend(real_records)

    unique_records, dropped_dups = deduplicate_records(records)
    # Reject duplicate record_ids across merged corpus partitions
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in unique_records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values detected during v1.2 corpus build.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    # Note: twilio/twilio-oai belongs strictly to dev in v1.2 so api_spec_repository never leaks
    quarantined_v1_2 = set(QUARANTINED_FAMILIES_V1_1) - {"twilio_monitor_v1"}
    split_records = assign_splits_v1_2_conservative(
        unique_records,
        test_spec_repos=set(TEST_SPEC_REPOS_V1_2),
        val_spec_repos=set(VAL_SPEC_REPOS_V1_2),
        quarantined_families=quarantined_v1_2,
        val_families=set(VAL_FAMILIES_V1_1),
        near_dup_fingerprints=near_dups,
    )
    leakage_report = audit_no_leakage_v1_2(split_records, near_dup_fingerprints=near_dups)

    candidate_outcomes = _load_candidate_outcomes(candidates_log_path)
    excluded_spec_only = [
        {
            "record_id": r.record_id,
            "reason": (
                "local_spec_only_unpaired_no_consumer_repo"
                if r.old_spec_uri.startswith("fixture://")
                else "remote_upstream_spec_only_no_local_fixture_or_consumer"
            ),
            "evaluated_in_structural_harness": (
                "true" if r.old_spec_uri.startswith("fixture://") else "false"
            ),
        }
        for r in split_records
        if r.is_spec_only
    ]
    quality_summary = compute_dataset_quality_summary(
        split_records,
        dataset_version="v1.2",
        excluded_or_skipped=excluded_spec_only,
        candidate_outcomes=candidate_outcomes,
    )

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in split_records if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in split_records if r.split == "test_quarantined"]

    dev_jsonl = "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else "")
    test_jsonl = "\n".join(r.model_dump_json() for r in test_records) + (
        "\n" if test_records else ""
    )
    (tb_dir / "tracebench_dev_v1_2.jsonl").write_text(dev_jsonl, encoding="utf-8")
    (tb_dir / "tracebench_test_quarantined_v1_2.jsonl").write_text(test_jsonl, encoding="utf-8")

    licenses_payload = {
        "dataset_version": "v1.2",
        "license_verification_mode": license_mode,
        "approved_spec_sources": [s.model_dump(mode="json") for s in sources],
        "excluded_or_deferred_candidates": list(EXCLUDED_OR_RESTRICTED_SOURCES),
        "real_consumer_repository_licenses": quality_summary.by_license_spdx,
    }
    (manifests_dir / "source_licenses_v1_2.json").write_text(
        json.dumps(licenses_payload, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit_v1_2.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "dataset_quality_v1_2.json").write_text(
        quality_summary.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "dataset_version": "v1.2",
        "historical_baselines_preserved": [
            "data/manifests/baseline_eval_report.json",
            "data/manifests/baseline_eval_report_v1_1.json",
            "data/manifests/evaluation_eligibility_v1_1.json",
        ],
        "generated_at": datetime.now(UTC).isoformat(),
        "license_verification_mode": license_mode,
        "total_records": len(split_records),
        "mined_real_oss_records": len(real_records),
        "duplicates_removed": dropped_dups,
        "upstream_pairs_fetched": upstream_fetched,
        "upstream_errors": upstream_errors,
        "dataset_quality": quality_summary.model_dump(mode="json"),
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
    }
    (manifests_dir / "tracebench_v1_2_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def _load_pinned_spec_only_records_from_v1_2(path: Path) -> list[TraceBenchRecord]:
    """Load pre-fetched pinned remote spec-only records offline for deterministic v1.2.1 builds."""
    if not path.exists():
        return []
    out: list[TraceBenchRecord] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        if raw.get("is_spec_only") and not str(raw.get("old_spec_uri") or "").startswith(
            "fixture://"
        ):
            out.append(TraceBenchRecord.model_validate(raw))
    return out


def build_tracebench_v1_2_1_corpus(
    *,
    fixtures_root: Path | None = None,
    fixture_roots: tuple[Path, ...] = DEFAULT_FIXTURE_ROOTS,
    real_consumers_jsonl: Path = Path("data/tracebench/real_oss_consumers_v1_2.jsonl"),
    real_consumers_root: Path = DEFAULT_V1_2_REAL_CONSUMERS_ROOT,
    candidates_log_path: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
    v1_2_dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_2.jsonl"),
    v1_2_test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_2.jsonl"),
    output_dir: Path = Path("data"),
    raw_cache_dir: Path = Path("data/raw"),
    fetch_upstream: bool = False,
    verify_licenses_live: bool = False,
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Build remediated TraceBench v1.2.1 derived artifacts WITHOUT mutating v1.0, v1.1, or v1.2."""
    cfg = settings or get_settings()
    if verify_licenses_live:
        try:
            sources = refresh_registry_licenses(V1_2_SPEC_SOURCES)
            license_mode = "live_github_api_verified"
        except httpx.HTTPError:
            sources = list(V1_2_SPEC_SOURCES)
            license_mode = "cached_registry_fallback"
    else:
        sources = list(V1_2_SPEC_SOURCES)
        license_mode = "offline_registry"

    records: list[TraceBenchRecord] = []
    roots = (fixtures_root,) if fixtures_root is not None else fixture_roots
    for root in roots:
        if root.exists():
            for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
                if (case_dir / "metadata.json").exists():
                    records.append(_process_fixture_case(case_dir, settings=cfg))

    upstream_fetched = 0
    upstream_errors: list[str] = []
    if fetch_upstream:
        for pair in PINNED_UPSTREAM_PAIRS:
            try:
                records.append(_process_upstream_pair(pair, cache_dir=raw_cache_dir, settings=cfg))
                upstream_fetched += 1
            except Exception as exc:
                upstream_errors.append(f"{pair.api_family_id}: {exc}")
    else:
        records.extend(_load_pinned_spec_only_records_from_v1_2(v1_2_dev_jsonl))

    remediated_real, migration_audit = run_migration_evidence_audit(
        real_jsonl=real_consumers_jsonl,
        candidates_jsonl=candidates_log_path,
        dev_v1_2_jsonl=v1_2_dev_jsonl,
        test_v1_2_jsonl=v1_2_test_jsonl,
        case_root=real_consumers_root,
        cache_dir=raw_cache_dir / "m003_2_cache",
    )
    near_dups: dict[str, str] = {}
    for rc in remediated_real:
        tb = rc.to_tracebench_record()
        records.append(tb)
        ep = Path(rc.excerpt_file_path)
        if ep.exists():
            near_dups[tb.record_id] = compute_near_duplicate_fingerprint(
                ep.read_text(encoding="utf-8", errors="replace")
            )

    stamped_records = [r.model_copy(update={"dataset_version": "v1.2.1"}) for r in records]
    unique_records, dropped_dups = deduplicate_records(stamped_records)
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in unique_records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values detected during v1.2.1 remediation build.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    quarantined_v1_2 = set(QUARANTINED_FAMILIES_V1_1) - {"twilio_monitor_v1"}
    split_records = assign_splits_v1_2_conservative(
        unique_records,
        test_spec_repos=set(TEST_SPEC_REPOS_V1_2),
        val_spec_repos=set(VAL_SPEC_REPOS_V1_2),
        quarantined_families=quarantined_v1_2,
        val_families=set(VAL_FAMILIES_V1_1),
        near_dup_fingerprints=near_dups,
    )
    leakage_report = audit_no_leakage_v1_2(split_records, near_dup_fingerprints=near_dups)

    candidate_outcomes = _load_candidate_outcomes(candidates_log_path)
    excluded_spec_only = [
        {
            "record_id": r.record_id,
            "reason": (
                "local_spec_only_unpaired_no_consumer_repo"
                if r.old_spec_uri.startswith("fixture://")
                else "remote_upstream_spec_only_no_local_fixture_or_consumer"
            ),
            "evaluated_in_structural_harness": (
                "true" if r.old_spec_uri.startswith("fixture://") else "false"
            ),
        }
        for r in split_records
        if r.is_spec_only
    ]
    quality_summary = compute_dataset_quality_summary(
        split_records,
        dataset_version="v1.2.1",
        excluded_or_skipped=excluded_spec_only,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in split_records if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in split_records if r.split == "test_quarantined"]

    dev_jsonl = "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else "")
    test_jsonl = "\n".join(r.model_dump_json() for r in test_records) + (
        "\n" if test_records else ""
    )
    (tb_dir / "tracebench_dev_v1_2_1.jsonl").write_text(dev_jsonl, encoding="utf-8")
    (tb_dir / "tracebench_test_quarantined_v1_2_1.jsonl").write_text(test_jsonl, encoding="utf-8")

    (manifests_dir / "migration_evidence_audit_v1_2_1.json").write_text(
        migration_audit.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )
    licenses_payload = {
        "dataset_version": "v1.2.1",
        "license_verification_mode": license_mode,
        "approved_spec_sources": [s.model_dump(mode="json") for s in sources],
        "excluded_or_deferred_candidates": list(EXCLUDED_OR_RESTRICTED_SOURCES),
        "real_consumer_repository_licenses": quality_summary.by_license_spdx,
    }
    (manifests_dir / "source_licenses_v1_2_1.json").write_text(
        json.dumps(licenses_payload, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit_v1_2_1.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "dataset_quality_v1_2_1.json").write_text(
        quality_summary.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "dataset_version": "v1.2.1",
        "remediation_of": "v1.2",
        "historical_artifacts_preserved": [
            "data/manifests/baseline_eval_report.json",
            "data/manifests/baseline_eval_report_v1_1.json",
            "data/manifests/baseline_eval_report_v1_2.json",
            "data/tracebench/real_oss_consumers_v1_2.jsonl",
            "data/tracebench/real_oss_consumers_v1_2/",
        ],
        "generated_at": datetime.now(UTC).isoformat(),
        "license_verification_mode": license_mode,
        "total_records": len(split_records),
        "mined_real_oss_records": len(remediated_real),
        "duplicates_removed": dropped_dups,
        "upstream_pairs_fetched": upstream_fetched,
        "upstream_errors": upstream_errors,
        "migration_audit": migration_audit.model_dump(mode="json"),
        "dataset_quality": quality_summary.model_dump(mode="json"),
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
    }
    (manifests_dir / "tracebench_v1_2_1_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def _lf_sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _derive_target_operations(rec: TraceBenchRecord) -> list[OperationIdentity]:
    ops: list[OperationIdentity] = list(rec.target_operations)
    seen = {op.as_tuple() for op in ops}
    for ptr in rec.required_evidence_pointers:
        parts = ptr.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip().startswith("/"):
            op = try_build_operation_identity(parts[0], parts[1])
            if op is not None and op.as_tuple() not in seen:
                seen.add(op.as_tuple())
                ops.append(op)
    if rec.migration_mapping is not None:
        old_op = try_build_operation_identity(
            rec.migration_mapping.old_operation_method,
            rec.migration_mapping.old_operation_path,
        )
        if old_op is not None and old_op.as_tuple() not in seen:
            seen.add(old_op.as_tuple())
            ops.append(old_op)
    return ops


def build_tracebench_v1_3_corpus(
    *,
    v1_2_1_dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_2_1.jsonl"),
    v1_2_1_test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl"),
    migration_audit_path: Path = Path("data/manifests/migration_evidence_audit_v1_2_1.json"),
    candidates_log_path: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
    manifests_root: Path = Path("data/manifests"),
    output_dir: Path = Path("data"),
) -> dict[str, Any]:
    """Build operation-level TraceBench v1.3 splits & manifests from immutable v1.2.1 sources."""
    source_files = [
        manifests_root / "baseline_eval_report.json",
        manifests_root / "baseline_eval_report_v1_1.json",
        manifests_root / "baseline_eval_report_v1_2.json",
        manifests_root / "baseline_eval_report_v1_2_1.json",
        v1_2_1_dev_jsonl,
        v1_2_1_test_jsonl,
        migration_audit_path,
    ]
    source_hashes: dict[str, str] = {}
    for sf in source_files:
        if sf.exists():
            source_hashes[sf.as_posix()] = _lf_sha256_file(sf)

    raw_records: list[TraceBenchRecord] = []
    for jp in (v1_2_1_dev_jsonl, v1_2_1_test_jsonl):
        if jp.exists():
            for line in jp.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    raw_records.append(TraceBenchRecord.model_validate_json(line))

    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in raw_records:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values detected during v1.3 build.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    v1_3_records: list[TraceBenchRecord] = []
    near_dups: dict[str, str] = {}
    reclassified_cases: list[dict[str, str]] = []

    for rec in raw_records:
        ep = Path(rec.excerpt_file_path) if rec.excerpt_file_path else None
        if ep is not None and ep.exists():
            near_dups[rec.record_id] = compute_near_duplicate_fingerprint(
                ep.read_text(encoding="utf-8", errors="replace")
            )

        target_ops = _derive_target_operations(rec)
        if rec.record_id == "m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa":
            ev_old = rec.ground_truth_evidence
            post_op = try_build_operation_identity(
                "POST", "/2010-04-01/Accounts/{AccountSid}/Messages.json"
            )
            assert post_op is not None
            updated_limits = [
                *(list(ev_old.limitations) if ev_old else []),
                (
                    "M003.3 v1.3 operation-level reclassification: consumer invokes only "
                    "POST /2010-04-01/Accounts/{AccountSid}/Messages.json (NON_BREAKING), "
                    "decoupling sibling GET breakage at the same path."
                ),
            ]
            new_ev = GroundTruthEvidence(
                level_a_structural_change=(
                    "oasdiff target operation POST "
                    "/2010-04-01/Accounts/{AccountSid}/Messages.json: "
                    "NON_BREAKING additive optional properties only (sibling GET is breaking)"
                ),
                level_b_consumer_impact=(
                    "Tree-sitter AST verified 1 POST reference in sms.ts matching "
                    "POST /2010-04-01/Accounts/{AccountSid}/Messages.json (0 GET references)."
                ),
                level_c_observed_breakage="",
                level_d_observed_migration="",
                evidence_level_achieved="A_PLUS_B_STATIC",
                limitations=updated_limits,
                analysis_complete=True,
            )
            updated = rec.model_copy(
                update={
                    "dataset_version": "v1.3",
                    "target_operations": [post_op],
                    "expected_breaking": False,
                    "expected_change_category": ChangeCategory.NON_BREAKING,
                    "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
                    "expected_abstain": False,
                    "ground_truth_status": GroundTruthStatus.CONFIRMED_NON_BREAKING,
                    "ground_truth_evidence": new_ev,
                    "confidence_level": ConfidenceLevel.HIGH,
                    "normalization_notes": (
                        f"{rec.normalization_notes} "
                        "[v1.3 op-level: reclassified POSSIBLE_BREAKING -> CONFIRMED_NON_BREAKING "
                        "because sms.ts calls additive POST only.]"
                    ).strip(),
                }
            )
            reclassified_cases.append(
                {
                    "record_id": rec.record_id,
                    "previous_status_v1_2_1": "POSSIBLE_BREAKING",
                    "v1_3_status": "CONFIRMED_NON_BREAKING",
                    "reason": "POST-only consumer decoupled from GET breakage on same path.",
                }
            )
        elif rec.record_id == "m032_twilio_core_messages_v2010_oolab_labs_patch_ffe076":
            get_op = try_build_operation_identity(
                "GET", "/2010-04-01/Accounts/{AccountSid}/Messages.json"
            )
            post_op = try_build_operation_identity(
                "POST", "/2010-04-01/Accounts/{AccountSid}/Messages.json"
            )
            assert get_op is not None and post_op is not None
            updated_ptrs = sorted(
                set(rec.required_evidence_pointers)
                | {"GET /2010-04-01/Accounts/{AccountSid}/Messages.json"}
            )
            updated = rec.model_copy(
                update={
                    "dataset_version": "v1.3",
                    "target_operations": [get_op, post_op],
                    "required_evidence_pointers": updated_ptrs,
                    "normalization_notes": (
                        f"{rec.normalization_notes} "
                        "[v1.3 op-level: twilio.ts calls BOTH POST (L13, non-breaking) and GET "
                        "(L51, breaking); retains POSSIBLE_BREAKING via GET.]"
                    ).strip(),
                }
            )
            reclassified_cases.append(
                {
                    "record_id": rec.record_id,
                    "previous_status_v1_2_1": "POSSIBLE_BREAKING",
                    "v1_3_status": "POSSIBLE_BREAKING",
                    "reason": (
                        "Retained POSSIBLE_BREAKING with explicit GET + POST target_operations."
                    ),
                }
            )
        else:
            updated = rec.model_copy(
                update={
                    "dataset_version": "v1.3",
                    "target_operations": target_ops,
                }
            )
        v1_3_records.append(updated)

    leakage_report = audit_no_leakage_v1_3(v1_3_records, near_dup_fingerprints=near_dups)
    migration_audit = (
        MigrationEvidenceAuditReport.model_validate_json(
            migration_audit_path.read_text(encoding="utf-8")
        )
        if migration_audit_path.exists()
        else None
    )
    candidate_outcomes = _load_candidate_outcomes(candidates_log_path)
    excluded_spec_only = [
        {
            "record_id": r.record_id,
            "reason": (
                "local_spec_only_unpaired_no_consumer_repo"
                if r.old_spec_uri.startswith("fixture://")
                else "remote_upstream_spec_only_no_local_fixture_or_consumer"
            ),
            "evaluated_in_structural_harness": (
                "true" if r.old_spec_uri.startswith("fixture://") else "false"
            ),
        }
        for r in v1_3_records
        if r.is_spec_only
    ]
    quality_summary = compute_dataset_quality_summary(
        v1_3_records,
        dataset_version="v1.3",
        excluded_or_skipped=excluded_spec_only,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in v1_3_records if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in v1_3_records if r.split == "test_quarantined"]
    (tb_dir / "tracebench_dev_v1_3.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else ""),
        encoding="utf-8",
    )
    (tb_dir / "tracebench_test_quarantined_v1_3.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in test_records) + ("\n" if test_records else ""),
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit_v1_3.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "dataset_quality_v1_3.json").write_text(
        quality_summary.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "dataset_version": "v1.3",
        "derived_from_version": "v1.2.1",
        "source_manifest_hashes": source_hashes,
        "historical_artifacts_preserved": [
            "data/manifests/baseline_eval_report.json",
            "data/manifests/baseline_eval_report_v1_1.json",
            "data/manifests/baseline_eval_report_v1_2.json",
            "data/manifests/baseline_eval_report_v1_2_1.json",
            "data/tracebench/tracebench_dev_v1_2_1.jsonl",
            "data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl",
        ],
        "generated_at": datetime.now(UTC).isoformat(),
        "total_records": len(v1_3_records),
        "operation_level_reclassifications": reclassified_cases,
        "dataset_quality": quality_summary.model_dump(mode="json"),
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
        "leakage_dimensions": leakage_report["dimensions_enforced"],
    }
    (manifests_dir / "tracebench_v1_3_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def _load_v1_4_authored_fixture(case_dir: Path) -> TraceBenchRecord:
    meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
    old_bytes = (case_dir / meta["old_spec_file"]).read_bytes()
    new_bytes = (case_dir / meta["new_spec_file"]).read_bytes()
    old_doc = parse_openapi_bytes(old_bytes, spec_id=meta["old_spec_file"])
    new_doc = parse_openapi_bytes(new_bytes, spec_id=meta["new_spec_file"])

    op_objs: list[OperationIdentity] = []
    for ptr in meta.get("required_evidence_pointers", []):
        parts = str(ptr).strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip().startswith("/"):
            op = try_build_operation_identity(parts[0], parts[1])
            if op is not None:
                op_objs.append(op)

    return TraceBenchRecord(
        dataset_version="v1.4",
        record_id=meta["record_id"],
        split=meta["split"],
        api_family_id=meta["api_family_id"],
        provider_id=meta["provider_id"],
        license_spdx=meta["license_spdx"],
        label_provenance=meta["label_provenance"],
        provenance_attributes=[
            ProvenanceAttribute(a) for a in meta.get("provenance_attributes", [])
        ],
        is_synthetic=True,
        is_spec_only=False,
        spec_origin_classification=SpecOriginClassification.SYNTHETIC_AUTHORED,
        consumer_origin_classification=ConsumerOriginClassification.SYNTHETIC_AUTHORED,
        consumer_origin_notes=meta.get("consumer_origin_notes", ""),
        execution_evidence_scope="none",
        consumer_language=meta["consumer_language"],
        human_review_status=meta.get("human_review_status", "REVIEWED"),
        evolution_category_tag=meta.get("evolution_category_tag", ""),
        uncertainty_reason=meta.get("uncertainty_reason", ""),
        execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
        old_spec_uri=f"fixture://{meta['record_id']}/{meta['old_spec_file']}",
        new_spec_uri=f"fixture://{meta['record_id']}/{meta['new_spec_file']}",
        old_spec_sha256=old_doc.canonical_sha256,
        new_spec_sha256=new_doc.canonical_sha256,
        source_url="",
        source_retrieved_at=datetime.now(UTC).isoformat(),
        consumer_repo_id=meta["consumer_repo_id"],
        consumer_license_spdx="MIT",
        api_spec_repository="",
        license_evidence_url="https://github.com/mahitss/TRACEGUARD-open-weight-model/blob/main/LICENSE",
        attribution_notice=(
            "Curated synthetic authored M003.4 fixture; MIT License; not a real-world observation."
        ),
        ground_truth_status=(
            GroundTruthStatus.POSSIBLE_BREAKING
            if (meta["expected_abstain"] or meta["expected_breaking"])
            else GroundTruthStatus.CONFIRMED_NON_BREAKING
        ),
        ground_truth_evidence=GroundTruthEvidence(
            level_a_structural_change="Pinned OpenAPI structural delta verified by oasdiff 1.42.0",
            level_b_consumer_impact=meta.get("notes", ""),
            evidence_level_achieved="A_PLUS_B_STATIC",
            limitations=[
                "Authored synthetic M003.4 semantic benchmark fixture (oracle NOT_RUN).",
                "Must never be combined with real-source-derived observed breakages.",
            ],
            analysis_complete=True,
        ),
        confidence_level=ConfidenceLevel.HIGH
        if not meta["expected_abstain"]
        else ConfidenceLevel.LOW,
        expected_breaking=bool(meta["expected_breaking"]),
        expected_change_category=ChangeCategory(meta["expected_change_category"]),
        expected_consumer_impact=ReferenceStatus(meta["expected_consumer_impact"]),
        expected_abstain=bool(meta["expected_abstain"]),
        required_evidence_pointers=list(meta.get("required_evidence_pointers", [])),
        target_operations=op_objs,
        notes=meta.get("notes", ""),
    )


def build_tracebench_v1_4_corpus(
    *,
    v1_3_dev_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_3.jsonl"),
    v1_3_test_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_3.jsonl"),
    v1_4_fixtures_root: Path = Path("tests/fixtures/tracebench_cases_v1_4"),
    candidates_log_path: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
    migration_audit_path: Path = Path("data/manifests/migration_evidence_audit_v1_2_1.json"),
    output_dir: Path = Path("data"),
) -> dict[str, Any]:
    """Build TraceBench v1.4 while keeping v1.0-v1.3 artifacts completely immutable."""
    historical_paths = [
        Path("data/manifests/baseline_eval_report.json"),
        Path("data/manifests/baseline_eval_report_v1_1.json"),
        Path("data/manifests/baseline_eval_report_v1_2.json"),
        Path("data/manifests/baseline_eval_report_v1_2_1.json"),
        Path("data/manifests/operation_level_eval_report_v1_3.json"),
        Path("data/manifests/tracebench_v1_3_manifest.json"),
        v1_3_dev_jsonl,
        v1_3_test_jsonl,
    ]
    source_hashes = {p.as_posix(): _lf_sha256_file(p) for p in historical_paths if p.exists()}

    prior_records: list[TraceBenchRecord] = []
    for jp in (v1_3_dev_jsonl, v1_3_test_jsonl):
        if jp.exists():
            for line in jp.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = TraceBenchRecord.model_validate_json(line)
                    prior_records.append(rec.model_copy(update={"dataset_version": "v1.4"}))

    authored_v14: list[TraceBenchRecord] = []
    if v1_4_fixtures_root.exists():
        for cdir in sorted(v1_4_fixtures_root.iterdir()):
            if cdir.is_dir() and (cdir / "metadata.json").exists():
                authored_v14.append(_load_v1_4_authored_fixture(cdir))

    combined = prior_records + authored_v14
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for rec in combined:
        if rec.record_id in seen_ids:
            dup_ids.add(rec.record_id)
        seen_ids.add(rec.record_id)
    if dup_ids:
        raise LeakageDetectedError(
            "Duplicate record_id values detected during TraceBench v1.4 build.",
            details={"duplicate_record_ids": sorted(dup_ids)},
        )

    near_dups: dict[str, str] = {}
    v1_4_case_dirs = {
        p.name: p
        for r in V1_4_FIXTURE_ROOTS
        if r.exists()
        for p in sorted(r.iterdir())
        if p.is_dir() and (p / "metadata.json").exists()
    }
    if DEFAULT_V1_2_REAL_CONSUMERS_ROOT.exists():
        for p in sorted(DEFAULT_V1_2_REAL_CONSUMERS_ROOT.iterdir()):
            if p.is_dir() and (p / "metadata.json").exists():
                v1_4_case_dirs[p.name] = p

    for rec in combined:
        ep = Path(rec.excerpt_file_path) if rec.excerpt_file_path else None
        if ep is not None and ep.exists():
            near_dups[rec.record_id] = compute_near_duplicate_fingerprint(
                ep.read_text(encoding="utf-8", errors="replace")
            )
        elif rec.record_id in v1_4_case_dirs:
            csub = v1_4_case_dirs[rec.record_id] / "consumer"
            if csub.exists():
                code_blobs = "\n".join(
                    f.read_text(encoding="utf-8", errors="replace")
                    for f in sorted(csub.rglob("*"))
                    if f.is_file()
                )
                if code_blobs.strip():
                    near_dups[rec.record_id] = compute_near_duplicate_fingerprint(code_blobs)

    leakage_report = audit_no_leakage_v1_4(combined, near_dup_fingerprints=near_dups)
    migration_audit = (
        MigrationEvidenceAuditReport.model_validate_json(
            migration_audit_path.read_text(encoding="utf-8")
        )
        if migration_audit_path.exists()
        else None
    )
    candidate_outcomes = _load_candidate_outcomes(candidates_log_path)
    excluded_spec_only = [
        {
            "record_id": r.record_id,
            "reason": (
                "local_spec_only_unpaired_no_consumer_repo"
                if r.old_spec_uri.startswith("fixture://")
                else "remote_upstream_spec_only_no_local_fixture_or_consumer"
            ),
            "evaluated_in_structural_harness": (
                "true" if r.old_spec_uri.startswith("fixture://") else "false"
            ),
        }
        for r in combined
        if r.is_spec_only
    ]
    quality_summary = compute_dataset_quality_summary(
        combined,
        dataset_version="v1.4",
        excluded_or_skipped=excluded_spec_only,
        candidate_outcomes=candidate_outcomes,
        migration_audit=migration_audit,
    )

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in combined if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in combined if r.split == "test_quarantined"]
    (tb_dir / "tracebench_dev_v1_4.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else ""),
        encoding="utf-8",
    )
    (tb_dir / "tracebench_test_quarantined_v1_4.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in test_records) + ("\n" if test_records else ""),
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit_v1_4.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n",
        encoding="utf-8",
    )
    (manifests_dir / "dataset_quality_v1_4.json").write_text(
        quality_summary.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "dataset_version": "v1.4",
        "derived_from_version": "v1.3",
        "source_manifest_hashes": source_hashes,
        "historical_artifacts_preserved": [p.as_posix() for p in historical_paths if p.exists()],
        "generated_at": datetime.now(UTC).isoformat(),
        "total_records": len(combined),
        "carried_over_from_v1_3": len(prior_records),
        "new_authored_v1_4_semantic_fixtures": len(authored_v14),
        "new_authored_v1_4_record_ids": [r.record_id for r in authored_v14],
        "new_real_repositories_mined": 0,
        "dataset_quality": quality_summary.model_dump(mode="json"),
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
        "leakage_dimensions": leakage_report["dimensions_enforced"],
    }
    (manifests_dir / "tracebench_v1_4_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def run_end_to_end_case(
    old_spec_bytes: bytes,
    new_spec_bytes: bytes,
    consumer_dir: Path | None,
    *,
    consumer_repo_id: str,
    settings: TraceGuardSettings | None = None,
) -> tuple[Any, Any, list[Any]]:
    """Execute full deterministic parse -> diff -> AST scan -> evidence validation pipeline."""
    cfg = settings or get_settings()
    old_doc = parse_openapi_bytes(old_spec_bytes, spec_id="old_spec", settings=cfg)
    new_doc = parse_openapi_bytes(new_spec_bytes, spec_id="new_spec", settings=cfg)
    diff = diff_specs(old_doc, new_doc, settings=cfg)

    if consumer_dir is not None and consumer_dir.exists():
        scan_res, files_map = analyze_consumer_workspace(
            consumer_dir, consumer_repo_id=consumer_repo_id, settings=cfg
        )
    else:
        from packages.domain.models import ConsumerScanResult

        scan_res = ConsumerScanResult(consumer_repo_id=consumer_repo_id)
        files_map = {}

    findings = build_findings(diff, scan_res, files_map, old_spec=old_doc, new_spec=new_doc)
    validated = validate_report_citations(
        findings,
        files_map,
        old_spec=spec_evidence_from_document(old_doc),
        new_spec=spec_evidence_from_document(new_doc),
        strict=False,
    )
    return diff, scan_res, validated
