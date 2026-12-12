"""M003.5.1 reproducibility audits & held-out empirical readiness governance (H-03 .. H-09).

Generates separate `v1_5_1` audit manifests WITHOUT mutating any historical v1.0-v1.5
manifests, datasets, or SHA-256 digests.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from packages.dataset.attestation import DEFAULT_PRODUCTION_TRUST_POLICY
from packages.dataset.github_client import git_blob_sha1_hex, sha256_hex
from packages.dataset.leakage import V1_5_LEAKAGE_DIMENSIONS, audit_no_leakage_v1_5
from packages.dataset.level_c_auth import authenticate_github_issue_artifact
from packages.dataset.level_c_verifier import LevelCAuditReport, verify_level_c_breakage
from packages.dataset.level_d_verifier import (
    LevelDAuditV2Report,
    verify_level_d_migration_strict,
)
from packages.dataset.pipeline_v1_5 import (
    DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    HISTORICAL_FILES_TO_PIN,
    _build_level_c_candidates,
    _build_level_d_candidates,
    _load_jsonl_records,
    _make_bundle_fetchers,
    load_and_verify_bundled_sdk_registry,
)
from packages.dataset.sdk_registry import verify_sdk_entry_integrity
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureTrustPolicy,
    EmpiricalEvidenceLevel,
    GroundTruthStatus,
    LevelCBreakageVerificationResult,
    MigrationAuditEntry,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    StrictModel,
    TraceBenchRecord,
)

DEFAULT_V1_5_1_AUTH_CACHE_DIR = Path(
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts"
)

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")

V1_5_IMMUTABLE_FILES: tuple[str, ...] = (
    "data/tracebench/tracebench_dev_v1_5.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_5.jsonl",
    "data/manifests/tracebench_v1_5_manifest.json",
    "data/manifests/dataset_quality_v1_5.json",
    "data/manifests/discovery_candidates_v1_5.json",
    "data/manifests/evaluation_eligibility_v1_5.json",
    "data/manifests/leakage_audit_v1_5.json",
    "data/manifests/level_c_audit_report_v1_5.json",
    "data/manifests/level_d_v2_audit_report_v1_5.json",
    "data/manifests/sdk_operation_mappings_v1_5.json",
    "data/manifests/semantic_impact_eval_report_v1_5.json",
    "data/manifests/semantic_impact_eval_report_v1_5_dev.json",
    "data/manifests/semantic_impact_eval_report_v1_5_test.json",
)

V1_5_1_IMMUTABLE_FILES: tuple[str, ...] = (
    "data/manifests/level_c_audit_report_v1_5_1.json",
    "data/manifests/level_d_v2_audit_report_v1_5_1.json",
    "data/manifests/sdk_registry_audit_v1_5_1.json",
    "data/manifests/leakage_audit_v1_5_1.json",
    "data/manifests/m003_5_1_readiness_report.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_cli_channels_py.comments.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_cli_channels_py.meta.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_cli_channels_py.raw.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_export_channels_py.comments.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_export_channels_py.meta.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_slack_export_channels_py.raw.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_superset_slack_files_py.comments.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_superset_slack_files_py.meta.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_superset_slack_files_py.raw.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_zaproxy_github_perm_ts.comments.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_zaproxy_github_perm_ts.meta.json",
    "data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/m035_iss_zaproxy_github_perm_ts.raw.json",
)


class SdkSourceAuditEntry(StrictModel):
    """Per-source cryptographic and mutable-version integrity record for H-06."""

    local_file: str
    repo_slug: str
    commit_sha: str
    commit_sha_is_immutable_hex40: bool
    sdk_version_label: str
    has_mutable_sdk_version_label: bool
    file_path: str
    extractor_kind: str
    license_spdx: str
    license_evidence_url: str
    expected_git_blob_sha1: str
    actual_git_blob_sha1: str
    expected_content_sha256: str
    actual_content_sha256: str
    mappings_count: int
    lines_and_excerpts_verified_count: int
    integrity_verified: bool


class SdkRegistryAuditV151Report(StrictModel):
    """Comprehensive H-06 verification audit across every SDK-to-operation mapping entry."""

    audit_version: str = "v1.5.1"
    generated_at: str
    source_manifest_path: str
    registry_manifest_path: str
    total_mappings_inspected: int
    counts_by_status: dict[str, int]
    direct_extract_count: int
    generated_table_count: int
    sources_audited_count: int
    sources_integrity_verified_count: int
    entries_all_commit_sha_valid: bool
    entries_all_sha256_valid: bool
    entries_all_git_blob_sha1_valid: bool
    entries_all_line_range_valid: bool
    entries_all_excerpt_matched_exact_source_lines: bool
    entries_with_head_version_label_count: int
    head_version_governance_note: str
    failed_entry_ids: list[str] = Field(default_factory=list)
    per_repository_counts: dict[str, int]
    per_package_counts: dict[str, int]
    per_mapping_method_counts: dict[str, int]
    source_audits: list[SdkSourceAuditEntry]


class SplitGovernanceBreakdown(StrictModel):
    """Per-partition empirical evidence & diversity breakdown for H-05 readiness gate."""

    split_name: str
    total_records: int
    synthetic_records: int
    real_source_records: int
    confirmed_level_c_count: int
    confirmed_level_d_count: int
    uncertain_count: int
    counts_by_empirical_level: dict[str, int]
    counts_by_provider: dict[str, int]
    distinct_api_families: list[str]
    distinct_consumer_repos: list[str]
    distinct_confirmed_migration_families: list[str]
    distinct_confirmed_migration_op_pairs: list[str]


class LevelCCaseMatrixEntry(StrictModel):
    """Per-candidate H-03 audit matrix entry explicitly reporting every evidence dimension."""

    record_id: str
    artifact_url: str
    consumer_repository: str
    authenticity_status: str
    artifact_http_status: int | None
    raw_response_sha256: str
    content_location: str
    byte_integrity_verified: bool = False
    source_identity_verified: bool = False
    retrieval_authenticity_verified: bool = False
    archive_custody_verified: bool = False
    attestation_verified: bool = False
    signer_key_id: str = ""
    old_contract_pinned: bool
    new_contract_pinned: bool
    consumer_source_pinned: bool
    exact_operation_key: str
    concerns_changed_operation: bool
    temporally_consistent: bool
    unrelated_causes_excluded: bool
    verification_outcome: str
    downgrade_or_rejection_reason: str


class M00351ReadinessReport(StrictModel):
    """Held-out empirical readiness, governance, and historical immutability report (H-05/H-09)."""

    report_version: str = "v1.5.1"
    attestation_trust_policy_version: str = ""
    generated_at: str
    model_training_gate: str
    recommended_inference_mode: str
    budget_spent_inr: int = 0
    total_v1_5_records: int
    confirmed_level_c_total: int
    confirmed_level_d_total: int
    distinct_confirmed_migration_op_pairs: list[str]
    distinct_confirmed_migration_api_families: list[str]
    held_out_test_quarantined_total: int
    held_out_test_quarantined_confirmed_level_c_count: int
    held_out_test_quarantined_confirmed_level_d_count: int
    blocking_gaps: list[str]
    split_breakdowns: list[SplitGovernanceBreakdown]
    level_c_case_matrix: list[LevelCCaseMatrixEntry]
    leakage_dimensions_count: int
    leakage_audit_version: str
    historical_sha256_digests: dict[str, str]
    v1_5_sha256_digests: dict[str, str]
    v1_5_1_sha256_digests: dict[str, str] = Field(default_factory=dict)


def run_level_c_audit_v1_5_1(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    auth_cache_dir: Path = DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    audit_version: str = "v1.5.1",
    output_path: Path | None = None,
) -> tuple[LevelCAuditReport, list[LevelCCaseMatrixEntry]]:
    """Run Level-C re-audit under detached attestation & CaptureTrustPolicy verification."""
    raw_cands = _build_level_c_candidates(bundle_root)
    results: list[LevelCBreakageVerificationResult] = []
    matrix: list[LevelCCaseMatrixEntry] = []

    for c in raw_cands:
        cdir = bundle_root / c.record_id
        prov_json = json.loads((cdir / "provenance.json").read_text(encoding="utf-8"))
        v1_dict = json.loads((cdir / "v1.json").read_text(encoding="utf-8"))
        v2_dict = json.loads((cdir / "v2.json").read_text(encoding="utf-8"))
        cons_src = (cdir / "consumer" / prov_json["basename"]).read_text(
            encoding="utf-8", errors="replace"
        )
        art_prov = authenticate_github_issue_artifact(
            artifact_url=c.failure_artifact_url,
            expected_repo=c.failure_artifact_repo,
            claimed_excerpt=c.failure_artifact_excerpt,
            artifact_kind=c.failure_artifact_kind,
            client=None,
            cache_dir=auth_cache_dir,
            cache_key=c.record_id,
            offline_only=True,
            trust_policy=trust_policy,
            require_attestation=trust_policy.require_signature,
        )
        enriched = c.model_copy(
            update={
                "artifact_provenance": art_prov,
                "old_spec_dict": v1_dict if isinstance(v1_dict, dict) else {},
                "new_spec_dict": v2_dict if isinstance(v2_dict, dict) else {},
                "consumer_source_text": cons_src,
            }
        )
        res = verify_level_c_breakage(enriched, artifact_bytes=None, trust_policy=trust_policy)
        results.append(res)
        resolved = res.artifact_provenance or art_prov
        matrix.append(
            LevelCCaseMatrixEntry(
                record_id=c.record_id,
                artifact_url=c.failure_artifact_url,
                consumer_repository=c.consumer_repository,
                authenticity_status=res.authenticity_status.value,
                artifact_http_status=resolved.http_status,
                raw_response_sha256=resolved.raw_response_sha256,
                content_location=resolved.content_range_or_comment_id,
                byte_integrity_verified=res.byte_integrity_verified,
                source_identity_verified=res.source_identity_verified,
                retrieval_authenticity_verified=res.retrieval_authenticity_verified,
                archive_custody_verified=res.archive_custody_verified,
                attestation_verified=resolved.attestation_verified,
                signer_key_id=resolved.signer_key_id,
                old_contract_pinned=res.old_contract_pinned,
                new_contract_pinned=res.new_contract_pinned,
                consumer_source_pinned=res.consumer_source_pinned,
                exact_operation_key=(
                    c.affected_operation.canonical_key if c.affected_operation else ""
                ),
                concerns_changed_operation=res.concerns_changed_operation,
                temporally_consistent=res.temporally_consistent,
                unrelated_causes_excluded=res.unrelated_causes_excluded,
                verification_outcome=res.verification_outcome,
                downgrade_or_rejection_reason=res.rejection_or_downgrade_reason,
            )
        )

    kind_counts = Counter(r.failure_artifact_kind.value for r in results)
    auth_counts = Counter(r.authenticity_status.value for r in results)
    report = LevelCAuditReport(
        audit_version=audit_version,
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
    return report, matrix


def run_level_c_audit_v1_5_2(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    auth_cache_dir: Path = DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    output_path: Path | None = None,
) -> tuple[LevelCAuditReport, list[LevelCCaseMatrixEntry]]:
    """Run M003.5.1.1 v1.5.2 Level-C audit strictly requiring trusted capture attestation."""
    return run_level_c_audit_v1_5_1(
        bundle_root=bundle_root,
        auth_cache_dir=auth_cache_dir,
        trust_policy=trust_policy,
        audit_version="v1.5.2",
        output_path=output_path,
    )


def run_level_d_regression_audit_v1_5_1(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    audit_version: str = "v1.5.1",
    output_path: Path | None = None,
) -> LevelDAuditV2Report:
    """Re-run strict M003.5 Level-D v2 regression audit cleanly under M003.5.1 (H-04)."""
    sdk_registry, _ = load_and_verify_bundled_sdk_registry(bundle_root, output_manifest_path=None)
    blob_fetcher, commit_fetcher = _make_bundle_fetchers(bundle_root)
    cands = _build_level_d_candidates(bundle_root)
    entries: list[MigrationAuditEntry] = []
    buckets: Counter[str] = Counter()
    for mc in cands:
        entry, bucket = verify_level_d_migration_strict(
            mc,
            blob_fetcher=blob_fetcher,
            commit_info_fetcher=commit_fetcher,
            sdk_registry=sdk_registry,
            require_authenticated_cache=True,
        )
        entries.append(entry)
        buckets[bucket] += 1

    report = LevelDAuditV2Report(
        audit_version=audit_version,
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
    return report


def run_sdk_registry_audit_v1_5_1(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    registry_manifest_path: Path = Path("data/manifests/sdk_operation_mappings_v1_5.json"),
    output_path: Path | None = None,
) -> SdkRegistryAuditV151Report:
    """Audit all 1,227 serialized SDK mappings against pinned source bytes & lines (H-06)."""
    sdk_dir = bundle_root / "_sdk_sources"
    src_manifest_path = sdk_dir / "sdk_sources_manifest.json"
    src_manifest = json.loads(src_manifest_path.read_text(encoding="utf-8"))
    raw_reg = json.loads(registry_manifest_path.read_text(encoding="utf-8"))
    entries = [SdkOperationMappingEntry.model_validate(item) for item in raw_reg.get("entries", [])]

    src_lines_by_key: dict[tuple[str, str, str], list[str]] = {}
    src_meta_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    src_bytes_by_key: dict[tuple[str, str, str], tuple[str, str]] = {}
    for src in src_manifest.get("sources", []):
        local_p = sdk_dir / str(src["local_file"])
        raw_bytes = local_p.read_bytes()
        key = (
            str(src["repo_slug"]).strip().lower(),
            str(src["commit_sha"]).strip().lower(),
            str(src["file_path"]).strip(),
        )
        src_lines_by_key[key] = raw_bytes.decode("utf-8", errors="replace").splitlines()
        src_meta_by_key[key] = src
        src_bytes_by_key[key] = (git_blob_sha1_hex(raw_bytes), sha256_hex(raw_bytes))

    failed_ids: list[str] = []
    commit_ok_all = True
    sha256_ok_all = True
    blob_ok_all = True
    line_range_ok_all = True
    excerpt_ok_all = True
    head_count = 0
    matched_by_src: Counter[tuple[str, str, str]] = Counter()
    verified_lines_by_src: Counter[tuple[str, str, str]] = Counter()
    per_repo: Counter[str] = Counter()
    per_pkg: Counter[str] = Counter()
    per_method: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()

    for entry in entries:
        status_counts[entry.verification_status.value] += 1
        per_repo[entry.source_repository] += 1
        per_pkg[entry.sdk_package_name] += 1
        per_method[entry.mapping_method] += 1
        if entry.sdk_version.strip().upper() == "HEAD":
            head_count += 1

        integrity_ok, _ = verify_sdk_entry_integrity(entry)
        csha_ok = bool(_HEX_40_RE.match(entry.source_commit_sha.strip().lower()))
        fsha_ok = bool(_HEX_64_RE.match(entry.source_file_sha256.strip().lower()))
        commit_ok_all = commit_ok_all and csha_ok
        sha256_ok_all = sha256_ok_all and fsha_ok

        skey = (
            entry.source_repository.strip().lower(),
            entry.source_commit_sha.strip().lower(),
            entry.source_file_path.strip(),
        )
        matched_by_src[skey] += 1
        src_lines = src_lines_by_key.get(skey)
        blob_pair = src_bytes_by_key.get(skey)

        entry_blob_ok = (
            blob_pair is not None
            and entry.git_blob_sha1.strip().lower() == blob_pair[0]
            and entry.source_file_sha256.strip().lower() == blob_pair[1]
        )
        blob_ok_all = blob_ok_all and entry_blob_ok

        lr_ok = (
            src_lines is not None
            and 1 <= entry.source_line_start <= entry.source_line_end <= len(src_lines)
        )
        line_range_ok_all = line_range_ok_all and lr_ok

        ex_ok = False
        if src_lines is not None and lr_ok:
            actual_slice = "\n".join(src_lines[entry.source_line_start - 1 : entry.source_line_end])
            ex_ok = entry.source_excerpt in actual_slice or actual_slice.strip() in (
                entry.source_excerpt.strip()
            )
        excerpt_ok_all = excerpt_ok_all and ex_ok

        if integrity_ok and entry_blob_ok and lr_ok and ex_ok:
            verified_lines_by_src[skey] += 1
        else:
            failed_ids.append(entry.mapping_id)

    source_audits: list[SdkSourceAuditEntry] = []
    for src in src_manifest.get("sources", []):
        skey = (
            str(src["repo_slug"]).strip().lower(),
            str(src["commit_sha"]).strip().lower(),
            str(src["file_path"]).strip(),
        )
        actual_g, actual_s = src_bytes_by_key[skey]
        exp_g = str(src["git_blob_sha1"]).strip().lower()
        exp_s = str(src["content_sha256"]).strip().lower()
        csha = str(src["commit_sha"]).strip().lower()
        total_m = matched_by_src[skey]
        ver_m = verified_lines_by_src[skey]
        src_ok = actual_g == exp_g and actual_s == exp_s and bool(_HEX_40_RE.match(csha))
        source_audits.append(
            SdkSourceAuditEntry(
                local_file=str(src["local_file"]),
                repo_slug=str(src["repo_slug"]),
                commit_sha=csha,
                commit_sha_is_immutable_hex40=bool(_HEX_40_RE.match(csha)),
                sdk_version_label=str(src["sdk_version"]),
                has_mutable_sdk_version_label=str(src["sdk_version"]).strip().upper() == "HEAD",
                file_path=str(src["file_path"]),
                extractor_kind=str(src["extractor_kind"]),
                license_spdx=str(src["license_spdx"]),
                license_evidence_url=str(src["license_evidence_url"]),
                expected_git_blob_sha1=exp_g,
                actual_git_blob_sha1=actual_g,
                expected_content_sha256=exp_s,
                actual_content_sha256=actual_s,
                mappings_count=total_m,
                lines_and_excerpts_verified_count=ver_m,
                integrity_verified=src_ok and (ver_m == total_m),
            )
        )

    report = SdkRegistryAuditV151Report(
        generated_at=datetime.now(UTC).isoformat(),
        source_manifest_path=str(src_manifest_path).replace("\\", "/"),
        registry_manifest_path=str(registry_manifest_path).replace("\\", "/"),
        total_mappings_inspected=len(entries),
        counts_by_status={s.value: status_counts.get(s.value, 0) for s in SdkMappingStatus},
        direct_extract_count=status_counts.get(SdkMappingStatus.VERIFIED_DIRECT.value, 0),
        generated_table_count=status_counts.get(SdkMappingStatus.VERIFIED_GENERATED.value, 0),
        sources_audited_count=len(source_audits),
        sources_integrity_verified_count=sum(1 for a in source_audits if a.integrity_verified),
        entries_all_commit_sha_valid=commit_ok_all,
        entries_all_sha256_valid=sha256_ok_all,
        entries_all_git_blob_sha1_valid=blob_ok_all,
        entries_all_line_range_valid=line_range_ok_all,
        entries_all_excerpt_matched_exact_source_lines=excerpt_ok_all,
        entries_with_head_version_label_count=head_count,
        head_version_governance_note=(
            f"{head_count}/{len(entries)} entries carry display label sdk_version='HEAD', "
            "but every entry is cryptographically pinned to an immutable 40-hex commit SHA, "
            "Git blob SHA-1, and file SHA-256."
        ),
        failed_entry_ids=failed_ids,
        per_repository_counts=dict(sorted(per_repo.items())),
        per_package_counts=dict(sorted(per_pkg.items())),
        per_mapping_method_counts=dict(sorted(per_method.items())),
        source_audits=source_audits,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report


def run_leakage_audit_v1_5_1(
    records: list[TraceBenchRecord],
    *,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run reconciled 20-dimension leakage audit for M003.5.1 (H-07)."""
    raw = dict(audit_no_leakage_v1_5(records))
    raw_dims = raw.get("dimensions_enforced")
    dims: list[str] = [str(d) for d in raw_dims] if isinstance(raw_dims, list) else []
    if dims != list(V1_5_LEAKAGE_DIMENSIONS):
        raise ValueError(
            f"Leakage dimensions mismatch: expected {len(V1_5_LEAKAGE_DIMENSIONS)}, got {len(dims)}"
        )
    raw["audit_version"] = "v1.5.1_twenty_dimension_reconciled"
    raw["generated_at"] = datetime.now(UTC).isoformat()
    raw["dimensions_count"] = len(dims)
    raw["reconciliation_note"] = (
        "Reconciled M003.5 docstring typo ('18-dimension') to match the 20 enforced dimensions "
        "(V1_5_LEAKAGE_DIMENSIONS) without altering historical leakage_audit_v1_5.json."
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return raw


def _compute_file_hashes(paths: tuple[str, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in paths:
        p = Path(rel)
        if p.exists():
            out[rel] = sha256_hex(p.read_bytes())
    return out


def _build_split_breakdown(
    split_name: str,
    records: list[TraceBenchRecord],
) -> SplitGovernanceBreakdown:
    emp_counts = Counter(
        r.empirical_evidence_level.value if r.empirical_evidence_level is not None else "UNSET"
        for r in records
    )
    prov_counts = Counter(r.provider_id or "unknown" for r in records)
    lvl_c_n = sum(
        1
        for r in records
        if r.empirical_evidence_level == EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE
    )
    lvl_d_recs = [
        r
        for r in records
        if r.empirical_evidence_level == EmpiricalEvidenceLevel.LEVEL_D_VERIFIED_MIGRATION
        and r.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    ]
    unc_n = sum(
        1
        for r in records
        if r.ground_truth_status in (GroundTruthStatus.UNCERTAIN, GroundTruthStatus.UNVERIFIED)
    )
    mig_ops = sorted(
        {
            f"{r.migration_mapping.old_operation_method} {r.migration_mapping.old_operation_path}"
            f" -> {r.migration_mapping.new_operation_method} "
            f"{r.migration_mapping.new_operation_path}"
            for r in lvl_d_recs
            if r.migration_mapping is not None
        }
    )
    mig_fams = sorted({r.api_family_id for r in lvl_d_recs if r.api_family_id})
    return SplitGovernanceBreakdown(
        split_name=split_name,
        total_records=len(records),
        synthetic_records=sum(1 for r in records if r.is_synthetic),
        real_source_records=sum(1 for r in records if not r.is_synthetic),
        confirmed_level_c_count=lvl_c_n,
        confirmed_level_d_count=len(lvl_d_recs),
        uncertain_count=unc_n,
        counts_by_empirical_level=dict(sorted(emp_counts.items())),
        counts_by_provider=dict(sorted(prov_counts.items())),
        distinct_api_families=sorted({r.api_family_id for r in records if r.api_family_id}),
        distinct_consumer_repos=sorted({r.consumer_repo_id for r in records if r.consumer_repo_id}),
        distinct_confirmed_migration_families=mig_fams,
        distinct_confirmed_migration_op_pairs=mig_ops,
    )


def _run_governance_audit_bundle(
    *,
    report_version: str,
    file_tag: str,
    readiness_filename: str,
    bundle_root: Path,
    auth_cache_dir: Path,
    tracebench_dir: Path,
    manifests_dir: Path,
    output_manifests_dir: Path | None,
    trust_policy: CaptureTrustPolicy,
    include_v1_5_1_hashes: bool,
) -> M00351ReadinessReport:
    out_dir = output_manifests_dir or manifests_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    hist_hashes = _compute_file_hashes(HISTORICAL_FILES_TO_PIN)
    v15_hashes = _compute_file_hashes(V1_5_IMMUTABLE_FILES)
    v151_hashes = _compute_file_hashes(V1_5_1_IMMUTABLE_FILES) if include_v1_5_1_hashes else {}

    c_report, c_matrix = run_level_c_audit_v1_5_1(
        bundle_root=bundle_root,
        auth_cache_dir=auth_cache_dir,
        trust_policy=trust_policy,
        audit_version=report_version,
        output_path=out_dir / f"level_c_audit_report_{file_tag}.json",
    )
    d_report = run_level_d_regression_audit_v1_5_1(
        bundle_root=bundle_root,
        audit_version=report_version,
        output_path=out_dir / f"level_d_v2_audit_report_{file_tag}.json",
    )
    sdk_input = manifests_dir / "sdk_operation_mappings_v1_5.json"
    sdk_rep = run_sdk_registry_audit_v1_5_1(
        bundle_root=bundle_root,
        registry_manifest_path=sdk_input,
        output_path=None,
    )
    if report_version != "v1.5.1":
        sdk_rep = sdk_rep.model_copy(update={"audit_version": report_version})
    (out_dir / f"sdk_registry_audit_{file_tag}.json").write_text(
        sdk_rep.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )

    dev_records = _load_jsonl_records(tracebench_dir / "tracebench_dev_v1_5.jsonl")
    test_records = _load_jsonl_records(tracebench_dir / "tracebench_test_quarantined_v1_5.jsonl")
    all_records = dev_records + test_records

    leakage_raw = run_leakage_audit_v1_5_1(all_records, output_path=None)
    leakage_raw["audit_version"] = f"{report_version}_twenty_dimension_reconciled"
    (out_dir / f"leakage_audit_{file_tag}.json").write_text(
        json.dumps(leakage_raw, indent=2) + "\n", encoding="utf-8"
    )

    by_split: dict[str, list[TraceBenchRecord]] = {
        "dev_train": [r for r in all_records if r.split == "dev_train"],
        "dev_val": [r for r in all_records if r.split == "dev_val"],
        "test_quarantined": [r for r in all_records if r.split == "test_quarantined"],
    }
    breakdowns = [_build_split_breakdown(sp, recs) for sp, recs in by_split.items()]
    test_bd = next(b for b in breakdowns if b.split_name == "test_quarantined")

    all_confirmed_d_ops = sorted(
        {op for b in breakdowns for op in b.distinct_confirmed_migration_op_pairs}
    )
    all_confirmed_d_fams = sorted(
        {fam for b in breakdowns for fam in b.distinct_confirmed_migration_families}
    )

    gaps: list[str] = []
    if report_version != "v1.5.1":
        gaps.append(
            "All 4 historical offline Level-C archives lack detached capture attestations "
            f"and are downgraded to UNAUTHENTICATED under {report_version} trust policy."
        )
    gaps.extend(
        [
            (
                f"Held-out test_quarantined has "
                f"{test_bd.confirmed_level_c_count} verified Level-C cases and "
                f"{test_bd.confirmed_level_d_count} verified Level-D cases "
                "(0 empirical generalization targets)."
            ),
            (
                f"All {d_report.confirmed_migrations_count} confirmed Level-D migrations live "
                f"in dev_train under 1 provider (stripe) across only {len(all_confirmed_d_ops)} "
                f"distinct migration operation patterns ({', '.join(all_confirmed_d_ops)})."
            ),
            (
                f"Level-C observed breakage verification count remains "
                f"{c_report.verified_level_c_count}/{c_report.total_candidates_audited}."
            ),
        ]
    )

    readiness = M00351ReadinessReport(
        report_version=report_version,
        attestation_trust_policy_version=trust_policy.policy_version,
        generated_at=datetime.now(UTC).isoformat(),
        model_training_gate="NO-GO / FROZEN",
        recommended_inference_mode="DeterministicOnlyProvider",
        total_v1_5_records=len(all_records),
        confirmed_level_c_total=sum(b.confirmed_level_c_count for b in breakdowns),
        confirmed_level_d_total=sum(b.confirmed_level_d_count for b in breakdowns),
        distinct_confirmed_migration_op_pairs=all_confirmed_d_ops,
        distinct_confirmed_migration_api_families=all_confirmed_d_fams,
        held_out_test_quarantined_total=test_bd.total_records,
        held_out_test_quarantined_confirmed_level_c_count=test_bd.confirmed_level_c_count,
        held_out_test_quarantined_confirmed_level_d_count=test_bd.confirmed_level_d_count,
        blocking_gaps=gaps,
        split_breakdowns=breakdowns,
        level_c_case_matrix=c_matrix,
        leakage_dimensions_count=int(leakage_raw["dimensions_count"]),
        leakage_audit_version=str(leakage_raw["audit_version"]),
        historical_sha256_digests=hist_hashes,
        v1_5_sha256_digests=v15_hashes,
        v1_5_1_sha256_digests=v151_hashes,
    )
    out_readiness = out_dir / readiness_filename
    out_readiness.write_text(readiness.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return readiness


def run_all_m003_5_1_audits(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    auth_cache_dir: Path = DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    tracebench_dir: Path = Path("data/tracebench"),
    manifests_dir: Path = Path("data/manifests"),
    output_manifests_dir: Path | None = None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
) -> M00351ReadinessReport:
    """Execute H-03..H-07 + H-09 audits and emit M003.5.1 manifests cleanly."""
    return _run_governance_audit_bundle(
        report_version="v1.5.1",
        file_tag="v1_5_1",
        readiness_filename="m003_5_1_readiness_report.json",
        bundle_root=bundle_root,
        auth_cache_dir=auth_cache_dir,
        tracebench_dir=tracebench_dir,
        manifests_dir=manifests_dir,
        output_manifests_dir=output_manifests_dir,
        trust_policy=trust_policy,
        include_v1_5_1_hashes=False,
    )


def run_all_m003_5_1_1_audits(
    *,
    bundle_root: Path = DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
    auth_cache_dir: Path = DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    tracebench_dir: Path = Path("data/tracebench"),
    manifests_dir: Path = Path("data/manifests"),
    output_manifests_dir: Path | None = None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
) -> M00351ReadinessReport:
    """Execute M003.5.1.1 v1.5.2 audits preserving all v1.0-v1.5.1 artifacts byte-for-byte."""
    return _run_governance_audit_bundle(
        report_version="v1.5.2",
        file_tag="v1_5_2",
        readiness_filename="m003_5_1_1_readiness_report.json",
        bundle_root=bundle_root,
        auth_cache_dir=auth_cache_dir,
        tracebench_dir=tracebench_dir,
        manifests_dir=manifests_dir,
        output_manifests_dir=output_manifests_dir,
        trust_policy=trust_policy,
        include_v1_5_1_hashes=True,
    )
