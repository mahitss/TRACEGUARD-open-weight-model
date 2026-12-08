"""Canonical Pydantic v2 domain models for TRACEGUARD."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
PERMISSIVE_LICENSE_SPDX = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "CC-BY-4.0",
        "CC-BY-3.0",
        "ISC",
        "0BSD",
        "Unlicense",
    }
)


class StrictModel(BaseModel):
    """Base model forbidding unexpected extra fields."""

    model_config = ConfigDict(extra="forbid")


class OpenAPIVersion(StrEnum):
    """Supported OpenAPI contract versions."""

    OPENAPI_2_0 = "2.0"
    OPENAPI_3_0 = "3.0"
    OPENAPI_3_1 = "3.1"


class ChangeCategory(StrEnum):
    """Internal contract change taxonomy."""

    BREAKING = "BREAKING"
    NON_BREAKING = "NON_BREAKING"
    UNCERTAIN = "UNCERTAIN"
    DESCRIPTION_ONLY = "DESCRIPTION_ONLY"
    NO_OP = "NO_OP"


class ReferenceStatus(StrEnum):
    """Deterministic consumer reference certainty classification."""

    CONFIRMED_REFERENCE = "CONFIRMED_REFERENCE"
    POSSIBLE_REFERENCE = "POSSIBLE_REFERENCE"
    NO_REFERENCE_FOUND = "NO_REFERENCE_FOUND"
    ANALYSIS_UNSUPPORTED = "ANALYSIS_UNSUPPORTED"


class ProvenanceAttribute(StrEnum):
    """Explicit multi-attribute benchmark provenance flags (replacing collapsed labels)."""

    SYNTHETIC_AUTHORED = "synthetic_authored"
    REAL_SOURCE_DERIVED = "real_source_derived"
    RULE_GENERATED = "rule_generated"
    HUMAN_REVIEWED = "human_reviewed"
    STATIC_ANALYSIS_VERIFIED = "static_analysis_verified"
    EXECUTION_VERIFIED = "execution_verified"
    EXECUTION_UNVERIFIED = "execution_unverified"
    LICENSE_VERIFIED = "license_verified"


class SpecOriginClassification(StrEnum):
    """Granular origin classification for benchmark OpenAPI specification artifacts."""

    DIRECT_SOURCE_EXTRACT = "DIRECT_SOURCE_EXTRACT"
    SYNTHETIC_AUTHORED = "SYNTHETIC_AUTHORED"
    UNVERIFIED_ORIGIN = "UNVERIFIED_ORIGIN"


class ConsumerOriginClassification(StrEnum):
    """Granular origin classification for benchmark consumer code artifacts."""

    DIRECT_SOURCE_EXTRACT = "DIRECT_SOURCE_EXTRACT"
    ADAPTED_SOURCE_DERIVED = "ADAPTED_SOURCE_DERIVED"
    AUTHORED_PATTERN_MODELED_ON_SOURCE = "AUTHORED_PATTERN_MODELED_ON_SOURCE"
    UNVERIFIED_ORIGIN = "UNVERIFIED_ORIGIN"
    SYNTHETIC_AUTHORED = "SYNTHETIC_AUTHORED"
    NONE = "NONE"


class ExecutionOracleStatus(StrEnum):
    """Outcome of controlled deterministic execution-oracle fixture verification."""

    NOT_RUN = "NOT_RUN"
    PASS_COMPATIBLE = "PASS_COMPATIBLE"  # noqa: S105
    FAIL_BREAKING = "FAIL_BREAKING"
    INCONCLUSIVE = "INCONCLUSIVE"
    MIGRATED_PASS = "MIGRATED_PASS"  # noqa: S105


class GroundTruthStatus(StrEnum):
    """Granular empirical ground-truth validation level (Section 5 & 6)."""

    CONFIRMED_BREAKING = "CONFIRMED_BREAKING"
    CONFIRMED_NON_BREAKING = "CONFIRMED_NON_BREAKING"
    CONFIRMED_MIGRATION = "CONFIRMED_MIGRATION"
    POSSIBLE_BREAKING = "POSSIBLE_BREAKING"
    UNCERTAIN = "UNCERTAIN"
    UNVERIFIED = "UNVERIFIED"


class ConfidenceLevel(StrEnum):
    """Explicit ground-truth confidence classification."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNVERIFIED = "UNVERIFIED"


class GroundTruthEvidence(StrictModel):
    """Explicit separation of evidence levels A (spec), B (consumer), C/D (breakage/migration)."""

    level_a_structural_change: str
    level_b_consumer_impact: str
    level_c_observed_breakage: str = ""
    level_d_observed_migration: str = ""
    evidence_level_achieved: Literal[
        "A_ONLY",
        "A_PLUS_B_STATIC",
        "A_B_C_BREAKAGE",
        "A_B_D_MIGRATION",
        "UNVERIFIED",
    ]
    limitations: list[str] = Field(min_length=1)


class OracleStageOutcome(StrictModel):
    """Single stage result in a controlled execution-oracle verification run."""

    stage_name: Literal[
        "old_contract_old_consumer",
        "new_contract_unchanged_consumer",
        "new_contract_migrated_consumer",
    ]
    outcome: Literal["PASS", "FAIL", "INCONCLUSIVE"]
    exit_code: int
    http_status: int | None = None
    error_class: str = ""
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    duration_ms: int = Field(ge=0)


class ExecutionOracleTranscript(StrictModel):
    """Tamper-evident archived transcript produced by packages/execution_oracle."""

    schema_version: str = "oracle_transcript_v1"
    oracle_id: str
    record_id: str
    language: Literal["python", "typescript", "javascript"]
    runtime_version: str
    isolation_mode: str
    isolation_limitations: list[str] = Field(default_factory=list)
    executed_at: str
    fixture_consumer_sha256: str
    stage_old_contract_old_consumer: OracleStageOutcome
    stage_new_contract_unchanged_consumer: OracleStageOutcome
    stage_new_contract_migrated_consumer: OracleStageOutcome | None = None
    overall_status: ExecutionOracleStatus
    expected_change_category: ChangeCategory
    notes: str = ""
    transcript_sha256: str = ""


class SpecDocument(StrictModel):
    """Parsed and canonicalized OpenAPI specification document."""

    spec_id: str
    raw_sha256: str
    canonical_sha256: str
    declared_version: str
    normalized_version: OpenAPIVersion
    title: str = ""
    api_version: str = ""
    endpoint_count: int = 0
    schema_count: int = 0
    endpoints: list[str] = Field(default_factory=list)
    canonical_spec: dict[str, Any]
    normalized_openapi3_spec: dict[str, Any]
    warnings: list[str] = Field(default_factory=list)


class ContractChange(StrictModel):
    """Normalized representation of a detected OpenAPI contract delta."""

    change_id: str
    rule_id: str
    category: ChangeCategory
    severity: Literal["error", "warn", "info"]
    endpoint: str
    method: str = ""
    json_path: str = "$"
    old_ref: str = ""
    new_ref: str = ""
    old_value_summary: str = ""
    new_value_summary: str = ""
    message: str
    analysis_method: Literal["oasdiff_deterministic", "canonical_text_diff"]


class DiffResult(StrictModel):
    """Complete deterministic diff output between two OpenAPI specifications."""

    old_spec_sha256: str
    new_spec_sha256: str
    oasdiff_version: str
    oasdiff_binary_sha256: str
    changes: list[ContractChange] = Field(default_factory=list)
    breaking_count: int = 0
    non_breaking_count: int = 0
    uncertain_count: int = 0
    description_only_count: int = 0
    is_no_op: bool = False


class ConsumerReference(StrictModel):
    """Statically extracted consumer code reference from Tree-sitter AST analysis."""

    ref_id: str
    language: Literal["python", "typescript", "javascript", "unknown"]
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    excerpt: str
    http_method: str = ""
    endpoint_candidate: str = ""
    path_params: list[str] = Field(default_factory=list)
    query_params: list[str] = Field(default_factory=list)
    request_body_fields: list[str] = Field(default_factory=list)
    response_fields: list[str] = Field(default_factory=list)
    client_library: str = ""
    status: ReferenceStatus
    reason: str = ""


class ConsumerScanResult(StrictModel):
    """Output of scanning a consumer repository statically."""

    consumer_repo_id: str
    scanned_files: int = 0
    unsupported_files: list[str] = Field(default_factory=list)
    redacted_secrets_count: int = 0
    references: list[ConsumerReference] = Field(default_factory=list)


class EvidenceCitation(StrictModel):
    """Verifiable pointer to extracted specification or consumer source text."""

    citation_id: str
    source_type: Literal["spec_old", "spec_new", "consumer_code"]
    file_path: str
    json_path: str = ""
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    excerpt: str
    content_sha256: str
    verified: bool = False
    verification_error: str = ""


class SpecEvidenceSource(StrictModel):
    """Explicitly supplied specification source used to verify spec citations."""

    spec_id: str = ""
    spec_sha256: str
    spec_data: dict[str, Any] = Field(default_factory=dict)
    normalized_openapi3_spec: dict[str, Any] | None = None
    raw_text: str = ""


class Finding(StrictModel):
    """Evidence-backed contract evolution and consumer impact finding."""

    finding_id: str
    source_document_hash: str
    old_spec_ref: str
    new_spec_ref: str
    affected_endpoint: str
    change_category: ChangeCategory
    evidence_location: str
    consumer_repo_id: str
    consumer_citations: list[EvidenceCitation] = Field(default_factory=list)
    spec_citations: list[EvidenceCitation] = Field(default_factory=list)
    analysis_method: str
    confidence_status: ReferenceStatus
    summary: str = ""
    uncertain_reasons: list[str] = Field(default_factory=list)


class AnalysisReport(StrictModel):
    """Full structured analysis report produced by TRACEGUARD."""

    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    old_spec_sha256: str
    new_spec_sha256: str
    consumer_repo_id: str
    oasdiff_version: str
    inference_mode: str
    findings: list[Finding] = Field(default_factory=list)
    unsupported_files: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SourceLicenseRecord(StrictModel):
    """Audited upstream dataset source entry with verified license metadata."""

    source_id: str
    repo_slug: str
    repo_url: str
    role: Literal["spec_repo", "consumer_sdk_repo"]
    api_family_id: str
    license_spdx: str
    license_file_path: str
    redistributable: bool
    verified_at: str
    canonical_url: str = ""
    pinned_commit_sha: str = ""
    pinned_tag: str = ""
    retrieved_at: str = ""
    license_first_line: str = ""
    license_sha256: str = ""
    attribution_notes: str = ""
    normalization_notes: str = ""
    notes: str = ""


class TraceBenchRecord(StrictModel):
    """Immutable benchmark record schema for TraceBench v1 / v1.1."""

    dataset_version: str = "v1.1"
    record_id: str
    split: Literal["dev_train", "dev_val", "test_quarantined"]
    api_family_id: str
    provider_id: str
    license_spdx: str
    label_provenance: Literal[
        "rule_generated",
        "human_reviewed_execution_verified",
        "human_reviewed_execution_unverified",
        "real_source_static_verified",
        "real_source_breakage_verified",
        "real_source_migration_verified",
    ]
    provenance_attributes: list[ProvenanceAttribute] = Field(default_factory=list)
    is_synthetic: bool = True
    is_spec_only: bool = False
    spec_origin_classification: SpecOriginClassification = (
        SpecOriginClassification.SYNTHETIC_AUTHORED
    )
    consumer_origin_classification: ConsumerOriginClassification = (
        ConsumerOriginClassification.SYNTHETIC_AUTHORED
    )
    consumer_origin_notes: str = ""
    execution_evidence_scope: Literal[
        "none", "synthetic_controlled_mock", "real_upstream_or_verified_mock"
    ] = "none"
    consumer_language: Literal["python", "typescript", "javascript", "none", "unknown"] = "unknown"
    human_review_status: Literal["REVIEWED", "UNREVIEWED", "DISPUTED_RESOLVED"] = "UNREVIEWED"
    evolution_category_tag: str = ""
    uncertainty_reason: str = ""
    execution_oracle_status: ExecutionOracleStatus = ExecutionOracleStatus.NOT_RUN
    execution_oracle_artifact: str = ""
    execution_oracle_sha256: str = ""
    old_spec_uri: str
    new_spec_uri: str
    old_spec_sha256: str
    new_spec_sha256: str
    source_url: str = ""
    source_commit_sha: str = ""
    source_tag: str = ""
    source_retrieved_at: str = ""
    consumer_repo_id: str
    consumer_source_url: str = ""
    consumer_commit_sha: str = ""
    consumer_license_spdx: str = ""
    normalization_notes: str = ""
    expected_breaking: bool
    expected_change_category: ChangeCategory
    expected_consumer_impact: ReferenceStatus
    expected_abstain: bool
    required_evidence_pointers: list[str] = Field(default_factory=list)
    notes: str = ""
    # Optional v1.2 real OSS provenance fields (default empty/None for backward compatibility)
    api_spec_repository: str = ""
    api_spec_commit_old: str = ""
    api_spec_commit_new: str = ""
    api_spec_file_old: str = ""
    api_spec_file_new: str = ""
    consumer_file_path: str = ""
    consumer_file_sha256: str = ""
    consumer_fork_parent: str = ""
    excerpt_file_path: str = ""
    excerpt_sha256: str = ""
    license_evidence_url: str = ""
    attribution_notice: str = ""
    migration_commit: str = ""
    migration_evidence_url: str = ""
    ground_truth_status: GroundTruthStatus | None = None
    ground_truth_evidence: GroundTruthEvidence | None = None
    confidence_level: ConfidenceLevel | None = None

    @model_validator(mode="after")
    def _validate_provenance_integrity(self) -> TraceBenchRecord:
        """Fail closed on contradictory synthetic/real or execution provenance claims."""
        attrs = set(self.provenance_attributes)
        if (
            ProvenanceAttribute.EXECUTION_VERIFIED in attrs
            and ProvenanceAttribute.EXECUTION_UNVERIFIED in attrs
        ):
            raise ValueError(
                f"{self.record_id}: cannot simultaneously carry "
                "execution_verified and execution_unverified"
            )
        if self.is_synthetic and ProvenanceAttribute.REAL_SOURCE_DERIVED in attrs:
            raise ValueError(
                f"{self.record_id}: synthetic record cannot carry real_source_derived attribute"
            )
        if not self.is_synthetic and ProvenanceAttribute.SYNTHETIC_AUTHORED in attrs:
            raise ValueError(
                f"{self.record_id}: non-synthetic record cannot carry synthetic_authored attribute"
            )
        if (
            self.spec_origin_classification == SpecOriginClassification.DIRECT_SOURCE_EXTRACT
            and self.is_synthetic
        ):
            raise ValueError(
                f"{self.record_id}: synthetic record cannot claim DIRECT_SOURCE_EXTRACT spec"
            )
        if (
            self.is_synthetic
            and self.execution_evidence_scope == "real_upstream_or_verified_mock"
        ):
            raise ValueError(
                f"{self.record_id}: synthetic record cannot claim real execution evidence scope"
            )
        claims_exec = (
            self.label_provenance == "human_reviewed_execution_verified"
            or ProvenanceAttribute.EXECUTION_VERIFIED in attrs
        )
        if claims_exec:
            if self.is_spec_only:
                raise ValueError(
                    f"{self.record_id}: spec_only record cannot claim execution_verified"
                )
            if not self.execution_oracle_artifact.strip():
                raise ValueError(
                    f"{self.record_id}: execution_verified requires execution_oracle_artifact"
                )
            if len(self.execution_oracle_sha256.strip()) != 64:
                raise ValueError(
                    f"{self.record_id}: execution_verified requires 64-hex execution_oracle_sha256"
                )
            if self.execution_oracle_status == ExecutionOracleStatus.NOT_RUN:
                raise ValueError(
                    f"{self.record_id}: execution_verified requires "
                    "execution_oracle_status != NOT_RUN"
                )
            if self.execution_evidence_scope == "none":
                raise ValueError(
                    f"{self.record_id}: execution_verified requires non-none "
                    "execution_evidence_scope"
                )
        return self


class RealConsumerBenchmarkRecord(StrictModel):
    """Fail-closed provenance-first schema for real OSS consumer records (M003.2 / v1.2)."""

    dataset_version: str = "v1.2"
    record_id: str
    api_family_id: str
    api_provider: str
    api_spec_repository: str
    api_spec_commit_old: str
    api_spec_commit_new: str
    api_spec_file_old: str
    api_spec_file_new: str
    api_spec_sha256_old: str
    api_spec_sha256_new: str
    consumer_repository: str
    consumer_commit: str
    consumer_file_path: str
    consumer_file_sha256: str
    consumer_language: Literal["python", "typescript", "javascript"]
    consumer_origin_classification: ConsumerOriginClassification
    spec_origin_classification: SpecOriginClassification
    license_spdx: str
    license_evidence_url: str
    evolution_category: str
    migration_commit: str = ""
    migration_evidence_url: str = ""
    ground_truth_status: GroundTruthStatus
    ground_truth_evidence: GroundTruthEvidence
    confidence_level: ConfidenceLevel
    execution_evidence_scope: Literal[
        "none", "synthetic_controlled_mock", "real_upstream_or_verified_mock"
    ] = "none"
    split: Literal["dev_train", "dev_val", "test_quarantined"]
    collection_timestamp: str
    # Additional audit & local evaluation bridge metadata
    spec_license_spdx: str
    consumer_license_spdx: str
    attribution_notice: str
    consumer_repo_is_fork: bool = False
    consumer_fork_parent: str = ""
    before_migration_commit: str = ""
    excerpt_file_path: str
    excerpt_start_line: int = Field(ge=1)
    excerpt_end_line: int = Field(ge=1)
    excerpt_sha256: str
    scoped_old_spec_file: str
    scoped_new_spec_file: str
    scoped_old_spec_sha256: str
    scoped_new_spec_sha256: str
    ast_matched_endpoint: str = ""
    ast_matched_http_method: str = ""
    expected_breaking: bool
    expected_change_category: ChangeCategory
    expected_consumer_impact: ReferenceStatus
    expected_abstain: bool
    required_evidence_pointers: list[str] = Field(default_factory=list)
    notes: str = ""

    @model_validator(mode="after")
    def _validate_real_consumer_provenance(self) -> RealConsumerBenchmarkRecord:
        """Fail closed if commits, hashes, licenses, or ground-truth evidence are incomplete."""
        if self.excerpt_end_line < self.excerpt_start_line:
            raise ValueError(f"{self.record_id}: excerpt_end_line must be >= excerpt_start_line")
        if self.spec_origin_classification != SpecOriginClassification.DIRECT_SOURCE_EXTRACT:
            raise ValueError(
                f"{self.record_id}: M003.2 real record requires DIRECT_SOURCE_EXTRACT spec origin"
            )
        for cname, cval in (
            ("api_spec_commit_old", self.api_spec_commit_old),
            ("api_spec_commit_new", self.api_spec_commit_new),
            ("consumer_commit", self.consumer_commit),
        ):
            if not _HEX_40_RE.match(cval.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: {cname} must be a pinned 40-hex commit SHA, got {cval!r}"
                )
        for hname, hval in (
            ("api_spec_sha256_old", self.api_spec_sha256_old),
            ("api_spec_sha256_new", self.api_spec_sha256_new),
            ("consumer_file_sha256", self.consumer_file_sha256),
            ("excerpt_sha256", self.excerpt_sha256),
            ("scoped_old_spec_sha256", self.scoped_old_spec_sha256),
            ("scoped_new_spec_sha256", self.scoped_new_spec_sha256),
        ):
            if not _HEX_64_RE.match(hval.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: {hname} must be a 64-hex SHA-256 digest, got {hval!r}"
                )
        for lname, lval in (
            ("license_spdx", self.license_spdx),
            ("spec_license_spdx", self.spec_license_spdx),
            ("consumer_license_spdx", self.consumer_license_spdx),
        ):
            if lval not in PERMISSIVE_LICENSE_SPDX:
                raise ValueError(
                    f"{self.record_id}: {lname}={lval!r} is not in allowlisted permissive SPDX set"
                )
        if not self.license_evidence_url.strip():
            raise ValueError(f"{self.record_id}: license_evidence_url must not be empty")
        if not self.attribution_notice.strip():
            raise ValueError(f"{self.record_id}: attribution_notice must not be empty")

        if self.consumer_origin_classification not in (
            ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
            ConsumerOriginClassification.ADAPTED_SOURCE_DERIVED,
        ):
            raise ValueError(
                f"{self.record_id}: M003.2 real consumer record cannot carry "
                f"{self.consumer_origin_classification.value}; use DIRECT_SOURCE_EXTRACT or "
                "ADAPTED_SOURCE_DERIVED"
            )

        ev = self.ground_truth_evidence
        if self.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION:
            if not _HEX_40_RE.match(self.migration_commit.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires 40-hex migration_commit"
                )
            if not self.migration_evidence_url.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires migration_evidence_url"
                )
            if not ev.level_d_observed_migration.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires non-empty "
                    "level_d_observed_migration"
                )
            if ev.evidence_level_achieved != "A_B_D_MIGRATION":
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires "
                    "evidence_level_achieved='A_B_D_MIGRATION'"
                )
        elif self.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING:
            if not ev.level_c_observed_breakage.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_BREAKING cannot be inferred without "
                    "non-empty level_c_observed_breakage"
                )
            if ev.evidence_level_achieved not in ("A_B_C_BREAKAGE", "A_B_D_MIGRATION"):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_BREAKING requires C or D level evidence"
                )
        elif self.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING:
            if not ev.level_a_structural_change.strip() or not ev.level_b_consumer_impact.strip():
                raise ValueError(
                    f"{self.record_id}: POSSIBLE_BREAKING requires both level A & B evidence"
                )
        return self

    def to_tracebench_record(self) -> TraceBenchRecord:
        """Convert validated M003.2 real OSS consumer record into canonical TraceBenchRecord."""
        label_prov: Literal[
            "real_source_static_verified",
            "real_source_breakage_verified",
            "real_source_migration_verified",
        ]
        if self.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION:
            label_prov = "real_source_migration_verified"
        elif self.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING:
            label_prov = "real_source_breakage_verified"
        else:
            label_prov = "real_source_static_verified"

        attrs = [
            ProvenanceAttribute.REAL_SOURCE_DERIVED,
            ProvenanceAttribute.STATIC_ANALYSIS_VERIFIED,
            ProvenanceAttribute.EXECUTION_UNVERIFIED
            if self.execution_evidence_scope == "none"
            else ProvenanceAttribute.EXECUTION_VERIFIED,
            ProvenanceAttribute.LICENSE_VERIFIED,
        ]
        cons_slug = self.consumer_repository.lower()
        return TraceBenchRecord(
            dataset_version=self.dataset_version,
            record_id=self.record_id,
            split=self.split,
            api_family_id=self.api_family_id,
            provider_id=self.api_provider,
            license_spdx=self.license_spdx,
            label_provenance=label_prov,
            provenance_attributes=attrs,
            is_synthetic=False,
            is_spec_only=False,
            spec_origin_classification=self.spec_origin_classification,
            consumer_origin_classification=self.consumer_origin_classification,
            consumer_origin_notes=(
                f"Direct extract from {self.consumer_repository}@{self.consumer_commit} "
                f"({self.consumer_file_path}#L{self.excerpt_start_line}-L{self.excerpt_end_line}); "
                f"ground_truth={self.ground_truth_status.value}"
            ),
            execution_evidence_scope=self.execution_evidence_scope,
            consumer_language=self.consumer_language,
            human_review_status="REVIEWED",
            evolution_category_tag=self.evolution_category,
            uncertainty_reason=(
                "Static real-consumer extract without runtime execution verification"
                if self.expected_abstain
                else ""
            ),
            execution_oracle_status=ExecutionOracleStatus.NOT_RUN,
            old_spec_uri=(
                f"https://github.com/{self.api_spec_repository}/blob/"
                f"{self.api_spec_commit_old}/{self.api_spec_file_old}"
            ),
            new_spec_uri=(
                f"https://github.com/{self.api_spec_repository}/blob/"
                f"{self.api_spec_commit_new}/{self.api_spec_file_new}"
            ),
            old_spec_sha256=self.scoped_old_spec_sha256,
            new_spec_sha256=self.scoped_new_spec_sha256,
            source_url=f"https://github.com/{self.api_spec_repository}",
            source_commit_sha=self.api_spec_commit_new,
            source_retrieved_at=self.collection_timestamp,
            consumer_repo_id=cons_slug,
            consumer_source_url=f"https://github.com/{self.consumer_repository}",
            consumer_commit_sha=self.consumer_commit,
            consumer_license_spdx=self.consumer_license_spdx,
            normalization_notes=(
                f"Full upstream specs: old_sha256={self.api_spec_sha256_old[:16]}, "
                f"new_sha256={self.api_spec_sha256_new[:16]}; scoped slices retained locally "
                "for bounded parsing."
            ),
            expected_breaking=self.expected_breaking,
            expected_change_category=self.expected_change_category,
            expected_consumer_impact=self.expected_consumer_impact,
            expected_abstain=self.expected_abstain,
            required_evidence_pointers=self.required_evidence_pointers,
            notes=self.notes,
            api_spec_repository=self.api_spec_repository,
            api_spec_commit_old=self.api_spec_commit_old,
            api_spec_commit_new=self.api_spec_commit_new,
            api_spec_file_old=self.api_spec_file_old,
            api_spec_file_new=self.api_spec_file_new,
            consumer_file_path=self.consumer_file_path,
            consumer_file_sha256=self.consumer_file_sha256,
            consumer_fork_parent=self.consumer_fork_parent,
            excerpt_file_path=self.excerpt_file_path,
            excerpt_sha256=self.excerpt_sha256,
            license_evidence_url=self.license_evidence_url,
            attribution_notice=self.attribution_notice,
            migration_commit=self.migration_commit,
            migration_evidence_url=self.migration_evidence_url,
            ground_truth_status=self.ground_truth_status,
            ground_truth_evidence=self.ground_truth_evidence,
            confidence_level=self.confidence_level,
        )


class MiningCandidateOutcome(StrictModel):
    """Audit log entry for every discovered repository candidate (accepted or rejected)."""

    candidate_id: str
    api_family_id: str
    api_spec_repository: str
    consumer_repository: str
    consumer_file_path: str
    consumer_commit: str = ""
    license_spdx: str = ""
    is_fork: bool = False
    outcome: Literal[
        "ACCEPTED",
        "REJECTED_LICENSE",
        "REJECTED_FORK_OR_MIRROR",
        "REJECTED_SECRETS_OR_PII",
        "REJECTED_NO_AST_MATCH",
        "REJECTED_MISSING_PINNED_HASH",
        "REJECTED_FETCH_OR_LIMIT",
        "REJECTED_VENDORED_OR_GENERATED",
        "QUARANTINED_LEAKAGE_RISK",
    ]
    reason: str
    checked_at: str


class MetricCount(StrictModel):
    """Exact numerator, denominator, value, Wilson 95% CI, and availability status for a metric."""

    numerator: int
    denominator: int
    value: float | None = None
    ci_low: float | None = None
    ci_high: float | None = None
    inconclusive: bool = True
    status: Literal["DEFINED", "UNDEFINED_ZERO_DENOMINATOR"]


class DatasetQualitySummary(StrictModel):
    """Explicit separation of benchmark composition counts without conflation."""

    dataset_version: str
    total_records: int
    synthetic_records: int
    synthetic_authored_static_records: int = 0
    synthetic_execution_oracle_records: int = 0
    real_source_derived_records: int
    real_source_derived_static_records: int = 0
    real_source_spec_only_records: int = 0
    real_source_derived_execution_verified_records: int = 0
    spec_only_records: int
    consumer_paired_records: int
    human_reviewed_records: int
    execution_verified_records: int
    execution_unverified_records: int = 0
    inconclusive_oracle_records: int = 0
    abstain_uncertain_records: int
    dev_train_records: int
    dev_val_records: int
    test_quarantined_records: int
    by_language: dict[str, int] = Field(default_factory=dict)
    by_evolution_category: dict[str, int] = Field(default_factory=dict)
    by_provenance_attribute: dict[str, int] = Field(default_factory=dict)
    by_spec_origin: dict[str, int] = Field(default_factory=dict)
    by_consumer_origin: dict[str, int] = Field(default_factory=dict)
    real_source_observed_breakage_records: int = 0
    real_source_observed_migration_records: int = 0
    real_source_possible_breaking_records: int = 0
    real_source_uncertain_or_unverified_records: int = 0
    direct_source_consumer_records: int = 0
    by_ground_truth_status: dict[str, int] = Field(default_factory=dict)
    by_api_family: dict[str, int] = Field(default_factory=dict)
    by_consumer_repository: dict[str, int] = Field(default_factory=dict)
    by_license_spdx: dict[str, int] = Field(default_factory=dict)
    discovered_candidates_total: int = 0
    rejected_or_quarantined_candidates: dict[str, int] = Field(default_factory=dict)
    execution_evidence_artifacts: list[dict[str, Any]] = Field(default_factory=list)
    excluded_or_skipped_records: list[dict[str, str]] = Field(default_factory=list)


class MetricEligibilitySummary(StrictModel):
    """Explicit numerator, denominator, and eligibility scope per evaluation metric."""

    metric_name: str
    numerator: int
    denominator: int
    value: float | None = None
    status: Literal["DEFINED", "UNDEFINED_ZERO_DENOMINATOR"]
    inconclusive: bool
    eligibility_scope: str
    eligible_cases_count: int


class EvaluationEligibilityReport(StrictModel):
    """Machine-readable accounting of evaluated vs excluded TraceBench records."""

    dataset_version: str
    split_evaluated: str
    eligibility_rule: str
    same_eligibility_rule_across_dev_and_test: bool = True
    duplicate_record_ids_rejected: bool = True
    total_input_records: int
    eligible_evaluated_records: int
    paired_consumer_evaluated_records: int
    local_spec_only_evaluated_records: int
    excluded_records_count: int
    total_spec_only_records: int
    evaluated_record_ids: list[str] = Field(default_factory=list)
    local_spec_only_evaluated_ids: list[str] = Field(default_factory=list)
    excluded_record_ids: list[str] = Field(default_factory=list)
    excluded_records: list[dict[str, str]] = Field(default_factory=list)
    paired_only_static_consumer_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    metric_accounting: list[MetricEligibilitySummary] = Field(default_factory=list)


class CaseEvaluationDiagnostic(StrictModel):
    """Per-record deterministic evaluation breakdown."""

    record_id: str
    api_family_id: str
    split: Literal["dev_train", "dev_val", "test_quarantined"]
    label_provenance: Literal[
        "rule_generated",
        "human_reviewed_execution_verified",
        "human_reviewed_execution_unverified",
        "real_source_static_verified",
        "real_source_breakage_verified",
        "real_source_migration_verified",
    ]
    provenance_attributes: list[ProvenanceAttribute] = Field(default_factory=list)
    execution_oracle_status: ExecutionOracleStatus = ExecutionOracleStatus.NOT_RUN
    expected_breaking: bool
    predicted_breaking: bool
    expected_consumer_impact: ReferenceStatus
    predicted_consumer_impact: bool
    expected_abstain: bool
    predicted_abstain: bool
    citations_total: int
    citations_verified: int
    required_pointers_count: int
    matched_pointers_count: int
    matched_pointers: list[str] = Field(default_factory=list)
    missing_pointers: list[str] = Field(default_factory=list)
    json_valid: bool


class CohortEvalSummary(StrictModel):
    """Per-provenance cohort evaluation slice (Section 11 separation)."""

    cohort_name: str
    total_records: int
    structural_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    static_consumer_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    evidence_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    api_family_counts: dict[str, int] = Field(default_factory=dict)
    consumer_repo_counts: dict[str, int] = Field(default_factory=dict)
    small_sample_warnings: list[str] = Field(default_factory=list)


class EvalMetricsReport(StrictModel):
    """Reproducible baseline evaluation metrics report."""

    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dataset_version: str = "v1.1"
    split_evaluated: str
    total_records: int
    skipped_unpaired_records: int = 0
    evaluated_record_ids: list[str] = Field(default_factory=list)
    excluded_records: list[dict[str, str]] = Field(default_factory=list)
    evaluated_provenance_counts: dict[str, int] = Field(default_factory=dict)
    eligibility: EvaluationEligibilityReport | None = None
    dataset_quality: DatasetQualitySummary | None = None
    structural_rules_metrics: dict[str, float | None]
    structural_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    static_consumer_metrics: dict[str, float | None]
    static_consumer_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    evidence_metrics: dict[str, float | None]
    evidence_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    execution_oracle_metrics: dict[str, float | None] = Field(default_factory=dict)
    execution_oracle_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    cohort_breakdown: dict[str, CohortEvalSummary] = Field(default_factory=dict)
    api_family_counts: dict[str, int] = Field(default_factory=dict)
    consumer_repo_counts: dict[str, int] = Field(default_factory=dict)
    case_diagnostics: list[CaseEvaluationDiagnostic] = Field(default_factory=list)
    benchmark_limitations: list[str] = Field(default_factory=list)
    pretrained_model_status: str
    pretrained_model_metrics: dict[str, float] | None = None
