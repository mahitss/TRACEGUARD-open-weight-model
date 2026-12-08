"""Canonical Pydantic v2 domain models for TRACEGUARD."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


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
    case_diagnostics: list[CaseEvaluationDiagnostic] = Field(default_factory=list)
    benchmark_limitations: list[str] = Field(default_factory=list)
    pretrained_model_status: str
    pretrained_model_metrics: dict[str, float] | None = None
