"""Canonical Pydantic v2 domain models for TRACEGUARD."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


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
    notes: str = ""


class TraceBenchRecord(StrictModel):
    """Immutable benchmark record schema for TraceBench v1."""

    record_id: str
    split: Literal["dev_train", "dev_val", "test_quarantined"]
    api_family_id: str
    provider_id: str
    license_spdx: str
    label_provenance: Literal["rule_generated", "human_reviewed_execution_verified"]
    old_spec_uri: str
    new_spec_uri: str
    old_spec_sha256: str
    new_spec_sha256: str
    consumer_repo_id: str
    expected_breaking: bool
    expected_change_category: ChangeCategory
    expected_consumer_impact: ReferenceStatus
    expected_abstain: bool
    required_evidence_pointers: list[str] = Field(default_factory=list)
    notes: str = ""


class MetricCount(StrictModel):
    """Exact numerator, denominator, value, and availability status for a metric."""

    numerator: int
    denominator: int
    value: float | None = None
    status: Literal["DEFINED", "UNDEFINED_ZERO_DENOMINATOR"]


class CaseEvaluationDiagnostic(StrictModel):
    """Per-record deterministic evaluation breakdown."""

    record_id: str
    api_family_id: str
    split: Literal["dev_train", "dev_val", "test_quarantined"]
    label_provenance: Literal["rule_generated", "human_reviewed_execution_verified"]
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
    split_evaluated: str
    total_records: int
    skipped_unpaired_records: int = 0
    evaluated_provenance_counts: dict[str, int] = Field(default_factory=dict)
    structural_rules_metrics: dict[str, float | None]
    structural_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    static_consumer_metrics: dict[str, float | None]
    static_consumer_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    evidence_metrics: dict[str, float | None]
    evidence_metric_counts: dict[str, MetricCount] = Field(default_factory=dict)
    case_diagnostics: list[CaseEvaluationDiagnostic] = Field(default_factory=list)
    benchmark_limitations: list[str] = Field(default_factory=list)
    pretrained_model_status: str
    pretrained_model_metrics: dict[str, float] | None = None
