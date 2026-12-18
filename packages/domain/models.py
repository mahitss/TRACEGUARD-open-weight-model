"""Canonical Pydantic v2 domain models for TRACEGUARD."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")
_FULL_PLACEHOLDER_SEG_RE = re.compile(r"^\{[^}]+\}$")
_MULTI_SLASH_RE = re.compile(r"/+")
SUPPORTED_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"}
)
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


class SemanticConfidenceLevel(StrEnum):
    """M003.4 evidence-grounded confidence and abstention policy state."""

    CONFIRMED = "CONFIRMED"
    POSSIBLE = "POSSIBLE"
    UNCERTAIN = "UNCERTAIN"
    UNSUPPORTED = "UNSUPPORTED"
    NO_IMPACT = "NO_IMPACT"


class ResponseAccessKind(StrEnum):
    """Bounded static classification of response property usage vs non-consumption."""

    DIRECT_ACCESS = "DIRECT_ACCESS"
    NESTED_ACCESS = "NESTED_ACCESS"
    DICT_INDEX = "DICT_INDEX"
    DESTRUCTURED = "DESTRUCTURED"
    OPTIONAL_CHAIN = "OPTIONAL_CHAIN"
    EXISTENCE_CHECK = "EXISTENCE_CHECK"
    DICT_GET = "DICT_GET"
    DYNAMIC_INDEX = "DYNAMIC_INDEX"
    COMMENT_ONLY = "COMMENT_ONLY"
    STRING_ONLY = "STRING_ONLY"
    TYPE_ONLY = "TYPE_ONLY"
    UNUSED_VARIABLE = "UNUSED_VARIABLE"
    ALIASED_ACCESS = "ALIASED_ACCESS"


class SchemaCompatibilityKind(StrEnum):
    """Typed deterministic schema compatibility change taxonomy (M003.4 H-03)."""

    REQUIRED_PROPERTY_REMOVED = "REQUIRED_PROPERTY_REMOVED"
    OPTIONAL_PROPERTY_REMOVED = "OPTIONAL_PROPERTY_REMOVED"
    OPTIONAL_PROPERTY_MADE_REQUIRED = "OPTIONAL_PROPERTY_MADE_REQUIRED"
    REQUIRED_PROPERTY_MADE_OPTIONAL = "REQUIRED_PROPERTY_MADE_OPTIONAL"
    PROPERTY_TYPE_WIDENED = "PROPERTY_TYPE_WIDENED"
    PROPERTY_TYPE_NARROWED = "PROPERTY_TYPE_NARROWED"
    ENUM_VALUES_REMOVED = "ENUM_VALUES_REMOVED"
    ENUM_VALUES_ADDED = "ENUM_VALUES_ADDED"
    ONE_OF_CHANGED = "ONE_OF_CHANGED"
    ANY_OF_CHANGED = "ANY_OF_CHANGED"
    ALL_OF_CHANGED = "ALL_OF_CHANGED"
    REQUEST_PARAM_REQUIREDNESS_CHANGED = "REQUEST_PARAM_REQUIREDNESS_CHANGED"
    REQUEST_PARAM_LOCATION_CHANGED = "REQUEST_PARAM_LOCATION_CHANGED"
    REQUEST_BODY_REQUIREDNESS_CHANGED = "REQUEST_BODY_REQUIREDNESS_CHANGED"
    RESPONSE_PROPERTY_TYPE_CHANGED = "RESPONSE_PROPERTY_TYPE_CHANGED"
    RESPONSE_PROPERTY_REMOVED = "RESPONSE_PROPERTY_REMOVED"
    RESPONSE_STATUS_REMOVED = "RESPONSE_STATUS_REMOVED"
    AUTH_REQUIREMENT_CHANGED = "AUTH_REQUIREMENT_CHANGED"
    REFERENCED_SCHEMA_CHANGED = "REFERENCED_SCHEMA_CHANGED"
    NULLABLE_CHANGED = "NULLABLE_CHANGED"
    ARRAY_ITEM_TYPE_CHANGED = "ARRAY_ITEM_TYPE_CHANGED"
    ADDITIONAL_PROPERTIES_CHANGED = "ADDITIONAL_PROPERTIES_CHANGED"
    OTHER_STRUCTURAL = "OTHER_STRUCTURAL"


class EmpiricalEvidenceLevel(StrEnum):
    """Formal M003.5 empirical evidence hierarchy (Section 2)."""

    LEVEL_A_STATIC = "LEVEL_A_STATIC"
    LEVEL_B_CORRELATED = "LEVEL_B_CORRELATED"
    LEVEL_C_OBSERVED_BREAKAGE = "LEVEL_C_OBSERVED_BREAKAGE"
    LEVEL_D_VERIFIED_MIGRATION = "LEVEL_D_VERIFIED_MIGRATION"
    UNCERTAIN = "UNCERTAIN"
    UNVERIFIED = "UNVERIFIED"


class SdkMappingStatus(StrEnum):
    """Explicit M003.5 SDK-to-operation mapping verification level (Workstream D)."""

    VERIFIED_DIRECT = "VERIFIED_DIRECT"
    VERIFIED_GENERATED = "VERIFIED_GENERATED"
    DOCUMENTED_UNVERIFIED = "DOCUMENTED_UNVERIFIED"
    AMBIGUOUS = "AMBIGUOUS"
    UNSUPPORTED = "UNSUPPORTED"


class FailureArtifactKind(StrEnum):
    """Granular Level-C failure artifact classification (Workstream C)."""

    CI_FAILURE = "CI_FAILURE"
    CONSUMER_TEST_FAILURE = "CONSUMER_TEST_FAILURE"
    RUNTIME_ERROR_ISSUE = "RUNTIME_ERROR_ISSUE"
    API_PROVIDER_INCIDENT = "API_PROVIDER_INCIDENT"
    COMPATIBILITY_REGRESSION_NOTE = "COMPATIBILITY_REGRESSION_NOTE"
    UNVERIFIED_FAILURE_REPORT = "UNVERIFIED_FAILURE_REPORT"


class ArtifactAuthenticityStatus(StrEnum):
    """Source authenticity classification for external Level-C artifacts (M003.5.1 H-01)."""

    AUTHENTICATED = "AUTHENTICATED"
    AUTHENTICATED_WITH_LIMITATIONS = "AUTHENTICATED_WITH_LIMITATIONS"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    UNAVAILABLE = "UNAVAILABLE"
    CONTRADICTORY = "CONTRADICTORY"


class CaptureTrustAnchor(StrictModel):
    """Public-key trust anchor for offline verification of Level-C capture attestations."""

    key_id: str
    signer_identity: str
    public_key_pem: str
    allowed_algorithms: tuple[Literal["Ed25519"], ...] = ("Ed25519",)
    valid_from: str = ""
    valid_until: str = ""
    revoked: bool = False
    is_test_only: bool = False


class CaptureTrustPolicy(StrictModel):
    """Fail-closed trust policy governing offline attestation acceptance (M003.5.1.1 H-02)."""

    policy_version: str = "traceguard_capture_trust_policy_v1"
    trusted_signers: list[CaptureTrustAnchor] = Field(default_factory=list)
    require_signature: bool = True
    allow_self_asserted_signer: bool = False
    allow_test_trust_roots: bool = False
    require_non_expired_anchor: bool = True


class CaptureAttestationPayload(StrictModel):
    """Signed statement binding an acquired upstream REST artifact to source & hashes."""

    attestation_schema_version: Literal["traceguard.level_c_capture.v1"] = (
        "traceguard.level_c_capture.v1"
    )
    artifact_provider: str
    repository_identity: str
    canonical_api_url: str
    artifact_type: FailureArtifactKind
    immutable_artifact_identity: str
    http_status: int
    retrieval_timestamp: str
    raw_response_sha256: str
    comments_response_sha256: str = ""
    canonical_extracted_content_sha256: str
    verified_excerpt_sha256: str
    retrieval_implementation_version: str = "traceguard.level_c_auth.v2"
    signer_identity: str
    key_id: str


class DetachedCaptureAttestation(StrictModel):
    """Detached standard DSSE v1 cryptographic envelope authenticating offline cache captures."""

    envelope_version: Literal["dsse_v1"] = "dsse_v1"
    payload_type: str = "application/vnd.traceguard.levelc-capture+json"
    payload_base64: str
    algorithm: str = "Ed25519"
    key_id: str
    signer_identity: str
    signature_base64: str


class LevelCArtifactProvenance(StrictModel):
    """Cryptographic and source-identity provenance for an external failure artifact (H-01/H-02)."""

    artifact_provider: str
    repository_identity: str
    artifact_type: FailureArtifactKind
    artifact_url: str
    canonical_api_url: str = ""
    immutable_artifact_identity: str = ""
    retrieval_method: str
    retrieval_timestamp: str
    raw_response_sha256: str = ""
    comments_response_sha256: str = ""
    canonical_extracted_content_sha256: str = ""
    excerpt_sha256: str = ""
    content_range_or_comment_id: str = ""
    author_login: str = ""
    http_status: int | None = None
    source_revision: str = ""
    excerpt_verified_in_retrieved_bytes: bool = False
    byte_integrity_verified: bool = False
    source_identity_verified: bool = False
    retrieval_authenticity_verified: bool = False
    archive_custody_verified: bool = False
    attestation_verified: bool = False
    signer_key_id: str = ""
    signer_identity: str = ""
    attestation_algorithm: str = ""
    attestation: DetachedCaptureAttestation | None = None
    authenticity_status: ArtifactAuthenticityStatus = ArtifactAuthenticityStatus.UNAUTHENTICATED
    authenticity_reason: str = ""

    @model_validator(mode="after")
    def _enforce_authenticated_requirements(self) -> LevelCArtifactProvenance:
        if self.authenticity_status in (
            ArtifactAuthenticityStatus.AUTHENTICATED,
            ArtifactAuthenticityStatus.AUTHENTICATED_WITH_LIMITATIONS,
        ):
            hex64_ok = (
                len(self.raw_response_sha256) == 64
                and len(self.canonical_extracted_content_sha256) == 64
                and len(self.excerpt_sha256) == 64
                and all(
                    all(c in "0123456789abcdef" for c in h.lower())
                    for h in (
                        self.raw_response_sha256,
                        self.canonical_extracted_content_sha256,
                        self.excerpt_sha256,
                    )
                )
            )
            if self.retrieval_method.strip() == "local_text_only":
                raise ValueError(
                    "Local text/hash alone cannot carry AUTHENTICATED provenance status"
                )
            if self.http_status != 200:
                raise ValueError(
                    f"AUTHENTICATED artifact requires http_status=200, got {self.http_status}"
                )
            if (
                not hex64_ok
                or not self.canonical_api_url.startswith("https://api.github.com/")
                or not self.immutable_artifact_identity.strip()
                or not self.content_range_or_comment_id.strip()
                or not self.excerpt_verified_in_retrieved_bytes
            ):
                raise ValueError(
                    "AUTHENTICATED provenance requires pinned API URL, HTTP 200, SHA-256 digests, "
                    "immutable identity, content range/comment ID, and verified excerpt containment"
                )
        if (
            self.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
            and self.retrieval_method.strip() == "offline_signed_attestation_cache"
            and (
                not self.attestation_verified
                or not self.archive_custody_verified
                or self.attestation is None
                or not self.signer_key_id.strip()
            )
        ):
            raise ValueError(
                "Signed offline archive AUTHENTICATED provenance requires verified detached "
                "attestation and archive custody"
            )
        return self


class CausalEvidenceReference(StrictModel):
    """Structured causal linkage node supporting Level-C API breakage claims (M003.5.1 H-02)."""

    operation_key: str
    evidence_kind: Literal[
        "HTTP_OPERATION_MATCH",
        "SCHEMA_PROPERTY_TRANSITION",
        "CONSUMER_CALL_MATCH",
        "ARTIFACT_CAUSAL_EXCERPT",
        "UNRELATED_CAUSE_EXCLUSION",
    ]
    contract_pointer_or_property: str = ""
    consumer_location: str = ""
    artifact_location: str = ""
    verified: bool = False
    notes: str = ""


class OperationIdentity(StrictModel):
    """Canonical HTTP API operation identity defined strictly as (method, normalized_path)."""

    method: str
    path: str
    normalized_path: str = ""
    canonical_key: str = ""

    @model_validator(mode="after")
    def _normalize_and_validate_operation(self) -> OperationIdentity:
        m = self.method.strip().upper()
        if not m or m not in SUPPORTED_HTTP_METHODS:
            raise ValueError(
                f"Unsupported or empty HTTP method '{self.method}'; "
                f"expected one of {sorted(SUPPORTED_HTTP_METHODS)}"
            )
        raw_p = self.path.strip()
        if "?" in raw_p:
            raw_p = raw_p.split("?", 1)[0]
        if "#" in raw_p:
            raw_p = raw_p.split("#", 1)[0]
        clean_p = _MULTI_SLASH_RE.sub("/", raw_p)
        if len(clean_p) > 1:
            clean_p = clean_p.rstrip("/")
        if (
            not clean_p
            or not clean_p.startswith("/")
            or clean_p == "<dynamic>"
            or any(ws in clean_p for ws in (" ", "\t", "\n", "\r"))
        ):
            raise ValueError(
                f"Invalid API operation path '{self.path}'; must start with '/' and be resolved"
            )
        if "{" in clean_p or "}" in clean_p:
            if clean_p.count("{") != clean_p.count("}"):
                raise ValueError(f"Unbalanced path parameter braces in '{self.path}'")
            for seg in clean_p.split("/"):
                if (
                    ("{" in seg or "}" in seg)
                    and seg != _PATH_PARAM_RE.sub("{x}", seg)
                    and not seg.startswith("{")
                ):
                    # Partial segment interpolation (e.g. /items-{id} ok, empty {} invalid)
                    pass
            if "{}" in clean_p:
                raise ValueError(f"Empty path parameter '{{}}' in '{self.path}'")

        cnt = 0

        def _repl(_m: re.Match[str]) -> str:
            nonlocal cnt
            cnt += 1
            return f"{{param_{cnt}}}"

        norm_p = _PATH_PARAM_RE.sub(_repl, clean_p)
        segs = [s for s in norm_p.split("/") if s]
        if segs and all(_FULL_PLACEHOLDER_SEG_RE.match(s) for s in segs):
            raise ValueError(
                f"Unresolved placeholder-only path '{self.path}' lacks concrete operation identity"
            )

        expected_key = f"{m} {norm_p}"
        if self.normalized_path.strip() and self.normalized_path.strip() != norm_p:
            raise ValueError(
                f"normalized_path '{self.normalized_path}' disagrees with canonical '{norm_p}'"
            )
        if self.canonical_key.strip() and self.canonical_key.strip() != expected_key:
            raise ValueError(
                f"canonical_key '{self.canonical_key}' disagrees with '{expected_key}'"
            )
        self.method = m
        self.path = clean_p
        self.normalized_path = norm_p
        self.canonical_key = expected_key
        return self

    def as_tuple(self) -> tuple[str, str]:
        """Return canonical comparison tuple (UPPER_METHOD, normalized_path)."""
        return (self.method, self.normalized_path)


class SourceBlobProvenance(StrictModel):
    """Cryptographic Git blob & SHA-256 source provenance (M003.5 Workstream G)."""

    repo_slug: str
    commit_sha: str = ""
    file_path: str
    git_blob_sha1: str = ""
    content_sha256: str = ""
    byte_length: int = 0
    retrieval_mode: Literal[
        "git_blob_api",
        "authenticated_cache",
        "unauthenticated_cache_rejected",
        "injected_fetcher",
        "missing",
    ] = "missing"
    authenticated_against_git_object: bool = False
    notes: str = ""


class SdkOperationMappingEntry(StrictModel):
    """Deterministic verified or downgraded SDK-to-operation mapping record (Workstream D)."""

    mapping_id: str
    sdk_ecosystem: Literal["pypi", "npm", "other"]
    sdk_package_name: str
    sdk_language: Literal["python", "typescript", "javascript"]
    sdk_version: str
    sdk_method_symbol: str
    http_method: str = ""
    normalized_http_path: str = ""
    operation_identity: OperationIdentity | None = None
    api_family_id: str
    source_repository: str
    source_commit_sha: str
    source_file_path: str
    source_file_sha256: str
    git_blob_sha1: str = ""
    source_line_start: int = Field(ge=1)
    source_line_end: int = Field(ge=1)
    source_excerpt: str
    mapping_method: Literal[
        "sdk_source_implementation",
        "generated_openapi_operation_def",
        "official_sdk_resource_binding",
        "documentation_example_only",
    ]
    confidence_level: ConfidenceLevel
    verification_status: SdkMappingStatus
    mapping_limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_sdk_mapping_integrity(self) -> SdkOperationMappingEntry:
        if self.source_line_end < self.source_line_start:
            raise ValueError(
                f"{self.mapping_id}: source_line_end ({self.source_line_end}) "
                f"< source_line_start ({self.source_line_start})"
            )
        is_verified = self.verification_status in (
            SdkMappingStatus.VERIFIED_DIRECT,
            SdkMappingStatus.VERIFIED_GENERATED,
        )
        if is_verified:
            if not _HEX_40_RE.match(self.source_commit_sha.strip().lower()):
                raise ValueError(
                    f"{self.mapping_id}: VERIFIED SDK mapping requires 40-hex source_commit_sha"
                )
            if not _HEX_64_RE.match(self.source_file_sha256.strip().lower()):
                raise ValueError(
                    f"{self.mapping_id}: VERIFIED SDK mapping requires 64-hex source_file_sha256"
                )
            if not self.source_file_path.strip() or not self.source_excerpt.strip():
                raise ValueError(
                    f"{self.mapping_id}: VERIFIED SDK mapping requires file path and source excerpt"
                )
            if self.mapping_method == "documentation_example_only":
                raise ValueError(
                    f"{self.mapping_id}: documentation_example_only cannot claim "
                    f"{self.verification_status.value}"
                )
            if self.operation_identity is None:
                raise ValueError(
                    f"{self.mapping_id}: VERIFIED SDK mapping requires resolved OperationIdentity"
                )
            if self.operation_identity.method != self.http_method.strip().upper():
                raise ValueError(
                    f"{self.mapping_id}: http_method '{self.http_method}' disagrees with "
                    f"operation_identity '{self.operation_identity.canonical_key}'"
                )
            if self.confidence_level == ConfidenceLevel.UNVERIFIED:
                raise ValueError(
                    f"{self.mapping_id}: VERIFIED SDK mapping cannot have UNVERIFIED confidence"
                )
        return self


class LevelCBreakageCandidate(StrictModel):
    """Input evidence bundle for strict Level-C observed consumer breakage verification."""

    candidate_id: str
    record_id: str
    api_family_id: str
    old_api_spec_repository: str
    old_api_spec_commit: str
    old_spec_sha256: str
    new_api_spec_commit: str
    new_spec_sha256: str
    consumer_repository: str
    consumer_commit: str
    consumer_file_path: str
    consumer_file_sha256: str = ""
    consumer_language: Literal["python", "typescript", "javascript"]
    affected_operation: OperationIdentity | None = None
    failure_artifact_kind: FailureArtifactKind
    failure_artifact_url: str
    failure_artifact_repo: str
    failure_artifact_title: str = ""
    failure_artifact_excerpt: str
    failure_artifact_sha256: str = ""
    failure_artifact_timestamp: str = ""
    api_release_timestamp: str = ""
    contract_change_evidence: str = ""
    causal_explanation: str = ""
    resolution_commit: str = ""
    unrelated_cause_detected: str = ""
    is_provider_self_test: bool = False
    is_synthetic: bool = False
    claimed_causally_linked: bool = False
    artifact_provenance: LevelCArtifactProvenance | None = None
    failure_artifact_run_id: str = ""
    failure_artifact_job_id: str = ""
    failure_artifact_commit_sha: str = ""
    claimed_changed_schema_property: str = ""
    old_spec_dict: dict[str, Any] = Field(default_factory=dict)
    new_spec_dict: dict[str, Any] = Field(default_factory=dict)
    consumer_source_text: str = ""


class LevelCBreakageVerificationResult(StrictModel):
    """Output of deterministic Level-C observed breakage verification (Workstream C)."""

    candidate_id: str
    record_id: str
    api_family_id: str = ""
    consumer_repository: str = ""
    affected_operation: OperationIdentity | None = None
    old_contract_pinned: bool = False
    new_contract_pinned: bool = False
    consumer_source_pinned: bool = False
    affected_operation_identifiable: bool = False
    failure_artifact_accessible: bool = False
    authenticity_status: ArtifactAuthenticityStatus = ArtifactAuthenticityStatus.UNAUTHENTICATED
    artifact_authenticity_verified: bool = False
    byte_integrity_verified: bool = False
    source_identity_verified: bool = False
    retrieval_authenticity_verified: bool = False
    archive_custody_verified: bool = False
    causal_evidence_verified: bool = False
    artifact_provenance: LevelCArtifactProvenance | None = None
    causal_evidence_refs: list[CausalEvidenceReference] = Field(default_factory=list)
    temporally_consistent: bool = False
    concerns_changed_operation: bool = False
    causally_linked: bool = False
    fix_or_api_explanation_verified: bool = False
    unrelated_causes_excluded: bool = False
    reproducible_from_pinned: bool = False
    is_provider_self_test: bool = False
    is_synthetic: bool = False
    failure_artifact_kind: FailureArtifactKind = FailureArtifactKind.UNVERIFIED_FAILURE_REPORT
    failure_artifact_url: str = ""
    failure_artifact_sha256: str = ""
    evidence_graph_edges: list[dict[str, str]] = Field(default_factory=list)
    final_level: EmpiricalEvidenceLevel = EmpiricalEvidenceLevel.UNCERTAIN
    final_ground_truth_status: GroundTruthStatus = GroundTruthStatus.UNCERTAIN
    final_confidence_level: ConfidenceLevel = ConfidenceLevel.LOW
    verification_outcome: Literal["VERIFIED_LEVEL_C", "DOWNGRADED_UNCERTAIN", "REJECTED"] = (
        "DOWNGRADED_UNCERTAIN"
    )
    rejection_or_downgrade_reason: str = ""


class DiscoveryCandidateV2(StrictModel):
    """Provenance-complete M003.5 candidate discovery audit record (Workstream A)."""

    candidate_id: str
    api_family_id: str
    consumer_repository: str
    repository_url: str = ""
    license_spdx: str = ""
    license_evidence_url: str = ""
    is_fork: bool = False
    fork_parent: str = ""
    relevant_source_paths: list[str] = Field(default_factory=list)
    relevant_commit_shas: list[str] = Field(default_factory=list)
    api_spec_repository: str = ""
    sdk_source_repository: str = ""
    discovery_method: str
    candidate_classification: EmpiricalEvidenceLevel = EmpiricalEvidenceLevel.UNVERIFIED
    outcome: Literal[
        "ACCEPTED",
        "REJECTED_LICENSE",
        "REJECTED_FORK_OR_MIRROR",
        "REJECTED_SECRETS_OR_PII",
        "REJECTED_NO_AST_MATCH",
        "REJECTED_MISSING_PINNED_HASH",
        "REJECTED_INVALID_MIGRATION",
        "REJECTED_INVALID_LEVEL_C",
        "REJECTED_FETCH_OR_LIMIT",
        "REJECTED_RATE_LIMITED",
        "REJECTED_VENDORED_OR_GENERATED",
        "DOWNGRADED_UNCERTAIN",
        "QUARANTINED_LEAKAGE_RISK",
    ]
    acceptance_or_rejection_reason: str
    evidence_completeness: float = Field(default=0.0, ge=0.0, le=1.0)
    source_hashes: dict[str, str] = Field(default_factory=dict)
    retry_attempts: int = 0
    rate_limit_remaining: int | None = None
    checked_at: str


class MigrationMapping(StrictModel):
    """Explicitly configured and reviewable API migration operation mapping (H-01)."""

    mapping_id: str
    old_api_family: str
    new_api_family: str = ""
    old_operation_method: str
    old_operation_path: str
    new_operation_method: str
    new_operation_path: str
    evidence_source: str
    verification_status: Literal["VALIDATED", "UNVERIFIED", "REJECTED", "CONTRADICTORY"] = (
        "UNVERIFIED"
    )

    @model_validator(mode="after")
    def _validate_mapping_structure(self) -> MigrationMapping:
        for fname in (
            "mapping_id",
            "old_api_family",
            "old_operation_method",
            "old_operation_path",
            "new_operation_method",
            "new_operation_path",
            "evidence_source",
        ):
            if not getattr(self, fname).strip():
                raise ValueError(f"MigrationMapping.{fname} must not be empty")
        old_m = self.old_operation_method.strip().upper()
        new_m = self.new_operation_method.strip().upper()
        old_p = self.old_operation_path.strip()
        new_p = self.new_operation_path.strip()
        old_norm = _PATH_PARAM_RE.sub("{param}", _MULTI_SLASH_RE.sub("/", old_p).rstrip("/") or "/")
        new_norm = _PATH_PARAM_RE.sub("{param}", _MULTI_SLASH_RE.sub("/", new_p).rstrip("/") or "/")
        target_fam = (self.new_api_family or self.old_api_family).strip()
        if (
            old_m == new_m
            and (old_p == new_p or old_norm == new_norm)
            and target_fam == self.old_api_family.strip()
        ):
            raise ValueError(
                f"MigrationMapping '{self.mapping_id}' is contradictory: "
                "old and replacement operations are identical"
            )
        return self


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
    # Typed Level-D migration operation & hash evidence (H-01)
    old_operation_method: str = ""
    old_operation_path: str = ""
    new_operation_method: str = ""
    new_operation_path: str = ""
    before_file_sha256: str = ""
    after_file_sha256: str = ""
    before_reference_line_start: int | None = Field(default=None, ge=1)
    before_reference_line_end: int | None = Field(default=None, ge=1)
    after_reference_line_start: int | None = Field(default=None, ge=1)
    after_reference_line_end: int | None = Field(default=None, ge=1)
    before_reference_excerpt: str = ""
    after_reference_excerpt: str = ""
    migration_mapping_id: str = ""
    migration_verification_status: Literal[
        "NOT_APPLICABLE",
        "UNVERIFIED",
        "VERIFIED_STRICT_TRANSITION",
        "DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE",
        "REJECTED_INVALID_MIGRATION",
    ] = "NOT_APPLICABLE"
    analysis_complete: bool = True

    @model_validator(mode="after")
    def _validate_evidence_levels(self) -> GroundTruthEvidence:
        for hname, hval in (
            ("before_file_sha256", self.before_file_sha256),
            ("after_file_sha256", self.after_file_sha256),
        ):
            if hval.strip() and not _HEX_64_RE.match(hval.strip().lower()):
                raise ValueError(f"{hname} must be a 64-hex SHA-256 digest when provided")

        for label, s, e in (
            ("before_reference", self.before_reference_line_start, self.before_reference_line_end),
            ("after_reference", self.after_reference_line_start, self.after_reference_line_end),
        ):
            if (s is None) != (e is None):
                raise ValueError(f"{label} line start and end must both be set or both be None")
            if s is not None and e is not None and e < s:
                raise ValueError(f"{label}_line_end ({e}) must be >= line_start ({s})")

        if self.evidence_level_achieved == "A_B_D_MIGRATION":
            if not self.level_d_observed_migration.strip():
                raise ValueError(
                    "A_B_D_MIGRATION requires non-empty level_d_observed_migration summary"
                )
            for fname in (
                "old_operation_method",
                "old_operation_path",
                "new_operation_method",
                "new_operation_path",
                "before_reference_excerpt",
                "after_reference_excerpt",
                "migration_mapping_id",
            ):
                if not getattr(self, fname).strip():
                    raise ValueError(f"A_B_D_MIGRATION requires non-empty {fname}")
            if (
                self.old_operation_method.strip().upper()
                == self.new_operation_method.strip().upper()
                and self.old_operation_path.strip() == self.new_operation_path.strip()
            ):
                raise ValueError("A_B_D_MIGRATION requires distinct old and replacement operations")
            b_sha = self.before_file_sha256.strip().lower()
            a_sha = self.after_file_sha256.strip().lower()
            if not _HEX_64_RE.match(b_sha) or not _HEX_64_RE.match(a_sha):
                raise ValueError(
                    "A_B_D_MIGRATION requires valid 64-hex before_file_sha256 and after_file_sha256"
                )
            if b_sha == a_sha:
                raise ValueError("A_B_D_MIGRATION requires before_file_sha256 != after_file_sha256")
            if (
                self.before_reference_line_start is None
                or self.before_reference_line_end is None
                or self.after_reference_line_start is None
                or self.after_reference_line_end is None
            ):
                raise ValueError(
                    "A_B_D_MIGRATION requires explicit before and after reference line ranges"
                )
            if self.migration_verification_status != "VERIFIED_STRICT_TRANSITION":
                raise ValueError(
                    "A_B_D_MIGRATION requires migration_verification_status="
                    "'VERIFIED_STRICT_TRANSITION'"
                )
        elif self.evidence_level_achieved == "A_B_C_BREAKAGE":
            if not self.level_c_observed_breakage.strip():
                raise ValueError("A_B_C_BREAKAGE requires non-empty level_c_observed_breakage")
        return self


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
    operations: list[OperationIdentity] = Field(default_factory=list)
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
    path: str = ""
    normalized_path: str = ""
    operation_identity: OperationIdentity | None = None
    new_operation_identity: OperationIdentity | None = None
    operation_change_kind: Literal["REMOVED", "ADDED", "MODIFIED", "MOVED", "NON_OPERATION"] = (
        "NON_OPERATION"
    )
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


class ResolvedRequestExpression(StrictModel):
    """Bounded static request-construction trace for Python/JS/TS calls (M003.4 H-01)."""

    request_id: str
    language: Literal["python", "typescript", "javascript", "unknown"]
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    http_method: str = ""
    method_confidence: Literal["EXACT", "DEFAULTED", "DYNAMIC", "MISSING", "UNSUPPORTED", "SDK"] = (
        "MISSING"
    )
    url_expression: str = ""
    resolved_url: str = ""
    resolved_path: str = ""
    path_confidence: Literal["EXACT", "TEMPLATE", "DYNAMIC", "SDK", "MISSING"] = "MISSING"
    base_url_provenance: Literal[
        "NONE",
        "LITERAL_URL",
        "STATIC_CONSTANT",
        "CLIENT_BASE_URL",
        "ENV_VAR",
        "UNKNOWN_HELPER",
        "CONDITIONAL_BRANCH",
        "CYCLE_OR_DEPTH_EXCEEDED",
        "DYNAMIC",
    ] = "NONE"
    variable_chain: list[str] = Field(default_factory=list)
    resolution_depth: int = Field(default=0, ge=0)
    resolution_limitations: list[str] = Field(default_factory=list)
    operation_identity: OperationIdentity | None = None
    ambiguity_status: Literal[
        "EXACT",
        "TEMPLATE",
        "PARTIAL_PREFIX",
        "DYNAMIC_URL",
        "DYNAMIC_METHOD",
        "ENV_DEPENDENT",
        "UNKNOWN_HELPER",
        "CONDITIONAL_BRANCH",
        "CYCLE_DETECTED",
        "DEPTH_EXCEEDED",
        "UNSUPPORTED_CLIENT",
        "UNSUPPORTED_SYNTAX",
        "MISSING",
    ] = "MISSING"
    client_library: str = ""
    excerpt: str = ""
    evidence_references: list[str] = Field(default_factory=list)


class RequestParameterUsage(StrictModel):
    """Consumer-supplied request parameter/header/body/auth/content-type artifact (M003.4 H-04)."""

    param_usage_id: str
    location: Literal["path", "query", "header", "body", "enum", "content_type", "auth"]
    name: str
    consumer_supplied: Literal["SUPPLIED", "ABSENT", "DYNAMIC", "UNKNOWN"] = "SUPPLIED"
    supplied_value_literal: str | None = None
    is_dynamic_container: bool = False
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    supporting_excerpt: str = ""
    operation_key: str = ""


class ResponsePropertyUsage(StrictModel):
    """Bounded static analysis of consumer JSON response property consumption (M003.4 H-02)."""

    usage_id: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    language: Literal["python", "typescript", "javascript", "unknown"]
    response_variable: str
    variable_provenance: str
    operation_key: str = ""
    property_path: str
    access_kind: ResponseAccessKind
    nullability_handled: bool = False
    optional_parent_handled: bool = False
    actually_consumed: bool = True
    confidence: SemanticConfidenceLevel = SemanticConfidenceLevel.CONFIRMED
    supporting_excerpt: str = ""
    content_sha256: str = ""
    resolution_limitations: list[str] = Field(default_factory=list)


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
    operation_identity: OperationIdentity | None = None
    method_confidence: Literal["EXACT", "DEFAULTED", "DYNAMIC", "MISSING", "UNSUPPORTED", "SDK"] = (
        "MISSING"
    )
    path_confidence: Literal["EXACT", "TEMPLATE", "DYNAMIC", "SDK", "MISSING"] = "MISSING"
    is_ambiguous: bool = False
    path_params: list[str] = Field(default_factory=list)
    query_params: list[str] = Field(default_factory=list)
    request_body_fields: list[str] = Field(default_factory=list)
    response_fields: list[str] = Field(default_factory=list)
    client_library: str = ""
    status: ReferenceStatus
    reason: str = ""
    resolved_request: ResolvedRequestExpression | None = None
    request_params_supplied: list[RequestParameterUsage] = Field(default_factory=list)
    response_usages: list[ResponsePropertyUsage] = Field(default_factory=list)


class ConsumerScanResult(StrictModel):
    """Output of scanning a consumer repository statically."""

    consumer_repo_id: str
    scanned_files: int = 0
    unsupported_files: list[str] = Field(default_factory=list)
    redacted_secrets_count: int = 0
    references: list[ConsumerReference] = Field(default_factory=list)
    resolved_requests: list[ResolvedRequestExpression] = Field(default_factory=list)
    response_usages: list[ResponsePropertyUsage] = Field(default_factory=list)
    request_parameter_usages: list[RequestParameterUsage] = Field(default_factory=list)
    resource_warnings: list[str] = Field(default_factory=list)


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


class RequestCompatibilityResult(StrictModel):
    """Structured request parameter/body/auth/content-type compatibility judgment (M003.4 H-04)."""

    operation_identity: OperationIdentity | None = None
    parameter_identity: str
    parameter_location: Literal["path", "query", "header", "body", "enum", "content_type", "auth"]
    old_constraint: str = ""
    new_constraint: str = ""
    consumer_supplied_evidence: list[str] = Field(default_factory=list)
    compatibility_status: Literal[
        "COMPATIBLE", "INCOMPATIBLE", "POSSIBLY_INCOMPATIBLE", "UNCERTAIN", "UNSUPPORTED"
    ]
    confidence: SemanticConfidenceLevel
    abstention_reason: str = ""
    file_path: str = ""
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class SchemaCompatibilityAssessment(StrictModel):
    """Separation of structural contract compatibility vs consumer-specific impact (M003.4 H-03)."""

    rule_id: str
    compatibility_kind: SchemaCompatibilityKind
    operation_key: str = ""
    target_surface: Literal[
        "request_param",
        "request_body",
        "response_body",
        "response_status",
        "security",
        "endpoint",
        "other",
    ] = "other"
    location: str = ""
    property_path: str = ""
    old_constraint: str = ""
    new_constraint: str = ""
    direction: Literal[
        "NARROWED_OR_REMOVED", "WIDENED_OR_RELAXED", "CONFLICTING", "CHANGED", "UNCHANGED"
    ] = "CHANGED"
    structurally_breaking: bool = False
    consumer_use_status: Literal["CONFIRMED", "POSSIBLE", "NONE", "UNKNOWN"] = "NONE"
    consumer_handles_change: bool | None = None
    consumer_impact_status: SemanticConfidenceLevel = SemanticConfidenceLevel.NO_IMPACT
    consumer_breaking: bool = False
    evidence_summary: str = ""
    abstention_reason: str = ""
    structural_spec_pointers: list[str] = Field(default_factory=list)


class EvidenceNode(StrictModel):
    """Node in the verifiable M003.4 cross-layer evidence graph (H-05)."""

    node_id: str
    node_type: Literal[
        "contract_change",
        "operation_identity",
        "consumer_use",
        "compatibility_rule",
        "finding",
    ]
    label: str
    source_type: Literal["spec_old", "spec_new", "consumer_code", "derived_rule"]
    source_reference: str
    file_path: str = ""
    json_path: str = ""
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    excerpt: str = ""
    source_sha256: str = ""
    verified: bool = False
    verification_error: str = ""
    confidence: SemanticConfidenceLevel = SemanticConfidenceLevel.UNCERTAIN
    derivation_rule_id: str = ""


class EvidenceEdge(StrictModel):
    """Typed provenance edge in the M003.4 cross-layer evidence graph (H-05)."""

    edge_id: str
    source_node_id: str
    target_node_id: str
    relation: Literal[
        "CHANGES_OPERATION",
        "CONSUMES_OPERATION",
        "EVALUATED_BY_RULE",
        "SUPPORTS_FINDING",
        "CITES_CONSUMER",
        "CITES_SPEC",
    ]
    source_reference: str
    file_path: str = ""
    json_path: str = ""
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    source_sha256: str = ""
    evidence_type: str
    verified: bool = False
    verification_error: str = ""
    confidence: SemanticConfidenceLevel = SemanticConfidenceLevel.UNCERTAIN
    derivation_rule_id: str


class ConfidenceDecisionRecord(StrictModel):
    """Transparent audit entry documenting how semantic confidence was derived (H-06)."""

    finding_id: str
    decision_rule_id: str
    status: SemanticConfidenceLevel
    inputs_summary: str
    rationale: str
    downgrade_applied: bool = False
    downgrade_reason: str = ""


class EvidenceGraph(StrictModel):
    """Cross-layer evidence graph and non-inflating citation audit summary (H-05)."""

    schema_version: str = "evidence_graph_v1"
    nodes: list[EvidenceNode] = Field(default_factory=list)
    edges: list[EvidenceEdge] = Field(default_factory=list)
    decisions: list[ConfidenceDecisionRecord] = Field(default_factory=list)
    orphan_node_ids: list[str] = Field(default_factory=list)
    findings_without_sufficient_evidence: list[str] = Field(default_factory=list)
    unique_source_files: int = 0
    unique_source_hashes: int = 0
    unique_json_pointers: int = 0
    verified_citations_count: int = 0
    unverified_citations_count: int = 0
    duplicate_citations_count: int = 0


class Finding(StrictModel):
    """Evidence-backed contract evolution and consumer impact finding."""

    finding_id: str
    source_document_hash: str
    old_spec_ref: str
    new_spec_ref: str
    affected_endpoint: str
    operation_id: str = ""
    operation_identity: OperationIdentity | None = None
    operation_change_kind: Literal["REMOVED", "ADDED", "MODIFIED", "MOVED", "NON_OPERATION"] = (
        "NON_OPERATION"
    )
    method_mismatch_skipped_count: int = 0
    change_category: ChangeCategory
    evidence_location: str
    consumer_repo_id: str
    consumer_citations: list[EvidenceCitation] = Field(default_factory=list)
    spec_citations: list[EvidenceCitation] = Field(default_factory=list)
    analysis_method: str
    confidence_status: ReferenceStatus
    summary: str = ""
    uncertain_reasons: list[str] = Field(default_factory=list)
    semantic_confidence: SemanticConfidenceLevel | None = None
    schema_assessment: SchemaCompatibilityAssessment | None = None
    request_compatibility: list[RequestCompatibilityResult] = Field(default_factory=list)
    response_usages: list[ResponsePropertyUsage] = Field(default_factory=list)
    evidence_node_ids: list[str] = Field(default_factory=list)
    confidence_decision_rule: str = ""


class AnalysisReport(StrictModel):
    """Full structured analysis report produced by TRACEGUARD."""

    schema_version: str = "1.0"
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
    operation_summary: dict[str, int] = Field(default_factory=dict)
    semantic_summary: dict[str, Any] = Field(default_factory=dict)
    evidence_graph: EvidenceGraph | None = None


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
    target_operations: list[OperationIdentity] = Field(default_factory=list)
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
    migration_verification_status: str = ""
    migration_mapping_id: str = ""
    migration_mapping: MigrationMapping | None = None
    ground_truth_status: GroundTruthStatus | None = None
    ground_truth_evidence: GroundTruthEvidence | None = None
    confidence_level: ConfidenceLevel | None = None
    # Optional M003.5 additive provenance & empirical evidence extensions (default empty/None)
    empirical_evidence_level: EmpiricalEvidenceLevel | None = None
    sdk_mapping_ids: list[str] = Field(default_factory=list)
    sdk_mapping_statuses: list[SdkMappingStatus] = Field(default_factory=list)
    level_c_verification: LevelCBreakageVerificationResult | None = None
    before_blob_provenance: SourceBlobProvenance | None = None
    after_blob_provenance: SourceBlobProvenance | None = None

    @model_validator(mode="after")
    def _validate_provenance_integrity(self) -> TraceBenchRecord:
        """Fail closed on contradictory synthetic/real or execution/migration provenance claims."""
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
        if self.is_synthetic and self.execution_evidence_scope == "real_upstream_or_verified_mock":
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
        if (
            self.label_provenance == "real_source_migration_verified"
            or self.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
        ):
            if self.label_provenance != "real_source_migration_verified":
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires "
                    "label_provenance='real_source_migration_verified'"
                )
            if self.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION:
                raise ValueError(
                    f"{self.record_id}: real_source_migration_verified requires "
                    "ground_truth_status='CONFIRMED_MIGRATION'"
                )
            if not _HEX_40_RE.match(self.migration_commit.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires 40-hex migration_commit"
                )
            if not self.migration_evidence_url.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires migration_evidence_url"
                )
            if (
                self.ground_truth_evidence is None
                or self.ground_truth_evidence.evidence_level_achieved != "A_B_D_MIGRATION"
                or self.ground_truth_evidence.migration_verification_status
                != "VERIFIED_STRICT_TRANSITION"
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires strict validated "
                    "A_B_D_MIGRATION evidence"
                )
            if (
                self.migration_mapping is None
                or self.migration_mapping.verification_status != "VALIDATED"
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires VALIDATED migration_mapping"
                )
        if (
            self.label_provenance == "real_source_breakage_verified"
            or self.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING
        ):
            if (
                self.ground_truth_evidence is None
                or self.ground_truth_evidence.evidence_level_achieved != "A_B_C_BREAKAGE"
                or not self.ground_truth_evidence.level_c_observed_breakage.strip()
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_BREAKING requires non-empty "
                    "level_c_observed_breakage (A_B_C_BREAKAGE)"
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
    migration_mapping: MigrationMapping | None = None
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
    target_operations: list[OperationIdentity] = Field(default_factory=list)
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

        if self.execution_evidence_scope == "synthetic_controlled_mock":
            raise ValueError(
                f"{self.record_id}: real consumer record cannot carry synthetic_controlled_mock"
            )
        if self.before_migration_commit.strip() and not _HEX_40_RE.match(
            self.before_migration_commit.strip().lower()
        ):
            raise ValueError(
                f"{self.record_id}: before_migration_commit must be a 40-hex commit SHA"
            )

        ev = self.ground_truth_evidence
        if self.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION:
            if not _HEX_40_RE.match(self.migration_commit.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires 40-hex migration_commit"
                )
            if not _HEX_40_RE.match(self.before_migration_commit.strip().lower()):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires 40-hex before_migration_commit"
                )
            if (
                self.before_migration_commit.strip().lower()
                == self.migration_commit.strip().lower()
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires distinct "
                    "before_migration_commit and migration_commit"
                )
            if not self.migration_evidence_url.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires migration_evidence_url"
                )
            if self.migration_commit.strip().lower() not in self.migration_evidence_url.lower():
                raise ValueError(
                    f"{self.record_id}: migration_evidence_url must reference exact "
                    "pinned migration_commit"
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
            if (
                self.migration_mapping is None
                or self.migration_mapping.verification_status != "VALIDATED"
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_MIGRATION requires explicit VALIDATED "
                    "migration_mapping"
                )
            if self.migration_mapping.mapping_id != ev.migration_mapping_id:
                raise ValueError(
                    f"{self.record_id}: contradictory migration_mapping_id between "
                    "record and ground_truth_evidence"
                )
            if (
                self.migration_mapping.old_operation_method.strip().upper()
                != ev.old_operation_method.strip().upper()
                or self.migration_mapping.old_operation_path.strip()
                != ev.old_operation_path.strip()
                or self.migration_mapping.new_operation_method.strip().upper()
                != ev.new_operation_method.strip().upper()
                or self.migration_mapping.new_operation_path.strip()
                != ev.new_operation_path.strip()
            ):
                raise ValueError(
                    f"{self.record_id}: contradictory migration_mapping operations vs "
                    "ground_truth_evidence"
                )
            if ev.before_file_sha256.strip().lower() != self.consumer_file_sha256.strip().lower():
                raise ValueError(
                    f"{self.record_id}: before_file_sha256 must match pinned consumer_file_sha256"
                )
            if self.confidence_level != ConfidenceLevel.HIGH:
                raise ValueError(
                    f"{self.record_id}: verified CONFIRMED_MIGRATION must carry HIGH confidence"
                )
        elif self.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING:
            if not ev.level_c_observed_breakage.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_BREAKING cannot be inferred without "
                    "non-empty level_c_observed_breakage"
                )
            if ev.evidence_level_achieved != "A_B_C_BREAKAGE":
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_BREAKING requires C-level evidence "
                    "(A_B_C_BREAKAGE; never conflate D-level migration with observed breakage)"
                )
        elif self.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING:
            if not ev.level_a_structural_change.strip() or not ev.level_b_consumer_impact.strip():
                raise ValueError(
                    f"{self.record_id}: POSSIBLE_BREAKING requires both level A & B evidence"
                )
            if (
                not ev.analysis_complete
                or self.expected_consumer_impact == ReferenceStatus.ANALYSIS_UNSUPPORTED
            ):
                raise ValueError(
                    f"{self.record_id}: incomplete/unsupported analysis cannot claim "
                    "POSSIBLE_BREAKING; use UNCERTAIN or UNVERIFIED"
                )
            if self.confidence_level == ConfidenceLevel.HIGH:
                raise ValueError(
                    f"{self.record_id}: static POSSIBLE_BREAKING without C/D proof cannot "
                    "carry HIGH confidence"
                )
        elif self.ground_truth_status == GroundTruthStatus.CONFIRMED_NON_BREAKING:
            if self.expected_abstain:
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_NON_BREAKING cannot coexist with expected_abstain"
                )
            if (
                self.expected_breaking
                and self.expected_consumer_impact != ReferenceStatus.NO_REFERENCE_FOUND
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_NON_BREAKING cannot coexist with "
                    "expected_breaking unless consumer impact is verified NO_REFERENCE_FOUND"
                )
            if not ev.analysis_complete or self.expected_consumer_impact in (
                ReferenceStatus.ANALYSIS_UNSUPPORTED,
                ReferenceStatus.POSSIBLE_REFERENCE,
            ):
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_NON_BREAKING cannot be assigned when "
                    "static analysis is incomplete or unsupported"
                )
            if ev.evidence_level_achieved != "A_PLUS_B_STATIC":
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_NON_BREAKING requires A_PLUS_B_STATIC evidence"
                )
            if not ev.level_a_structural_change.strip() or not ev.level_b_consumer_impact.strip():
                raise ValueError(
                    f"{self.record_id}: CONFIRMED_NON_BREAKING requires non-empty A & B evidence"
                )
        elif self.ground_truth_status in (
            GroundTruthStatus.UNCERTAIN,
            GroundTruthStatus.UNVERIFIED,
        ):
            if self.confidence_level == ConfidenceLevel.HIGH:
                raise ValueError(
                    f"{self.record_id}: UNCERTAIN/UNVERIFIED cannot carry HIGH confidence"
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
            migration_verification_status=self.ground_truth_evidence.migration_verification_status,
            migration_mapping_id=self.ground_truth_evidence.migration_mapping_id,
            migration_mapping=self.migration_mapping,
            ground_truth_status=self.ground_truth_status,
            ground_truth_evidence=self.ground_truth_evidence,
            confidence_level=self.confidence_level,
        )


class MigrationAuditEntry(StrictModel):
    """Machine-readable audit record for every M003.2 migration record or candidate (H-02)."""

    record_id: str
    source_artifact: str
    consumer_repository: str
    migration_commit: str
    parent_commit: str = ""
    consumer_file_path: str
    before_file_sha256: str = ""
    after_file_sha256: str = ""
    old_operation_evidence: dict[str, Any] = Field(default_factory=dict)
    new_operation_evidence: dict[str, Any] = Field(default_factory=dict)
    operation_mapping: MigrationMapping | None = None
    verification_outcome: Literal["CONFIRMED_MIGRATION", "DOWNGRADED", "REJECTED", "UNCERTAIN"]
    reason: str
    original_ground_truth_status: str = ""
    original_confidence_level: str = ""
    final_ground_truth_status: GroundTruthStatus
    final_confidence_level: ConfidenceLevel
    # Additive M003.5 commit-relationship, blob-authentication, and partial-migration fields
    commit_relationship_verified: bool = False
    merge_commit_parent_role: str = ""
    is_partial_migration: bool = False
    old_operation_absent_after: bool = False
    before_blob_provenance: SourceBlobProvenance | None = None
    after_blob_provenance: SourceBlobProvenance | None = None
    sdk_mapping_id_used: str = ""


class MigrationEvidenceAuditReport(StrictModel):
    """Top-level machine-readable audit report covering all M003.2 migration items (H-02/H-05)."""

    audit_version: str = "v1.2.1"
    source_manifest_version: str = "v1.2"
    generated_at: str
    original_v1_2_record_count: int
    total_migration_candidates_audited: int
    confirmed_migrations_count: int
    downgraded_count: int
    rejected_count: int
    uncertain_count: int
    possible_migrations_count: int = 0
    final_ground_truth_status_counts: dict[str, int] = Field(default_factory=dict)
    changed_records: list[dict[str, Any]] = Field(default_factory=list)
    entries: list[MigrationAuditEntry] = Field(default_factory=list)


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
        "REJECTED_INVALID_MIGRATION",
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
    real_source_possible_migration_records: int = 0
    real_source_possible_breaking_records: int = 0
    real_source_uncertain_or_unverified_records: int = 0
    sdk_mapping_verified_records: int = 0
    level_c_by_artifact_kind: dict[str, int] = Field(default_factory=dict)
    source_retrieval_failure_count: int = 0
    incomplete_candidate_count: int = 0
    direct_source_consumer_records: int = 0
    confidence_distribution: dict[str, int] = Field(default_factory=dict)
    migration_audit_summary: dict[str, int] = Field(default_factory=dict)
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
    target_operation_keys: list[str] = Field(default_factory=list)
    predicted_operation_breaking_impact: bool | None = None
    method_mismatch_skipped_count: int = 0
    ambiguous_reference_count: int = 0
    path_only_predicted_impact: bool | None = None
    path_only_method_mismatch_fp: bool = False


class OperationMatchingAuditEntry(StrictModel):
    """Per-record audit of operation-level consumer reference resolution (M003.3)."""

    record_id: str
    target_operations: list[str] = Field(default_factory=list)
    consumer_references_total: int = 0
    operation_matched_refs: int = 0
    method_mismatch_skipped_refs: int = 0
    path_mismatch_refs: int = 0
    ambiguous_or_dynamic_refs: int = 0
    unsupported_refs: int = 0
    duplicate_refs_deduped: int = 0
    path_only_would_match_breaking: bool = False
    operation_level_matches_breaking: bool = False
    notes: str = ""


class OperationMatchingAuditReport(StrictModel):
    """Top-level audit log comparing consumer AST operation matching vs path-only matching."""

    dataset_version: str = "v1.3"
    generated_at: str
    source_dataset_version: str = "v1.2.1"
    source_manifest_hashes: dict[str, str] = Field(default_factory=dict)
    total_records_audited: int = 0
    consumer_paired_audited: int = 0
    total_references_scanned: int = 0
    method_mismatch_skipped_total: int = 0
    ambiguous_reference_total: int = 0
    unsupported_reference_total: int = 0
    path_only_false_positive_risk_cases: list[str] = Field(default_factory=list)
    entries: list[OperationMatchingAuditEntry] = Field(default_factory=list)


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
    operation_level_consumer_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    migration_evaluation_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    semantic_compatibility_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    level_c_evaluation_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    level_d_evaluation_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    sdk_mapping_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    discovery_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    language_breakdown: dict[str, dict[str, MetricCount]] = Field(default_factory=dict)
    api_family_breakdown: dict[str, dict[str, MetricCount]] = Field(default_factory=dict)
    repository_breakdown: dict[str, dict[str, MetricCount]] = Field(default_factory=dict)
    path_vs_operation_comparison: dict[str, Any] = Field(default_factory=dict)
    v1_3_vs_v1_4_comparison: dict[str, Any] = Field(default_factory=dict)
    v1_4_vs_v1_5_comparison: dict[str, Any] = Field(default_factory=dict)
    source_manifest_hashes: dict[str, str] = Field(default_factory=dict)
    split_scoped_level_d_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    split_scoped_level_c_metrics: dict[str, MetricCount] = Field(default_factory=dict)
    provider_breakdown: dict[str, CohortEvalSummary] = Field(default_factory=dict)
    stratum_headline_metrics: dict[str, dict[str, MetricCount]] = Field(default_factory=dict)
    operation_breakdown: dict[str, dict[str, MetricCount]] = Field(default_factory=dict)
    freeze_verified: bool = False
    freeze_manifest_sha256: str = ""
    readiness_verdict: str = ""


class HeldOutFreezeArtifact(StrictModel):
    """Cryptographic pin for one frozen artifact prior to held-out evaluation (M003.6)."""

    relative_path: str
    sha256: str
    byte_length: int
    split: str = ""


class HeldOutFreezeManifest(StrictModel):
    """Immutable pre-evaluation freeze certificate preventing post-hoc held-out tuning."""

    freeze_version: str = "v1.6"
    frozen_at: str
    analyzer_code_frozen: bool = True
    rule_tuning_prohibited: bool = True
    model_training_gate: str = "NO-GO / FROZEN"
    recommended_inference_mode: str = "DeterministicOnlyProvider"
    dev_records_sha256: str
    test_quarantined_sha256: str
    total_frozen_artifacts: int
    frozen_artifacts: list[HeldOutFreezeArtifact] = Field(default_factory=list)
    historical_v1_0_to_v1_5_2_pinned: dict[str, str] = Field(default_factory=dict)
    freeze_attestation_statement: str = (
        "Held-out test_quarantined split and immutable artifacts frozen prior to running "
        "final v1.6 evaluation; zero rules, thresholds, prompts, or ground-truth labels may be "
        "modified after observing held-out outputs."
    )


class SdkRegistryAuditV16Report(StrictModel):
    """Comprehensive Workstream D audit covering duplicates, conflicts, and mapping statuses."""

    audit_version: str = "v1.6"
    generated_at: str
    source_manifests: list[str] = Field(default_factory=list)
    registry_manifest_path: str
    total_mappings_inspected: int
    unique_canonical_mappings_count: int
    exact_duplicate_signatures_count: int
    duplicate_signatures: list[dict[str, Any]] = Field(default_factory=list)
    conflicting_method_symbols_count: int
    conflicting_method_symbols: list[dict[str, Any]] = Field(default_factory=list)
    multi_symbol_same_operation_count: int = 0
    entries_with_head_version_label_count: int = 0
    counts_by_status: dict[str, int] = Field(default_factory=dict)
    counts_by_provider: dict[str, int] = Field(default_factory=dict)
    counts_by_package: dict[str, int] = Field(default_factory=dict)
    counts_by_language: dict[str, int] = Field(default_factory=dict)
    counts_by_mapping_method: dict[str, int] = Field(default_factory=dict)
    entries_all_commit_sha_valid: bool = True
    entries_all_sha256_valid: bool = True
    entries_all_git_blob_sha1_valid: bool = True
    entries_all_excerpt_verified: bool = True
    failed_entry_ids: list[str] = Field(default_factory=list)
    migration_claim_disclaimer: str = (
        "SDK mapping entries are static code-to-spec bindings only and MUST NOT be reported "
        "or counted as independent API migration observations."
    )


class CrossProviderAuditEntry(StrictModel):
    """Structured provenance & availability summary for one API provider in M003.6."""

    provider_id: str
    spec_repository: str = ""
    spec_license_spdx: str = ""
    spec_commit_pins: list[str] = Field(default_factory=list)
    sdk_repositories: list[str] = Field(default_factory=list)
    sdk_license_spdx: list[str] = Field(default_factory=list)
    split_assignments: list[str] = Field(default_factory=list)
    availability_status: Literal[
        "VERIFIED_SPEC_AND_CONSUMERS",
        "VERIFIED_SPEC_ONLY",
        "EXCLUDED_NO_PUBLIC_OPENAPI_SPEC",
        "EXCLUDED_GRAPHQL_ONLY",
        "EXCLUDED_ARCHIVED_REST",
    ]
    consumer_records_count: int = 0
    verified_level_d_count: int = 0
    verified_level_c_count: int = 0
    real_source_static_count: int = 0
    authored_pattern_count: int = 0
    uncertain_count: int = 0
    mutable_head_refs_detected: int = 0
    limitations: list[str] = Field(default_factory=list)


class CrossProviderAuditReport(StrictModel):
    """Top-level Workstream A cross-provider evidence and license audit manifest."""

    audit_version: str = "v1.6"
    generated_at: str
    providers_evaluated_count: int
    providers_with_verified_consumers_count: int
    providers_in_test_quarantined: list[str] = Field(default_factory=list)
    providers_with_level_d_migrations: list[str] = Field(default_factory=list)
    providers_with_level_c_breakages: list[str] = Field(default_factory=list)
    provider_disjoint_across_splits: bool = True
    providers: list[CrossProviderAuditEntry] = Field(default_factory=list)


def parse_report_forward_compatible(raw: str | dict[str, Any]) -> AnalysisReport:
    """Parse AnalysisReport while safely ignoring unknown future fields (Workstream H).

    Strict validation on known fields and provenance constraints remains enforced.
    """
    data: Any = json.loads(raw) if isinstance(raw, str) else dict(raw)
    if not isinstance(data, dict):
        return AnalysisReport.model_validate(data)
    filtered = {k: v for k, v in data.items() if k in AnalysisReport.model_fields}
    if isinstance(filtered.get("findings"), list):
        clean_findings: list[Any] = []
        for f_item in filtered["findings"]:
            if isinstance(f_item, dict):
                clean_findings.append(
                    {k: v for k, v in f_item.items() if k in Finding.model_fields}
                )
            else:
                clean_findings.append(f_item)
        filtered["findings"] = clean_findings
    return AnalysisReport.model_validate(filtered)


def parse_tracebench_record_forward_compatible(raw: str | dict[str, Any]) -> TraceBenchRecord:
    """Parse TraceBenchRecord safely ignoring unknown future fields while enforcing provenance."""
    data: Any = json.loads(raw) if isinstance(raw, str) else dict(raw)
    if not isinstance(data, dict):
        return TraceBenchRecord.model_validate(data)
    filtered = {k: v for k, v in data.items() if k in TraceBenchRecord.model_fields}
    return TraceBenchRecord.model_validate(filtered)


class CompleteFreezeArtifact(StrictModel):
    """Hash-backed entry in the M003.7.1 complete benchmark freeze manifest (R1)."""

    relative_path: str
    category: Literal[
        "analyzer_and_evaluator_code",
        "dataset_construction_and_eval_scripts",
        "runtime_and_dependency_locks",
        "benchmark_fixtures",
        "raw_api_specifications",
        "real_consumer_evidence",
        "sdk_operation_mappings",
        "labels_and_predictions",
    ]
    eol_mode: Literal["exact_bytes", "canonical_lf_text"]
    raw_sha256: str
    canonical_lf_sha256: str
    byte_length: int = Field(ge=0)
    canonical_lf_byte_length: int = Field(ge=0)
    verified_hash_basis: Literal["raw_sha256", "canonical_lf_sha256"]


class CategoryCoverageReport(StrictModel):
    """Per-category completeness breakdown comparing frozen manifest against repository disk."""

    category: str
    expected_count: int = Field(ge=0)
    discovered_count: int = Field(ge=0)
    hashed_count: int = Field(ge=0)
    missing_files: list[str] = Field(default_factory=list)
    unexpected_files: list[str] = Field(default_factory=list)
    hash_mismatches: list[str] = Field(default_factory=list)
    coverage_ratio: float | None = None
    complete: bool


class ManifestCompletenessAuditReport(StrictModel):
    """Machine-readable completeness & integrity audit for a v1.6.1 complete freeze manifest."""

    audit_version: str = "v1.6.1"
    generated_at: str
    manifest_path: str
    manifest_sha256: str
    expected_file_count: int = Field(ge=0)
    discovered_file_count: int = Field(ge=0)
    hashed_file_count: int = Field(ge=0)
    missing_files: list[str] = Field(default_factory=list)
    unexpected_files: list[str] = Field(default_factory=list)
    hash_mismatches: list[str] = Field(default_factory=list)
    raw_hash_cross_eol_diffs: list[str] = Field(default_factory=list)
    canonical_content_differences: list[str] = Field(default_factory=list)
    unexpected_binary_transformations: list[str] = Field(default_factory=list)
    non_regular_working_tree_entries: list[str] = Field(default_factory=list)
    historical_pins_checked: int = Field(ge=0)
    historical_pin_mismatches: list[str] = Field(default_factory=list)
    category_coverage: dict[str, CategoryCoverageReport] = Field(default_factory=dict)
    completeness_passed: bool
    failure_reasons: list[str] = Field(default_factory=list)


class CompleteFreezeManifest(StrictModel):
    """Comprehensive v1.6.1 freeze manifest covering code, locks, fixtures, data & predictions."""

    freeze_version: str = "v1.6.1"
    parent_freeze_version: str = "v1.6"
    parent_freeze_manifest_sha256: str = ""
    frozen_at: str
    analyzer_code_frozen: bool = True
    rule_tuning_prohibited: bool = True
    model_training_gate: str = "NO-GO / FROZEN"
    recommended_inference_mode: str = "DeterministicOnlyProvider"
    excluded_self_referential_paths: list[str] = Field(default_factory=list)
    categories_declared: list[str] = Field(default_factory=list)
    category_counts: dict[str, int] = Field(default_factory=dict)
    total_frozen_artifacts: int = Field(ge=0)
    artifacts: list[CompleteFreezeArtifact] = Field(default_factory=list)
    historical_v1_0_to_v1_6_pinned: dict[str, str] = Field(default_factory=dict)


class GitIndexReconciliationReport(StrictModel):
    """S3 multi-way reconciliation between Git index blobs, working tree & freeze manifest."""

    audit_version: str = "v1.6.1.1.2.1"
    generated_at: str
    manifest_path: str
    manifest_version: str
    manifest_sha256: str
    declared_scope_note: str
    categories_declared: list[str] = Field(default_factory=list)
    verification_status: Literal["PASS", "FAIL", "NOT_VERIFIED", "INCONCLUSIVE"] = "FAIL"
    path_inventory_verified: bool = False
    git_index_source: str = "git ls-files --stage -z + git cat-file --batch"
    git_index_content_verified: bool = False
    working_tree_content_verified: bool = False
    manifest_content_verified: bool = False
    head_commit_present: bool = False
    git_tracked_total_count: int = Field(ge=0)
    git_tracked_in_declared_scopes_count: int = Field(ge=0)
    git_tracked_outside_declared_scopes_count: int = Field(ge=0)
    git_tracked_outside_top_level_counts: dict[str, int] = Field(default_factory=dict)
    git_index_unique_stage0_in_scope_count: int = Field(default=0, ge=0)
    git_index_blobs_hashed_count: int = Field(default=0, ge=0)
    filesystem_in_declared_scopes_count: int = Field(ge=0)
    working_tree_files_hashed_count: int = Field(default=0, ge=0)
    manifest_artifacts_count: int = Field(ge=0)
    intentionally_excluded_self_referential: list[str] = Field(default_factory=list)
    intentionally_excluded_gitignored_count: int = Field(ge=0)
    intentionally_excluded_gitignored_sample: list[str] = Field(default_factory=list)
    untracked_files_in_declared_scopes: list[str] = Field(default_factory=list)
    git_tracked_missing_from_filesystem: list[str] = Field(default_factory=list)
    git_tracked_in_scope_missing_from_manifest: list[str] = Field(default_factory=list)
    manifest_missing_from_git_index: list[str] = Field(default_factory=list)
    manifest_missing_from_filesystem: list[str] = Field(default_factory=list)
    filesystem_unexpected_vs_manifest: list[str] = Field(default_factory=list)
    merge_conflict_paths: list[str] = Field(default_factory=list)
    non_regular_git_index_entries: list[str] = Field(default_factory=list)
    non_regular_working_tree_entries: list[str] = Field(default_factory=list)
    missing_git_objects: list[str] = Field(default_factory=list)
    staged_not_committed_in_declared_scopes: list[str] = Field(default_factory=list)
    staged_not_committed_outside_declared_scopes: list[str] = Field(default_factory=list)
    unstaged_modifications_in_declared_scopes: list[str] = Field(default_factory=list)
    git_index_vs_manifest_hash_mismatches: list[str] = Field(default_factory=list)
    working_tree_vs_manifest_hash_mismatches: list[str] = Field(default_factory=list)
    git_index_vs_working_tree_content_mismatches: list[str] = Field(default_factory=list)
    git_index_vs_working_tree_raw_eol_diffs_count: int = Field(default=0, ge=0)
    raw_byte_differences: list[str] = Field(default_factory=list)
    canonical_content_differences: list[str] = Field(default_factory=list)
    unexpected_binary_transformations: list[str] = Field(default_factory=list)
    manifest_hash_mismatches: list[str] = Field(default_factory=list)
    category_git_vs_manifest_counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    git_index_path_inventory: dict[str, Any] = Field(default_factory=dict)
    git_index_blob_content_verification: dict[str, Any] = Field(default_factory=dict)
    working_tree_content_verification: dict[str, Any] = Field(default_factory=dict)
    manifest_content_verification: dict[str, Any] = Field(default_factory=dict)
    reconciliation_passed: bool
    failure_reasons: list[str] = Field(default_factory=list)


