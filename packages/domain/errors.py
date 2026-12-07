"""Centralized domain exception hierarchy for TRACEGUARD."""

from __future__ import annotations

from typing import Any


class TraceGuardError(Exception):
    """Base error for all TRACEGUARD domain and operational failures."""

    code: str = "TRACEGUARD_ERROR"
    status_code: int = 500

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details: dict[str, Any] = details or {}


class ValidationError(TraceGuardError):
    """Raised when caller inputs fail validation rules."""

    code = "VALIDATION_ERROR"
    status_code = 400


class MalformedSpecError(TraceGuardError):
    """Raised when an OpenAPI document cannot be safely parsed or validated."""

    code = "MALFORMED_SPEC"
    status_code = 422


class SecurityViolationError(TraceGuardError):
    """Raised when untrusted input violates security boundaries."""

    code = "SECURITY_VIOLATION"
    status_code = 400


class ExternalRefForbiddenError(SecurityViolationError):
    """Raised when a specification attempts external or network $ref resolution."""

    code = "EXTERNAL_REF_FORBIDDEN"
    status_code = 422


class ResourceLimitError(SecurityViolationError):
    """Raised when file size, depth, node count, or archive limits are exceeded."""

    code = "RESOURCE_LIMIT_EXCEEDED"
    status_code = 413


class BinaryIntegrityError(TraceGuardError):
    """Raised when a pinned external CLI binary fails SHA-256 verification."""

    code = "BINARY_INTEGRITY_ERROR"
    status_code = 500


class SubprocessExecutionError(TraceGuardError):
    """Raised when a sandboxed CLI subprocess fails or times out."""

    code = "SUBPROCESS_EXECUTION_ERROR"
    status_code = 502


class CitationValidationError(TraceGuardError):
    """Raised when evidence citations fail deterministic source verification."""

    code = "CITATION_VALIDATION_ERROR"
    status_code = 500


class LeakageDetectedError(TraceGuardError):
    """Raised when dataset splits share API families, hashes, or consumer slices."""

    code = "LEAKAGE_DETECTED"
    status_code = 500


class NotFoundError(TraceGuardError):
    """Raised when a requested analysis run or artifact does not exist."""

    code = "NOT_FOUND"
    status_code = 404
