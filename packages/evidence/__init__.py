"""Evidence generation and deterministic citation validation engine."""

from packages.evidence.builder import build_findings
from packages.evidence.validator import (
    resolve_spec_pointer,
    spec_evidence_from_document,
    validate_citation,
    validate_report_citations,
)

__all__ = [
    "build_findings",
    "resolve_spec_pointer",
    "spec_evidence_from_document",
    "validate_citation",
    "validate_report_citations",
]
