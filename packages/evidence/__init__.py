"""Evidence generation and deterministic citation validation engine."""

from packages.evidence.builder import build_findings
from packages.evidence.validator import validate_citation, validate_report_citations

__all__ = ["build_findings", "validate_citation", "validate_report_citations"]
