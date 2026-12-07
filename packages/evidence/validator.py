"""Deterministic citation validator ensuring zero fabricated paths, lines, or excerpts."""

from __future__ import annotations

import hashlib

from packages.domain.errors import CitationValidationError
from packages.domain.models import EvidenceCitation, Finding, ReferenceStatus


def validate_citation(
    citation: EvidenceCitation,
    consumer_files_map: dict[str, str],
) -> EvidenceCitation:
    """Validate a single EvidenceCitation against real extracted consumer source content."""
    if citation.source_type != "consumer_code":
        return citation.model_copy(update={"verified": True, "verification_error": ""})

    if citation.file_path not in consumer_files_map:
        return citation.model_copy(
            update={
                "verified": False,
                "verification_error": (
                    f"Cited file '{citation.file_path}' does not exist in scanned workspace"
                ),
            }
        )

    source_text = consumer_files_map[citation.file_path]
    lines = source_text.splitlines()
    if (
        citation.start_line < 1
        or citation.end_line < citation.start_line
        or citation.end_line > len(lines)
    ):
        return citation.model_copy(
            update={
                "verified": False,
                "verification_error": (
                    f"Line range L{citation.start_line}-L{citation.end_line} out of bounds "
                    f"(file has {len(lines)} lines)"
                ),
            }
        )

    actual_slice = "\n".join(lines[citation.start_line - 1 : citation.end_line])
    if citation.excerpt.strip() not in actual_slice:
        return citation.model_copy(
            update={
                "verified": False,
                "verification_error": "Cited excerpt does not match actual source lines",
            }
        )

    actual_sha = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
    if citation.content_sha256 and citation.content_sha256 != actual_sha:
        return citation.model_copy(
            update={
                "verified": False,
                "verification_error": "Cited content_sha256 does not match extracted source file",
            }
        )

    return citation.model_copy(
        update={
            "verified": True,
            "content_sha256": actual_sha,
            "verification_error": "",
        }
    )


def validate_report_citations(
    findings: list[Finding],
    consumer_files_map: dict[str, str],
    *,
    strict: bool = False,
) -> list[Finding]:
    """Deterministically validate all citations across findings.

    In strict mode, raises CitationValidationError on any invalid citation.
    In non-strict mode, marks invalid citations verified=False and removes fabricated citations
    while downgrading confidence_status to POSSIBLE_REFERENCE if needed.
    """
    validated_findings: list[Finding] = []
    for finding in findings:
        checked_citations: list[EvidenceCitation] = []
        rejected_reasons: list[str] = list(finding.uncertain_reasons)

        for cit in finding.consumer_citations:
            res = validate_citation(cit, consumer_files_map)
            if not res.verified:
                if strict:
                    raise CitationValidationError(
                        f"Invalid citation in {finding.finding_id}: {res.verification_error}",
                        details={"finding_id": finding.finding_id, "citation_id": cit.citation_id},
                    )
                rejected_reasons.append(
                    f"Rejected citation '{cit.file_path}': {res.verification_error}"
                )
            else:
                checked_citations.append(res)

        new_status = finding.confidence_status
        if (
            finding.consumer_citations
            and not checked_citations
            and finding.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
        ):
            new_status = ReferenceStatus.POSSIBLE_REFERENCE

        validated_findings.append(
            finding.model_copy(
                update={
                    "consumer_citations": checked_citations,
                    "confidence_status": new_status,
                    "uncertain_reasons": rejected_reasons,
                }
            )
        )
    return validated_findings
