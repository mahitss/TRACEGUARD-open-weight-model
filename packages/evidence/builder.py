"""Evidence-backed Finding builder combining diff changes and consumer AST references."""

from __future__ import annotations

import hashlib

from packages.consumer_analyzer.analyzer import match_change_to_references
from packages.domain.models import (
    ConsumerScanResult,
    DiffResult,
    EvidenceCitation,
    Finding,
    ReferenceStatus,
)


def build_findings(
    diff_result: DiffResult,
    consumer_scan: ConsumerScanResult,
    consumer_files_map: dict[str, str],
) -> list[Finding]:
    """Create evidence-backed Finding records linking diff changes to consumer citations."""
    source_doc_hash = f"{diff_result.old_spec_sha256}:{diff_result.new_spec_sha256}"
    findings: list[Finding] = []

    for idx, change in enumerate(diff_result.changes, start=1):
        status, matched_refs, reason = match_change_to_references(change, consumer_scan)

        citations: list[EvidenceCitation] = []
        for ref in matched_refs:
            source_text = consumer_files_map.get(ref.file_path, "")
            content_sha = (
                hashlib.sha256(source_text.encode("utf-8")).hexdigest() if source_text else ""
            )
            cid = hashlib.sha256(
                f"{change.change_id}:{ref.file_path}:{ref.start_line}:{ref.end_line}".encode()
            ).hexdigest()[:12]
            citations.append(
                EvidenceCitation(
                    citation_id=f"cit-{cid}",
                    source_type="consumer_code",
                    file_path=ref.file_path,
                    start_line=ref.start_line,
                    end_line=ref.end_line,
                    excerpt=ref.excerpt,
                    content_sha256=content_sha,
                    verified=False,
                )
            )

        spec_ev = change.old_ref or change.new_ref or change.json_path
        if citations:
            c0 = citations[0]
            ev_loc = f"{spec_ev} | {c0.file_path}:L{c0.start_line}-L{c0.end_line}"
        else:
            ev_loc = spec_ev

        uncertain_reasons: list[str] = []
        if status in (ReferenceStatus.POSSIBLE_REFERENCE, ReferenceStatus.ANALYSIS_UNSUPPORTED):
            uncertain_reasons.append(reason)
        if change.category.value == "UNCERTAIN":
            uncertain_reasons.append(f"oasdiff rule '{change.rule_id}' has WARN severity")

        findings.append(
            Finding(
                finding_id=f"fnd-{idx:04d}-{change.change_id}",
                source_document_hash=source_doc_hash,
                old_spec_ref=change.old_ref or f"old:{change.json_path}",
                new_spec_ref=change.new_ref or f"new:{change.json_path}",
                affected_endpoint=change.endpoint,
                change_category=change.category,
                evidence_location=ev_loc,
                consumer_repo_id=consumer_scan.consumer_repo_id,
                consumer_citations=citations,
                analysis_method=f"{change.analysis_method}+tree_sitter_ast",
                confidence_status=status,
                summary=change.message,
                uncertain_reasons=uncertain_reasons,
            )
        )
    return findings
