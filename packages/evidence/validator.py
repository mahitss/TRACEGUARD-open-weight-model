"""Deterministic citation validator ensuring zero fabricated paths, pointers, or excerpts."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from packages.domain.errors import CitationValidationError
from packages.domain.models import (
    EvidenceCitation,
    Finding,
    ReferenceStatus,
    SemanticConfidenceLevel,
    SpecDocument,
    SpecEvidenceSource,
)

_INDEX_SUFFIX_RE = re.compile(r"^\[(\d+)\](?:\.(.*))?$")


def spec_evidence_from_document(doc: SpecDocument, *, raw_text: str = "") -> SpecEvidenceSource:
    """Create a SpecEvidenceSource from a parsed SpecDocument."""
    return SpecEvidenceSource(
        spec_id=doc.spec_id,
        spec_sha256=doc.canonical_sha256,
        spec_data=doc.canonical_spec,
        normalized_openapi3_spec=doc.normalized_openapi3_spec,
        raw_text=raw_text,
    )


def _walk_jsonpath_segments(node: Any, rest: str) -> tuple[bool, Any]:
    """Resolve JSONPath remainder allowing OpenAPI path keys with slashes or dots."""
    if not rest:
        return True, node

    if rest.startswith("["):
        match = _INDEX_SUFFIX_RE.match(rest)
        if not match or not isinstance(node, list):
            return False, None
        idx = int(match.group(1))
        if idx < 0 or idx >= len(node):
            return False, None
        tail = match.group(2) or ""
        return _walk_jsonpath_segments(node[idx], tail)

    if isinstance(node, dict):
        # Check longest keys first so keys containing dots (e.g. "/v1/items.json") resolve safely
        for key in sorted((str(k) for k in node.keys()), key=lambda s: (-len(s), s)):
            val = node[key]
            if rest == key:
                return True, val
            if rest.startswith(f"{key}."):
                return _walk_jsonpath_segments(val, rest[len(key) + 1 :])
            if rest.startswith(f"{key}["):
                return _walk_jsonpath_segments(val, rest[len(key) :])
    return False, None


def resolve_spec_pointer(spec_data: dict[str, Any], pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer (#/...) or TRACEGUARD JSONPath ($.paths....) in spec."""
    clean = pointer.strip()
    if not clean:
        return False, None

    if clean in {"$", "#", "#/"}:
        return True, spec_data

    if clean.startswith("#/"):
        parts = [p.replace("~1", "/").replace("~0", "~") for p in clean[2:].split("/")]
        cur: Any = spec_data
        for part in parts:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit():
                idx = int(part)
                if 0 <= idx < len(cur):
                    cur = cur[idx]
                else:
                    return False, None
            else:
                return False, None
        return True, cur

    if clean.startswith("$."):
        return _walk_jsonpath_segments(spec_data, clean[2:])

    return False, None


def _fail_citation(citation: EvidenceCitation, reason: str) -> EvidenceCitation:
    return citation.model_copy(
        update={
            "verified": False,
            "verification_error": reason,
        }
    )


def _validate_consumer_citation(
    citation: EvidenceCitation,
    consumer_files_map: dict[str, str],
) -> EvidenceCitation:
    if citation.file_path not in consumer_files_map:
        return _fail_citation(
            citation,
            f"Cited file '{citation.file_path}' does not exist in scanned workspace",
        )

    source_text = consumer_files_map[citation.file_path]
    lines = source_text.splitlines()
    if (
        citation.start_line < 1
        or citation.end_line < citation.start_line
        or citation.end_line > len(lines)
    ):
        return _fail_citation(
            citation,
            (
                f"Line range L{citation.start_line}-L{citation.end_line} out of bounds "
                f"(file has {len(lines)} lines)"
            ),
        )

    actual_slice = "\n".join(lines[citation.start_line - 1 : citation.end_line])
    if citation.excerpt.strip() not in actual_slice:
        return _fail_citation(citation, "Cited excerpt does not match actual source lines")

    actual_sha = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
    if not citation.content_sha256 or citation.content_sha256 != actual_sha:
        return _fail_citation(
            citation,
            "Cited content_sha256 is missing or does not match extracted source file",
        )

    return citation.model_copy(
        update={
            "verified": True,
            "content_sha256": actual_sha,
            "verification_error": "",
        }
    )


def _node_excerpt_candidates(resolved_node: Any) -> tuple[str, ...]:
    if isinstance(resolved_node, str):
        return (resolved_node, json.dumps(resolved_node, ensure_ascii=True))
    compact = json.dumps(resolved_node, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    spaced = json.dumps(resolved_node, sort_keys=True, ensure_ascii=True)
    pretty = json.dumps(resolved_node, indent=2, sort_keys=True, ensure_ascii=True)
    return (compact, spaced, pretty)


def _validate_spec_citation(
    citation: EvidenceCitation,
    spec_source: SpecEvidenceSource | None,
) -> EvidenceCitation:
    if spec_source is None:
        return _fail_citation(
            citation,
            f"Specification evidence for '{citation.source_type}' is unavailable",
        )

    valid_hashes: set[str] = set()
    if spec_source.spec_sha256:
        valid_hashes.add(spec_source.spec_sha256.strip().lower())
    if spec_source.raw_text:
        valid_hashes.add(hashlib.sha256(spec_source.raw_text.encode("utf-8")).hexdigest().lower())

    cited_sha = citation.content_sha256.strip().lower()
    if not cited_sha or not valid_hashes or cited_sha not in valid_hashes:
        return _fail_citation(
            citation,
            f"Cited content_sha256 is missing or does not match {citation.source_type} hash",
        )

    if not citation.json_path.strip():
        return _fail_citation(
            citation,
            f"Specification citation ({citation.source_type}) requires a non-empty json_path",
        )

    found, resolved_node = resolve_spec_pointer(spec_source.spec_data, citation.json_path)
    if not found and spec_source.normalized_openapi3_spec is not None:
        found, resolved_node = resolve_spec_pointer(
            spec_source.normalized_openapi3_spec, citation.json_path
        )
    if not found:
        return _fail_citation(
            citation,
            f"JSON pointer '{citation.json_path}' does not resolve in {citation.source_type}",
        )

    needle = citation.excerpt.strip()
    if spec_source.raw_text:
        lines = spec_source.raw_text.splitlines()
        if (
            citation.start_line < 1
            or citation.end_line < citation.start_line
            or citation.end_line > len(lines)
        ):
            return _fail_citation(
                citation,
                (
                    f"Spec line range L{citation.start_line}-L{citation.end_line} out of bounds "
                    f"(spec has {len(lines)} lines)"
                ),
            )
        actual_slice = "\n".join(lines[citation.start_line - 1 : citation.end_line])
        if needle not in actual_slice:
            return _fail_citation(
                citation,
                "Cited specification excerpt does not match source line range",
            )
    else:
        candidates = _node_excerpt_candidates(resolved_node)
        if not any(needle in cand for cand in candidates):
            return _fail_citation(
                citation,
                "Cited specification excerpt does not match resolved JSON pointer content",
            )

    return citation.model_copy(
        update={
            "verified": True,
            "content_sha256": cited_sha,
            "verification_error": "",
        }
    )


def validate_citation(
    citation: EvidenceCitation,
    consumer_files_map: dict[str, str],
    *,
    old_spec: SpecEvidenceSource | None = None,
    new_spec: SpecEvidenceSource | None = None,
) -> EvidenceCitation:
    """Validate a single EvidenceCitation deterministically against its backing source.

    Client-supplied verified=True is always ignored and recomputed from source evidence.
    """
    untrusted = citation.model_copy(update={"verified": False, "verification_error": ""})
    if not untrusted.excerpt.strip():
        return _fail_citation(untrusted, "Cited excerpt must not be empty")

    if untrusted.source_type == "consumer_code":
        return _validate_consumer_citation(untrusted, consumer_files_map)
    if untrusted.source_type == "spec_old":
        return _validate_spec_citation(untrusted, old_spec)
    return _validate_spec_citation(untrusted, new_spec)


def _check_citation_list(
    citations: list[EvidenceCitation],
    consumer_files_map: dict[str, str],
    *,
    old_spec: SpecEvidenceSource | None,
    new_spec: SpecEvidenceSource | None,
    finding_id: str,
    strict: bool,
    rejected_reasons: list[str],
) -> list[EvidenceCitation]:
    verified_list: list[EvidenceCitation] = []
    for cit in citations:
        res = validate_citation(
            cit,
            consumer_files_map,
            old_spec=old_spec,
            new_spec=new_spec,
        )
        if not res.verified:
            if strict:
                raise CitationValidationError(
                    f"Invalid citation in {finding_id}: {res.verification_error}",
                    details={"finding_id": finding_id, "citation_id": cit.citation_id},
                )
            label = cit.file_path or cit.json_path or cit.source_type
            rejected_reasons.append(f"Rejected citation '{label}': {res.verification_error}")
        else:
            verified_list.append(res)
    return verified_list


def validate_report_citations(
    findings: list[Finding],
    consumer_files_map: dict[str, str],
    *,
    old_spec: SpecEvidenceSource | None = None,
    new_spec: SpecEvidenceSource | None = None,
    strict: bool = False,
) -> list[Finding]:
    """Deterministically validate all consumer and specification citations across findings.

    In strict mode, raises CitationValidationError on any invalid or unverifiable citation.
    In non-strict mode, removes unverified citations, records rejection reasons, and
    downgrades CONFIRMED_REFERENCE -> POSSIBLE_REFERENCE when all consumer citations fail.
    """
    validated_findings: list[Finding] = []
    for finding in findings:
        rejected_reasons: list[str] = list(finding.uncertain_reasons)

        checked_consumer = _check_citation_list(
            finding.consumer_citations,
            consumer_files_map,
            old_spec=old_spec,
            new_spec=new_spec,
            finding_id=finding.finding_id,
            strict=strict,
            rejected_reasons=rejected_reasons,
        )
        checked_spec = _check_citation_list(
            finding.spec_citations,
            consumer_files_map,
            old_spec=old_spec,
            new_spec=new_spec,
            finding_id=finding.finding_id,
            strict=strict,
            rejected_reasons=rejected_reasons,
        )

        # Downgrade confidence when consumer citations existed yet none verified as consumer_code
        had_consumer_citations = any(
            c.source_type == "consumer_code" for c in finding.consumer_citations
        )
        valid_consumer_remaining = any(c.source_type == "consumer_code" for c in checked_consumer)
        had_spec_citations = bool(finding.spec_citations)
        valid_spec_remaining = bool(checked_spec)
        new_status = finding.confidence_status
        new_sem_conf = finding.semantic_confidence
        new_rule = finding.confidence_decision_rule
        if (
            (had_consumer_citations or finding.consumer_citations)
            and not valid_consumer_remaining
            and finding.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
        ):
            new_status = ReferenceStatus.POSSIBLE_REFERENCE
            if new_sem_conf == SemanticConfidenceLevel.CONFIRMED:
                new_sem_conf = SemanticConfidenceLevel.UNCERTAIN
                new_rule = "POL-03-MISSING-VERIFIED-EVIDENCE"
        if (
            had_spec_citations
            and not valid_spec_remaining
            and new_sem_conf == SemanticConfidenceLevel.CONFIRMED
        ):
            new_sem_conf = SemanticConfidenceLevel.UNCERTAIN
            new_rule = "POL-03-MISSING-VERIFIED-EVIDENCE"

        validated_findings.append(
            finding.model_copy(
                update={
                    "consumer_citations": checked_consumer,
                    "spec_citations": checked_spec,
                    "confidence_status": new_status,
                    "semantic_confidence": new_sem_conf,
                    "confidence_decision_rule": new_rule,
                    "uncertain_reasons": rejected_reasons,
                }
            )
        )
    return validated_findings
