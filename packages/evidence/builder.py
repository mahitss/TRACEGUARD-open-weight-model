"""Evidence-backed Finding builder combining diff changes and consumer AST references."""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from packages.consumer_analyzer.analyzer import match_change_to_operations
from packages.contracts.normalizer import extract_spec_server_base_paths
from packages.diff_engine.schema_compat import assess_change_compatibility
from packages.domain.models import (
    ConsumerScanResult,
    DiffResult,
    EvidenceCitation,
    Finding,
    ReferenceStatus,
    ResponsePropertyUsage,
    SdkOperationMappingEntry,
    SpecDocument,
)
from packages.evidence.confidence import evaluate_confidence_policy
from packages.evidence.validator import resolve_spec_pointer


def _build_spec_citation(
    *,
    source_type: str,
    spec_doc: SpecDocument | None,
    change_id: str,
    json_path: str,
) -> EvidenceCitation | None:
    if spec_doc is None or not json_path:
        return None
    found, node = resolve_spec_pointer(spec_doc.canonical_spec, json_path)
    if not found:
        found, node = resolve_spec_pointer(spec_doc.normalized_openapi3_spec, json_path)
    if not found:
        return None
    if isinstance(node, str) and node.strip():
        excerpt = node.strip()[:240]
    else:
        excerpt = json.dumps(node, sort_keys=True, separators=(",", ":"), ensure_ascii=True)[:240]
    if not excerpt.strip():
        return None
    cid = hashlib.sha256(f"{change_id}:{source_type}:{json_path}".encode()).hexdigest()[:12]
    stype: Literal["spec_old", "spec_new"] = "spec_old" if source_type == "spec_old" else "spec_new"
    return EvidenceCitation(
        citation_id=f"cit-{cid}",
        source_type=stype,
        file_path=spec_doc.spec_id,
        json_path=json_path,
        start_line=1,
        end_line=1,
        excerpt=excerpt,
        content_sha256=spec_doc.canonical_sha256,
        verified=False,
    )


def build_findings(
    diff_result: DiffResult,
    consumer_scan: ConsumerScanResult,
    consumer_files_map: dict[str, str],
    *,
    old_spec: SpecDocument | None = None,
    new_spec: SpecDocument | None = None,
    resolve_server_base_paths: bool = True,
    max_schema_ref_depth: int = 32,
    sdk_registry: list[SdkOperationMappingEntry] | None = None,
) -> list[Finding]:
    """Create evidence-backed Finding records linking diff changes to consumer citations."""
    source_doc_hash = f"{diff_result.old_spec_sha256}:{diff_result.new_spec_sha256}"
    server_prefixes: list[str] = []
    if resolve_server_base_paths:
        for sp_doc in (old_spec, new_spec):
            if sp_doc is not None:
                for pfx in extract_spec_server_base_paths(sp_doc.normalized_openapi3_spec):
                    if pfx not in server_prefixes:
                        server_prefixes.append(pfx)
    findings: list[Finding] = []

    old_spec_dict = old_spec.normalized_openapi3_spec if old_spec is not None else None
    for idx, change in enumerate(diff_result.changes, start=1):
        match_out = match_change_to_operations(
            change,
            consumer_scan,
            server_base_paths=tuple(server_prefixes),
            sdk_registry=sdk_registry,
            spec_dict=old_spec_dict,
        )
        status, matched_refs, reason = (
            match_out.status,
            match_out.matched_refs,
            match_out.reason,
        )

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

        spec_citations: list[EvidenceCitation] = []
        if change.old_ref:
            c_old = _build_spec_citation(
                source_type="spec_old",
                spec_doc=old_spec,
                change_id=change.change_id,
                json_path=change.json_path,
            )
            if c_old is not None:
                spec_citations.append(c_old)
        if change.new_ref:
            c_new = _build_spec_citation(
                source_type="spec_new",
                spec_doc=new_spec,
                change_id=change.change_id,
                json_path=change.json_path,
            )
            if c_new is not None:
                spec_citations.append(c_new)

        schema_assessment, req_compat_list = assess_change_compatibility(
            change,
            matched_status=status,
            matched_refs=matched_refs,
            scan_result=consumer_scan,
            old_spec=old_spec,
            new_spec=new_spec,
            max_ref_depth=max_schema_ref_depth,
        )
        if (
            schema_assessment.abstention_reason
            and schema_assessment.abstention_reason not in uncertain_reasons
        ):
            uncertain_reasons.append(schema_assessment.abstention_reason)

        matched_resp_usages: list[ResponsePropertyUsage] = []
        op_key = change.operation_identity.canonical_key if change.operation_identity else ""
        for mref in matched_refs:
            for ru in mref.response_usages:
                if ru.actually_consumed and (not op_key or ru.operation_key == op_key):
                    matched_resp_usages.append(ru)

        decision = evaluate_confidence_policy(
            finding_id=f"fnd-{idx:04d}-{change.change_id}",
            change_category=change.category,
            reference_status=status,
            schema_assessment=schema_assessment,
            has_verified_consumer_citation=bool(citations),
            has_verified_spec_citation=bool(spec_citations),
        )

        findings.append(
            Finding(
                finding_id=f"fnd-{idx:04d}-{change.change_id}",
                source_document_hash=source_doc_hash,
                old_spec_ref=change.old_ref or f"old:{change.json_path}",
                new_spec_ref=change.new_ref or f"new:{change.json_path}",
                affected_endpoint=change.endpoint,
                operation_id=op_key,
                operation_identity=change.operation_identity,
                operation_change_kind=change.operation_change_kind,
                method_mismatch_skipped_count=len(match_out.method_mismatch_skipped_refs),
                change_category=change.category,
                evidence_location=ev_loc,
                consumer_repo_id=consumer_scan.consumer_repo_id,
                consumer_citations=citations,
                spec_citations=spec_citations,
                analysis_method=f"{change.analysis_method}+tree_sitter_ast+semantic_compat",
                confidence_status=status,
                summary=change.message,
                uncertain_reasons=uncertain_reasons,
                semantic_confidence=decision.status,
                schema_assessment=schema_assessment,
                request_compatibility=req_compat_list,
                response_usages=matched_resp_usages,
                confidence_decision_rule=decision.decision_rule_id,
            )
        )
    return findings
