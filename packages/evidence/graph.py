"""Cross-layer verifiable EvidenceGraph builder and non-inflating auditor (H-05)."""

from __future__ import annotations

import hashlib
from typing import Any

from packages.domain.models import (
    ConfidenceDecisionRecord,
    EvidenceEdge,
    EvidenceGraph,
    EvidenceNode,
    Finding,
    ReferenceStatus,
    SemanticConfidenceLevel,
    SpecEvidenceSource,
)
from packages.evidence.confidence import evaluate_confidence_policy
from packages.evidence.validator import validate_citation


def _node_hash(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:14]


def _citation_dedup_key(
    *,
    source_type: str,
    file_path: str,
    json_path: str,
    start_line: int,
    end_line: int,
    content_sha256: str,
    excerpt: str,
) -> tuple[str, str, str, int, int, str, str]:
    return (
        source_type,
        file_path,
        json_path,
        start_line,
        end_line,
        content_sha256.lower(),
        excerpt.strip(),
    )


def build_and_verify_evidence_graph(
    findings: list[Finding],
    consumer_files_map: dict[str, str],
    *,
    old_spec: SpecEvidenceSource | None = None,
    new_spec: SpecEvidenceSource | None = None,
) -> tuple[EvidenceGraph, list[Finding]]:
    """Construct, source-verify, and audit the cross-layer EvidenceGraph for Findings.

    Chain: ContractChange -> OperationIdentity -> ConsumerUse -> CompatibilityRule -> Finding.
    Enforces non-inflating deduplicated citation metrics and downgrades CONFIRMED findings
    whose backing evidence fails source verification or lacks required nodes.
    """
    nodes_by_id: dict[str, EvidenceNode] = {}
    edges_by_id: dict[str, EvidenceEdge] = {}
    decisions: list[ConfidenceDecisionRecord] = []
    updated_findings: list[Finding] = []
    insufficient_findings: list[str] = []

    unique_files: set[str] = set()
    unique_hashes: set[str] = set()
    unique_pointers: set[str] = set()
    unique_citations_seen: set[tuple[str, str, str, int, int, str, str]] = set()
    verified_unique = 0
    unverified_unique = 0
    duplicate_citations = 0

    def _add_node(node: EvidenceNode) -> str:
        nodes_by_id.setdefault(node.node_id, node)
        return node.node_id

    def _add_edge(edge: EvidenceEdge) -> None:
        edges_by_id.setdefault(edge.edge_id, edge)

    for finding in findings:
        f_node_ids: list[str] = []

        # Re-validate spec & consumer citations against actual source bytes/specs
        verified_spec_cits = []
        any_spec_error = False
        for cit in finding.spec_citations:
            checked = validate_citation(
                cit, consumer_files_map, old_spec=old_spec, new_spec=new_spec
            )
            dkey = _citation_dedup_key(
                source_type=checked.source_type,
                file_path=checked.file_path,
                json_path=checked.json_path,
                start_line=checked.start_line,
                end_line=checked.end_line,
                content_sha256=checked.content_sha256,
                excerpt=checked.excerpt,
            )
            if dkey in unique_citations_seen:
                duplicate_citations += 1
            else:
                unique_citations_seen.add(dkey)
                if checked.file_path:
                    unique_files.add(checked.file_path)
                if checked.content_sha256:
                    unique_hashes.add(checked.content_sha256.lower())
                if checked.json_path:
                    unique_pointers.add(checked.json_path)
                if checked.verified:
                    verified_unique += 1
                else:
                    unverified_unique += 1
            if checked.verified:
                verified_spec_cits.append(checked)
            else:
                any_spec_error = True

        verified_consumer_cits = []
        any_consumer_error = False
        for cit in finding.consumer_citations:
            checked = validate_citation(
                cit, consumer_files_map, old_spec=old_spec, new_spec=new_spec
            )
            dkey = _citation_dedup_key(
                source_type=checked.source_type,
                file_path=checked.file_path,
                json_path=checked.json_path,
                start_line=checked.start_line,
                end_line=checked.end_line,
                content_sha256=checked.content_sha256,
                excerpt=checked.excerpt,
            )
            if dkey in unique_citations_seen:
                duplicate_citations += 1
            else:
                unique_citations_seen.add(dkey)
                if checked.file_path:
                    unique_files.add(checked.file_path)
                if checked.content_sha256:
                    unique_hashes.add(checked.content_sha256.lower())
                if checked.verified:
                    verified_unique += 1
                else:
                    unverified_unique += 1
            if checked.verified:
                verified_consumer_cits.append(checked)
            else:
                any_consumer_error = True

        # Re-evaluate confidence policy against verified citations
        decision = evaluate_confidence_policy(
            finding_id=finding.finding_id,
            change_category=finding.change_category,
            reference_status=finding.confidence_status,
            schema_assessment=finding.schema_assessment,
            has_verified_consumer_citation=bool(verified_consumer_cits),
            has_verified_spec_citation=bool(verified_spec_cits),
            has_unverified_citation_error=(any_spec_error or any_consumer_error),
        )
        decisions.append(decision)

        # Build connected EvidenceNodes & EvidenceEdges
        spec_primary = (
            verified_spec_cits[0]
            if verified_spec_cits
            else (finding.spec_citations[0] if finding.spec_citations else None)
        )
        chg_nid = _add_node(
            EvidenceNode(
                node_id=f"nd-chg-{_node_hash(finding.finding_id)}",
                node_type="contract_change",
                label=finding.summary or finding.affected_endpoint,
                source_type=spec_primary.source_type if spec_primary else "spec_old",
                source_reference=finding.old_spec_ref or finding.new_spec_ref,
                file_path=spec_primary.file_path if spec_primary else "",
                json_path=spec_primary.json_path if spec_primary else "",
                start_line=spec_primary.start_line if spec_primary else None,
                end_line=spec_primary.end_line if spec_primary else None,
                excerpt=spec_primary.excerpt if spec_primary else "",
                source_sha256=spec_primary.content_sha256
                if spec_primary
                else finding.source_document_hash,
                verified=bool(verified_spec_cits),
                verification_error="" if verified_spec_cits else "No verified spec citation",
                confidence=decision.status,
                derivation_rule_id=finding.schema_assessment.rule_id
                if finding.schema_assessment
                else "oasdiff",
            )
        )
        f_node_ids.append(chg_nid)

        op_label = finding.operation_id or finding.affected_endpoint
        op_nid = _add_node(
            EvidenceNode(
                node_id=f"nd-op-{_node_hash(finding.finding_id + ':' + op_label)}",
                node_type="operation_identity",
                label=op_label,
                source_type="derived_rule",
                source_reference=op_label,
                verified=bool(finding.operation_identity is not None),
                confidence=decision.status,
                derivation_rule_id="M003.3-OPERATION-ID",
            )
        )
        f_node_ids.append(op_nid)
        _add_edge(
            EvidenceEdge(
                edge_id=f"ed-{_node_hash(chg_nid + '->' + op_nid)}",
                source_node_id=chg_nid,
                target_node_id=op_nid,
                relation="CHANGES_OPERATION",
                source_reference=finding.old_spec_ref or finding.new_spec_ref,
                file_path=spec_primary.file_path if spec_primary else "",
                json_path=spec_primary.json_path if spec_primary else "",
                start_line=spec_primary.start_line if spec_primary else None,
                end_line=spec_primary.end_line if spec_primary else None,
                source_sha256=spec_primary.content_sha256 if spec_primary else "",
                evidence_type="contract_operation_link",
                verified=bool(verified_spec_cits),
                confidence=decision.status,
                derivation_rule_id="OP-LINK-01",
            )
        )

        # Consumer Use Node (either verified citation or property/param/no-ref anchor)
        cons_primary = (
            verified_consumer_cits[0]
            if verified_consumer_cits
            else (finding.consumer_citations[0] if finding.consumer_citations else None)
        )
        use_seed = f"{finding.finding_id}:{cons_primary.citation_id if cons_primary else 'none'}"
        use_nid = _add_node(
            EvidenceNode(
                node_id=f"nd-use-{_node_hash(use_seed)}",
                node_type="consumer_use",
                label=(
                    f"{cons_primary.file_path}:L{cons_primary.start_line}-L{cons_primary.end_line}"
                    if cons_primary is not None
                    else "no_static_consumer_use"
                ),
                source_type="consumer_code" if cons_primary is not None else "derived_rule",
                source_reference=(
                    f"{cons_primary.file_path}:L{cons_primary.start_line}"
                    if cons_primary is not None
                    else finding.confidence_status.value
                ),
                file_path=cons_primary.file_path if cons_primary else "",
                start_line=cons_primary.start_line if cons_primary else None,
                end_line=cons_primary.end_line if cons_primary else None,
                excerpt=cons_primary.excerpt if cons_primary else "",
                source_sha256=cons_primary.content_sha256 if cons_primary else "",
                verified=(
                    bool(verified_consumer_cits)
                    if finding.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
                    else True
                ),
                confidence=decision.status,
                derivation_rule_id="CONSUMER-AST-H01-H02",
            )
        )
        f_node_ids.append(use_nid)
        _add_edge(
            EvidenceEdge(
                edge_id=f"ed-{_node_hash(op_nid + '->' + use_nid)}",
                source_node_id=op_nid,
                target_node_id=use_nid,
                relation="CONSUMES_OPERATION",
                source_reference=(
                    f"{cons_primary.file_path}:L{cons_primary.start_line}"
                    if cons_primary is not None
                    else op_label
                ),
                file_path=cons_primary.file_path if cons_primary else "",
                start_line=cons_primary.start_line if cons_primary else None,
                end_line=cons_primary.end_line if cons_primary else None,
                source_sha256=cons_primary.content_sha256 if cons_primary else "",
                evidence_type="consumer_operation_use",
                verified=bool(verified_consumer_cits) if cons_primary is not None else True,
                confidence=decision.status,
                derivation_rule_id="CONS-LINK-01",
            )
        )

        # Compatibility Rule Node
        rule_id_str = (
            finding.schema_assessment.compatibility_kind.value
            if finding.schema_assessment is not None
            else finding.change_category.value
        )
        rule_nid = _add_node(
            EvidenceNode(
                node_id=f"nd-rule-{_node_hash(finding.finding_id + ':' + rule_id_str)}",
                node_type="compatibility_rule",
                label=rule_id_str,
                source_type="derived_rule",
                source_reference=decision.decision_rule_id,
                verified=True,
                confidence=decision.status,
                derivation_rule_id=decision.decision_rule_id,
            )
        )
        f_node_ids.append(rule_nid)
        _add_edge(
            EvidenceEdge(
                edge_id=f"ed-{_node_hash(use_nid + '->' + rule_nid)}",
                source_node_id=use_nid,
                target_node_id=rule_nid,
                relation="EVALUATED_BY_RULE",
                source_reference=decision.decision_rule_id,
                evidence_type="compatibility_rule_evaluation",
                verified=True,
                confidence=decision.status,
                derivation_rule_id=decision.decision_rule_id,
            )
        )

        # Finding Terminal Node
        f_nid = _add_node(
            EvidenceNode(
                node_id=f"nd-fnd-{_node_hash(finding.finding_id + ':final')}",
                node_type="finding",
                label=f"{finding.finding_id} [{decision.status.value}]",
                source_type="derived_rule",
                source_reference=finding.evidence_location,
                file_path=cons_primary.file_path
                if cons_primary
                else (spec_primary.file_path if spec_primary else ""),
                json_path=spec_primary.json_path if spec_primary else "",
                source_sha256=cons_primary.content_sha256 if cons_primary else "",
                verified=(
                    decision.status == SemanticConfidenceLevel.CONFIRMED
                    and bool(verified_consumer_cits and verified_spec_cits)
                )
                or (decision.status != SemanticConfidenceLevel.CONFIRMED),
                confidence=decision.status,
                derivation_rule_id=decision.decision_rule_id,
            )
        )
        f_node_ids.append(f_nid)
        _add_edge(
            EvidenceEdge(
                edge_id=f"ed-{_node_hash(rule_nid + '->' + f_nid)}",
                source_node_id=rule_nid,
                target_node_id=f_nid,
                relation="SUPPORTS_FINDING",
                source_reference=finding.finding_id,
                evidence_type="finding_derivation",
                verified=True,
                confidence=decision.status,
                derivation_rule_id=decision.decision_rule_id,
            )
        )

        if decision.downgrade_applied:
            insufficient_findings.append(finding.finding_id)

        updated_uncertain = list(finding.uncertain_reasons)
        if decision.downgrade_reason and decision.downgrade_reason not in updated_uncertain:
            updated_uncertain.append(decision.downgrade_reason)

        new_ref_status = finding.confidence_status
        if (
            finding.confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
            and not verified_consumer_cits
            and finding.consumer_citations
        ):
            new_ref_status = ReferenceStatus.POSSIBLE_REFERENCE

        updated_findings.append(
            finding.model_copy(
                update={
                    "confidence_status": new_ref_status,
                    "semantic_confidence": decision.status,
                    "confidence_decision_rule": decision.decision_rule_id,
                    "evidence_node_ids": f_node_ids,
                    "uncertain_reasons": updated_uncertain,
                }
            )
        )

    # Check orphan nodes across the full graph
    connected_nodes: set[str] = set()
    for e in edges_by_id.values():
        if e.source_node_id in nodes_by_id and e.target_node_id in nodes_by_id:
            connected_nodes.add(e.source_node_id)
            connected_nodes.add(e.target_node_id)
    orphans = sorted(nid for nid in nodes_by_id if nid not in connected_nodes)

    graph = EvidenceGraph(
        nodes=list(nodes_by_id.values()),
        edges=list(edges_by_id.values()),
        decisions=decisions,
        orphan_node_ids=orphans,
        findings_without_sufficient_evidence=sorted(set(insufficient_findings)),
        unique_source_files=len(unique_files),
        unique_source_hashes=len(unique_hashes),
        unique_json_pointers=len(unique_pointers),
        verified_citations_count=verified_unique,
        unverified_citations_count=unverified_unique,
        duplicate_citations_count=duplicate_citations,
    )
    return graph, updated_findings


def audit_evidence_graph_integrity(graph: EvidenceGraph, findings: list[Finding]) -> dict[str, Any]:
    """Detect duplicate/orphan evidence nodes and compute category coverage metrics."""
    node_ids: set[str] = set()
    duplicate_node_ids: list[str] = []
    for n in graph.nodes:
        if n.node_id in node_ids:
            duplicate_node_ids.append(n.node_id)
        node_ids.add(n.node_id)

    connected: set[str] = set()
    broken_edges: list[str] = []
    for e in graph.edges:
        if e.source_node_id in node_ids and e.target_node_id in node_ids:
            connected.add(e.source_node_id)
            connected.add(e.target_node_id)
        else:
            broken_edges.append(e.edge_id)
    orphan_nodes = sorted(nid for nid in node_ids if nid not in connected)

    by_category: dict[str, dict[str, int]] = {}
    for f in findings:
        cat = f.change_category.value
        slot = by_category.setdefault(
            cat, {"total": 0, "verified_both": 0, "confirmed_semantic": 0}
        )
        slot["total"] += 1
        has_cons = any(c.verified for c in f.consumer_citations)
        has_spec = any(c.verified for c in f.spec_citations)
        if has_cons and has_spec:
            slot["verified_both"] += 1
        if f.semantic_confidence == SemanticConfidenceLevel.CONFIRMED:
            slot["confirmed_semantic"] += 1

    return {
        "total_nodes": len(graph.nodes),
        "total_edges": len(graph.edges),
        "duplicate_node_ids": sorted(set(duplicate_node_ids)),
        "orphan_nodes": orphan_nodes,
        "broken_edges": broken_edges,
        "unique_source_files": graph.unique_source_files,
        "unique_source_hashes": graph.unique_source_hashes,
        "unique_json_pointers": graph.unique_json_pointers,
        "verified_citations": graph.verified_citations_count,
        "unverified_citations": graph.unverified_citations_count,
        "duplicate_citations": graph.duplicate_citations_count,
        "findings_without_sufficient_evidence": graph.findings_without_sufficient_evidence,
        "coverage_by_finding_category": by_category,
    }
