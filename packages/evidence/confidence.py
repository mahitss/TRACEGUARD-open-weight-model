"""Deterministic evidence-grounded confidence and abstention decision policy (H-06)."""

from __future__ import annotations

from packages.domain.models import (
    ChangeCategory,
    ConfidenceDecisionRecord,
    ReferenceStatus,
    SchemaCompatibilityAssessment,
    SemanticConfidenceLevel,
)

CONFIDENCE_DECISION_TABLE: tuple[dict[str, str], ...] = (
    {
        "rule_id": "POL-01-UNSUPPORTED-SYNTAX",
        "condition": (
            "Consumer contains unsupported syntax/language/HTTP client preventing verification."
        ),
        "resulting_status": SemanticConfidenceLevel.UNSUPPORTED.value,
    },
    {
        "rule_id": "POL-02-CONFLICTING-SCHEMA",
        "condition": (
            "Old/new schema evidence is cyclic, conflicting, malformed, or emitted WARN."
        ),
        "resulting_status": SemanticConfidenceLevel.UNCERTAIN.value,
    },
    {
        "rule_id": "POL-03-MISSING-VERIFIED-EVIDENCE",
        "condition": (
            "Consumer-impact finding lacks verified consumer citation or required spec citation."
        ),
        "resulting_status": SemanticConfidenceLevel.UNCERTAIN.value,
    },
    {
        "rule_id": "POL-04-DYNAMIC-OR-PARTIAL-REF",
        "condition": (
            "Request URL/method uses dynamic vars, env vars, unknown helpers, branches, cycles, "
            "depth overflow, or partial suffix."
        ),
        "resulting_status": SemanticConfidenceLevel.POSSIBLE.value,
    },
    {
        "rule_id": "POL-05-NO-CONSUMER-DEPENDENCY",
        "condition": (
            "Static analysis verifies no ref, non-consumed mention, or safe optional handling."
        ),
        "resulting_status": SemanticConfidenceLevel.NO_IMPACT.value,
    },
    {
        "rule_id": "POL-06-DYNAMIC-PROPERTY-KEY",
        "condition": (
            "Operation matched statically, but response key or request container is dynamic."
        ),
        "resulting_status": SemanticConfidenceLevel.UNCERTAIN.value,
    },
    {
        "rule_id": "POL-07-CONFIRMED-SEMANTIC-IMPACT",
        "condition": (
            "Exact operation match + verified spec & consumer citations prove dependency."
        ),
        "resulting_status": SemanticConfidenceLevel.CONFIRMED.value,
    },
)


def evaluate_confidence_policy(
    *,
    finding_id: str,
    change_category: ChangeCategory,
    reference_status: ReferenceStatus,
    schema_assessment: SchemaCompatibilityAssessment | None,
    has_verified_consumer_citation: bool,
    has_verified_spec_citation: bool,
    has_unverified_citation_error: bool = False,
) -> ConfidenceDecisionRecord:
    """Apply explicit deterministic decision rules to compute SemanticConfidenceLevel.

    Missing citations, conflicting schema evidence, dynamic constructs, or unsupported
    syntax always downgrade or abstain rather than manufacturing certainty.
    """
    if reference_status == ReferenceStatus.ANALYSIS_UNSUPPORTED or (
        schema_assessment is not None
        and schema_assessment.consumer_impact_status == SemanticConfidenceLevel.UNSUPPORTED
    ):
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-01-UNSUPPORTED-SYNTAX",
            status=SemanticConfidenceLevel.UNSUPPORTED,
            inputs_summary=f"ref_status={reference_status.value}",
            rationale=("Unsupported consumer language, client library, or dynamic construct"),
        )

    if change_category == ChangeCategory.UNCERTAIN or (
        schema_assessment is not None and schema_assessment.direction == "CONFLICTING"
    ):
        dir_val = schema_assessment.direction if schema_assessment else "none"
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-02-CONFLICTING-SCHEMA",
            status=SemanticConfidenceLevel.UNCERTAIN,
            inputs_summary=f"category={change_category.value}, direction={dir_val}",
            rationale="Conflicting, cyclic, or WARN-level schema evidence requires abstention",
        )

    if (
        schema_assessment is not None
        and schema_assessment.consumer_impact_status == SemanticConfidenceLevel.UNCERTAIN
    ):
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-06-DYNAMIC-PROPERTY-KEY",
            status=SemanticConfidenceLevel.UNCERTAIN,
            inputs_summary=f"assessment={schema_assessment.compatibility_kind.value}",
            rationale=schema_assessment.abstention_reason
            or "Dynamic property key or dynamic request container prevents verification",
        )

    if reference_status == ReferenceStatus.POSSIBLE_REFERENCE:
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-04-DYNAMIC-OR-PARTIAL-REF",
            status=SemanticConfidenceLevel.POSSIBLE,
            inputs_summary=f"ref_status={reference_status.value}",
            rationale="Partial, template-ambiguous, or dynamic URL reference cannot be confirmed",
        )

    if reference_status == ReferenceStatus.NO_REFERENCE_FOUND:
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-05-NO-CONSUMER-DEPENDENCY",
            status=SemanticConfidenceLevel.NO_IMPACT,
            inputs_summary=f"ref_status={reference_status.value}",
            rationale="No static consumer reference matches changed operation",
        )

    # Consumer operation matched statically (CONFIRMED_REFERENCE)
    if (
        schema_assessment is not None
        and schema_assessment.consumer_impact_status == SemanticConfidenceLevel.NO_IMPACT
    ) or (
        change_category
        in (ChangeCategory.NON_BREAKING, ChangeCategory.NO_OP, ChangeCategory.DESCRIPTION_ONLY)
        and not (schema_assessment is not None and schema_assessment.consumer_breaking)
    ):
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-05-NO-CONSUMER-DEPENDENCY",
            status=SemanticConfidenceLevel.NO_IMPACT,
            inputs_summary=f"category={change_category.value}, consumer_breaking=False",
            rationale=(
                schema_assessment.evidence_summary
                if schema_assessment is not None and schema_assessment.evidence_summary
                else "Change does not impact statically verified consumer behavior"
            ),
        )

    # Check source citation verification BEFORE granting CONFIRMED
    if (
        has_unverified_citation_error
        or not has_verified_consumer_citation
        or not has_verified_spec_citation
    ):
        missing_bits: list[str] = []
        if not has_verified_consumer_citation:
            missing_bits.append("verified consumer citation")
        if not has_verified_spec_citation:
            missing_bits.append("verified spec citation")
        if has_unverified_citation_error:
            missing_bits.append("citation content/hash validation")
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-03-MISSING-VERIFIED-EVIDENCE",
            status=SemanticConfidenceLevel.UNCERTAIN,
            inputs_summary=(
                f"consumer_cit={has_verified_consumer_citation}, "
                f"spec_cit={has_verified_spec_citation}"
            ),
            rationale=f"Downgraded from CONFIRMED due to missing/failed: {', '.join(missing_bits)}",
            downgrade_applied=True,
            downgrade_reason=f"Missing or unverified {', '.join(missing_bits)}",
        )

    if (
        schema_assessment is not None
        and schema_assessment.consumer_impact_status == SemanticConfidenceLevel.POSSIBLE
    ):
        return ConfidenceDecisionRecord(
            finding_id=finding_id,
            decision_rule_id="POL-04-DYNAMIC-OR-PARTIAL-REF",
            status=SemanticConfidenceLevel.POSSIBLE,
            inputs_summary=f"assessment={schema_assessment.compatibility_kind.value}",
            rationale=schema_assessment.evidence_summary
            or "Schema change has possible impact on matched operation",
        )

    return ConfidenceDecisionRecord(
        finding_id=finding_id,
        decision_rule_id="POL-07-CONFIRMED-SEMANTIC-IMPACT",
        status=SemanticConfidenceLevel.CONFIRMED,
        inputs_summary=f"ref_status={reference_status.value}, spec_cit=True, consumer_cit=True",
        rationale=(
            schema_assessment.evidence_summary
            if schema_assessment is not None and schema_assessment.evidence_summary
            else "Verified spec delta linked directly to verified consumer operation use"
        ),
    )
