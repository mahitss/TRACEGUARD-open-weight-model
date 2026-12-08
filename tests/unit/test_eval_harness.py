"""Unit tests for H004 evidence metric integrity, pointer normalization, and denominators."""

from __future__ import annotations

import json
from typing import Any

from packages.dataset.eval_harness import (
    deduplicate_pointers,
    evaluate_deterministic_pipeline,
    evaluate_finding_citations,
    match_evidence_pointers,
    metric_count,
    normalize_evidence_pointer,
    summarize_evidence_metrics,
)
from packages.domain.models import (
    ChangeCategory,
    EvidenceCitation,
    Finding,
    ReferenceStatus,
    TraceBenchRecord,
)


def _sample_finding(
    *,
    endpoint: str = "GET /v1/orders",
    consumer_cits: list[EvidenceCitation] | None = None,
    spec_cits: list[EvidenceCitation] | None = None,
) -> Finding:
    return Finding(
        finding_id="fnd-1",
        source_document_hash="old:new",
        old_spec_ref="old:$",
        new_spec_ref="new:$",
        affected_endpoint=endpoint,
        change_category=ChangeCategory.BREAKING,
        evidence_location="src/orders.py:L1-L2",
        consumer_repo_id="orders-svc",
        consumer_citations=consumer_cits or [],
        spec_citations=spec_cits or [],
        analysis_method="oasdiff+tree_sitter",
        confidence_status=ReferenceStatus.CONFIRMED_REFERENCE,
    )


def test_h004_empty_citation_and_empty_required_sets_are_undefined() -> None:
    f_empty = _sample_finding(consumer_cits=[], spec_cits=[])
    ver, tot, ptr_res, json_ok = evaluate_finding_citations([f_empty], [])
    assert ver == 0
    assert tot == 0
    assert ptr_res.required_count == 0
    assert ptr_res.matched_count == 0
    assert json_ok is True

    metrics, counts = summarize_evidence_metrics(
        citations_verified=ver,
        citations_total=tot,
        required_matched=ptr_res.matched_count,
        required_total=ptr_res.required_count,
        json_valid_count=1,
        evaluated_cases=1,
    )
    assert metrics["evidence_precision"] is None
    assert metrics["evidence_recall"] is None
    assert counts["evidence_precision"].status == "UNDEFINED_ZERO_DENOMINATOR"
    assert counts["evidence_precision"].denominator == 0
    assert counts["evidence_recall"].status == "UNDEFINED_ZERO_DENOMINATOR"
    assert counts["evidence_recall"].denominator == 0
    assert metrics["json_validity"] == 1.0
    assert counts["json_validity"].numerator == 1
    assert counts["json_validity"].denominator == 1


def test_h004_exact_pointer_matching_rejects_partial_false_matches() -> None:
    assert normalize_evidence_pointer("get  /v1/users/") == "GET /v1/users"
    assert normalize_evidence_pointer(r".\src\\payments.py") == "src/payments.py"
    assert normalize_evidence_pointer("  $.paths./v1/catalog.get.description  ") == (
        "$.paths./v1/catalog.get.description"
    )

    # Exact match passes
    exact = match_evidence_pointers(
        ["POST /v1/charges/", "./src\\payments.py"],
        ["POST /v1/charges", "src/payments.py"],
    )
    assert exact.required_count == 2
    assert exact.matched_count == 2
    assert exact.missing_pointers == []

    # Partial substrings MUST NOT match
    partial = match_evidence_pointers(
        [
            "payments.py",
            "GET /v1/user",
            "$.paths./v1/item",
            "src/client.py",
        ],
        [
            "src/payments.py",
            "GET /v1/users",
            "$.paths./v1/items",
            "src/client.py.bak",
        ],
    )
    assert partial.required_count == 4
    assert partial.matched_count == 0
    assert len(partial.missing_pointers) == 4


def test_h004_duplicate_and_missing_pointers_and_json_validity() -> None:
    # Duplicate pointers deduplicate cleanly so denominator reflects distinct targets
    deduped = deduplicate_pointers(["src/a.py", "./src\\a.py", "GET /v1/x/", "get /v1/x"])
    assert deduped == ["GET /v1/x", "src/a.py"]

    res = match_evidence_pointers(
        ["src/a.py", "./src/a.py", "GET /v1/x", "DELETE /v1/missing"],
        ["src/a.py", "GET /v1/x"],
    )
    assert res.required_count == 3
    assert res.matched_count == 2
    assert res.missing_pointers == ["DELETE /v1/missing"]

    # Mixed valid + invalid JSON findings check
    class _BrokenFinding(Finding):
        def model_dump_json(self, **_kwargs: Any) -> str:  # type: ignore[override]
            return "{not valid json"

    broken = _BrokenFinding(**_sample_finding().model_dump())
    _, _, _, broken_ok = evaluate_finding_citations([broken], [])
    assert broken_ok is False


def test_h004_eval_harness_exposes_denominators_diagnostics_and_zero_records() -> None:
    empty_report = evaluate_deterministic_pipeline(
        [
            TraceBenchRecord(
                record_id="unpaired_upstream",
                split="dev_train",
                api_family_id="twilio_accounts_v1",
                provider_id="twilio",
                license_spdx="MIT",
                label_provenance="rule_generated",
                old_spec_uri="https://example.com/v1.json",
                new_spec_uri="https://example.com/v2.json",
                old_spec_sha256="a" * 64,
                new_spec_sha256="b" * 64,
                consumer_repo_id="none",
                expected_breaking=False,
                expected_change_category=ChangeCategory.NON_BREAKING,
                expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
                expected_abstain=False,
                required_evidence_pointers=[],
            )
        ],
        split_name="empty_test",
    )
    assert empty_report.total_records == 0
    assert empty_report.skipped_unpaired_records == 1
    assert empty_report.evidence_metrics["evidence_precision"] is None
    assert empty_report.evidence_metrics["evidence_recall"] is None
    assert empty_report.evidence_metrics["json_validity"] is None
    assert (
        empty_report.evidence_metric_counts["evidence_precision"].status
        == "UNDEFINED_ZERO_DENOMINATOR"
    )
    assert empty_report.case_diagnostics == []
    assert json.loads(empty_report.model_dump_json())["skipped_unpaired_records"] == 1


def test_m003_1_wilson_confidence_intervals_and_inconclusiveness() -> None:
    small = metric_count(9, 10)
    assert small.inconclusive is True
    assert small.value is not None
    assert small.ci_low is not None and small.ci_high is not None
    assert 0.5 <= small.ci_low < small.value < small.ci_high <= 1.0

    larger = metric_count(38, 40)
    assert larger.inconclusive is False
    assert larger.value is not None
    assert larger.ci_low is not None and larger.ci_high is not None
    assert larger.ci_low < larger.value < larger.ci_high
