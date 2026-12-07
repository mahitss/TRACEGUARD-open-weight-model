"""Unit tests for Finding builder and deterministic citation validator."""

from __future__ import annotations

import hashlib
import json

import pytest
from packages.domain.errors import CitationValidationError
from packages.domain.models import (
    ChangeCategory,
    EvidenceCitation,
    Finding,
    ReferenceStatus,
    SpecEvidenceSource,
)
from packages.evidence.validator import validate_citation, validate_report_citations


def test_citation_validator_accepts_real_excerpt_and_rejects_fabricated() -> None:
    files = {
        "src/client.py": (
            "import requests\n\ndef call():\n    return requests.get('/v1/orders')\n"
        )
    }
    real_sha = hashlib.sha256(files["src/client.py"].encode("utf-8")).hexdigest()

    valid_cit = EvidenceCitation(
        citation_id="c1",
        source_type="consumer_code",
        file_path="src/client.py",
        start_line=4,
        end_line=4,
        excerpt="requests.get('/v1/orders')",
        content_sha256=real_sha,
    )
    assert validate_citation(valid_cit, files).verified is True

    bad_file = valid_cit.model_copy(update={"file_path": "src/hallucinated.py"})
    assert validate_citation(bad_file, files).verified is False

    bad_line = valid_cit.model_copy(update={"start_line": 99, "end_line": 99})
    assert validate_citation(bad_line, files).verified is False

    bad_excerpt = valid_cit.model_copy(update={"excerpt": "requests.delete('/v1/nonexistent')"})
    assert validate_citation(bad_excerpt, files).verified is False

    spoofed_consumer = bad_excerpt.model_copy(update={"verified": True})
    assert validate_citation(spoofed_consumer, files).verified is False

    finding = Finding(
        finding_id="f1",
        source_document_hash="a:b",
        old_spec_ref="old:$",
        new_spec_ref="new:$",
        affected_endpoint="GET /v1/orders",
        change_category=ChangeCategory.BREAKING,
        evidence_location="src/hallucinated.py:L1",
        consumer_repo_id="demo",
        consumer_citations=[spoofed_consumer],
        analysis_method="oasdiff+tree_sitter",
        confidence_status=ReferenceStatus.CONFIRMED_REFERENCE,
    )
    with pytest.raises(CitationValidationError):
        validate_report_citations([finding], files, strict=True)

    downgraded = validate_report_citations([finding], files, strict=False)
    assert downgraded[0].consumer_citations == []
    assert downgraded[0].confidence_status == ReferenceStatus.POSSIBLE_REFERENCE


def test_h002_spec_citations_require_explicit_verified_evidence() -> None:
    old_spec_dict = {
        "openapi": "3.0.3",
        "info": {"title": "Orders", "version": "1.0.0"},
        "paths": {
            "/v1/orders": {
                "get": {
                    "summary": "List orders",
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    new_spec_dict = {
        "openapi": "3.0.3",
        "info": {"title": "Orders", "version": "2.0.0"},
        "paths": {
            "/v1/orders": {
                "get": {
                    "summary": "List customer orders",
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    old_raw = json.dumps(old_spec_dict, indent=2, sort_keys=True)
    new_raw = json.dumps(new_spec_dict, indent=2, sort_keys=True)
    old_sha = hashlib.sha256(old_raw.encode("utf-8")).hexdigest()
    new_sha = hashlib.sha256(new_raw.encode("utf-8")).hexdigest()

    old_ev = SpecEvidenceSource(
        spec_id="v1.json",
        spec_sha256=old_sha,
        spec_data=old_spec_dict,
    )
    new_ev = SpecEvidenceSource(
        spec_id="v2.json",
        spec_sha256=new_sha,
        spec_data=new_spec_dict,
    )

    valid_old_rfc = EvidenceCitation(
        citation_id="s-old-rfc",
        source_type="spec_old",
        file_path="v1.json",
        json_path="#/paths/~1v1~1orders/get/summary",
        start_line=1,
        end_line=1,
        excerpt="List orders",
        content_sha256=old_sha,
    )
    assert validate_citation(valid_old_rfc, {}, old_spec=old_ev).verified is True

    valid_new_jpath = EvidenceCitation(
        citation_id="s-new-jpath",
        source_type="spec_new",
        file_path="v2.json",
        json_path="$.paths./v1/orders.get.summary",
        start_line=1,
        end_line=1,
        excerpt="List customer orders",
        content_sha256=new_sha,
    )
    assert validate_citation(valid_new_jpath, {}, new_spec=new_ev).verified is True

    # Missing spec evidence must fail even if client sets verified=True
    spoof_no_spec = valid_old_rfc.model_copy(update={"verified": True})
    assert validate_citation(spoof_no_spec, {}).verified is False
    assert (
        validate_citation(valid_new_jpath.model_copy(update={"verified": True}), {}).verified
        is False
    )

    # Wrong JSON pointer
    wrong_ptr = valid_old_rfc.model_copy(
        update={"json_path": "#/paths/~1missing/get", "verified": True}
    )
    res_ptr = validate_citation(wrong_ptr, {}, old_spec=old_ev)
    assert res_ptr.verified is False
    assert "does not resolve" in res_ptr.verification_error

    # Wrong excerpt
    wrong_excerpt = valid_new_jpath.model_copy(
        update={"excerpt": "Completely fabricated endpoint", "verified": True}
    )
    res_exc = validate_citation(wrong_excerpt, {}, new_spec=new_ev)
    assert res_exc.verified is False

    # Wrong SHA-256 hash
    wrong_hash = valid_old_rfc.model_copy(update={"content_sha256": "0" * 64, "verified": True})
    res_hash = validate_citation(wrong_hash, {}, old_spec=old_ev)
    assert res_hash.verified is False

    # Empty SHA-256 hash
    empty_hash = valid_old_rfc.model_copy(update={"content_sha256": "", "verified": True})
    assert validate_citation(empty_hash, {}, old_spec=old_ev).verified is False

    # Client-supplied verified=True placed inside Finding.consumer_citations or spec_citations
    finding_mixed = Finding(
        finding_id="f-spec-1",
        source_document_hash=f"{old_sha}:{new_sha}",
        old_spec_ref="v1.json:$.paths./v1/orders.get",
        new_spec_ref="v2.json:$.paths./v1/orders.get",
        affected_endpoint="GET /v1/orders",
        change_category=ChangeCategory.NON_BREAKING,
        evidence_location="v1.json:$.paths./v1/orders.get",
        consumer_repo_id="demo",
        consumer_citations=[
            EvidenceCitation(
                citation_id="c-bad",
                source_type="consumer_code",
                file_path="missing.py",
                start_line=1,
                end_line=1,
                excerpt="requests.get('/v1/orders')",
                content_sha256="a" * 64,
                verified=True,
            )
        ],
        spec_citations=[valid_old_rfc, wrong_ptr],
        analysis_method="oasdiff+tree_sitter",
        confidence_status=ReferenceStatus.CONFIRMED_REFERENCE,
    )
    with pytest.raises(CitationValidationError):
        validate_report_citations(
            [finding_mixed], {}, old_spec=old_ev, new_spec=new_ev, strict=True
        )

    cleaned = validate_report_citations(
        [finding_mixed], {}, old_spec=old_ev, new_spec=new_ev, strict=False
    )
    assert cleaned[0].confidence_status == ReferenceStatus.POSSIBLE_REFERENCE
    assert cleaned[0].consumer_citations == []
    assert [c.citation_id for c in cleaned[0].spec_citations] == ["s-old-rfc"]
