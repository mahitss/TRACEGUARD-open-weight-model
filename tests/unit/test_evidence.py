"""Unit tests for Finding builder and deterministic citation validator."""

from __future__ import annotations

import hashlib

import pytest
from packages.domain.errors import CitationValidationError
from packages.domain.models import ChangeCategory, EvidenceCitation, Finding, ReferenceStatus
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

    finding = Finding(
        finding_id="f1",
        source_document_hash="a:b",
        old_spec_ref="old:$",
        new_spec_ref="new:$",
        affected_endpoint="GET /v1/orders",
        change_category=ChangeCategory.BREAKING,
        evidence_location="src/hallucinated.py:L1",
        consumer_repo_id="demo",
        consumer_citations=[bad_excerpt],
        analysis_method="oasdiff+tree_sitter",
        confidence_status=ReferenceStatus.CONFIRMED_REFERENCE,
    )
    with pytest.raises(CitationValidationError):
        validate_report_citations([finding], files, strict=True)

    downgraded = validate_report_citations([finding], files, strict=False)
    assert downgraded[0].consumer_citations == []
    assert downgraded[0].confidence_status == ReferenceStatus.POSSIBLE_REFERENCE
