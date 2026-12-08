"""Integration tests for FastAPI modular monolith endpoints and baseline evaluation."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from apps.api.main import create_app
from fastapi.testclient import TestClient
from packages.dataset.eval_harness import evaluate_deterministic_pipeline
from packages.dataset.pipeline import build_tracebench_corpus
from packages.domain.config import TraceGuardSettings
from packages.domain.models import TraceBenchRecord

pytestmark = pytest.mark.integration


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _padded_spec_bytes(target_bytes: int) -> bytes:
    base = '{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{},"x-pad":"'
    tail = '"}'
    pad_len = target_bytes - len(base.encode("utf-8")) - len(tail.encode("utf-8"))
    assert pad_len >= 0
    return (base + ("a" * pad_len) + tail).encode("utf-8")


def _padded_zip_bytes(target_bytes: int) -> bytes:
    base = _make_zip_bytes({"a.py": "x = 1\n"})
    need = target_bytes - len(base)
    assert need >= 0
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.py", "x = 1\n")
        zf.comment = b"z" * need
    out = buf.getvalue()
    assert len(out) == target_bytes
    return out


def test_api_health_analyze_run_lookup_and_citation_validation(tmp_path: Path) -> None:
    cfg = TraceGuardSettings(
        sqlite_db_path=tmp_path / "test.db",
        inference_mode="deterministic_only",
    )
    client = TestClient(create_app(cfg))

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["oasdiff_ready"] is True
    assert "1.42.0" in health_data["oasdiff_version"]
    assert health_data["inference_mode"] == "deterministic_only"

    case_dir = Path("tests/fixtures/tracebench_cases/case_01_removed_endpoint_py")
    zip_bytes = _make_zip_bytes(
        {"src/payments.py": (case_dir / "consumer/src/payments.py").read_text(encoding="utf-8")}
    )

    resp = client.post(
        "/v1/analyze",
        data={"consumer_repo_id": "payments-svc"},
        files={
            "old_spec": ("v1.json", (case_dir / "v1.json").read_bytes(), "application/json"),
            "new_spec": ("v2.json", (case_dir / "v2.json").read_bytes(), "application/json"),
            "consumer_zip": ("consumer.zip", zip_bytes, "application/zip"),
        },
    )
    assert resp.status_code == 200
    report = resp.json()
    run_id = report["run_id"]
    assert any(
        f["change_category"] == "BREAKING" and f["confidence_status"] == "CONFIRMED_REFERENCE"
        for f in report["findings"]
    )
    assert all(
        cit["verified"] is True
        for f in report["findings"]
        for cit in f["consumer_citations"]
    )

    get_resp = client.get(f"/v1/runs/{run_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["run_id"] == run_id

    missing_resp = client.get("/v1/runs/nonexistent")
    assert missing_resp.status_code == 404


def test_api_rejects_malicious_inputs_cleanly(tmp_path: Path) -> None:
    cfg = TraceGuardSettings(sqlite_db_path=tmp_path / "sec.db", max_spec_bytes=4096)
    client = TestClient(create_app(cfg))

    yaml_bomb = b"openapi: '3.0.3'\ninfo: {title: X, version: '1'}\nx: &a ['1']\ny: *a\npaths: {}\n"
    valid_spec = b'{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{}}'
    r_bomb = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("old.yaml", yaml_bomb, "application/yaml"),
            "new_spec": ("new.json", valid_spec, "application/json"),
        },
    )
    assert r_bomb.status_code == 400
    assert r_bomb.json()["error"]["code"] == "YAML_ALIAS_FORBIDDEN"

    r_big = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("big.json", b"{" + b" " * 5000 + b"}", "application/json"),
            "new_spec": ("new.json", valid_spec, "application/json"),
        },
    )
    assert r_big.status_code == 413


def test_h001_bounded_upload_limits_and_spoofed_headers(tmp_path: Path) -> None:
    cfg = TraceGuardSettings(
        sqlite_db_path=tmp_path / "h001.db",
        max_spec_bytes=2048,
        max_archive_bytes=2048,
    )
    client = TestClient(create_app(cfg))
    valid_small = b'{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{}}'

    # Exact limit succeeds for old_spec, new_spec, and consumer_zip
    exact_spec = _padded_spec_bytes(2048)
    exact_zip = _padded_zip_bytes(2048)
    resp_ok = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("old.json", exact_spec, "application/json"),
            "new_spec": ("new.json", exact_spec, "application/json"),
            "consumer_zip": ("repo.zip", exact_zip, "application/zip"),
        },
    )
    assert resp_ok.status_code == 200

    # Limit + 1 byte rejected cleanly for each uploaded field
    over_spec = _padded_spec_bytes(2049)
    r_old_over = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("old.json", over_spec, "application/json"),
            "new_spec": ("new.json", valid_small, "application/json"),
        },
    )
    assert r_old_over.status_code == 413

    r_new_over = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("old.json", valid_small, "application/json"),
            "new_spec": ("new.json", over_spec, "application/json"),
        },
    )
    assert r_new_over.status_code == 413

    over_zip = _padded_zip_bytes(2049)
    r_zip_over = client.post(
        "/v1/analyze",
        files={
            "old_spec": ("old.json", valid_small, "application/json"),
            "new_spec": ("new.json", valid_small, "application/json"),
            "consumer_zip": ("repo.zip", over_zip, "application/zip"),
        },
    )
    assert r_zip_over.status_code == 413

    # Spoofed/incorrect part Content-Length cannot bypass or false-trigger limits
    r_spoof_small_hdr = client.post(
        "/v1/analyze",
        files={
            "old_spec": (
                "old.json",
                over_spec,
                "application/json",
                {"Content-Length": "10"},
            ),
            "new_spec": ("new.json", valid_small, "application/json"),
        },
    )
    assert r_spoof_small_hdr.status_code == 413

    r_spoof_large_hdr = client.post(
        "/v1/analyze",
        files={
            "old_spec": (
                "old.json",
                valid_small,
                "application/json",
                {"Content-Length": "99999999"},
            ),
            "new_spec": ("new.json", valid_small, "application/json"),
        },
    )
    assert r_spoof_large_hdr.status_code == 200


def test_h002_api_rejects_fabricated_spec_citations(tmp_path: Path) -> None:
    cfg = TraceGuardSettings(sqlite_db_path=tmp_path / "h002.db")
    client = TestClient(create_app(cfg))

    fake_finding = {
        "finding_id": "fnd-fake-1",
        "source_document_hash": "a:b",
        "old_spec_ref": "old:$.paths./v1/orders.get",
        "new_spec_ref": "new:$.paths./v1/orders.get",
        "affected_endpoint": "GET /v1/orders",
        "change_category": "BREAKING",
        "evidence_location": "old:$.paths./v1/orders.get",
        "consumer_repo_id": "demo",
        "consumer_citations": [],
        "spec_citations": [
            {
                "citation_id": "cit-fake-spec",
                "source_type": "spec_old",
                "file_path": "old.json",
                "json_path": "$.paths./v1/orders.get",
                "start_line": 1,
                "end_line": 1,
                "excerpt": '"description":"hallucinated"',
                "content_sha256": "deadbeef" * 8,
                "verified": True,
                "verification_error": "",
            }
        ],
        "analysis_method": "oasdiff+tree_sitter",
        "confidence_status": "NO_REFERENCE_FOUND",
        "summary": "removed",
        "uncertain_reasons": [],
    }

    r_non_strict = client.post(
        "/v1/evidence/validate",
        json={"findings": [fake_finding], "consumer_files": {}, "strict": False},
    )
    assert r_non_strict.status_code == 200
    body = r_non_strict.json()
    assert body[0]["spec_citations"] == []
    assert any("unavailable" in msg.lower() for msg in body[0]["uncertain_reasons"])

    r_strict = client.post(
        "/v1/evidence/validate",
        json={"findings": [fake_finding], "consumer_files": {}, "strict": True},
    )
    assert r_strict.status_code == 422


def test_reproducible_baseline_evaluation_harness(tmp_path: Path) -> None:
    build_tracebench_corpus(
        output_dir=tmp_path,
        fetch_upstream=False,
        verify_licenses_live=False,
    )
    dev_path = tmp_path / "tracebench/tracebench_dev.jsonl"
    test_path = tmp_path / "tracebench/tracebench_test_quarantined.jsonl"
    dev = [
        TraceBenchRecord.model_validate_json(line)
        for line in dev_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    test = [
        TraceBenchRecord.model_validate_json(line)
        for line in test_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    report = evaluate_deterministic_pipeline(dev + test, split_name="test_eval")
    assert report.total_records >= 40
    assert report.dataset_version == "v1.1"
    assert report.dataset_quality is not None
    assert report.dataset_quality.consumer_paired_records >= 38
    assert report.dataset_quality.execution_verified_records == 15
    assert report.dataset_quality.real_source_derived_records >= 12
    assert report.evidence_metrics["json_validity"] == 1.0
    assert report.evidence_metrics["evidence_precision"] == 1.0
    assert report.evidence_metric_counts["evidence_precision"].denominator > 0
    assert report.structural_metric_counts["breaking_f1"].ci_low is not None
    assert report.execution_oracle_metrics["oracle_transcript_verified_rate"] == 1.0
    assert report.execution_oracle_metrics["oracle_migrated_fix_pass_rate"] == 1.0
    assert len(report.case_diagnostics) == report.total_records
    assert "UNAVAILABLE_IN_ZERO_COST_CPU_ENV" in report.pretrained_model_status
    assert json.loads(report.model_dump_json())["total_records"] == report.total_records

    # Verify M003.1 case_02 resolution in live diagnostics
    c2_diag = next(
        d for d in report.case_diagnostics if d.record_id == "case_02_removed_required_param_py"
    )
    assert c2_diag.expected_abstain is True
    assert c2_diag.predicted_abstain is True

    # Verify M002 historical baseline stays preserved intact
    hist = Path("data/manifests/baseline_eval_report.json")
    assert hist.exists()
    hist_data = json.loads(hist.read_text(encoding="utf-8"))
    assert hist_data["total_records"] == 13
    assert hist_data["structural_rules_metrics"]["breaking_f1"] == 0.8889
