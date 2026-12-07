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
    assert report.total_records >= 12
    assert report.evidence_metrics["json_validity"] == 1.0
    assert report.evidence_metrics["evidence_precision"] == 1.0
    assert "UNAVAILABLE_IN_ZERO_COST_CPU_ENV" in report.pretrained_model_status
    assert json.loads(report.model_dump_json())["total_records"] == report.total_records
