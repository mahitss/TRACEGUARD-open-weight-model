"""Unit and security tests for TRACEGUARD controlled execution-oracle harness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from packages.domain.errors import SecurityViolationError
from packages.domain.models import ExecutionOracleStatus
from packages.execution_oracle.runner import (
    DEFAULT_ORACLE_FIXTURES_ROOT,
    load_and_verify_oracle_transcript,
    run_execution_oracle_fixture,
    write_verified_oracle_transcript,
)


def test_execution_oracle_blocks_non_allowlisted_directory(tmp_path: Path) -> None:
    outside = tmp_path / "untrusted_repo"
    outside.mkdir()
    (outside / "pwn.py").write_text("print('hi')\n", encoding="utf-8")
    with pytest.raises(SecurityViolationError, match="outside explicit fixture allowlist"):
        run_execution_oracle_fixture(outside)


def test_execution_oracle_blocks_outbound_network_egress(tmp_path: Path) -> None:
    allow_root = tmp_path / "oracles"
    fix = allow_root / "net_probe"
    (fix / "consumer").mkdir(parents=True)
    (fix / "consumer" / "client.py").write_text(
        'import urllib.request\nurllib.request.urlopen("https://1.1.1.1/test", timeout=2)\n',
        encoding="utf-8",
    )
    (fix / "oracle_spec.json").write_text(
        json.dumps(
            {
                "oracle_id": "net-probe",
                "record_id": "net_probe",
                "language": "python",
                "consumer_entrypoint": "consumer/client.py",
                "expected_change_category": "BREAKING",
                "old_routes": [{"method": "GET", "path": "/v1/x", "response_body": {}}],
                "new_routes": [],
            }
        ),
        encoding="utf-8",
    )
    tr = run_execution_oracle_fixture(fix, allowlist_root=allow_root)
    assert tr.stage_old_contract_old_consumer.outcome == "FAIL"
    assert "blocked by TRACEGUARD oracle guard" in tr.stage_old_contract_old_consumer.stderr_excerpt


def test_execution_oracle_live_python_ts_js_and_tamper_detection(tmp_path: Path) -> None:
    # Live 3-stage Python oracle (PASS -> FAIL -> PASS)
    py_tr = run_execution_oracle_fixture(
        DEFAULT_ORACLE_FIXTURES_ROOT / "ora_01_removed_endpoint_py"
    )
    assert py_tr.overall_status == ExecutionOracleStatus.MIGRATED_PASS
    assert py_tr.stage_old_contract_old_consumer.outcome == "PASS"
    assert py_tr.stage_new_contract_unchanged_consumer.outcome == "FAIL"
    assert py_tr.stage_new_contract_migrated_consumer is not None
    assert py_tr.stage_new_contract_migrated_consumer.outcome == "PASS"
    assert len(py_tr.isolation_limitations) >= 2

    # Save & tamper check
    saved = tmp_path / "py_tr.oracle.json"
    signed = write_verified_oracle_transcript(py_tr, saved)
    loaded = load_and_verify_oracle_transcript(saved, expected_sha256=signed.transcript_sha256)
    assert loaded.transcript_sha256 == signed.transcript_sha256

    tampered = json.loads(saved.read_text(encoding="utf-8"))
    tampered["overall_status"] = "PASS_COMPATIBLE"
    saved.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SecurityViolationError, match="checksum mismatch"):
        load_and_verify_oracle_transcript(saved)

    # Live JS NON_BREAKING compatible oracle (PASS -> PASS)
    js_tr = run_execution_oracle_fixture(
        DEFAULT_ORACLE_FIXTURES_ROOT / "ora_08_non_breaking_additive_js"
    )
    assert js_tr.overall_status == ExecutionOracleStatus.PASS_COMPATIBLE
    assert js_tr.stage_new_contract_unchanged_consumer.outcome == "PASS"

    # Live TS UNCERTAIN inconclusive oracle
    ts_tr = run_execution_oracle_fixture(
        DEFAULT_ORACLE_FIXTURES_ROOT / "ora_10_removed_required_param_uncertain_ts"
    )
    assert ts_tr.overall_status == ExecutionOracleStatus.INCONCLUSIVE
    assert ts_tr.stage_new_contract_unchanged_consumer.outcome == "INCONCLUSIVE"


def test_all_archived_oracle_transcripts_verify_integrity() -> None:
    oracles_dir = Path("data/oracles")
    files = sorted(oracles_dir.glob("*.oracle.json"))
    assert len(files) >= 15
    for f in files:
        tr = load_and_verify_oracle_transcript(f)
        assert tr.stage_old_contract_old_consumer.outcome == "PASS"
        assert len(tr.transcript_sha256) == 64
