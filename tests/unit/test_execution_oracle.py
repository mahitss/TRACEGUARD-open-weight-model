"""Unit and security tests for TRACEGUARD controlled execution-oracle harness."""

from __future__ import annotations

import json
import os
from pathlib import Path

import packages.execution_oracle.runner as oracle_runner
import pytest
from packages.domain.errors import SecurityViolationError
from packages.domain.models import ExecutionOracleStatus
from packages.execution_oracle.runner import (
    APPROVED_ORACLE_FIXTURES_ROOT,
    DEFAULT_ORACLE_FIXTURES_ROOT,
    ISOLATION_LIMITATIONS,
    ISOLATION_MODE,
    _resolve_approved_fixture_dir,
    _resolve_fixture_member,
    load_and_verify_oracle_transcript,
    run_execution_oracle_fixture,
    write_verified_oracle_transcript,
)


def test_execution_oracle_blocks_non_allowlisted_directory(tmp_path: Path) -> None:
    outside = tmp_path / "untrusted_repo"
    outside.mkdir()
    (outside / "pwn.py").write_text("print('hi')\n", encoding="utf-8")
    with pytest.raises(SecurityViolationError, match="outside fixed approved fixture boundary"):
        run_execution_oracle_fixture(outside)

    # H-01: Callers CANNOT pass allowlist_root to override the repository boundary
    with pytest.raises(TypeError):
        run_execution_oracle_fixture(outside, allowlist_root=tmp_path)  # type: ignore[call-arg]

    # Boundary root itself and cross-directory traversal escape must also be rejected
    with pytest.raises(SecurityViolationError, match="outside fixed approved fixture boundary"):
        _resolve_approved_fixture_dir(APPROVED_ORACLE_FIXTURES_ROOT)
    with pytest.raises(SecurityViolationError, match="outside fixed approved fixture boundary"):
        _resolve_approved_fixture_dir(
            APPROVED_ORACLE_FIXTURES_ROOT.parent
            / "tracebench_cases"
            / "case_01_removed_endpoint_py"
        )
    with pytest.raises(SecurityViolationError, match="does not exist"):
        _resolve_approved_fixture_dir(APPROVED_ORACLE_FIXTURES_ROOT / "missing_fixture_dir")


def test_h01_rejects_traversal_absolute_drive_symlink_and_nonregular_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_root = tmp_path / "approved_oracles"
    fix = allow_root / "ora_test_h01"
    (fix / "consumer").mkdir(parents=True)
    outside_secret = tmp_path / "outside_secret.py"
    outside_secret.write_text("print('secret')\n", encoding="utf-8")
    (fix / "consumer" / "ok.py").write_text("print('ok')\n", encoding="utf-8")
    (fix / "oracle_spec.json").write_text(
        json.dumps(
            {
                "oracle_id": "h01-test",
                "record_id": "ora_test_h01",
                "language": "python",
                "consumer_entrypoint": "consumer/ok.py",
                "migrated_entrypoint": "../outside_secret.py",
                "expected_change_category": "BREAKING",
                "old_routes": [{"method": "GET", "path": "/v1/x", "response_body": {}}],
                "new_routes": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(oracle_runner, "_get_approved_oracle_root", lambda: allow_root.resolve())

    # Member path validation checks
    with pytest.raises(SecurityViolationError, match="Path traversal segment"):
        _resolve_fixture_member(fix, "../outside_secret.py")
    with pytest.raises(SecurityViolationError, match="Path traversal segment"):
        _resolve_fixture_member(fix, "consumer/../../outside_secret.py")
    with pytest.raises(SecurityViolationError, match="Absolute path"):
        _resolve_fixture_member(fix, "/etc/passwd")
    with pytest.raises(SecurityViolationError, match=r"Absolute path|Drive-prefixed path"):
        _resolve_fixture_member(fix, "C:\\Windows\\System32\\cmd.exe")
    with pytest.raises(SecurityViolationError, match="Drive-prefixed path"):
        _resolve_fixture_member(fix, "C:relative_escape.py")
    with pytest.raises(SecurityViolationError, match="regular non-symlink file"):
        _resolve_fixture_member(fix, "consumer")
    with pytest.raises(SecurityViolationError, match="does not exist"):
        _resolve_fixture_member(fix, "consumer/missing.py")

    # Symlink rejection (exercise OS symlink when permitted, or fallback deterministic check)
    sym_path = fix / "consumer" / "sym.py"
    try:
        os.symlink(outside_secret, sym_path)
    except OSError:
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda p: True if p.name == "sym.py" else orig_is_symlink(p),
        )
        sym_path.write_text("print('fallback')\n", encoding="utf-8")
    with pytest.raises(SecurityViolationError, match="Symlink component rejected"):
        _resolve_fixture_member(fix, "consumer/sym.py")

    # End-to-end migrated_entrypoint traversal fails inside run_execution_oracle_fixture
    with pytest.raises(SecurityViolationError, match="Path traversal segment"):
        run_execution_oracle_fixture(fix)


def test_execution_oracle_blocks_outbound_network_egress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    monkeypatch.setattr(oracle_runner, "_get_approved_oracle_root", lambda: allow_root.resolve())
    tr = run_execution_oracle_fixture(fix)
    assert tr.stage_old_contract_old_consumer.outcome == "FAIL"
    assert "blocked by TRACEGUARD oracle guard" in tr.stage_old_contract_old_consumer.stderr_excerpt
    assert tr.isolation_mode == ISOLATION_MODE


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
    assert py_tr.isolation_mode == ISOLATION_MODE
    assert len(py_tr.isolation_limitations) >= 3
    joined_limits = " ".join(py_tr.isolation_limitations).lower()
    assert "not a kernel/os sandbox" in joined_limits
    assert "subprocesses" in joined_limits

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
    assert len(files) == 15
    for f in files:
        tr = load_and_verify_oracle_transcript(f)
        assert tr.stage_old_contract_old_consumer.outcome == "PASS"
        assert tr.isolation_mode == ISOLATION_MODE
        assert tr.isolation_limitations == ISOLATION_LIMITATIONS
        assert len(tr.transcript_sha256) == 64
