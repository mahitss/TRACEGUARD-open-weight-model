"""M003.7.1.1.2.1 Failed-Gate Artifact Rollback & Governance Adversarial Tests.

Covers all 10 Section 4 scenarios across normal, diagnostic, prepare, and reconcile modes:
1. `--skip-git-verification` leaves zero newly generated candidate artifacts & emits diagnostics.
2. `require_git_index_verification=False` in normal verification mode raises and leaves zero
   candidate artifacts; in `diagnostic_only=True` stays non-throwing NOT_VERIFIED with zero files.
3. `fail_on_reconciliation_failure=False` cannot bypass rollback or fail-closed rejection in verify.
4. Failed reconciliation after S1/S2 generation removes ONLY newly created outputs.
5. Pre-existing candidate files remain byte-identical after failure or aborted publication.
6. All 95 historical/preserved artifacts (v1.0-v1.6.1.1.2) remain byte-identical.
7. Failure during Step 11 between certificate 1 and certificate 2 rolls back the complete
   publication transaction (zero partial certificates or `.tmp`/`.stage.tmp` leftovers).
8. `--prepare` still preserves its 4 intentional freeze-input files and exits `2` (`NOT_VERIFIED`).
9. Successful verification publishes the expected certificates cleanly.
10. No failed or diagnostic path can publish a PASS summary.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.freeze import (
    ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    atomic_write_text,
    audit_complete_freeze_manifest,
    build_heldout_freeze_manifest,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.remediation_v1_6_1 import (
    prepare_v1_6_1_1_2_1_freeze_inputs,
    reconcile_v1_6_1_1_2_1_only,
    reconcile_v1_6_1_1_2_only,
    run_m003_7_1_1_1_hardening,
    run_m003_7_1_1_2_1_hardening,
    run_m003_7_1_1_2_hardening,
    run_m003_7_1_1_hardening,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError

REPO_ROOT = Path(__file__).resolve().parents[2]


def _git(repo: Path, *args: str) -> str:
    git_exe = shutil.which("git")
    assert git_exe is not None
    proc = subprocess.run(
        [git_exe, *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _label(record_id: str, split: str) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
        "expected_breaking": True,
        "expected_consumer_impact": "CONFIRMED_REFERENCE",
        "expected_abstain": False,
    }


def _prediction(record_id: str, split: str) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "split": split,
        "provider_id": "prov_a",
        "consumer_repo_id": f"org/{record_id}",
        "normalized_consumer_repo_id": f"org/{record_id}",
        "consumer_source_sha256": sha256_hex(f"src-{record_id}".encode()),
        "old_spec_sha256": sha256_hex(b"old-spec"),
        "new_spec_sha256": sha256_hex(b"new-spec"),
        "has_local_spec_pair": True,
        "has_local_consumer": True,
        "expected_breaking": True,
        "expected_consumer_impact": "CONFIRMED_REFERENCE",
        "expected_abstain": False,
        "predicted_breaking": True,
        "predicted_breaking_consumer_impact": True,
        "predicted_operation_reference_confirmed": True,
        "predicted_abstain": False,
        "citations_total": 2,
        "citations_verified": 2,
        "matched_pointers_count": 1,
        "required_pointers_count": 1,
        "json_valid": True,
    }


def _init_sandbox_pipeline_repo(
    tmp_path: Path,
    *,
    prepare_and_commit: bool = True,
) -> Path:
    repo = tmp_path / "repo"
    (repo / "packages" / "core").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "data" / "manifests").mkdir(parents=True)
    (repo / "data" / "tracebench").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    (repo / "packages" / "core" / "mod.py").write_text(
        "VALUE = 1\n", encoding="utf-8", newline="\n"
    )
    (repo / "scripts" / "run.py").write_text("print('ok')\n", encoding="utf-8", newline="\n")
    (repo / "docs" / "note.md").write_text("# note\n", encoding="utf-8", newline="\n")
    (repo / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8", newline="\n")
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
    (repo / ".gitattributes").write_text("data/** -text\n", encoding="utf-8", newline="\n")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\n", encoding="utf-8", newline="\n"
    )

    dev_p = repo / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_p = repo / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    dev_p.write_text(
        json.dumps(_label("case_01", "dev_train")) + "\n", encoding="utf-8", newline="\n"
    )
    test_p.write_text(
        json.dumps(_label("case_02", "test_quarantined")) + "\n", encoding="utf-8", newline="\n"
    )
    build_heldout_freeze_manifest(
        dev_jsonl_path=dev_p,
        test_jsonl_path=test_p,
        bundle_v1_6_root=repo / "data" / "tracebench" / "missing_v16",
        bundle_v1_5_root=repo / "data" / "tracebench" / "missing_v15",
        repo_root=repo,
        output_path=repo / "data" / "manifests" / "tracebench_v1_6_freeze_manifest.json",
        include_historical_pins=False,
    )
    pred_p = repo / "data" / "manifests" / "predictions_v1_6_1_frozen_baseline.json"
    pred_p.write_text(
        json.dumps(
            {
                "records": [
                    _prediction("case_01", "dev_train"),
                    _prediction("case_02", "test_quarantined"),
                ]
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )

    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@traceguard.local")
    _git(repo, "config", "user.name", "TraceGuard Test")
    _git(repo, "config", "core.autocrlf", "false")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base sandbox inputs")

    if prepare_and_commit:
        prep = prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=repo, include_historical_pins=False)
        assert prep["verification_status"] == "NOT_VERIFIED"
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "seal v1.6.1.1.2.1 freeze inputs")

    return repo

_V161121_OUTPUTS = (
    "data/manifests/cluster_uncertainty_v1_6_1_1_2_1.json",
    "data/manifests/independent_eval_v1_6_1_1_2_1.json",
    "data/manifests/tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json",
    "data/manifests/manifest_completeness_audit_v1_6_1_1_2_1.json",
    "data/manifests/git_manifest_reconciliation_v1_6_1_1_2_1.json",
    "data/manifests/m003_7_1_1_2_1_remediation_summary.json",
)


def _run_cli(script_rel: str, repo: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / script_rel), "--repo-root", str(repo), *extra_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _tmp_leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.glob("*.tmp"))


def test_1_cli_skip_git_verification_rolls_back_and_emits_diagnostics(tmp_path: Path) -> None:
    """Scenario 1: --skip-git-verification on unprepared & sealed repos leaves zero artifacts."""
    unprepared = _init_sandbox_pipeline_repo(tmp_path / "unprep", prepare_and_commit=False)
    for script in (
        "scripts/run_m003_7_1_1_2_hardening.py",
        "scripts/run_m003_7_1_1_2_1_hardening.py",
    ):
        proc = _run_cli(script, unprepared, "--skip-git-verification")
        assert proc.returncode == 1
        err = json.loads(proc.stderr)
        assert err["verification_status"] != "PASS"
        assert err["certificates_published"] is False
        for rel in _V161121_OUTPUTS:
            assert not (unprepared / rel).exists(), f"Stranded artifact after skip: {rel}"
        assert _tmp_leftovers(unprepared / "data" / "manifests") == []

    # Direct verification call with require_git_index_verification=False reaches Step 9,
    # rolls back all 4 newly staged candidate files, and reports NOT_VERIFIED diagnostics.
    with pytest.raises(LeakageDetectedError) as exc_unprep:
        run_m003_7_1_1_2_1_hardening(
            repo_root=unprepared,
            require_git_index_verification=False,
            include_historical_pins=False,
        )
    assert exc_unprep.value.details["verification_status"] == "NOT_VERIFIED"
    assert exc_unprep.value.details["rollback_executed"] is True
    assert len(exc_unprep.value.details["rolled_back_paths"]) == 4
    assert exc_unprep.value.details["failure_reasons"] == ["GIT_INDEX_VERIFICATION_DISABLED"]
    for rel in _V161121_OUTPUTS:
        assert not (unprepared / rel).exists()

    sealed = _init_sandbox_pipeline_repo(tmp_path / "sealed", prepare_and_commit=True)
    sealed_proc = _run_cli(
        "scripts/run_m003_7_1_1_2_1_hardening.py", sealed, "--skip-git-verification"
    )
    assert sealed_proc.returncode == 1
    sealed_err = json.loads(sealed_proc.stderr)
    assert sealed_err["verification_status"] == "NOT_VERIFIED"
    assert sealed_err["certificates_published"] is False
    assert sealed_err["rollback_executed"] is True
    assert sealed_err["details"]["failure_reasons"] == ["GIT_INDEX_VERIFICATION_DISABLED"]
    for rel in _V161121_OUTPUTS[4:]:
        assert not (sealed / rel).exists()


def test_2_and_3_normal_verify_fails_closed_even_with_disabled_flags(tmp_path: Path) -> None:
    """Scenarios 2 & 3: Normal verify raises and rolls back even when bypass flags are False."""
    for idx, (req_git, fail_rec) in enumerate(
        (
            (False, True),
            (True, False),
            (False, False),
        )
    ):
        unprep = _init_sandbox_pipeline_repo(tmp_path / f"case_{idx}", prepare_and_commit=False)
        for runner in (
            run_m003_7_1_1_2_1_hardening,
            run_m003_7_1_1_2_hardening,
            run_m003_7_1_1_1_hardening,
            run_m003_7_1_1_hardening,
        ):
            with pytest.raises(LeakageDetectedError) as exc_info:
                runner(
                    repo_root=unprep,
                    include_historical_pins=False,
                    require_git_index_verification=req_git,
                    fail_on_reconciliation_failure=fail_rec,
                )
            assert exc_info.value.details["rollback_executed"] is True
            assert exc_info.value.details["certificates_published"] is False
            for rel in _V161121_OUTPUTS:
                assert not (unprep / rel).exists(), f"Stranded artifact: {rel}"
            assert _tmp_leftovers(unprep / "data" / "manifests") == []

    # Diagnostic mode returns non-throwing diagnostics, stays non-PASS, and leaves zero artifacts
    unprep_diag = _init_sandbox_pipeline_repo(tmp_path / "diag_unprep", prepare_and_commit=False)
    diag_skip = run_m003_7_1_1_2_1_hardening(
        repo_root=unprep_diag,
        require_git_index_verification=False,
        diagnostic_only=True,
        include_historical_pins=False,
    )
    assert diag_skip["mode"] == "diagnostic"
    assert diag_skip["diagnostic_only"] is True
    assert diag_skip["verification_status"] == "NOT_VERIFIED"
    assert diag_skip["reconciliation_passed"] is False
    assert diag_skip["certificates_published"] is False
    assert diag_skip["rollback_executed"] is True
    assert len(diag_skip["rolled_back_paths"]) == 4
    for rel in _V161121_OUTPUTS:
        assert not (unprep_diag / rel).exists()

    sealed_cli_rec = _run_cli(
        "scripts/run_m003_7_1_1_2_1_hardening.py",
        _init_sandbox_pipeline_repo(tmp_path / "diag_sealed", prepare_and_commit=True),
        "--diagnostic-only",
        "--skip-git-verification",
    )
    assert sealed_cli_rec.returncode == 1
    diag_payload = json.loads(sealed_cli_rec.stdout)
    assert diag_payload["mode"] == "diagnostic"
    assert diag_payload["verification_status"] == "NOT_VERIFIED"
    assert diag_payload["certificates_published"] is False
    assert diag_payload["rollback_executed"] is True


def test_4_and_5_rollback_removes_only_new_files_and_preserves_existing(tmp_path: Path) -> None:
    """Scenarios 4 & 5: Failed runs remove newly created files and preserve existing byte-exact."""
    repo = _init_sandbox_pipeline_repo(tmp_path / "existing", prepare_and_commit=False)
    manifests = repo / "data" / "manifests"
    sentinel_file = manifests / "user_existing_notes.json"
    sentinel_bytes = b'{"keep": "exact_bytes"}\n'
    sentinel_file.write_bytes(sentinel_bytes)

    # First run valid prepare? Wait: generate ONLY cluster_uncertainty pre-existing, leave
    # independent_eval/freeze missing, then force verification failure and confirm cleanup!
    prep = prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=repo, include_historical_pins=False)
    assert prep["verification_status"] == "NOT_VERIFIED"
    # Remove freeze manifest + audit so only cluster + indep exist beforehand (partial prior state)
    freeze_fp = manifests / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    audit_fp = manifests / "manifest_completeness_audit_v1_6_1_1_2_1.json"
    freeze_fp.unlink()
    audit_fp.unlink()

    cluster_fp = manifests / "cluster_uncertainty_v1_6_1_1_2_1.json"
    indep_fp = manifests / "independent_eval_v1_6_1_1_2_1.json"
    cluster_before = cluster_fp.read_bytes()
    indep_before = indep_fp.read_bytes()

    # Normal verification fails (uncommitted files) -> newly created freeze/audit removed,
    # while pre-existing cluster, indep, and sentinel_file remain byte-identical!
    with pytest.raises(LeakageDetectedError) as exc_fail:
        run_m003_7_1_1_2_1_hardening(repo_root=repo, include_historical_pins=False)
    assert exc_fail.value.details["rollback_executed"] is True
    assert not freeze_fp.exists()
    assert not audit_fp.exists()
    assert not (manifests / "git_manifest_reconciliation_v1_6_1_1_2_1.json").exists()
    assert not (manifests / "m003_7_1_1_2_1_remediation_summary.json").exists()
    assert cluster_fp.read_bytes() == cluster_before
    assert indep_fp.read_bytes() == indep_before
    assert sentinel_file.read_bytes() == sentinel_bytes
    assert _tmp_leftovers(manifests) == []


def test_7_and_9_and_10_publication_transaction_rollback_and_success(tmp_path: Path) -> None:
    """Scenarios 5, 7, 9, 10: Mid-publication crash rolls back both new and pre-existing certs."""
    repo = _init_sandbox_pipeline_repo(tmp_path / "pub", prepare_and_commit=True)
    manifests = repo / "data" / "manifests"
    rec_fp = manifests / "git_manifest_reconciliation_v1_6_1_1_2_1.json"
    sum_fp = manifests / "m003_7_1_1_2_1_remediation_summary.json"

    # Case A: Neither certificate existed beforehand. Inject crash after cert 1 replaces!
    def _crash_on_second_cert(target: Path, idx: int) -> None:
        if idx == 1:
            raise OSError(f"Simulated disk failure while publishing {target.name}")

    with pytest.raises(OSError, match="Simulated disk failure"):
        run_m003_7_1_1_2_1_hardening(
            repo_root=repo,
            include_historical_pins=False,
            _certificate_commit_hook=_crash_on_second_cert,
        )
    assert not rec_fp.exists(), "Certificate 1 was not rolled back after certificate 2 crashed!"
    assert not sum_fp.exists()
    assert _tmp_leftovers(manifests) == []

    # Case B: Clean run publishes both certificates together cleanly
    ok = run_m003_7_1_1_2_1_hardening(repo_root=repo, include_historical_pins=False)
    assert ok["verification_status"] == "PASS"
    assert ok["certificates_published"] is True
    assert ok["rollback_executed"] is False
    assert rec_fp.exists() and sum_fp.exists()
    assert _tmp_leftovers(manifests) == []

    rec_orig = rec_fp.read_bytes()
    sum_orig = sum_fp.read_bytes()

    # Case C: Pre-existing certs stay byte-identical if a later re-publication crashes mid-way
    with pytest.raises(OSError, match="Simulated disk failure"):
        run_m003_7_1_1_2_1_hardening(
            repo_root=repo,
            include_historical_pins=False,
            _certificate_commit_hook=_crash_on_second_cert,
        )
    assert rec_fp.read_bytes() == rec_orig
    assert sum_fp.read_bytes() == sum_orig
    assert _tmp_leftovers(manifests) == []

    # Case D: Pre-existing PASS certificates stay untouched if a later diagnostic/skip run fails
    diag_after = run_m003_7_1_1_2_1_hardening(
        repo_root=repo,
        require_git_index_verification=False,
        diagnostic_only=True,
        include_historical_pins=False,
    )
    assert diag_after["verification_status"] == "NOT_VERIFIED"
    assert diag_after["certificates_published"] is False
    assert rec_fp.read_bytes() == rec_orig
    assert sum_fp.read_bytes() == sum_orig

    # Case E: Diagnostic mode on passing committed repo still writes ZERO new certs & rolls back
    unsealed_diag = _init_sandbox_pipeline_repo(tmp_path / "clean_diag", prepare_and_commit=True)
    diag_pass = run_m003_7_1_1_2_1_hardening(
        repo_root=unsealed_diag,
        diagnostic_only=True,
        include_historical_pins=False,
    )
    assert diag_pass["verification_status"] == "PASS"
    assert diag_pass["certificates_published"] is False
    assert diag_pass["rollback_executed"] is True
    assert not (
        unsealed_diag / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
    ).exists()
    assert not (
        unsealed_diag / "data" / "manifests" / "git_manifest_reconciliation_v1_6_1_1_2_1.json"
    ).exists()

    # Case F: reconcile_v1_6_1_1_2_1_only rejects fail_on_disagreement=False bypasses
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "seal certs")
    (repo / "packages" / "core" / "mod.py").write_text(
        "VALUE = 404\n", encoding="utf-8", newline="\n"
    )
    with pytest.raises(LeakageDetectedError):
        reconcile_v1_6_1_1_2_1_only(repo_root=repo, fail_on_disagreement=False)
    with pytest.raises(LeakageDetectedError):
        reconcile_v1_6_1_1_2_only(repo_root=repo, require_git_index_verification=False)


def test_8_prepare_preserves_inputs_only_and_cleans_on_prepare_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 8: --prepare keeps its 4 inputs cleanly and rolls back if prepare itself fails."""
    repo = _init_sandbox_pipeline_repo(tmp_path / "prep_ok", prepare_and_commit=False)
    prep = prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=repo, include_historical_pins=False)
    assert prep["mode"] == "prepare"
    assert prep["verification_status"] == "NOT_VERIFIED"
    assert prep["certificates_published"] is False
    for rel in _V161121_OUTPUTS[:4]:
        assert (repo / rel).exists()
    for rel in _V161121_OUTPUTS[4:]:
        assert not (repo / rel).exists()

    # Forced failure during prepare completeness audit rolls back all 4 newly staged files
    bad_repo = _init_sandbox_pipeline_repo(tmp_path / "prep_fail", prepare_and_commit=False)

    def _fail_audit(*_args: Any, **_kwargs: Any) -> Any:
        raise LeakageDetectedError("Injected prepare audit failure")

    from packages.dataset import remediation_v1_6_1

    monkeypatch.setattr(remediation_v1_6_1, "audit_complete_freeze_manifest", _fail_audit)
    with pytest.raises(LeakageDetectedError, match="Injected prepare audit failure"):
        prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=bad_repo, include_historical_pins=False)
    for rel in _V161121_OUTPUTS:
        assert not (bad_repo / rel).exists()
    assert _tmp_leftovers(bad_repo / "data" / "manifests") == []


def test_6_and_live_95_preserved_digests_and_v1_6_1_1_2_1_certificates() -> None:
    """Scenario 6: Verify 95 preserved artifacts immutable & live v1.6.1.1.2.1 PASS state."""
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES) == 95
    assert len(V1_6_1_1_2_IMMUTABLE_FILES) == 6
    for protected in V1_6_1_1_2_IMMUTABLE_FILES:
        with pytest.raises(SecurityViolationError) as exc_ov:
            atomic_write_text(REPO_ROOT / protected, "{}", repo_root=REPO_ROOT)
        assert exc_ov.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"
        with pytest.raises(SecurityViolationError):
            assert_non_historical_write_target(Path(protected), repo_root=REPO_ROOT)

    manifests = Path("data/manifests")
    summary = json.loads(
        (manifests / "m003_7_1_1_2_1_remediation_summary.json").read_text("utf-8")
    )
    assert summary["remediation_version"] == "v1.6.1.1.2.1"
    assert summary["parent_remediation_version"] == "v1.6.1.1.2"
    assert summary["verification_status"] == "PASS"
    assert summary["git_index_verification_status"] == "PASS"
    assert summary["git_index_reconciliation_passed"] is True
    assert summary["model_training_gate"] == "NO-GO / FROZEN"
    assert summary["m003_8_status"] == "BLOCKED"
    assert summary["recommended_inference_mode"] == "DeterministicOnlyProvider"
    assert summary["budget_spent_inr"] == 0
    assert summary["preserved_pre_m003_7_1_1_2_1_files_verified"] == 95

    for key in (
        "preserved_v1_6_1_file_digests",
        "preserved_v1_6_1_1_file_digests",
        "preserved_v1_6_1_1_1_file_digests",
        "preserved_v1_6_1_1_2_file_digests",
    ):
        for rel, exp_sha in summary[key].items():
            assert sha256_hex(Path(rel).read_bytes()) == exp_sha

    comp = audit_complete_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json",
        repo_root=Path("."),
        fail_on_incomplete=True,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    )
    assert comp.completeness_passed is True

    live_rec = reconcile_git_index_and_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json",
        repo_root=Path("."),
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=True,
    )
    assert live_rec.verification_status == "PASS"
    assert live_rec.reconciliation_passed is True
    assert live_rec.git_index_content_verified is True
    assert live_rec.manifest_content_verified is True
