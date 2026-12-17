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
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    atomic_write_text,
    audit_complete_freeze_manifest,
    build_heldout_freeze_manifest,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.remediation_v1_6_1 import (
    _resolve_execution_mode,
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
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        fail_on_incomplete=True,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert comp.completeness_passed is True

    live_rec = reconcile_git_index_and_freeze_manifest(
        manifests / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=Path("."),
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=True,
    )
    assert live_rec.verification_status == "PASS"
    assert live_rec.reconciliation_passed is True
    assert live_rec.git_index_content_verified is True
    assert live_rec.manifest_content_verified is True


def test_s1_prepare_non_clobbering_identical_conflicting_and_partial_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M003.7.1.1.2.1 S1: Prepare never silently overwrites pre-existing candidates."""
    # Generate golden 4 prepare outputs on repo A
    golden_repo = _init_sandbox_pipeline_repo(tmp_path / "golden", prepare_and_commit=False)
    golden_prep = prepare_v1_6_1_1_2_1_freeze_inputs(
        repo_root=golden_repo, include_historical_pins=False
    )
    assert golden_prep["verification_status"] == "NOT_VERIFIED"
    golden_bytes = {rel: (golden_repo / rel).read_bytes() for rel in _V161121_OUTPUTS[:4]}
    # Mark cluster & indep with distinct but valid timestamps to verify exact byte preservation!
    # Re-running prepare on golden_repo when ALL 4 identical exist preserves all 4 byte-for-byte
    re_prep = prepare_v1_6_1_1_2_1_freeze_inputs(
        repo_root=golden_repo, include_historical_pins=False
    )
    assert re_prep["verification_status"] == "NOT_VERIFIED"
    assert re_prep["certificates_published"] is False
    assert set(re_prep["preserved_existing_candidates"]) == set(_V161121_OUTPUTS[:4])
    assert re_prep["created_candidates"] == []
    for rel in _V161121_OUTPUTS[:4]:
        assert (golden_repo / rel).read_bytes() == golden_bytes[rel]

    # Partial identical subsets on identical base repo copies: preserve existing bytes,
    # create ONLY missing files cleanly.
    subsets = [
        (0,),
        (1,),
        (0, 1),
        (0, 1, 2),
        (0, 1, 2, 3),
    ]
    for idx, subset in enumerate(subsets):
        part_repo = tmp_path / f"part_{idx}"
        shutil.copytree(golden_repo, part_repo)
        for m_i in range(4):
            if m_i not in subset:
                (part_repo / _V161121_OUTPUTS[m_i]).unlink(missing_ok=True)
        user_file = part_repo / "docs" / "unrelated_note.txt"
        user_file.write_bytes(b"unrelated-user-content\n")

        part_prep = prepare_v1_6_1_1_2_1_freeze_inputs(
            repo_root=part_repo, include_historical_pins=False
        )
        assert part_prep["verification_status"] == "NOT_VERIFIED"
        assert part_prep["certificates_published"] is False
        expected_preserved = sorted(_V161121_OUTPUTS[i] for i in subset)
        assert part_prep["preserved_existing_candidates"] == expected_preserved
        for s_i in subset:
            rel = _V161121_OUTPUTS[s_i]
            assert (part_repo / rel).read_bytes() == golden_bytes[rel]
        assert user_file.read_bytes() == b"unrelated-user-content\n"
        assert not (part_repo / _V161121_OUTPUTS[4]).exists()
        assert not (part_repo / _V161121_OUTPUTS[5]).exists()

    # Conflicting pre-existing file for EVERY single one of the 4 candidates -> fail safely
    # with PREPARE_CANDIDATE_CONFLICT, leave conflicting bytes untouched, create ZERO others!
    for c_i in range(4):
        conf_repo = tmp_path / f"conf_{c_i}"
        shutil.copytree(golden_repo, conf_repo)
        for m_i in range(c_i + 1, 4):
            (conf_repo / _V161121_OUTPUTS[m_i]).unlink(missing_ok=True)
        target_rel = _V161121_OUTPUTS[c_i]
        conf_obj = json.loads(golden_bytes[target_rel].decode("utf-8"))
        conf_obj["tampered_conflict_marker"] = "conflict"
        if c_i == 2:
            # Also change a non-extra field in CompleteFreezeManifest so schema passes but differs
            conf_obj["total_frozen_artifacts"] = 0
        elif c_i == 3:
            conf_obj["expected_file_count"] = 0
        bad_bytes = (json.dumps(conf_obj, indent=2) + "\n").encode("utf-8")
        (conf_repo / target_rel).write_bytes(bad_bytes)

        with pytest.raises(LeakageDetectedError) as exc_conf:
            prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=conf_repo, include_historical_pins=False)
        assert exc_conf.value.details["error_code"] == "PREPARE_CANDIDATE_CONFLICT"
        assert (conf_repo / target_rel).read_bytes() == bad_bytes
        for m_i in range(c_i + 1, 4):
            assert not (conf_repo / _V161121_OUTPUTS[m_i]).exists()

    # Partial set ({cluster} pre-existing) + mid-prepare audit failure -> removes ONLY newly
    # created {indep, freeze} while keeping pre-existing {cluster} and user file byte-identical!
    mid_repo = tmp_path / "mid_fail"
    shutil.copytree(golden_repo, mid_repo)
    pre_cluster = _V161121_OUTPUTS[0]
    for m_i in (1, 2, 3):
        (mid_repo / _V161121_OUTPUTS[m_i]).unlink(missing_ok=True)
    extra_user = mid_repo / "docs" / "keep_me.json"
    extra_user.write_bytes(b'{"preserve": true}\n')

    from packages.dataset import remediation_v1_6_1

    def _boom_mid_prepare(*_args: Any, **_kwargs: Any) -> Any:
        raise LeakageDetectedError("Simulated Step 8 failure mid-prepare")

    monkeypatch.setattr(remediation_v1_6_1, "audit_complete_freeze_manifest", _boom_mid_prepare)
    with pytest.raises(LeakageDetectedError, match="Simulated Step 8 failure"):
        prepare_v1_6_1_1_2_1_freeze_inputs(repo_root=mid_repo, include_historical_pins=False)
    assert (mid_repo / pre_cluster).read_bytes() == golden_bytes[pre_cluster]
    assert extra_user.read_bytes() == b'{"preserve": true}\n'
    for rel in _V161121_OUTPUTS[1:]:
        assert not (mid_repo / rel).exists()


def test_s2_explicit_execution_mode_contract_across_wrappers_and_cli(tmp_path: Path) -> None:
    """M003.7.1.1.2.1 S2: Reject all contradictory/unknown modes on helpers, wrappers & CLIs."""
    # Direct contract tests on _resolve_execution_mode()
    assert _resolve_execution_mode(
        mode=None, prepare_uncommitted_outputs=False, diagnostic_only=False
    ) == "verify"
    assert _resolve_execution_mode(
        mode=None, prepare_uncommitted_outputs=True, diagnostic_only=False
    ) == "prepare"
    assert _resolve_execution_mode(
        mode=None, prepare_uncommitted_outputs=False, diagnostic_only=True
    ) == "diagnostic"
    assert _resolve_execution_mode(
        mode="verify", prepare_uncommitted_outputs=False, diagnostic_only=False
    ) == "verify"

    bad_combos: list[tuple[Any, bool, bool]] = [
        ("verify", True, False),
        ("verify", False, True),
        ("verify", True, True),
        ("prepare", False, True),
        ("prepare", True, True),
        ("diagnostic", True, False),
        ("diagnostic", True, True),
        (None, True, True),
        ("unknown_mode", False, False),
        ("", False, False),
        (123, False, False),
    ]
    for mode_val, prep_flag, diag_flag in bad_combos:
        with pytest.raises(SecurityViolationError) as exc_m:
            _resolve_execution_mode(
                mode=mode_val,
                prepare_uncommitted_outputs=prep_flag,
                diagnostic_only=diag_flag,
            )
        assert exc_m.value.code == "INVALID_EXECUTION_MODE"

    # Reject through ALL 4 public wrappers on a sandbox repo (before any files are written)
    repo = _init_sandbox_pipeline_repo(tmp_path / "modes_repo", prepare_and_commit=False)
    for wrapper in (
        run_m003_7_1_1_2_1_hardening,
        run_m003_7_1_1_2_hardening,
        run_m003_7_1_1_1_hardening,
        run_m003_7_1_1_hardening,
    ):
        for mode_val, prep_flag, diag_flag in (
            ("verify", True, False),
            ("verify", False, True),
            ("prepare", False, True),
            ("diagnostic", True, False),
            ("invalid_runtime_mode", False, False),
        ):
            with pytest.raises(SecurityViolationError) as exc_w:
                wrapper(
                    repo_root=repo,
                    include_historical_pins=False,
                    mode=mode_val,
                    prepare_uncommitted_outputs=prep_flag,
                    diagnostic_only=diag_flag,
                )
            assert exc_w.value.code == "INVALID_EXECUTION_MODE"

    # Legacy mode=None calls continue working cleanly via public wrapper
    res_diag = run_m003_7_1_1_2_1_hardening(
        repo_root=repo,
        include_historical_pins=False,
        diagnostic_only=True,
    )
    assert res_diag["mode"] == "diagnostic"
    assert res_diag["verification_status"] == "FAIL"
    assert res_diag["certificates_published"] is False

    # Contradictory CLI flags exit non-zero cleanly
    for cli_script in (
        "scripts/run_m003_7_1_1_2_hardening.py",
        "scripts/run_m003_7_1_1_2_1_hardening.py",
    ):
        for flags in (
            ("--prepare", "--diagnostic-only"),
            ("--prepare", "--reconcile-only"),
            ("--prepare", "--skip-git-verification"),
            ("--reconcile-only", "--diagnostic-only"),
        ):
            bad_cli = _run_cli(cli_script, repo, *flags)
            assert bad_cli.returncode == 1


def test_s3_reconcile_only_diagnostic_truthfulness(tmp_path: Path) -> None:
    """M003.7.1.1.2.1 S3: _reconcile_version_only never lies about rollback_executed or PASS."""
    repo = _init_sandbox_pipeline_repo(tmp_path / "rec_diag", prepare_and_commit=True)
    cert_fp = repo / "data" / "manifests" / "git_manifest_reconciliation_v1_6_1_1_2_1.json"
    sentinel_cert = b'{"existing": "certificate"}\n'
    cert_fp.write_bytes(sentinel_cert)

    # Disabled Git verification in diagnostic_only=True -> NOT_VERIFIED, rollback_executed=False
    diag_disabled = reconcile_v1_6_1_1_2_1_only(
        repo_root=repo,
        require_git_index_verification=False,
        diagnostic_only=True,
    )
    assert diag_disabled["verification_status"] == "NOT_VERIFIED"
    assert diag_disabled["reconciliation_passed"] is False
    assert diag_disabled["certificates_published"] is False
    assert diag_disabled["rollback_executed"] is False
    assert diag_disabled["cleanup_executed"] is False
    assert diag_disabled["rolled_back_paths"] == []
    assert cert_fp.read_bytes() == sentinel_cert

    # Tampered tracked file in diagnostic_only=True -> FAIL, rollback_executed=False, cert preserved
    (repo / "packages" / "core" / "mod.py").write_text(
        "VALUE = 505\n", encoding="utf-8", newline="\n"
    )
    diag_fail = reconcile_v1_6_1_1_2_1_only(
        repo_root=repo,
        require_git_index_verification=True,
        diagnostic_only=True,
    )
    assert diag_fail["verification_status"] == "FAIL"
    assert diag_fail["reconciliation_passed"] is False
    assert diag_fail["certificates_published"] is False
    assert diag_fail["rollback_executed"] is False
    assert diag_fail["cleanup_executed"] is False
    assert cert_fp.read_bytes() == sentinel_cert

    # Historical preserved v1.6.1.1.2 manifest check with diagnostic_only=True
    diag_112 = reconcile_v1_6_1_1_2_only(
        repo_root=repo,
        require_git_index_verification=False,
        diagnostic_only=True,
    )
    assert diag_112["verification_status"] == "NOT_VERIFIED"
    assert diag_112["rollback_executed"] is False
    assert diag_112["certificates_published"] is False
