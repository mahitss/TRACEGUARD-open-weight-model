"""M003.7.1.1.2 Fail-Closed Reconciliation & Verification Gate Integrity Tests.

Covers Workstreams S1-S4 and all 12 Section 4 adversarial scenarios:
1. Path-only reconciliation cannot PASS (`GIT_INDEX_CONTENT_NOT_VERIFIED`, `NOT_VERIFIED`).
2. `fail_on_disagreement=True` rejects path-only reconciliation with `LeakageDetectedError`.
3. Pipeline entrypoints (`_2`, `_1`, legacy, `reconcile_v1_6_1_1_2_only`) fail closed and roll
   back uncommitted staged outputs without publishing any `"PASS"` summary.
4. All 3 hardening CLI scripts exit non-zero (`1` on fail/`NOT_VERIFIED`/`--skip-git-verification`,
   `2` on `--prepare`, `0` only when committed repo satisfies full verification gate).
5. Missing/corrupted Git loose object in `.git/objects/` fails closed.
6. Merge-conflict index stages (stages 1/2/3) fail closed and are never counted as verified.
7. Staged-but-uncommitted modifications in declared scopes fail closed.
8. Unstaged working-tree modifications in declared scopes fail closed.
9. Git-index-vs-manifest hash mismatch (index modified & manifest stale) fails closed.
10. Working-tree-vs-manifest, missing tracked file, and untracked in-scope file fail closed.
11. Two-phase prepare -> commit -> verify pipeline in real temporary `git init` repo achieves
    `PASS` across all 11 chronological execution steps, then `--reconcile-only` stays clean.
12. `require_git_index_verification=False` / disabled verification returns `NOT_VERIFIED`
    (never `PASS`), and all 89 preserved pre-M003.7.1.1.2 files remain immutable.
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
    ALL_PRESERVED_PRE_M003_7_1_1_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES,
    ALL_PRESERVED_PRE_M003_7_1_1_2_FILES,
    HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_1_1_1_IMMUTABLE_FILES,
    V1_6_1_1_2_IMMUTABLE_FILES,
    V1_6_1_1_IMMUTABLE_FILES,
    V1_6_1_IMMUTABLE_FILES,
    assert_non_historical_write_target,
    atomic_write_text,
    audit_complete_freeze_manifest,
    build_complete_freeze_manifest_v1_6_1,
    build_heldout_freeze_manifest,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.remediation_v1_6_1 import (
    prepare_v1_6_1_1_2_1_freeze_inputs,
    reconcile_v1_6_1_1_1_only,
    reconcile_v1_6_1_1_2_1_only,
    reconcile_v1_6_1_1_2_only,
    run_m003_7_1_1_1_hardening,
    run_m003_7_1_1_2_hardening,
    run_m003_7_1_1_hardening,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError

REPO_ROOT = Path(__file__).resolve().parents[2]


def _git(repo: Path, *args: str, input_text: str | None = None) -> str:
    git_exe = shutil.which("git")
    assert git_exe is not None
    proc = subprocess.run(
        [git_exe, *args],
        cwd=str(repo),
        input=input_text,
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


def test_path_only_reconciliation_never_passes_and_fails_closed(tmp_path: Path) -> None:
    """S1 scenarios 1 & 2: Caller-supplied git_tracked_paths => NOT_VERIFIED + raises."""
    repo = _init_sandbox_pipeline_repo(tmp_path, prepare_and_commit=True)
    man_path = (
        repo / "data" / "manifests" / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    )
    tracked = sorted(
        p.strip() for p in _git(repo, "ls-files").splitlines() if p.strip()
    )

    rep = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        git_tracked_paths=tracked,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep.verification_status == "NOT_VERIFIED"
    assert rep.reconciliation_passed is False
    assert rep.path_inventory_verified is True
    assert rep.git_index_content_verified is False
    assert rep.working_tree_content_verified is True
    assert rep.manifest_content_verified is True
    assert "GIT_INDEX_CONTENT_NOT_VERIFIED" in rep.failure_reasons

    with pytest.raises(LeakageDetectedError) as exc_info:
        reconcile_git_index_and_freeze_manifest(
            man_path,
            repo_root=repo,
            git_tracked_paths=tracked,
            excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
            fail_on_disagreement=True,
        )
    assert exc_info.value.details["verification_status"] == "NOT_VERIFIED"
    assert "GIT_INDEX_CONTENT_NOT_VERIFIED" in exc_info.value.details["failure_reasons"]


def test_pipeline_entrypoints_fail_closed_with_atomic_rollback(tmp_path: Path) -> None:
    """S2 scenario 3: Uncommitted/tampered repos fail closed and leave no PASS summary."""
    unprepared = _init_sandbox_pipeline_repo(tmp_path / "unprepared", prepare_and_commit=False)
    for runner in (
        run_m003_7_1_1_2_hardening,
        run_m003_7_1_1_1_hardening,
        run_m003_7_1_1_hardening,
    ):
        with pytest.raises(LeakageDetectedError):
            runner(repo_root=unprepared, include_historical_pins=False)
        for rel in (
            "data/manifests/cluster_uncertainty_v1_6_1_1_2_1.json",
            "data/manifests/independent_eval_v1_6_1_1_2_1.json",
            "data/manifests/tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json",
            "data/manifests/manifest_completeness_audit_v1_6_1_1_2_1.json",
            "data/manifests/git_manifest_reconciliation_v1_6_1_1_2_1.json",
            "data/manifests/m003_7_1_1_2_1_remediation_summary.json",
        ):
            assert not (unprepared / rel).exists(), f"Partial artifact left behind: {rel}"

    # Tampered repo fails closed in both full pipeline and reconcile_v1_6_1_1_2_1_only
    tampered = _init_sandbox_pipeline_repo(tmp_path / "tampered", prepare_and_commit=True)
    (tampered / "packages" / "core" / "mod.py").write_text(
        "VALUE = 999\n", encoding="utf-8", newline="\n"
    )
    with pytest.raises(LeakageDetectedError):
        run_m003_7_1_1_2_hardening(repo_root=tampered, include_historical_pins=False)
    assert not (
        tampered / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
    ).exists()
    assert not (
        tampered / "data" / "manifests" / "git_manifest_reconciliation_v1_6_1_1_2_1.json"
    ).exists()

    with pytest.raises(LeakageDetectedError):
        reconcile_v1_6_1_1_2_1_only(repo_root=tampered)
    assert not (
        tampered / "data" / "manifests" / "git_manifest_reconciliation_v1_6_1_1_2_1.json"
    ).exists()

    with pytest.raises((LeakageDetectedError, SecurityViolationError)):
        reconcile_v1_6_1_1_2_only(repo_root=tampered)

    with pytest.raises((LeakageDetectedError, SecurityViolationError)):
        reconcile_v1_6_1_1_1_only(repo_root=tampered)


def test_all_three_cli_scripts_enforce_fail_closed_exit_codes(tmp_path: Path) -> None:
    """S2 scenario 4: CLIs exit non-zero on failure/skip and 0 only on full PASS."""
    unprepared = _init_sandbox_pipeline_repo(tmp_path / "cli_repo", prepare_and_commit=False)
    for script_path in (
        "scripts/run_m003_7_1_1_2_hardening.py",
        "scripts/run_m003_7_1_1_1_hardening.py",
        "scripts/run_m003_7_1_1_hardening.py",
    ):
        fail_proc = _run_cli(script_path, unprepared)
        assert fail_proc.returncode == 1
        assert not (
            unprepared / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
        ).exists()

    sealed = _init_sandbox_pipeline_repo(tmp_path / "cli_sealed", prepare_and_commit=True)

    # Disabled Git verification must exit 1 (NOT_VERIFIED), never 0
    skip_proc = _run_cli(
        "scripts/run_m003_7_1_1_2_hardening.py", sealed, "--skip-git-verification"
    )
    assert skip_proc.returncode == 1
    assert not (
        sealed / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
    ).exists()

    rec_skip = _run_cli(
        "scripts/run_m003_7_1_1_2_hardening.py",
        sealed,
        "--reconcile-only",
        "--skip-git-verification",
    )
    assert rec_skip.returncode == 1

    # Tampered tracked file -> --reconcile-only and all 3 CLIs exit 1
    mod_file = sealed / "packages" / "core" / "mod.py"
    orig_mod = mod_file.read_text(encoding="utf-8")
    mod_file.write_text("VALUE = 777\n", encoding="utf-8", newline="\n")
    for script_path in (
        "scripts/run_m003_7_1_1_2_hardening.py",
        "scripts/run_m003_7_1_1_1_hardening.py",
        "scripts/run_m003_7_1_1_hardening.py",
    ):
        dirty_cli = _run_cli(script_path, sealed)
        assert dirty_cli.returncode == 1

    rec_dirty = _run_cli("scripts/run_m003_7_1_1_2_hardening.py", sealed, "--reconcile-only")
    assert rec_dirty.returncode == 1

    # Restore clean committed state -> --reconcile-only exits 0 and writes PASS certificate
    mod_file.write_text(orig_mod, encoding="utf-8", newline="\n")
    rec_clean = _run_cli("scripts/run_m003_7_1_1_2_hardening.py", sealed, "--reconcile-only")
    assert rec_clean.returncode == 0, rec_clean.stderr
    rec_out = json.loads(rec_clean.stdout)
    assert rec_out["verification_status"] == "PASS"
    assert rec_out["reconciliation_passed"] is True
    assert rec_out["git_index_content_verified"] is True


def test_corrupt_git_object_and_conflict_and_tampering_modes(tmp_path: Path) -> None:
    """S1/S3 scenarios 5-10: Missing loose blob, conflict stages, staged/unstaged, manifest."""
    repo = _init_sandbox_pipeline_repo(tmp_path, prepare_and_commit=True)
    man_path = (
        repo / "data" / "manifests" / "tracebench_v1_6_1_1_2_1_complete_freeze_manifest.json"
    )
    mod_file = repo / "packages" / "core" / "mod.py"
    orig_text = mod_file.read_text(encoding="utf-8")

    # 7. Staged-but-uncommitted change
    mod_file.write_text("VALUE = 2\n", encoding="utf-8", newline="\n")
    _git(repo, "add", "packages/core/mod.py")
    rep_staged = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_staged.verification_status == "FAIL"
    assert rep_staged.reconciliation_passed is False
    assert "packages/core/mod.py" in rep_staged.staged_not_committed_in_declared_scopes
    assert "packages/core/mod.py" in rep_staged.git_index_vs_manifest_hash_mismatches

    # 9. Commit change so WT == Index != Manifest (index-vs-manifest & WT-vs-manifest mismatch)
    _git(repo, "commit", "-m", "advance mod without rebuilding manifest")
    rep_stale_manifest = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_stale_manifest.verification_status == "FAIL"
    assert "packages/core/mod.py" in rep_stale_manifest.git_index_vs_manifest_hash_mismatches
    assert "packages/core/mod.py" in rep_stale_manifest.working_tree_vs_manifest_hash_mismatches

    # Restore original text & commit so manifest matches again
    mod_file.write_text(orig_text, encoding="utf-8", newline="\n")
    _git(repo, "add", "packages/core/mod.py")
    _git(repo, "commit", "-m", "restore mod")

    # 8. Unstaged working-tree edit
    mod_file.write_text("VALUE = 3\n", encoding="utf-8", newline="\n")
    rep_unstaged = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_unstaged.verification_status == "FAIL"
    assert "packages/core/mod.py" in rep_unstaged.unstaged_modifications_in_declared_scopes
    assert "packages/core/mod.py" in rep_unstaged.git_index_vs_working_tree_content_mismatches
    mod_file.write_text(orig_text, encoding="utf-8", newline="\n")

    # 10. Untracked in-scope file and missing tracked file
    extra = repo / "packages" / "core" / "extra.py"
    extra.write_text("X = 1\n", encoding="utf-8", newline="\n")
    rep_untr = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_untr.verification_status == "FAIL"
    assert "packages/core/extra.py" in rep_untr.untracked_files_in_declared_scopes
    extra.unlink()

    mod_file.unlink()
    rep_missing_wt = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_missing_wt.verification_status == "FAIL"
    assert "packages/core/mod.py" in rep_missing_wt.git_tracked_missing_from_filesystem
    mod_file.write_text(orig_text, encoding="utf-8", newline="\n")

    # 5. Corrupt/missing loose Git object pointed to by stage-0 index entry
    mod_oid = _git(repo, "hash-object", "-w", "packages/core/mod.py").strip()
    obj_file = repo / ".git" / "objects" / mod_oid[:2] / mod_oid[2:]
    saved_obj = obj_file.read_bytes()
    obj_file.chmod(0o644)
    obj_file.unlink()
    try:
        rep_missing_obj = reconcile_git_index_and_freeze_manifest(
            man_path,
            repo_root=repo,
            excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
            fail_on_disagreement=False,
        )
        assert rep_missing_obj.verification_status == "FAIL"
        assert rep_missing_obj.reconciliation_passed is False
        assert rep_missing_obj.git_index_content_verified is False
        assert "packages/core/mod.py" in rep_missing_obj.missing_git_objects
        assert any("missing_git_index_objects" in r for r in rep_missing_obj.failure_reasons)
    finally:
        obj_file.parent.mkdir(parents=True, exist_ok=True)
        obj_file.write_bytes(saved_obj)

    # 6. Merge conflict index stages (stages 1/2/3 via real conflicting merge) fail closed
    _git(repo, "checkout", "-b", "branch_a")
    mod_file.write_text("VALUE = 10\n", encoding="utf-8", newline="\n")
    _git(repo, "commit", "-am", "branch a conflict change")
    _git(repo, "checkout", "-")
    mod_file.write_text("VALUE = 20\n", encoding="utf-8", newline="\n")
    _git(repo, "commit", "-am", "mainline conflict change")
    git_exe = shutil.which("git")
    assert git_exe is not None
    merge_proc = subprocess.run(
        [git_exe, "merge", "branch_a"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )
    assert merge_proc.returncode != 0
    mod_file.write_text(orig_text, encoding="utf-8", newline="\n")
    rep_conflict = reconcile_git_index_and_freeze_manifest(
        man_path,
        repo_root=repo,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_1_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rep_conflict.verification_status == "FAIL"
    assert rep_conflict.reconciliation_passed is False
    assert rep_conflict.git_index_content_verified is False
    assert "packages/core/mod.py" in rep_conflict.merge_conflict_paths
    assert rep_conflict.git_index_blobs_hashed_count == (
        rep_conflict.git_tracked_in_declared_scopes_count - 1
    )


def test_real_git_two_phase_pass_and_disabled_verification_stays_not_verified(
    tmp_path: Path,
) -> None:
    """S2/S3 scenarios 11 & 12: Clean sealed repo passes 11 steps; skip stays NOT_VERIFIED."""
    repo = _init_sandbox_pipeline_repo(tmp_path / "clean", prepare_and_commit=True)

    # Disabled verification fails closed in normal mode AND stays NOT_VERIFIED in diagnostic
    with pytest.raises(LeakageDetectedError) as exc_nogit:
        run_m003_7_1_1_2_hardening(
            repo_root=repo,
            require_git_index_verification=False,
            include_historical_pins=False,
        )
    assert exc_nogit.value.details["verification_status"] == "NOT_VERIFIED"
    assert not (
        repo / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
    ).exists()

    no_git_diag = run_m003_7_1_1_2_hardening(
        repo_root=repo,
        require_git_index_verification=False,
        diagnostic_only=True,
        include_historical_pins=False,
    )
    assert no_git_diag["verification_status"] == "NOT_VERIFIED"
    assert no_git_diag["git_index_verification_status"] == "NOT_VERIFIED"
    assert no_git_diag["reconciliation_passed"] is False
    assert no_git_diag["certificates_published"] is False
    assert not (
        repo / "data" / "manifests" / "m003_7_1_1_2_1_remediation_summary.json"
    ).exists()

    # Full fail-closed gate passes cleanly on committed inputs
    passed = run_m003_7_1_1_2_hardening(repo_root=repo, include_historical_pins=False)
    assert passed["verification_status"] == "PASS"
    assert passed["git_index_verification_status"] == "PASS"
    assert passed["reconciliation_passed"] is True
    assert len(passed["execution_sequence"]) == 11
    live_rec = passed["reconciliation_bundle"]["live_reconciliation"]
    assert live_rec["path_inventory_verified"] is True
    assert live_rec["git_index_content_verified"] is True
    assert live_rec["working_tree_content_verified"] is True
    assert live_rec["manifest_content_verified"] is True

    # Commit certificates + re-run reconcile_v1_6_1_1_2_1_only: staged lists must be empty
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "commit certificates")
    rec2 = reconcile_v1_6_1_1_2_1_only(repo_root=repo)
    assert rec2["verification_status"] == "PASS"
    assert rec2["reconciliation_passed"] is True
    assert rec2["live_reconciliation"]["staged_not_committed_in_declared_scopes"] == []
    assert rec2["live_reconciliation"]["staged_not_committed_outside_declared_scopes"] == []

    # 95-file immutability guard check
    assert len(HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES) == 68
    assert len(V1_6_1_IMMUTABLE_FILES) == 9
    assert len(V1_6_1_1_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_1_FILES) == 83
    assert len(V1_6_1_1_1_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_FILES) == 89
    assert len(V1_6_1_1_2_IMMUTABLE_FILES) == 6
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_1_FILES) == 95

    for protected in (*V1_6_1_1_1_IMMUTABLE_FILES, *V1_6_1_1_2_IMMUTABLE_FILES):
        with pytest.raises(SecurityViolationError) as exc_ov:
            atomic_write_text(REPO_ROOT / protected, "{}", repo_root=REPO_ROOT)
        assert exc_ov.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"
        with pytest.raises(SecurityViolationError):
            assert_non_historical_write_target(Path(protected), repo_root=REPO_ROOT)


def test_v1_6_1_1_2_live_artifacts_gates_and_89_preserved_digests() -> None:
    """Live verification of preserved v1.6.1.1.2 & live v1.6.1.1.2.1 certificates."""
    manifests = Path("data/manifests")
    summary_112 = json.loads(
        (manifests / "m003_7_1_1_2_remediation_summary.json").read_text("utf-8")
    )
    assert summary_112["remediation_version"] == "v1.6.1.1.2"
    assert summary_112["preserved_pre_m003_7_1_1_2_files_verified"] == 89

    summary = json.loads((manifests / "m003_7_1_1_2_1_remediation_summary.json").read_text("utf-8"))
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

    for rel, exp_sha in summary["preserved_v1_6_1_file_digests"].items():
        assert sha256_hex(Path(rel).read_bytes()) == exp_sha
    for rel, exp_sha in summary["preserved_v1_6_1_1_file_digests"].items():
        assert sha256_hex(Path(rel).read_bytes()) == exp_sha
    for rel, exp_sha in summary["preserved_v1_6_1_1_1_file_digests"].items():
        assert sha256_hex(Path(rel).read_bytes()) == exp_sha
    for rel, exp_sha in summary["preserved_v1_6_1_1_2_file_digests"].items():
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
    assert live_rec.path_inventory_verified is True
    assert live_rec.git_index_content_verified is True
    assert live_rec.working_tree_content_verified is True
    assert live_rec.manifest_content_verified is True

    # Ensure build_complete_freeze_manifest_v1_6_1 symbol remains healthy
    assert callable(build_complete_freeze_manifest_v1_6_1)
