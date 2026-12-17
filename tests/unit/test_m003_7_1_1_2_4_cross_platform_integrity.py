"""M003.7.1.1.2.4 Cross-Platform Reproducibility & Integrity Adversarial Tests.

Covers all 15 Phase D verification scenarios in isolated temporary Git repositories:
1. Linux LF checkout (`core.autocrlf=false`, `core.eol=lf`).
2. Windows CRLF checkout (LF index blobs vs CRLF text working tree).
3. `core.autocrlf=true` fresh clone checkout.
4. `core.autocrlf=false` fresh clone checkout.
5. `.gitattributes` overrides (`data/** -text` vs unexpected CRLF mutation inside `data/`).
6. Mixed line endings (tolerates text EOL diffs if LF matches; fails on exact_bytes).
7. Missing final newline fails canonical content verification.
8. Binary classification (exact_bytes outside data/) & corruption / EOL normalization detection.
9. Git index vs working-tree disagreement.
10. Git blob vs manifest disagreement.
11. Symlink index entries (120000) & working-tree symlink rejection.
12. Unmerged index stages (stage 1 / stage 2 conflict).
13. Missing Git objects in .git/objects/.
14. Rollback after mid-publication Step 11 failure.
15. Historical artifact modification attempts (traversal & parity refusal on exact_bytes).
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
    ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES,
    SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    V1_6_1_1_2_1_IMMUTABLE_FILES,
    _determine_artifact_eol_mode,
    _discover_working_tree_symlinks,
    assert_non_historical_write_target,
    atomic_write_text,
    audit_complete_freeze_manifest,
    build_heldout_freeze_manifest,
    reconcile_git_index_and_freeze_manifest,
)
from packages.dataset.github_client import sha256_hex
from packages.dataset.remediation_v1_6_1 import (
    _verify_existing_candidate_json,
    prepare_v1_6_1_1_2_4_freeze_inputs,
    reconcile_v1_6_1_1_2_4_only,
    run_m003_7_1_1_2_4_hardening,
)
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import CompleteFreezeManifest, ManifestCompletenessAuditReport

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


def _build_origin_sandbox(
    root: Path,
    *,
    source_eol: str = "\n",
    include_binary_fixture: bool = False,
) -> Path:
    repo = root / "origin_repo"
    (repo / "packages" / "core").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "data" / "manifests").mkdir(parents=True)
    (repo / "data" / "tracebench").mkdir(parents=True)
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)

    (repo / "packages" / "core" / "mod.py").write_bytes(
        f"VALUE = 1{source_eol}OTHER = 2{source_eol}".encode()
    )
    (repo / "scripts" / "run.py").write_bytes(f"print('ok'){source_eol}".encode())
    (repo / "pyproject.toml").write_bytes(f"[project]{source_eol}name='x'{source_eol}".encode())
    (repo / "uv.lock").write_bytes(f"version = 1{source_eol}".encode())
    (repo / ".gitattributes").write_bytes(
        f"data/** -text{source_eol}fixtures/** -text{source_eol}".encode()
    )
    (repo / ".github" / "workflows" / "ci.yml").write_bytes(f"name: ci{source_eol}".encode())
    if include_binary_fixture:
        (repo / "tests" / "fixtures" / "img_blob.dat").write_bytes(
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x01\x02\x03"
        )

    dev_p = repo / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    test_p = repo / "data" / "tracebench" / "tracebench_test_quarantined_v1_6.jsonl"
    dev_p.write_bytes((json.dumps(_label("case_01", "dev_train")) + "\n").encode("utf-8"))
    test_p.write_bytes((json.dumps(_label("case_02", "test_quarantined")) + "\n").encode("utf-8"))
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
    pred_p.write_bytes(
        (
            json.dumps(
                {
                    "records": [
                        _prediction("case_01", "dev_train"),
                        _prediction("case_02", "test_quarantined"),
                    ]
                },
                indent=2,
            )
            + "\n"
        ).encode("utf-8")
    )

    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@traceguard.local")
    _git(repo, "config", "user.name", "TraceGuard Test")
    # Convert source text CRLF -> LF on commit when simulating Windows core.autocrlf=true origin
    _git(repo, "config", "core.autocrlf", "true" if source_eol == "\r\n" else "false")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base origin sandbox")

    prep = prepare_v1_6_1_1_2_4_freeze_inputs(
        repo_root=repo, bootstrap_resamples=100, include_historical_pins=False
    )
    assert prep["verification_status"] == "NOT_VERIFIED"
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "seal v1.6.1.1.2.4 inputs")
    return repo


def _clone_with_eol(origin: Path, dst: Path, *git_cfg: str) -> Path:
    git_exe = shutil.which("git")
    assert git_exe is not None
    cmd = [git_exe, "clone", "--local", "--no-hardlinks"]
    for cfg in git_cfg:
        cmd.extend(["-c", cfg])
    cmd.extend([str(origin), str(dst)])
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    _git(dst, "config", "user.email", "reviewer@traceguard.local")
    _git(dst, "config", "user.name", "Reviewer")
    return dst


def _run_cli(repo: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{pp}" if pp else str(REPO_ROOT)
    return subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "run_m003_7_1_1_2_4_hardening.py"),
            "--repo-root",
            str(repo),
            "--bootstrap-resamples",
            "100",
            *extra_args,
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_1_to_4_cross_platform_checkouts_pass_diag_and_verify(tmp_path: Path) -> None:
    """Scenarios 1-4: Linux LF, Windows CRLF, autocrlf=true, and autocrlf=false all PASS."""
    # Seal from a Windows CRLF working tree to reproduce the exact cross-OS M-03 condition
    origin = _build_origin_sandbox(tmp_path, source_eol="\r\n", include_binary_fixture=True)

    # 1 & 4: Linux LF checkout (core.autocrlf=false, core.eol=lf)
    clone_linux = _clone_with_eol(
        origin, tmp_path / "linux_lf", "core.autocrlf=false", "core.eol=lf"
    )
    diag_linux = run_m003_7_1_1_2_4_hardening(
        repo_root=clone_linux, bootstrap_resamples=100, diagnostic_only=True
    )
    assert diag_linux["verification_status"] == "PASS"
    assert diag_linux["reconciliation_passed"] is True
    assert diag_linux["certificates_published"] is False

    # Verify CLI --diagnostic-only succeeds cleanly without mutating working tree
    proc_diag = _run_cli(clone_linux, "--diagnostic-only")
    assert proc_diag.returncode == 0
    assert json.loads(proc_diag.stdout)["verification_status"] == "PASS"

    # 2 & 3: Windows CRLF checkout (core.autocrlf=true)
    clone_win_true = _clone_with_eol(
        origin, tmp_path / "win_autocrlf_true", "core.autocrlf=true"
    )
    assert b"\r\n" in (clone_win_true / "packages" / "core" / "mod.py").read_bytes()
    assert b"\x00" in (clone_win_true / "tests" / "fixtures" / "img_blob.dat").read_bytes()
    ver_win = run_m003_7_1_1_2_4_hardening(
        repo_root=clone_win_true, bootstrap_resamples=100, diagnostic_only=False
    )
    assert ver_win["verification_status"] == "PASS"
    assert ver_win["certificates_published"] is True
    assert ver_win["reconciliation_bundle"]["live_reconciliation"][
        "git_index_vs_working_tree_raw_eol_diffs_count"
    ] >= 1

    # 4: autocrlf=false direct verify
    clone_win_false = _clone_with_eol(
        origin, tmp_path / "win_autocrlf_false", "core.autocrlf=false"
    )
    ver_false = run_m003_7_1_1_2_4_hardening(
        repo_root=clone_win_false, bootstrap_resamples=100, diagnostic_only=False
    )
    assert ver_false["verification_status"] == "PASS"
    assert ver_false["certificates_published"] is True


def test_5_and_6_gitattributes_and_mixed_line_endings(tmp_path: Path) -> None:
    """Scenarios 5-6: .gitattributes preserves data/; CRLF transform in data/ fails closed."""
    origin = _build_origin_sandbox(tmp_path, source_eol="\n")
    clone = _clone_with_eol(origin, tmp_path / "clone", "core.autocrlf=true")

    # Data JSONL must stay LF under .gitattributes data/** -text
    dev_jsonl = clone / "data" / "tracebench" / "tracebench_dev_v1_6.jsonl"
    assert b"\r\n" not in dev_jsonl.read_bytes()

    # Scenario 6: Mixed CRLF+LF inside canonical_lf_text source file keeps canonical LF identical
    mod_fp = clone / "packages" / "core" / "mod.py"
    mod_fp.write_bytes(b"VALUE = 1\r\nOTHER = 2\n")
    ok_mixed = reconcile_v1_6_1_1_2_4_only(repo_root=clone, diagnostic_only=True)
    assert ok_mixed["verification_status"] == "PASS"
    assert ok_mixed["reconciliation_passed"] is True

    # Scenario 5/6 fail: Corrupting data/ JSONL with CRLF fails exact_bytes & binary transform
    orig_data = dev_jsonl.read_bytes()
    dev_jsonl.write_bytes(orig_data.replace(b"\n", b"\r\n"))
    comp_bad = audit_complete_freeze_manifest(
        clone / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=clone,
        fail_on_incomplete=False,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert comp_bad.completeness_passed is False
    assert "data/tracebench/tracebench_dev_v1_6.jsonl" in comp_bad.hash_mismatches
    assert (
        "data/tracebench/tracebench_dev_v1_6.jsonl"
        in comp_bad.unexpected_binary_transformations
    )
    with pytest.raises(LeakageDetectedError):
        run_m003_7_1_1_2_4_hardening(repo_root=clone, bootstrap_resamples=100)


def test_7_missing_final_newline_fails_canonical_verification(tmp_path: Path) -> None:
    """Scenario 7: Stripping trailing newline from text source alters canonical_lf_sha256."""
    origin = _build_origin_sandbox(tmp_path, source_eol="\n")
    clone = _clone_with_eol(origin, tmp_path / "clone", "core.autocrlf=false")
    mod_fp = clone / "packages" / "core" / "mod.py"
    mod_fp.write_bytes(mod_fp.read_bytes().rstrip(b"\r\n"))

    rec = reconcile_git_index_and_freeze_manifest(
        clone / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=clone,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rec.verification_status == "FAIL"
    assert rec.reconciliation_passed is False
    assert "packages/core/mod.py" in rec.working_tree_vs_manifest_hash_mismatches
    assert "packages/core/mod.py" in rec.canonical_content_differences


def test_8_binary_classification_and_corruption_detection(tmp_path: Path) -> None:
    """Scenario 8: Binary files outside data/ use exact_bytes and reject EOL or bit corruption."""
    bin_bytes = b"\x89PNG\r\n\x1a\n\x00\x01\x02\r\n"
    mode, is_bin = _determine_artifact_eol_mode("tests/fixtures/img_blob.dat", bin_bytes)
    assert mode == "exact_bytes"
    assert is_bin is True

    origin = _build_origin_sandbox(tmp_path, source_eol="\n", include_binary_fixture=True)
    clone = _clone_with_eol(origin, tmp_path / "clone", "core.autocrlf=false")
    bin_fp = clone / "tests" / "fixtures" / "img_blob.dat"
    orig_bin = bin_fp.read_bytes()

    # Replace \r\n -> \n inside binary file: must flag unexpected_binary_transformations
    bin_fp.write_bytes(orig_bin.replace(b"\r\n", b"\n"))
    rec_eol = reconcile_git_index_and_freeze_manifest(
        clone / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=clone,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rec_eol.verification_status == "FAIL"
    assert "tests/fixtures/img_blob.dat" in rec_eol.unexpected_binary_transformations

    # Arbitrary single-byte flip: must flag canonical/hash mismatch
    bin_fp.write_bytes(orig_bin[:-1] + b"\xff")
    rec_bit = reconcile_git_index_and_freeze_manifest(
        clone / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json",
        repo_root=clone,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
        fail_on_disagreement=False,
    )
    assert rec_bit.verification_status == "FAIL"
    assert "tests/fixtures/img_blob.dat" in rec_bit.working_tree_vs_manifest_hash_mismatches


def test_9_to_13_git_index_and_working_tree_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 9-13: Index/WT diff, blob/manifest diff, symlinks, conflicts, missing object."""
    origin = _build_origin_sandbox(tmp_path, source_eol="\n")
    freeze_rel = "data/manifests/tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json"

    # 9. Git index vs working-tree disagreement
    r9 = _clone_with_eol(origin, tmp_path / "r9", "core.autocrlf=false")
    (r9 / "packages" / "core" / "mod.py").write_text(
        "VALUE = 999\n", encoding="utf-8", newline="\n"
    )
    rec9 = reconcile_git_index_and_freeze_manifest(
        r9 / freeze_rel,
        repo_root=r9,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec9.verification_status == "FAIL"
    assert "packages/core/mod.py" in rec9.git_index_vs_working_tree_content_mismatches
    assert "packages/core/mod.py" in rec9.unstaged_modifications_in_declared_scopes

    # 10. Git blob committed change without updating manifest -> index vs manifest disagreement
    r10 = _clone_with_eol(origin, tmp_path / "r10", "core.autocrlf=false")
    (r10 / "packages" / "core" / "mod.py").write_text(
        "VALUE = 42\n", encoding="utf-8", newline="\n"
    )
    _git(r10, "add", "packages/core/mod.py")
    _git(r10, "commit", "-m", "modify tracked code without manifest update")
    rec10 = reconcile_git_index_and_freeze_manifest(
        r10 / freeze_rel,
        repo_root=r10,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec10.verification_status == "FAIL"
    assert "packages/core/mod.py" in rec10.git_index_vs_manifest_hash_mismatches

    # 11. Symlink index entry (120000) & working-tree symlink rejection helper
    r11 = _clone_with_eol(origin, tmp_path / "r11", "core.autocrlf=false")
    git_exe = shutil.which("git")
    assert git_exe is not None
    sym_blob = subprocess.run(
        [git_exe, "hash-object", "-w", "--stdin"],
        cwd=str(r11),
        input="outside.txt\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    _git(r11, "update-index", "--add", "--cacheinfo", f"120000,{sym_blob},packages/core/sym.py")
    rec11 = reconcile_git_index_and_freeze_manifest(
        r11 / freeze_rel,
        repo_root=r11,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec11.verification_status == "FAIL"
    assert rec11.git_index_content_verified is False
    assert any(
        x.startswith("packages/core/sym.py:120000") for x in rec11.non_regular_git_index_entries
    )

    # Also validate working-tree symlink detection regardless of OS symlink privilege
    r11b = _clone_with_eol(origin, tmp_path / "r11b", "core.autocrlf=false")
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: self.name == "mod.py",
    )
    found_syms = _discover_working_tree_symlinks(
        r11b, excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES
    )
    assert "packages/core/mod.py" in found_syms
    rec11b = reconcile_git_index_and_freeze_manifest(
        r11b / freeze_rel,
        repo_root=r11b,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec11b.verification_status == "FAIL"
    assert "packages/core/mod.py" in rec11b.non_regular_working_tree_entries
    monkeypatch.undo()

    # 12. Unmerged index stage (genuine git merge conflict producing stages 1/2/3)
    r12 = _clone_with_eol(origin, tmp_path / "r12", "core.autocrlf=false")
    default_branch = _git(r12, "rev-parse", "--abbrev-ref", "HEAD").strip()
    _git(r12, "checkout", "-b", "conflict-side")
    (r12 / "packages" / "core" / "mod.py").write_text(
        "VALUE = 101\n", encoding="utf-8", newline="\n"
    )
    _git(r12, "commit", "-am", "side change")
    _git(r12, "checkout", default_branch)
    (r12 / "packages" / "core" / "mod.py").write_text(
        "VALUE = 202\n", encoding="utf-8", newline="\n"
    )
    _git(r12, "commit", "-am", "main change")
    merge_proc = subprocess.run(
        [git_exe, "merge", "conflict-side"],
        cwd=str(r12),
        text=True,
        capture_output=True,
        check=False,
    )
    assert merge_proc.returncode != 0
    rec12 = reconcile_git_index_and_freeze_manifest(
        r12 / freeze_rel,
        repo_root=r12,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec12.verification_status == "FAIL"
    assert "packages/core/mod.py" in rec12.merge_conflict_paths

    # 13. Missing Git object
    r13 = _clone_with_eol(origin, tmp_path / "r13", "core.autocrlf=false")
    missing_oid = "deadbeef" * 5
    _git(r13, "update-index", "--cacheinfo", f"100644,{missing_oid},packages/core/mod.py")
    rec13 = reconcile_git_index_and_freeze_manifest(
        r13 / freeze_rel,
        repo_root=r13,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    )
    assert rec13.verification_status == "FAIL"
    assert "packages/core/mod.py" in rec13.missing_git_objects


def test_14_and_15_rollback_mid_publication_and_historical_protection(tmp_path: Path) -> None:
    """Scenarios 14-15: Mid-commit rollback preserves bytes; 101 historical artifacts protected."""
    origin = _build_origin_sandbox(tmp_path, source_eol="\n")
    clone = _clone_with_eol(origin, tmp_path / "clone", "core.autocrlf=false")

    # Seed pre-existing certificate 1 with custom bytes and trigger mid-publication crash
    cert1 = clone / "data" / "manifests" / "git_manifest_reconciliation_v1_6_1_1_2_4.json"
    cert2 = clone / "data" / "manifests" / "m003_7_1_1_2_4_remediation_summary.json"
    sentinel = b'{\n  "preexisting": "custom-formatting"\n}\n'
    cert1.write_bytes(sentinel)

    def _crash_on_second(target: Path, idx: int) -> None:
        if idx == 1:
            raise RuntimeError("injected cert-2 failure")

    with pytest.raises(RuntimeError, match="injected cert-2 failure"):
        run_m003_7_1_1_2_4_hardening(
            repo_root=clone,
            bootstrap_resamples=100,
            _certificate_commit_hook=_crash_on_second,
        )
    assert cert1.read_bytes() == sentinel
    assert not cert2.exists()
    assert sorted(p.name for p in (clone / "data" / "manifests").glob("*.tmp")) == []

    # Scenario 15: Historical & v1.6.1.1.2.1 protection (all 101 paths) + traversal block
    assert len(ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES) == 101
    assert set(V1_6_1_1_2_1_IMMUTABLE_FILES).issubset(set(ALL_PRESERVED_PRE_M003_7_1_1_2_4_FILES))
    for protected in V1_6_1_1_2_1_IMMUTABLE_FILES:
        with pytest.raises(SecurityViolationError) as exc_ov:
            atomic_write_text(REPO_ROOT / protected, "{}", repo_root=REPO_ROOT)
        assert exc_ov.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"
        with pytest.raises(SecurityViolationError):
            assert_non_historical_write_target(Path(protected), repo_root=REPO_ROOT)

    with pytest.raises(SecurityViolationError) as exc_trav:
        atomic_write_text(
            REPO_ROOT / "data" / "manifests" / ".." / "oracles" / "ora_01.json",
            "{}",
            repo_root=REPO_ROOT,
        )
    assert exc_trav.value.code == "HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN"

    # Parity normalizer MUST refuse when raw_hash_cross_eol_diffs touches an exact_bytes file
    manifest_path = (
        clone / "data" / "manifests" / "tracebench_v1_6_1_1_2_4_complete_freeze_manifest.json"
    )
    manifest_obj = CompleteFreezeManifest.model_validate_json(manifest_path.read_text("utf-8"))
    audit_path = clone / "data" / "manifests" / "manifest_completeness_audit_v1_6_1_1_2_4.json"
    tampered_audit = json.loads(audit_path.read_text("utf-8"))
    tampered_audit["raw_hash_cross_eol_diffs"] = ["data/tracebench/tracebench_dev_v1_6.jsonl"]
    bad_audit_fp = tmp_path / "bad_audit.json"
    bad_audit_fp.write_text(json.dumps(tampered_audit), encoding="utf-8")
    expected_clean = audit_complete_freeze_manifest(
        manifest_path,
        repo_root=clone,
        fail_on_incomplete=False,
        excluded_paths=SELF_REFERENTIAL_V1_6_1_1_2_4_CERTIFICATES,
    ).model_dump(mode="json")
    with pytest.raises(LeakageDetectedError, match="conflicts with computed output"):
        _verify_existing_candidate_json(
            bad_audit_fp,
            expected_clean,
            kind="completeness audit",
            model_cls=ManifestCompletenessAuditReport,
            completeness_manifest=manifest_obj,
        )


def test_live_v1_6_1_1_2_4_and_101_preserved_artifacts() -> None:
    """Live verification of 101 preserved artifacts and sealed v1.6.1.1.2.4 cross-OS gate."""
    manifests = Path("data/manifests")
    summary = json.loads((manifests / "m003_7_1_1_2_4_remediation_summary.json").read_text("utf-8"))
    assert summary["remediation_version"] == "v1.6.1.1.2.4"
    assert summary["parent_remediation_version"] == "v1.6.1.1.2.1"
    assert summary["verification_status"] == "PASS"
    assert summary["git_index_verification_status"] == "PASS"
    assert summary["git_index_reconciliation_passed"] is True
    assert summary["model_training_gate"] == "NO-GO / FROZEN"
    assert summary["m003_8_status"] == "BLOCKED"
    assert summary["recommended_inference_mode"] == "DeterministicOnlyProvider"
    assert summary["budget_spent_inr"] == 0
    assert summary["preserved_pre_m003_7_1_1_2_4_files_verified"] == 101

    for key in (
        "preserved_v1_6_1_file_digests",
        "preserved_v1_6_1_1_file_digests",
        "preserved_v1_6_1_1_1_file_digests",
        "preserved_v1_6_1_1_2_file_digests",
        "preserved_v1_6_1_1_2_1_file_digests",
    ):
        for rel, exp_sha in summary[key].items():
            assert sha256_hex(Path(rel).read_bytes()) == exp_sha

    diag = reconcile_v1_6_1_1_2_4_only(repo_root=Path("."), diagnostic_only=True)
    assert diag["verification_status"] == "PASS"
    assert diag["reconciliation_passed"] is True
    assert diag["certificates_published"] is False
    assert diag["rollback_executed"] is False
    live_rec = diag["live_reconciliation"]
    assert live_rec["unexpected_binary_transformations"] == []
    assert live_rec["non_regular_working_tree_entries"] == []
    assert live_rec["non_regular_git_index_entries"] == []

    full_diag = run_m003_7_1_1_2_4_hardening(
        repo_root=Path("."), bootstrap_resamples=100, diagnostic_only=True
    )
    assert full_diag["verification_status"] == "PASS"
    assert full_diag["reconciliation_passed"] is True
    assert full_diag["certificates_published"] is False
