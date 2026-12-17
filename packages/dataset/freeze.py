"""M003.6 Pre-Evaluation Held-Out Freeze Protocol & Historical Immutability Verifier.

Workstream B requirement:
- Cryptographically freezes dev_train, dev_val, test_quarantined, and referenced
  evidence artifacts BEFORE final v1.6 evaluation runs.
- Fails closed on any post-freeze file mutation, missing artifact, or historical mutation.
"""

from __future__ import annotations

import shutil
import subprocess
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from packages.dataset.audit_v1_5_1 import V1_5_1_IMMUTABLE_FILES, V1_5_IMMUTABLE_FILES
from packages.dataset.github_client import sha256_hex
from packages.dataset.pipeline_v1_5 import HISTORICAL_FILES_TO_PIN
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import (
    CategoryCoverageReport,
    CompleteFreezeArtifact,
    CompleteFreezeManifest,
    GitIndexReconciliationReport,
    HeldOutFreezeArtifact,
    HeldOutFreezeManifest,
    ManifestCompletenessAuditReport,
)

FreezeCategoryLiteral = Literal[
    "analyzer_and_evaluator_code",
    "dataset_construction_and_eval_scripts",
    "runtime_and_dependency_locks",
    "benchmark_fixtures",
    "raw_api_specifications",
    "real_consumer_evidence",
    "sdk_operation_mappings",
    "labels_and_predictions",
]

V1_5_2_NEW_IMMUTABLE_FILES: tuple[str, ...] = (
    "data/manifests/level_c_audit_report_v1_5_2.json",
    "data/manifests/level_d_v2_audit_report_v1_5_2.json",
    "data/manifests/sdk_registry_audit_v1_5_2.json",
    "data/manifests/leakage_audit_v1_5_2.json",
    "data/manifests/m003_5_1_1_readiness_report.json",
)

ALL_HISTORICAL_IMMUTABLE_FILES: tuple[str, ...] = tuple(
    dict.fromkeys(
        [
            *HISTORICAL_FILES_TO_PIN,
            *V1_5_IMMUTABLE_FILES,
            *V1_5_1_IMMUTABLE_FILES,
            *V1_5_2_NEW_IMMUTABLE_FILES,
        ]
    )
)

V1_6_IMMUTABLE_FILES: tuple[str, ...] = (
    "data/tracebench/tracebench_dev_v1_6.jsonl",
    "data/tracebench/tracebench_test_quarantined_v1_6.jsonl",
    "data/manifests/tracebench_v1_6_freeze_manifest.json",
    "data/manifests/tracebench_v1_6_manifest.json",
    "data/manifests/eval_report_v1_6.json",
    "data/manifests/eval_report_v1_6_dev_train.json",
    "data/manifests/eval_report_v1_6_dev_val.json",
    "data/manifests/eval_report_v1_6_test_quarantined.json",
    "data/manifests/evaluation_eligibility_v1_6.json",
    "data/manifests/leakage_audit_v1_6.json",
    "data/manifests/level_c_audit_report_v1_6.json",
    "data/manifests/level_d_v2_audit_report_v1_6.json",
    "data/manifests/sdk_operation_mappings_v1_6.json",
    "data/manifests/sdk_registry_audit_v1_6.json",
    "data/manifests/cross_provider_evidence_audit_v1_6.json",
    "data/manifests/dataset_quality_v1_6.json",
    "data/manifests/m003_6_readiness_report.json",
)

HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES: tuple[str, ...] = tuple(
    dict.fromkeys([*ALL_HISTORICAL_IMMUTABLE_FILES, *V1_6_IMMUTABLE_FILES])
)

V1_6_1_IMMUTABLE_FILES: tuple[str, ...] = (
    "data/manifests/predictions_v1_6_1_frozen_baseline.json",
    "data/manifests/eval_report_v1_6_1_remediated.json",
    "data/manifests/eval_report_v1_6_1_test_quarantined.json",
    "data/manifests/cluster_aware_eval_v1_6_1.json",
    "data/manifests/serverkit_adjudication_v1_6_1.json",
    "data/manifests/independent_eval_v1_6_1.json",
    "data/manifests/m003_7_1_remediation_summary.json",
    "data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json",
    "data/manifests/manifest_completeness_audit_v1_6_1.json",
)

ALL_PRESERVED_PRE_M003_7_1_1_FILES: tuple[str, ...] = tuple(
    dict.fromkeys([*HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES, *V1_6_1_IMMUTABLE_FILES])
)

COMPLETE_FREEZE_CATEGORIES: tuple[FreezeCategoryLiteral, ...] = (
    "analyzer_and_evaluator_code",
    "dataset_construction_and_eval_scripts",
    "runtime_and_dependency_locks",
    "benchmark_fixtures",
    "raw_api_specifications",
    "real_consumer_evidence",
    "sdk_operation_mappings",
    "labels_and_predictions",
)

RUNTIME_LOCK_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "uv.lock",
    ".gitattributes",
    ".github/workflows/ci.yml",
)

SELF_REFERENTIAL_V1_6_1_CERTIFICATES: frozenset[str] = frozenset(
    {
        "data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json",
        "data/manifests/manifest_completeness_audit_v1_6_1.json",
    }
)

SELF_REFERENTIAL_V1_6_1_1_CERTIFICATES: frozenset[str] = frozenset(
    {
        "data/manifests/tracebench_v1_6_1_1_complete_freeze_manifest.json",
        "data/manifests/manifest_completeness_audit_v1_6_1_1.json",
        "data/manifests/git_manifest_reconciliation_v1_6_1_1.json",
    }
)

_IMMUTABLE_PREFIXES: tuple[str, ...] = (
    "data/raw/",
    "data/oracles/",
    "data/artifacts/",
    "data/tracebench/real_oss_",
    "tests/fixtures/",
)


def compute_all_historical_digests(
    repo_root: Path = Path("."),
    paths: Iterable[str] = ALL_HISTORICAL_IMMUTABLE_FILES,
) -> dict[str, str]:
    """Compute SHA-256 digests of every preserved v1.0-v1.5.2 historical benchmark artifact."""
    digests: dict[str, str] = {}
    for rel in paths:
        full = repo_root / rel
        if not full.exists():
            raise FileNotFoundError(f"Expected historical immutable benchmark file missing: {rel}")
        digests[rel] = sha256_hex(full.read_bytes())
    return digests


def _collect_case_files(
    bundle_dir: Path, *, repo_root: Path, split_tag: str
) -> list[HeldOutFreezeArtifact]:
    artifacts: list[HeldOutFreezeArtifact] = []
    if not bundle_dir.exists():
        return artifacts
    for fp in sorted(bundle_dir.rglob("*")):
        if fp.is_file():
            rel = fp.relative_to(repo_root).as_posix()
            raw = fp.read_bytes()
            artifacts.append(
                HeldOutFreezeArtifact(
                    relative_path=rel,
                    sha256=sha256_hex(raw),
                    byte_length=len(raw),
                    split=split_tag,
                )
            )
    return artifacts


def build_heldout_freeze_manifest(
    *,
    dev_jsonl_path: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl_path: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    bundle_v1_6_root: Path = Path("data/tracebench/real_oss_evidence_v1_6"),
    bundle_v1_5_root: Path = Path("data/tracebench/real_oss_evidence_v1_5"),
    repo_root: Path = Path("."),
    output_path: Path | None = Path("data/manifests/tracebench_v1_6_freeze_manifest.json"),
    include_historical_pins: bool = True,
) -> HeldOutFreezeManifest:
    """Create a cryptographic pre-evaluation freeze certificate across splits & bundles."""
    if not dev_jsonl_path.exists() or not test_jsonl_path.exists():
        raise FileNotFoundError(
            "Both v1.6 dev and test_quarantined JSONL files must exist before freeze"
        )

    dev_sha = sha256_hex(dev_jsonl_path.read_bytes())
    test_sha = sha256_hex(test_jsonl_path.read_bytes())
    hist_pins = (
        compute_all_historical_digests(repo_root=repo_root) if include_historical_pins else {}
    )

    frozen_items: list[HeldOutFreezeArtifact] = []
    for p, split_lbl in ((dev_jsonl_path, "dev"), (test_jsonl_path, "test_quarantined")):
        raw = p.read_bytes()
        rel = p.relative_to(repo_root).as_posix() if p.is_relative_to(repo_root) else p.as_posix()
        frozen_items.append(
            HeldOutFreezeArtifact(
                relative_path=rel,
                sha256=sha256_hex(raw),
                byte_length=len(raw),
                split=split_lbl,
            )
        )

    frozen_items.extend(
        _collect_case_files(bundle_v1_6_root, repo_root=repo_root, split_tag="v1_6_bundle")
    )
    frozen_items.extend(
        _collect_case_files(bundle_v1_5_root, repo_root=repo_root, split_tag="v1_5_bundle")
    )

    manifest = HeldOutFreezeManifest(
        freeze_version="v1.6",
        frozen_at=datetime.now(UTC).isoformat(),
        analyzer_code_frozen=True,
        rule_tuning_prohibited=True,
        model_training_gate="NO-GO / FROZEN",
        recommended_inference_mode="DeterministicOnlyProvider",
        dev_records_sha256=dev_sha,
        test_quarantined_sha256=test_sha,
        total_frozen_artifacts=len(frozen_items),
        frozen_artifacts=frozen_items,
        historical_v1_0_to_v1_5_2_pinned=hist_pins,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_heldout_freeze(
    freeze_manifest: HeldOutFreezeManifest | Path,
    *,
    dev_jsonl_path: Path = Path("data/tracebench/tracebench_dev_v1_6.jsonl"),
    test_jsonl_path: Path = Path("data/tracebench/tracebench_test_quarantined_v1_6.jsonl"),
    repo_root: Path = Path("."),
    verify_historical_immutability: bool = True,
) -> tuple[bool, str, str]:
    """Verify every frozen held-out artifact and historical file matches pre-eval hashes.

    Returns (verified_ok, freeze_manifest_sha256, detail_message).
    Raises LeakageDetectedError or SecurityViolationError fail-closed on tamper.
    """
    if isinstance(freeze_manifest, Path):
        if not freeze_manifest.exists():
            raise SecurityViolationError(
                f"Held-out freeze manifest missing at '{freeze_manifest}'",
                code="HELD_OUT_FREEZE_MISSING",
            )
        raw_text = freeze_manifest.read_text(encoding="utf-8")
        manifest_sha = sha256_hex(raw_text.encode("utf-8"))
        manifest = HeldOutFreezeManifest.model_validate_json(raw_text)
    else:
        manifest = freeze_manifest
        manifest_sha = sha256_hex(manifest.model_dump_json(indent=2).encode("utf-8"))

    if not manifest.analyzer_code_frozen or not manifest.rule_tuning_prohibited:
        raise SecurityViolationError(
            "Held-out freeze manifest must lock analyzer rules prior to evaluation",
            code="HELD_OUT_FREEZE_UNLOCKED",
        )

    actual_dev_sha = sha256_hex(dev_jsonl_path.read_bytes()) if dev_jsonl_path.exists() else ""
    actual_test_sha = sha256_hex(test_jsonl_path.read_bytes()) if test_jsonl_path.exists() else ""
    if actual_dev_sha != manifest.dev_records_sha256:
        raise LeakageDetectedError(
            "v1.6 dev split mutated after held-out freeze",
            details={"expected": manifest.dev_records_sha256, "actual": actual_dev_sha},
        )
    if actual_test_sha != manifest.test_quarantined_sha256:
        raise LeakageDetectedError(
            "v1.6 held-out test_quarantined split mutated after freeze",
            details={"expected": manifest.test_quarantined_sha256, "actual": actual_test_sha},
        )

    mismatches: list[str] = []
    for item in manifest.frozen_artifacts:
        fp = repo_root / item.relative_path
        if not fp.exists():
            mismatches.append(f"missing:{item.relative_path}")
            continue
        if sha256_hex(fp.read_bytes()) != item.sha256:
            mismatches.append(f"sha_mismatch:{item.relative_path}")

    if verify_historical_immutability:
        for rel, expected_sha in manifest.historical_v1_0_to_v1_5_2_pinned.items():
            fp = repo_root / rel
            if not fp.exists():
                mismatches.append(f"historical_missing:{rel}")
                continue
            if sha256_hex(fp.read_bytes()) != expected_sha:
                mismatches.append(f"historical_mutated:{rel}")

    if mismatches:
        raise LeakageDetectedError(
            "Held-out freeze or historical benchmark integrity violation",
            details={"mismatches": mismatches[:25], "mismatch_count": len(mismatches)},
        )

    return (
        True,
        manifest_sha,
        f"Verified {manifest.total_frozen_artifacts} frozen artifacts cleanly",
    )


def _normalize_rel_path(path: Path, repo_root: Path) -> str:
    root_res = repo_root.resolve()
    cand_res = path.resolve() if path.is_absolute() else (root_res / path).resolve()
    try:
        return cand_res.relative_to(root_res).as_posix()
    except ValueError:
        return path.as_posix().lstrip("./")


def assert_non_historical_write_target(
    output_path: Path,
    *,
    repo_root: Path = Path("."),
    allow_v1_6_1_overwrite: bool = False,
) -> Path:
    """Block attempts to overwrite immutable historical v1.0-v1.6.1 or raw benchmark files."""
    rel = _normalize_rel_path(output_path, repo_root)
    protected = (
        HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES
        if allow_v1_6_1_overwrite
        else ALL_PRESERVED_PRE_M003_7_1_1_FILES
    )
    if rel in protected or any(
        rel.startswith(prefix) for prefix in _IMMUTABLE_PREFIXES
    ):
        raise SecurityViolationError(
            f"Refusing to overwrite immutable historical benchmark artifact '{rel}'.",
            code="HISTORICAL_ARTIFACT_OVERWRITE_FORBIDDEN",
            details={"target_path": rel},
        )
    return output_path


def _is_ignored_file(path: Path) -> bool:
    return (
        "__pycache__" in path.parts
        or path.suffix in {".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".bin"}
        or path.name.endswith(".tmp")
        or path.name == ".DS_Store"
    )


def _is_raw_spec_file(path: Path) -> bool:
    name_low = path.name.lower()
    if name_low in {"v1.json", "v2.json", "old.json", "new.json"}:
        return True
    return "openapi" in name_low and path.suffix.lower() in {".json", ".yaml", ".yml"}


def _hash_artifact(
    fp: Path, *, rel: str, category: FreezeCategoryLiteral
) -> CompleteFreezeArtifact:
    raw = fp.read_bytes()
    canonical = raw.replace(b"\r\n", b"\n")
    eol_mode: Literal["exact_bytes", "canonical_lf_text"] = (
        "exact_bytes" if rel.startswith("data/") else "canonical_lf_text"
    )
    basis: Literal["raw_sha256", "canonical_lf_sha256"] = (
        "raw_sha256" if eol_mode == "exact_bytes" else "canonical_lf_sha256"
    )
    return CompleteFreezeArtifact(
        relative_path=rel,
        category=category,
        eol_mode=eol_mode,
        raw_sha256=sha256_hex(raw),
        canonical_lf_sha256=sha256_hex(canonical),
        byte_length=len(raw),
        canonical_lf_byte_length=len(canonical),
        verified_hash_basis=basis,
    )


def _walk_tree(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return [p for p in sorted(root.rglob("*")) if p.is_file() and not _is_ignored_file(p)]


def discover_complete_freeze_scope_files(
    repo_root: Path = Path("."),
    *,
    excluded_paths: frozenset[str] = SELF_REFERENTIAL_V1_6_1_CERTIFICATES,
) -> dict[str, FreezeCategoryLiteral]:
    """Partition tracked repository files inside the 8 R1 freeze categories cleanly."""
    discovered: dict[str, FreezeCategoryLiteral] = {}

    def _register(fp: Path, cat: FreezeCategoryLiteral) -> None:
        if _is_ignored_file(fp) or not fp.is_file():
            return
        rel = fp.relative_to(repo_root).as_posix()
        if rel in excluded_paths:
            return
        if rel not in discovered:
            discovered[rel] = cat

    for code_root in (repo_root / "packages", repo_root / "apps"):
        for fp in _walk_tree(code_root):
            _register(fp, "analyzer_and_evaluator_code")

    for fp in _walk_tree(repo_root / "scripts"):
        _register(fp, "dataset_construction_and_eval_scripts")

    for lock_rel in RUNTIME_LOCK_FILES:
        _register(repo_root / lock_rel, "runtime_and_dependency_locks")

    # Tracked raw OpenAPI v1/v2 specifications across fixtures and real evidence trees
    for spec_root in (repo_root / "tests" / "fixtures", repo_root / "data" / "tracebench"):
        for fp in _walk_tree(spec_root):
            if "_sdk_sources" not in fp.parts and _is_raw_spec_file(fp):
                _register(fp, "raw_api_specifications")

    for fix_root in (
        repo_root / "tests" / "fixtures",
        repo_root / "data" / "oracles",
    ):
        for fp in _walk_tree(fix_root):
            _register(fp, "benchmark_fixtures")

    tb_root = repo_root / "data" / "tracebench"
    if tb_root.exists():
        for entry in sorted(tb_root.iterdir()):
            if entry.is_dir() and "_sdk_sources" in entry.name:
                for fp in _walk_tree(entry):
                    _register(fp, "sdk_operation_mappings")
            elif entry.is_dir():
                sdk_sub = entry / "_sdk_sources"
                for fp in _walk_tree(sdk_sub):
                    _register(fp, "sdk_operation_mappings")
                for fp in _walk_tree(entry):
                    if sdk_sub not in fp.parents and fp.parent != sdk_sub:
                        _register(fp, "real_consumer_evidence")

    for fp in _walk_tree(repo_root / "data" / "manifests"):
        if fp.name.startswith("sdk_") and fp.suffix == ".json":
            _register(fp, "sdk_operation_mappings")

    if tb_root.exists():
        for fp in sorted(tb_root.glob("*.jsonl")):
            _register(fp, "labels_and_predictions")
    for fp in _walk_tree(repo_root / "data" / "manifests"):
        _register(fp, "labels_and_predictions")

    return dict(sorted(discovered.items()))


def build_complete_freeze_manifest_v1_6_1(
    *,
    repo_root: Path = Path("."),
    parent_freeze_path: Path | None = Path("data/manifests/tracebench_v1_6_freeze_manifest.json"),
    output_path: Path | None = Path(
        "data/manifests/tracebench_v1_6_1_complete_freeze_manifest.json"
    ),
    include_historical_pins: bool = True,
    freeze_version: str = "v1.6.1",
    parent_freeze_version: str = "v1.6",
    excluded_paths: frozenset[str] = SELF_REFERENTIAL_V1_6_1_CERTIFICATES,
    pinned_paths: tuple[str, ...] = HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES,
) -> CompleteFreezeManifest:
    """Build complete freeze manifest spanning analyzer code, scripts, locks & data."""
    parent_sha = ""
    if parent_freeze_path is not None and parent_freeze_path.exists():
        parent_sha = sha256_hex(parent_freeze_path.read_bytes())

    scope_map = discover_complete_freeze_scope_files(
        repo_root=repo_root,
        excluded_paths=excluded_paths,
    )
    artifacts: list[CompleteFreezeArtifact] = []
    cat_counts: dict[str, int] = {cat: 0 for cat in COMPLETE_FREEZE_CATEGORIES}
    for rel, cat in scope_map.items():
        artifacts.append(_hash_artifact(repo_root / rel, rel=rel, category=cat))
        cat_counts[cat] += 1

    hist_pins: dict[str, str] = {}
    if include_historical_pins:
        hist_pins = compute_all_historical_digests(
            repo_root=repo_root, paths=pinned_paths
        )

    manifest = CompleteFreezeManifest(
        freeze_version=freeze_version,
        parent_freeze_version=parent_freeze_version,
        parent_freeze_manifest_sha256=parent_sha,
        frozen_at=datetime.now(UTC).isoformat(),
        excluded_self_referential_paths=sorted(excluded_paths),
        categories_declared=list(COMPLETE_FREEZE_CATEGORIES),
        category_counts=cat_counts,
        total_frozen_artifacts=len(artifacts),
        artifacts=artifacts,
        historical_v1_0_to_v1_6_pinned=hist_pins,
    )
    if output_path is not None:
        can_bootstrap_new_v161 = freeze_version == "v1.6.1" and not output_path.exists()
        assert_non_historical_write_target(
            output_path,
            repo_root=repo_root,
            allow_v1_6_1_overwrite=can_bootstrap_new_v161,
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            manifest.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return manifest


def audit_complete_freeze_manifest(
    manifest_or_path: CompleteFreezeManifest | Path,
    *,
    repo_root: Path = Path("."),
    output_path: Path | None = None,
    fail_on_incomplete: bool = False,
    excluded_paths: frozenset[str] | None = None,
) -> ManifestCompletenessAuditReport:
    """Audit manifest completeness across expected, discovered & hashed artifacts."""
    if isinstance(manifest_or_path, Path):
        if not manifest_or_path.exists():
            raise SecurityViolationError(
                f"Complete freeze manifest missing at '{manifest_or_path}'.",
                code="COMPLETE_FREEZE_MANIFEST_MISSING",
            )
        raw_bytes = manifest_or_path.read_bytes()
        manifest_sha = sha256_hex(raw_bytes)
        manifest_rel = _normalize_rel_path(manifest_or_path, repo_root)
        manifest = CompleteFreezeManifest.model_validate_json(raw_bytes.decode("utf-8"))
    else:
        manifest = manifest_or_path
        manifest_sha = sha256_hex(manifest.model_dump_json(indent=2).encode("utf-8"))
        manifest_rel = "<in-memory>"

    if not manifest.analyzer_code_frozen or not manifest.rule_tuning_prohibited:
        raise SecurityViolationError(
            "Complete freeze manifest must enforce frozen analyzer code and rules.",
            code="COMPLETE_FREEZE_UNLOCKED",
        )

    effective_excluded = (
        excluded_paths
        if excluded_paths is not None
        else (
            frozenset(manifest.excluded_self_referential_paths)
            if manifest.excluded_self_referential_paths
            else SELF_REFERENTIAL_V1_6_1_CERTIFICATES
        )
    )
    expected_by_path: dict[str, CompleteFreezeArtifact] = {
        a.relative_path: a for a in manifest.artifacts
    }
    discovered_by_path = discover_complete_freeze_scope_files(
        repo_root=repo_root,
        excluded_paths=effective_excluded,
    )

    missing_files = sorted(expected_by_path.keys() - discovered_by_path.keys())
    unexpected_files = sorted(discovered_by_path.keys() - expected_by_path.keys())
    hash_mismatches: list[str] = []
    raw_cross_eol_diffs: list[str] = []
    hashed_paths: set[str] = set()

    for rel in sorted(expected_by_path.keys() & discovered_by_path.keys()):
        expected = expected_by_path[rel]
        actual = _hash_artifact(repo_root / rel, rel=rel, category=discovered_by_path[rel])
        hashed_paths.add(rel)
        if actual.raw_sha256 != expected.raw_sha256:
            raw_cross_eol_diffs.append(rel)
        expected_hash = (
            expected.raw_sha256
            if expected.eol_mode == "exact_bytes"
            else expected.canonical_lf_sha256
        )
        actual_hash = (
            actual.raw_sha256
            if expected.eol_mode == "exact_bytes"
            else actual.canonical_lf_sha256
        )
        if actual_hash != expected_hash:
            hash_mismatches.append(rel)

    hist_mismatches: list[str] = []
    for rel, expected_sha in sorted(manifest.historical_v1_0_to_v1_6_pinned.items()):
        fp = repo_root / rel
        if not fp.exists() or sha256_hex(fp.read_bytes()) != expected_sha:
            hist_mismatches.append(rel)

    category_coverage: dict[str, CategoryCoverageReport] = {}
    for cat in COMPLETE_FREEZE_CATEGORIES:
        cat_exp = {p for p, a in expected_by_path.items() if a.category == cat}
        cat_disc = {p for p, c in discovered_by_path.items() if c == cat}
        cat_miss = sorted(cat_exp - cat_disc)
        cat_unexp = sorted(cat_disc - cat_exp)
        cat_hash = {p for p in hashed_paths if p in cat_exp}
        cat_mism = sorted(p for p in hash_mismatches if p in cat_exp)
        ratio = (
            round(len(cat_hash) / len(cat_disc), 4)
            if cat_disc
            else (1.0 if not cat_exp else 0.0)
        )
        cat_ok = (len(cat_miss) == 0 and len(cat_unexp) == 0 and len(cat_mism) == 0)
        category_coverage[cat] = CategoryCoverageReport(
            category=cat,
            expected_count=len(cat_exp),
            discovered_count=len(cat_disc),
            hashed_count=len(cat_hash),
            missing_files=cat_miss,
            unexpected_files=cat_unexp,
            hash_mismatches=cat_mism,
            coverage_ratio=ratio,
            complete=cat_ok,
        )

    failure_reasons: list[str] = []
    if missing_files:
        failure_reasons.append(f"missing_files={len(missing_files)}")
    if unexpected_files:
        failure_reasons.append(f"unexpected_files={len(unexpected_files)}")
    if hash_mismatches:
        failure_reasons.append(f"hash_mismatches={len(hash_mismatches)}")
    if hist_mismatches:
        failure_reasons.append(f"historical_pin_mismatches={len(hist_mismatches)}")

    report = ManifestCompletenessAuditReport(
        generated_at=datetime.now(UTC).isoformat(),
        manifest_path=manifest_rel,
        manifest_sha256=manifest_sha,
        expected_file_count=len(expected_by_path),
        discovered_file_count=len(discovered_by_path),
        hashed_file_count=len(hashed_paths),
        missing_files=missing_files,
        unexpected_files=unexpected_files,
        hash_mismatches=hash_mismatches,
        raw_hash_cross_eol_diffs=sorted(raw_cross_eol_diffs),
        historical_pins_checked=len(manifest.historical_v1_0_to_v1_6_pinned),
        historical_pin_mismatches=sorted(hist_mismatches),
        category_coverage=category_coverage,
        completeness_passed=len(failure_reasons) == 0,
        failure_reasons=failure_reasons,
    )
    if output_path is not None:
        assert_non_historical_write_target(output_path, repo_root=repo_root)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            report.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    if fail_on_incomplete and not report.completeness_passed:
        raise LeakageDetectedError(
            "Complete v1.6.1 freeze manifest completeness verification failed",
            details={
                "failure_reasons": failure_reasons,
                "missing_files": missing_files[:20],
                "unexpected_files": unexpected_files[:20],
                "hash_mismatches": hash_mismatches[:20],
                "historical_pin_mismatches": hist_mismatches[:20],
            },
        )
    return report


def _classify_rel_path_in_declared_scope(
    rel: str,
    *,
    excluded_paths: frozenset[str],
) -> FreezeCategoryLiteral | None:
    """Return declared freeze category for a repository-relative POSIX path, or None."""
    if rel in excluded_paths:
        return None
    p = Path(rel)
    if _is_ignored_file(p):
        return None
    parts = p.parts
    if not parts:
        return None
    if rel in RUNTIME_LOCK_FILES:
        return "runtime_and_dependency_locks"
    top = parts[0]
    if top in ("packages", "apps"):
        return "analyzer_and_evaluator_code"
    if top == "scripts":
        return "dataset_construction_and_eval_scripts"
    if top == "tests" and len(parts) >= 2 and parts[1] == "fixtures":
        if "_sdk_sources" not in parts and _is_raw_spec_file(p):
            return "raw_api_specifications"
        return "benchmark_fixtures"
    if top == "data" and len(parts) >= 2:
        sub = parts[1]
        if sub == "oracles":
            return "benchmark_fixtures"
        if sub == "tracebench":
            if len(parts) == 3 and p.suffix == ".jsonl":
                return "labels_and_predictions"
            if len(parts) >= 4 and ("_sdk_sources" in parts[2] or "_sdk_sources" in parts):
                return "sdk_operation_mappings"
            if len(parts) >= 4:
                if _is_raw_spec_file(p):
                    return "raw_api_specifications"
                return "real_consumer_evidence"
        if sub == "manifests":
            if p.name.startswith("sdk_") and p.suffix == ".json":
                return "sdk_operation_mappings"
            return "labels_and_predictions"
    return None


def _run_git_path_list(repo_root: Path, args: list[str]) -> list[str]:
    git_exe = shutil.which("git")
    if not git_exe:
        raise SecurityViolationError(
            "Git executable not found in PATH for S3 index reconciliation",
            code="GIT_INDEX_INSPECTION_FAILED",
        )
    proc = subprocess.run(  # noqa: S603
        [git_exe, *args],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SecurityViolationError(
            f"Git index inspection command failed: git {' '.join(args)}",
            code="GIT_INDEX_INSPECTION_FAILED",
            details={"returncode": proc.returncode, "stderr": stderr},
        )
    entries = [chunk.decode("utf-8") for chunk in proc.stdout.split(b"\x00") if chunk]
    return sorted(entries)


def reconcile_git_index_and_freeze_manifest(
    manifest_or_path: CompleteFreezeManifest | Path,
    *,
    repo_root: Path = Path("."),
    git_tracked_paths: Iterable[str] | None = None,
    gitignored_paths: Iterable[str] | None = None,
    excluded_paths: frozenset[str] | None = None,
    output_path: Path | None = None,
    fail_on_disagreement: bool = False,
) -> GitIndexReconciliationReport:
    """S3 three-way reconciliation between Git index, filesystem traversal & freeze manifest."""
    if isinstance(manifest_or_path, Path):
        if not manifest_or_path.exists():
            raise SecurityViolationError(
                f"Complete freeze manifest missing at '{manifest_or_path}'.",
                code="COMPLETE_FREEZE_MANIFEST_MISSING",
            )
        raw_bytes = manifest_or_path.read_bytes()
        manifest_sha = sha256_hex(raw_bytes)
        manifest_rel = _normalize_rel_path(manifest_or_path, repo_root)
        manifest = CompleteFreezeManifest.model_validate_json(raw_bytes.decode("utf-8"))
    else:
        manifest = manifest_or_path
        manifest_sha = sha256_hex(manifest.model_dump_json(indent=2).encode("utf-8"))
        manifest_rel = "<in-memory>"

    eff_excluded = (
        excluded_paths
        if excluded_paths is not None
        else (
            frozenset(manifest.excluded_self_referential_paths)
            if manifest.excluded_self_referential_paths
            else SELF_REFERENTIAL_V1_6_1_CERTIFICATES
        )
    )

    if git_tracked_paths is not None:
        tracked_list = sorted(set(git_tracked_paths))
        git_src = "caller_supplied_git_index"
    else:
        tracked_list = _run_git_path_list(repo_root, ["ls-files", "-z"])
        git_src = "git ls-files -z"

    if gitignored_paths is not None:
        raw_ignored = sorted(set(gitignored_paths))
    elif (repo_root / ".git").exists():
        raw_ignored = _run_git_path_list(
            repo_root, ["ls-files", "--others", "--ignored", "--exclude-standard", "-z"]
        )
    else:
        raw_ignored = []

    tool_env_prefixes = (".venv/", "venv/", ".mypy_cache/", ".pytest_cache/", ".ruff_cache/")
    ignored_list = [
        p for p in raw_ignored if not p.startswith(tool_env_prefixes)
    ]

    git_in_scope: dict[str, FreezeCategoryLiteral] = {}
    git_outside: list[str] = []
    for rel in tracked_list:
        cat = _classify_rel_path_in_declared_scope(rel, excluded_paths=eff_excluded)
        if cat is not None:
            git_in_scope[rel] = cat
        elif rel not in eff_excluded:
            git_outside.append(rel)

    outside_top_counts: Counter[str] = Counter()
    for rel in git_outside:
        p = Path(rel)
        if len(p.parts) >= 2 and p.parts[0] == "tests":
            outside_top_counts[f"tests/{p.parts[1]}"] += 1
        elif len(p.parts) >= 2:
            outside_top_counts[p.parts[0]] += 1
        else:
            outside_top_counts["<repo_root>"] += 1

    fs_in_scope = discover_complete_freeze_scope_files(
        repo_root=repo_root,
        excluded_paths=eff_excluded,
    )
    tracked_set = set(tracked_list)
    fs_set = set(fs_in_scope.keys())
    git_scope_set = set(git_in_scope.keys())
    manifest_map = {a.relative_path: a for a in manifest.artifacts}
    manifest_set = set(manifest_map.keys())

    untracked_in_scope = sorted(fs_set - tracked_set)
    git_missing_fs = sorted(git_scope_set - fs_set)
    git_missing_manifest = sorted(git_scope_set - manifest_set)
    manifest_missing_git = sorted(manifest_set - tracked_set)
    manifest_missing_fs = sorted(manifest_set - fs_set)
    fs_unexpected_manifest = sorted(fs_set - manifest_set)

    hash_mismatches: list[str] = []
    for rel in sorted(manifest_set & fs_set):
        exp = manifest_map[rel]
        actual = _hash_artifact(repo_root / rel, rel=rel, category=fs_in_scope[rel])
        exp_h = exp.raw_sha256 if exp.eol_mode == "exact_bytes" else exp.canonical_lf_sha256
        act_h = actual.raw_sha256 if exp.eol_mode == "exact_bytes" else actual.canonical_lf_sha256
        if exp_h != act_h:
            hash_mismatches.append(rel)

    cat_cmp: dict[str, dict[str, int]] = {}
    cat_mismatches: list[str] = []
    for cat in COMPLETE_FREEZE_CATEGORIES:
        g_n = sum(1 for c in git_in_scope.values() if c == cat)
        f_n = sum(1 for c in fs_in_scope.values() if c == cat)
        m_n = sum(1 for a in manifest_map.values() if a.category == cat)
        cat_cmp[cat] = {"git_tracked": g_n, "filesystem": f_n, "manifest": m_n}
        if not (g_n == f_n == m_n):
            cat_mismatches.append(f"{cat}:git={g_n},fs={f_n},man={m_n}")

    reasons: list[str] = []
    if untracked_in_scope:
        reasons.append(f"untracked_in_declared_scopes={len(untracked_in_scope)}")
    if git_missing_fs:
        reasons.append(f"git_tracked_missing_from_filesystem={len(git_missing_fs)}")
    if git_missing_manifest:
        reasons.append(f"git_tracked_in_scope_missing_from_manifest={len(git_missing_manifest)}")
    if manifest_missing_git:
        reasons.append(f"manifest_missing_from_git_index={len(manifest_missing_git)}")
    if manifest_missing_fs:
        reasons.append(f"manifest_missing_from_filesystem={len(manifest_missing_fs)}")
    if fs_unexpected_manifest:
        reasons.append(f"filesystem_unexpected_vs_manifest={len(fs_unexpected_manifest)}")
    if hash_mismatches:
        reasons.append(f"manifest_hash_mismatches={len(hash_mismatches)}")
    if cat_mismatches:
        reasons.append(f"category_count_mismatches={len(cat_mismatches)}")

    report = GitIndexReconciliationReport(
        generated_at=datetime.now(UTC).isoformat(),
        manifest_path=manifest_rel,
        manifest_version=manifest.freeze_version,
        manifest_sha256=manifest_sha,
        declared_scope_note=(
            "This manifest intentionally covers the 8 declared benchmark/code/lock categories "
            f"({len(git_in_scope)} tracked files) and explicitly excludes docs, unit/integration "
            f"tests, and repo root docs ({len(git_outside)} tracked files outside declared scopes) "
            "as well as gitignored local caches/DBs."
        ),
        categories_declared=list(COMPLETE_FREEZE_CATEGORIES),
        git_index_source=git_src,
        git_tracked_total_count=len(tracked_list),
        git_tracked_in_declared_scopes_count=len(git_in_scope),
        git_tracked_outside_declared_scopes_count=len(git_outside),
        git_tracked_outside_top_level_counts=dict(sorted(outside_top_counts.items())),
        filesystem_in_declared_scopes_count=len(fs_in_scope),
        manifest_artifacts_count=len(manifest_map),
        intentionally_excluded_self_referential=sorted(eff_excluded),
        intentionally_excluded_gitignored_count=len(ignored_list),
        intentionally_excluded_gitignored_sample=ignored_list[:30],
        untracked_files_in_declared_scopes=untracked_in_scope,
        git_tracked_missing_from_filesystem=git_missing_fs,
        git_tracked_in_scope_missing_from_manifest=git_missing_manifest,
        manifest_missing_from_git_index=manifest_missing_git,
        manifest_missing_from_filesystem=manifest_missing_fs,
        filesystem_unexpected_vs_manifest=fs_unexpected_manifest,
        manifest_hash_mismatches=hash_mismatches,
        category_git_vs_manifest_counts=cat_cmp,
        reconciliation_passed=len(reasons) == 0,
        failure_reasons=reasons,
    )
    if output_path is not None:
        assert_non_historical_write_target(output_path, repo_root=repo_root)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            report.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    if fail_on_disagreement and not report.reconciliation_passed:
        raise LeakageDetectedError(
            "Git-index vs filesystem vs freeze-manifest reconciliation failed",
            details={
                "failure_reasons": reasons,
                "untracked_files_in_declared_scopes": untracked_in_scope[:20],
                "git_tracked_in_scope_missing_from_manifest": git_missing_manifest[:20],
                "manifest_missing_from_git_index": manifest_missing_git[:20],
                "manifest_hash_mismatches": hash_mismatches[:20],
            },
        )
    return report


