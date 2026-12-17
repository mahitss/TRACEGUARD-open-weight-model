"""M003.6 Pre-Evaluation Held-Out Freeze Protocol & Historical Immutability Verifier.

Workstream B requirement:
- Cryptographically freezes dev_train, dev_val, test_quarantined, and referenced
  evidence artifacts BEFORE final v1.6 evaluation runs.
- Fails closed on any post-freeze file mutation, missing artifact, or historical mutation.
"""

from __future__ import annotations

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
) -> Path:
    """Block attempts to overwrite immutable historical v1.0-v1.6 files or raw benchmark inputs."""
    rel = _normalize_rel_path(output_path, repo_root)
    if rel in HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES or any(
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
) -> CompleteFreezeManifest:
    """Build complete R1 freeze manifest spanning analyzer code, scripts, locks & data."""
    parent_sha = ""
    if parent_freeze_path is not None and parent_freeze_path.exists():
        parent_sha = sha256_hex(parent_freeze_path.read_bytes())

    scope_map = discover_complete_freeze_scope_files(repo_root=repo_root)
    artifacts: list[CompleteFreezeArtifact] = []
    cat_counts: dict[str, int] = {cat: 0 for cat in COMPLETE_FREEZE_CATEGORIES}
    for rel, cat in scope_map.items():
        artifacts.append(_hash_artifact(repo_root / rel, rel=rel, category=cat))
        cat_counts[cat] += 1

    hist_pins: dict[str, str] = {}
    if include_historical_pins:
        hist_pins = compute_all_historical_digests(
            repo_root=repo_root, paths=HISTORICAL_V1_0_TO_V1_6_IMMUTABLE_FILES
        )

    manifest = CompleteFreezeManifest(
        freeze_version="v1.6.1",
        parent_freeze_version="v1.6",
        parent_freeze_manifest_sha256=parent_sha,
        frozen_at=datetime.now(UTC).isoformat(),
        excluded_self_referential_paths=sorted(SELF_REFERENTIAL_V1_6_1_CERTIFICATES),
        categories_declared=list(COMPLETE_FREEZE_CATEGORIES),
        category_counts=cat_counts,
        total_frozen_artifacts=len(artifacts),
        artifacts=artifacts,
        historical_v1_0_to_v1_6_pinned=hist_pins,
    )
    if output_path is not None:
        assert_non_historical_write_target(output_path, repo_root=repo_root)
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
) -> ManifestCompletenessAuditReport:
    """Audit R1 manifest completeness across expected, discovered & hashed artifacts."""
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

    expected_by_path: dict[str, CompleteFreezeArtifact] = {
        a.relative_path: a for a in manifest.artifacts
    }
    discovered_by_path = discover_complete_freeze_scope_files(repo_root=repo_root)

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

