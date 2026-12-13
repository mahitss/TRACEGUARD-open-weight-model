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

from packages.dataset.audit_v1_5_1 import V1_5_1_IMMUTABLE_FILES, V1_5_IMMUTABLE_FILES
from packages.dataset.github_client import sha256_hex
from packages.dataset.pipeline_v1_5 import HISTORICAL_FILES_TO_PIN
from packages.domain.errors import LeakageDetectedError, SecurityViolationError
from packages.domain.models import HeldOutFreezeArtifact, HeldOutFreezeManifest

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
