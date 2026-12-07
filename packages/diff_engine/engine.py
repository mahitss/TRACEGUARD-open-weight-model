"""High-level deterministic OpenAPI diff engine combining oasdiff and canonical diff."""

from __future__ import annotations

from packages.diff_engine.mapper import detect_description_only_changes, map_oasdiff_changes
from packages.diff_engine.oasdiff_runner import OasdiffRunner
from packages.domain.config import TraceGuardSettings
from packages.domain.models import ChangeCategory, ContractChange, DiffResult, SpecDocument


def diff_specs(
    old_spec: SpecDocument,
    new_spec: SpecDocument,
    *,
    settings: TraceGuardSettings | None = None,
    runner: OasdiffRunner | None = None,
) -> DiffResult:
    """Run verified oasdiff + canonical no-op/prose detection across two SpecDocuments."""
    active_runner = runner or OasdiffRunner(settings=settings)
    raw_changes, bin_sha, version_text, _, _ = active_runner.run_changelog(
        old_spec.normalized_openapi3_spec,
        new_spec.normalized_openapi3_spec,
    )

    changes: list[ContractChange] = map_oasdiff_changes(
        raw_changes,
        old_spec_id=old_spec.spec_id,
        new_spec_id=new_spec.spec_id,
    )

    is_no_op = False
    if not changes:
        if old_spec.canonical_sha256 == new_spec.canonical_sha256:
            is_no_op = True
            changes.append(
                ContractChange(
                    change_id="noop-0001",
                    rule_id="traceguard-no-op",
                    category=ChangeCategory.NO_OP,
                    severity="info",
                    endpoint="global",
                    method="",
                    json_path="$",
                    old_ref=f"{old_spec.spec_id}:$",
                    new_ref=f"{new_spec.spec_id}:$",
                    old_value_summary=old_spec.canonical_sha256[:12],
                    new_value_summary=new_spec.canonical_sha256[:12],
                    message="Canonical specifications are identical (no-op)",
                    analysis_method="canonical_text_diff",
                )
            )
        else:
            changes = detect_description_only_changes(
                old_spec.canonical_spec,
                new_spec.canonical_spec,
                old_spec_id=old_spec.spec_id,
                new_spec_id=new_spec.spec_id,
            )

    breaking_count = sum(1 for c in changes if c.category == ChangeCategory.BREAKING)
    non_breaking_count = sum(1 for c in changes if c.category == ChangeCategory.NON_BREAKING)
    uncertain_count = sum(1 for c in changes if c.category == ChangeCategory.UNCERTAIN)
    description_only_count = sum(
        1 for c in changes if c.category == ChangeCategory.DESCRIPTION_ONLY
    )

    return DiffResult(
        old_spec_sha256=old_spec.canonical_sha256,
        new_spec_sha256=new_spec.canonical_sha256,
        oasdiff_version=version_text,
        oasdiff_binary_sha256=bin_sha,
        changes=changes,
        breaking_count=breaking_count,
        non_breaking_count=non_breaking_count,
        uncertain_count=uncertain_count,
        description_only_count=description_only_count,
        is_no_op=is_no_op,
    )
