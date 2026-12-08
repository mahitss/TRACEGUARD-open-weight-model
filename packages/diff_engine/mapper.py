"""Mapping oasdiff outputs and canonical prose diffs into internal ContractChange models."""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from packages.contracts.normalizer import (
    normalize_exact_path,
    normalize_path_template,
    try_build_operation_identity,
)
from packages.diff_engine.oasdiff_runner import RawOasdiffChange
from packages.domain.models import ChangeCategory, ContractChange

_OP_REMOVED_IDS = frozenset(
    {
        "api-path-removed-with-deprecation",
        "api-path-removed-without-deprecation",
        "api-removed",
        "endpoint-removed",
        "operation-removed",
    }
)
_OP_ADDED_IDS = frozenset(
    {
        "api-added",
        "endpoint-added",
        "operation-added",
        "new-endpoint",
    }
)


def _classify_operation_change_kind(
    *, rule_id: str, path: str, method: str
) -> Literal["REMOVED", "ADDED", "MODIFIED", "MOVED", "NON_OPERATION"]:
    """Classify operation-level delta without inferring unverified moves or replacements."""
    if not path or not method:
        return "NON_OPERATION"
    rid = rule_id.strip().lower()
    if rid in _OP_REMOVED_IDS or rid.startswith("api-path-removed"):
        return "REMOVED"
    if rid in _OP_ADDED_IDS:
        return "ADDED"
    return "MODIFIED"


def _level_to_category(level: int) -> tuple[ChangeCategory, Literal["error", "warn", "info"]]:
    if level >= 3:
        return ChangeCategory.BREAKING, "error"
    if level == 2:
        return ChangeCategory.UNCERTAIN, "warn"
    return ChangeCategory.NON_BREAKING, "info"


def _build_json_path(raw: RawOasdiffChange) -> str:
    if raw.path and raw.operation:
        return f"$.paths.{raw.path}.{raw.operation.lower()}"
    if raw.path:
        return f"$.paths.{raw.path}"
    if raw.section:
        return f"$.{raw.section}"
    return "$"


def map_oasdiff_changes(
    raw_changes: list[RawOasdiffChange],
    *,
    old_spec_id: str,
    new_spec_id: str,
) -> list[ContractChange]:
    """Map validated RawOasdiffChange objects into deterministic ContractChange records."""
    mapped: list[ContractChange] = []
    for idx, item in enumerate(raw_changes, start=1):
        category, severity = _level_to_category(item.level)
        endpoint = (
            f"{item.operation.upper()} {item.path}".strip()
            if item.path
            else item.section or "global"
        )
        json_path = _build_json_path(item)
        old_line = item.baseSource.line if item.baseSource else 1
        new_line = item.revisionSource.line if item.revisionSource else 1
        fp = (
            item.fingerprint
            or hashlib.sha256(f"{item.id}:{endpoint}:{item.text}".encode()).hexdigest()[:12]
        )

        op_identity = (
            try_build_operation_identity(item.operation, item.path)
            if item.path and item.operation
            else None
        )
        raw_path = normalize_exact_path(item.path) if item.path else ""
        norm_path = normalize_path_template(raw_path) if raw_path else ""
        op_kind = _classify_operation_change_kind(
            rule_id=item.id, path=raw_path, method=item.operation
        )

        mapped.append(
            ContractChange(
                change_id=f"chg-{idx:04d}-{fp}",
                rule_id=item.id,
                category=category,
                severity=severity,
                endpoint=endpoint,
                method=item.operation.upper(),
                path=raw_path,
                normalized_path=norm_path,
                operation_identity=op_identity,
                new_operation_identity=None,
                operation_change_kind=op_kind,
                json_path=json_path,
                old_ref=f"{old_spec_id}:{json_path}#L{old_line}" if item.baseSource else "",
                new_ref=f"{new_spec_id}:{json_path}#L{new_line}" if item.revisionSource else "",
                old_value_summary=f"line {old_line}" if item.baseSource else "",
                new_value_summary=f"line {new_line}" if item.revisionSource else "",
                message=item.text,
                analysis_method="oasdiff_deterministic",
            )
        )
    return mapped


def detect_description_only_changes(
    old_spec: dict[str, Any],
    new_spec: dict[str, Any],
    *,
    old_spec_id: str,
    new_spec_id: str,
) -> list[ContractChange]:
    """Detect non-structural text/metadata changes when oasdiff finds zero structural diffs."""
    diffs: list[tuple[str, str, str]] = []
    stack: list[tuple[Any, Any, str]] = [(old_spec, new_spec, "$")]

    while stack:
        o_val, n_val, path = stack.pop()
        if o_val == n_val:
            continue
        if isinstance(o_val, dict) and isinstance(n_val, dict):
            keys = sorted(set(o_val.keys()) | set(n_val.keys()))
            for k in keys:
                child = f"{path}.{k}"
                if k not in o_val:
                    diffs.append((child, "<absent>", str(n_val[k])[:120]))
                elif k not in n_val:
                    diffs.append((child, str(o_val[k])[:120], "<absent>"))
                else:
                    stack.append((o_val[k], n_val[k], child))
        elif isinstance(o_val, list) and isinstance(n_val, list):
            if o_val != n_val:
                diffs.append((path, str(o_val)[:120], str(n_val)[:120]))
        else:
            diffs.append((path, str(o_val)[:120], str(n_val)[:120]))

    changes: list[ContractChange] = []
    for idx, (jpath, old_s, new_s) in enumerate(sorted(diffs)[:50], start=1):
        fp = hashlib.sha256(f"{jpath}:{old_s}:{new_s}".encode()).hexdigest()[:12]
        endpoint = "global"
        if jpath.startswith("$.paths."):
            parts = jpath[len("$.paths.") :].split(".")
            if parts:
                endpoint = parts[0]
        changes.append(
            ContractChange(
                change_id=f"desc-{idx:04d}-{fp}",
                rule_id="traceguard-description-or-metadata-changed",
                category=ChangeCategory.DESCRIPTION_ONLY,
                severity="info",
                endpoint=endpoint,
                method="",
                json_path=jpath,
                old_ref=f"{old_spec_id}:{jpath}",
                new_ref=f"{new_spec_id}:{jpath}",
                old_value_summary=old_s,
                new_value_summary=new_s,
                message=f"Non-structural text/metadata changed at {jpath}",
                analysis_method="canonical_text_diff",
            )
        )
    return changes
