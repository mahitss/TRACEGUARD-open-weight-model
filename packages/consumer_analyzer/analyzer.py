"""Workspace-level static consumer scanning and contract change matching."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packages.consumer_analyzer.ast_extractor import (
    extract_semantic_consumer_artifacts,
)
from packages.contracts.normalizer import (
    is_placeholder_only_path,
    match_operation_paths,
    normalize_path_template,
    paths_match_ignoring_method,
    try_build_operation_identity,
)
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.models import (
    ConsumerReference,
    ConsumerScanResult,
    ContractChange,
    OperationIdentity,
    ReferenceStatus,
    RequestParameterUsage,
    ResolvedRequestExpression,
    ResponsePropertyUsage,
    SdkOperationMappingEntry,
)
from packages.security.archive import iter_safe_workspace_files
from packages.security.secrets import scan_and_redact_secrets

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}

_UNSUPPORTED_CODE_EXTS = frozenset(
    {".go", ".java", ".kt", ".rs", ".rb", ".php", ".cs", ".swift", ".c", ".cpp"}
)


@dataclass(frozen=True)
class OperationMatchResult:
    """Structured operation-level match audit output between ContractChange and consumer refs."""

    status: ReferenceStatus
    matched_refs: list[ConsumerReference]
    reason: str
    method_mismatch_skipped_refs: list[ConsumerReference]
    ambiguous_refs: list[ConsumerReference]
    unsupported_refs: list[ConsumerReference]
    duplicate_refs_deduped: int = 0


def _change_operation_identity(change: ContractChange) -> OperationIdentity | None:
    if change.operation_identity is not None:
        return change.operation_identity
    raw_path = change.path.strip()
    if not raw_path:
        raw_path = (
            change.endpoint.split(" ", 1)[1].strip()
            if " " in change.endpoint
            else change.endpoint.strip()
        )
    if not change.method.strip() or not raw_path.startswith("/"):
        return None
    return try_build_operation_identity(change.method, raw_path)


def _endpoints_match(
    spec_endpoint: str,
    consumer_endpoint: str,
    *,
    server_base_paths: Sequence[str] = (),
) -> tuple[bool, bool]:
    """Return (exact_or_server_prefix_match, partial_or_dynamic_match)."""
    if not spec_endpoint or not consumer_endpoint:
        return False, False
    if consumer_endpoint == "<dynamic>":
        return False, True

    spec_path = spec_endpoint.split(" ", 1)[1] if " " in spec_endpoint else spec_endpoint
    if not spec_path.startswith("/"):
        return False, False

    if consumer_endpoint.startswith("sdk://"):
        tokens = [
            t.lower().rstrip("s") for t in spec_path.split("/") if t and not t.startswith("{")
        ]
        sdk_lower = consumer_endpoint.lower()
        return False, any(tok in sdk_lower for tok in tokens if len(tok) >= 3)

    kind = paths_match_ignoring_method(
        spec_path, consumer_endpoint, server_base_paths=server_base_paths
    )
    if kind in ("EXACT", "SERVER_PREFIX_EXACT"):
        return True, False
    if kind == "SUFFIX_POSSIBLE":
        return False, True

    norm_spec = normalize_path_template(spec_path).rstrip("/") or "/"
    norm_cons = normalize_path_template(consumer_endpoint).rstrip("/") or "/"
    s_segs = [s for s in norm_spec.split("/") if s]
    c_segs = [s for s in norm_cons.split("/") if s]
    if is_placeholder_only_path(norm_cons) or (
        len(s_segs) == len(c_segs)
        and any(
            cs.startswith("{") and not ss.startswith("{")
            for ss, cs in zip(s_segs, c_segs, strict=True)
        )
    ):
        return False, False
    return False, False


def _extract_backtick_identifiers(message: str) -> list[str]:
    ignored = {"200", "201", "400", "404", "GET", "POST", "PUT", "DELETE", "PATCH"}
    return [tok for tok in re.findall(r"`([A-Za-z0-9_.-]+)`", message) if tok not in ignored]


def match_change_to_operations(
    change: ContractChange,
    scan_result: ConsumerScanResult,
    *,
    server_base_paths: Sequence[str] = (),
    sdk_registry: list[SdkOperationMappingEntry] | None = None,
    spec_dict: dict[str, Any] | None = None,
) -> OperationMatchResult:
    """Match a ContractChange to ConsumerReferences enforcing exact operation identity."""
    exact_matches: list[ConsumerReference] = []
    possible_matches: list[ConsumerReference] = []
    method_mismatch_skipped: list[ConsumerReference] = []
    ambiguous_refs: list[ConsumerReference] = []
    unsupported_refs: list[ConsumerReference] = []

    seen_ref_keys: set[tuple[str, int, int, str, str]] = set()
    unique_refs: list[ConsumerReference] = []
    dup_count = 0
    for ref in scan_result.references:
        rk = (
            ref.file_path,
            ref.start_line,
            ref.end_line,
            ref.http_method,
            ref.endpoint_candidate,
        )
        if rk in seen_ref_keys:
            dup_count += 1
            continue
        seen_ref_keys.add(rk)
        unique_refs.append(ref)

    spec_op = _change_operation_identity(change)
    if spec_op is None:
        meta_unsupported = [
            r
            for r in unique_refs
            if (
                r.status == ReferenceStatus.ANALYSIS_UNSUPPORTED
                and r.method_confidence != "UNSUPPORTED"
            )
        ]
        if meta_unsupported or (scan_result.unsupported_files and scan_result.scanned_files == 0):
            return OperationMatchResult(
                status=ReferenceStatus.ANALYSIS_UNSUPPORTED,
                matched_refs=meta_unsupported,
                reason=(
                    "Unsupported language files or dynamic metaprogramming "
                    "prevent static verification"
                ),
                method_mismatch_skipped_refs=[],
                ambiguous_refs=[],
                unsupported_refs=meta_unsupported,
                duplicate_refs_deduped=dup_count,
            )
        return OperationMatchResult(
            status=ReferenceStatus.NO_REFERENCE_FOUND,
            matched_refs=[],
            reason="Non-operation contract metadata change does not map directly to HTTP calls",
            method_mismatch_skipped_refs=[],
            ambiguous_refs=[],
            unsupported_refs=[],
            duplicate_refs_deduped=dup_count,
        )

    for ref in unique_refs:
        if ref.status == ReferenceStatus.ANALYSIS_UNSUPPORTED:
            if ref.method_confidence == "UNSUPPORTED":
                p_rel = paths_match_ignoring_method(
                    spec_op.path, ref.endpoint_candidate, server_base_paths=server_base_paths
                )
                if p_rel != "NONE" or ref.endpoint_candidate == "<dynamic>":
                    unsupported_refs.append(ref)
            else:
                unsupported_refs.append(ref)
            continue

        ref_op = ref.operation_identity or (
            try_build_operation_identity(ref.http_method, ref.endpoint_candidate)
            if ref.method_confidence in ("EXACT", "DEFAULTED")
            and ref.path_confidence in ("EXACT", "TEMPLATE")
            and not ref.is_ambiguous
            else None
        )
        if ref_op is not None:
            p_kind = paths_match_ignoring_method(
                spec_op.path, ref_op.path, server_base_paths=server_base_paths
            )
            if ref_op.method != spec_op.method:
                if p_kind != "NONE":
                    method_mismatch_skipped.append(ref)
                continue
            op_kind = match_operation_paths(spec_op, ref_op, server_base_paths=server_base_paths)
            if op_kind in ("EXACT", "SERVER_PREFIX_EXACT"):
                exact_matches.append(ref)
            elif op_kind == "SUFFIX_POSSIBLE":
                possible_matches.append(ref)
                ambiguous_refs.append(ref)
            continue

        # Ambiguous / dynamic / SDK reference handling (resolves ONLY with verified registry)
        if ref.endpoint_candidate.startswith("sdk://"):
            if sdk_registry:
                from packages.dataset.sdk_registry import resolve_sdk_call_with_registry

                sdk_res = resolve_sdk_call_with_registry(
                    ref.endpoint_candidate,
                    sdk_registry,
                    spec_dict=spec_dict,
                )
                if sdk_res.resolved and sdk_res.operation_identity is not None:
                    sdk_op = sdk_res.operation_identity
                    p_kind = paths_match_ignoring_method(
                        spec_op.path, sdk_op.path, server_base_paths=server_base_paths
                    )
                    if sdk_op.method != spec_op.method:
                        if p_kind != "NONE":
                            method_mismatch_skipped.append(ref)
                        continue
                    op_kind = match_operation_paths(
                        spec_op, sdk_op, server_base_paths=server_base_paths
                    )
                    if op_kind in ("EXACT", "SERVER_PREFIX_EXACT"):
                        exact_matches.append(ref)
                        continue
                    if op_kind == "SUFFIX_POSSIBLE":
                        possible_matches.append(ref)
                        ambiguous_refs.append(ref)
                        continue
                    continue
                if sdk_res.mapping_status.value in ("AMBIGUOUS", "DOCUMENTED_UNVERIFIED"):
                    possible_matches.append(ref)
                    ambiguous_refs.append(ref)
                    continue
            _, is_partial = _endpoints_match(
                change.endpoint, ref.endpoint_candidate, server_base_paths=server_base_paths
            )
            if is_partial:
                possible_matches.append(ref)
                ambiguous_refs.append(ref)
            continue

        if (
            ref.method_confidence in ("EXACT", "DEFAULTED")
            and ref.http_method.upper() != spec_op.method
        ):
            method_mismatch_skipped.append(ref)
            continue

        _, is_partial = _endpoints_match(
            change.endpoint, ref.endpoint_candidate, server_base_paths=server_base_paths
        )
        exact_path_only = paths_match_ignoring_method(
            spec_op.path, ref.endpoint_candidate, server_base_paths=server_base_paths
        )
        if is_partial or exact_path_only != "NONE":
            possible_matches.append(ref)
            ambiguous_refs.append(ref)

    if exact_matches:
        target_ids = set(_extract_backtick_identifiers(change.message))
        if target_ids:
            field_confirmed: list[ConsumerReference] = []
            for ref in exact_matches:
                surface = set(
                    ref.path_params
                    + ref.query_params
                    + ref.request_body_fields
                    + ref.response_fields
                )
                if surface & target_ids:
                    field_confirmed.append(ref)
            if field_confirmed:
                return OperationMatchResult(
                    status=ReferenceStatus.CONFIRMED_REFERENCE,
                    matched_refs=field_confirmed,
                    reason=(
                        f"Matched operation {spec_op.canonical_key} and "
                        f"identifier(s): {sorted(target_ids)}"
                    ),
                    method_mismatch_skipped_refs=method_mismatch_skipped,
                    ambiguous_refs=ambiguous_refs,
                    unsupported_refs=unsupported_refs,
                    duplicate_refs_deduped=dup_count,
                )
        return OperationMatchResult(
            status=ReferenceStatus.CONFIRMED_REFERENCE,
            matched_refs=exact_matches,
            reason=f"Matched consumer operation {spec_op.canonical_key} statically",
            method_mismatch_skipped_refs=method_mismatch_skipped,
            ambiguous_refs=ambiguous_refs,
            unsupported_refs=unsupported_refs,
            duplicate_refs_deduped=dup_count,
        )

    if possible_matches:
        return OperationMatchResult(
            status=ReferenceStatus.POSSIBLE_REFERENCE,
            matched_refs=possible_matches,
            reason="Ambiguous, dynamic, or SDK reference cannot verify exact operation identity",
            method_mismatch_skipped_refs=method_mismatch_skipped,
            ambiguous_refs=ambiguous_refs,
            unsupported_refs=unsupported_refs,
            duplicate_refs_deduped=dup_count,
        )

    if unsupported_refs or (scan_result.unsupported_files and scan_result.scanned_files == 0):
        return OperationMatchResult(
            status=ReferenceStatus.ANALYSIS_UNSUPPORTED,
            matched_refs=unsupported_refs,
            reason=(
                "Unsupported language files, unsupported HTTP verbs, or dynamic "
                "metaprogramming prevent static verification"
            ),
            method_mismatch_skipped_refs=method_mismatch_skipped,
            ambiguous_refs=ambiguous_refs,
            unsupported_refs=unsupported_refs,
            duplicate_refs_deduped=dup_count,
        )

    reason_no = (
        f"No matching consumer reference for {spec_op.canonical_key} "
        f"(excluded {len(method_mismatch_skipped)} same-path different-method call(s))"
        if method_mismatch_skipped
        else (
            "No static reference found in scanned files "
            "(does not prove absence of runtime dependency)"
        )
    )
    return OperationMatchResult(
        status=ReferenceStatus.NO_REFERENCE_FOUND,
        matched_refs=[],
        reason=reason_no,
        method_mismatch_skipped_refs=method_mismatch_skipped,
        ambiguous_refs=ambiguous_refs,
        unsupported_refs=unsupported_refs,
        duplicate_refs_deduped=dup_count,
    )


def match_change_to_references(
    change: ContractChange,
    scan_result: ConsumerScanResult,
    *,
    server_base_paths: Sequence[str] = (),
) -> tuple[ReferenceStatus, list[ConsumerReference], str]:
    """Match a deterministic ContractChange to statically extracted ConsumerReferences."""
    res = match_change_to_operations(change, scan_result, server_base_paths=server_base_paths)
    return res.status, res.matched_refs, res.reason


def analyze_consumer_workspace(
    workspace_dir: Path,
    *,
    consumer_repo_id: str | None = None,
    settings: TraceGuardSettings | None = None,
    resolve_wrappers: bool = False,
    extra_sdk_names: frozenset[str] = frozenset(),
) -> tuple[ConsumerScanResult, dict[str, str]]:
    """Safely scan a consumer repository directory with Tree-sitter without executing code.

    Returns (ConsumerScanResult, sanitized_files_by_relpath).
    """
    cfg = settings or get_settings()
    repo_id = consumer_repo_id or workspace_dir.name
    references: list[ConsumerReference] = []
    resolved_requests: list[ResolvedRequestExpression] = []
    response_usages: list[ResponsePropertyUsage] = []
    request_params: list[RequestParameterUsage] = []
    resource_warnings: list[str] = []
    unsupported_files: list[str] = []
    files_map: dict[str, str] = {}
    scanned_count = 0
    redacted_secrets = 0

    for rel_path, file_path in iter_safe_workspace_files(
        workspace_dir,
        max_files=cfg.max_archive_files,
        max_total_bytes=cfg.max_archive_bytes,
    ):
        suffix = file_path.suffix.lower()
        if suffix in _UNSUPPORTED_CODE_EXTS:
            unsupported_files.append(rel_path)
            continue
        if suffix not in _EXT_TO_LANG:
            continue

        file_size = file_path.stat().st_size
        if file_size > cfg.max_consumer_file_bytes:
            unsupported_files.append(rel_path)
            resource_warnings.append(
                f"Skipped '{rel_path}': file size {file_size} exceeds "
                f"max_consumer_file_bytes={cfg.max_consumer_file_bytes}"
            )
            continue

        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        sec_res = scan_and_redact_secrets(raw_text)
        redacted_secrets += sec_res.findings_count
        clean_text = sec_res.redacted_text
        files_map[rel_path] = clean_text
        scanned_count += 1

        refs, reqs, resps, prms, ast_warns = extract_semantic_consumer_artifacts(
            clean_text,
            file_path=rel_path,
            language=_EXT_TO_LANG[suffix],
            max_ast_nodes=cfg.max_ast_nodes,
            max_ast_depth=cfg.max_ast_depth,
            max_resolution_depth=cfg.max_resolution_depth,
            resolve_wrappers=resolve_wrappers,
            extra_sdk_names=extra_sdk_names,
        )
        references.extend(refs)
        resolved_requests.extend(reqs)
        response_usages.extend(resps)
        request_params.extend(prms)
        resource_warnings.extend(ast_warns)

    return (
        ConsumerScanResult(
            consumer_repo_id=repo_id,
            scanned_files=scanned_count,
            unsupported_files=sorted(unsupported_files),
            redacted_secrets_count=redacted_secrets,
            references=references,
            resolved_requests=resolved_requests,
            response_usages=response_usages,
            request_parameter_usages=request_params,
            resource_warnings=resource_warnings,
        ),
        files_map,
    )
