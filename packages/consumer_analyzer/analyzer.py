"""Workspace-level static consumer scanning and contract change matching."""

from __future__ import annotations

import re
from pathlib import Path

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import normalize_path_template
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.models import (
    ConsumerReference,
    ConsumerScanResult,
    ContractChange,
    ReferenceStatus,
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


def _endpoints_match(spec_endpoint: str, consumer_endpoint: str) -> tuple[bool, bool]:
    """Return (exact_or_positional_match, partial_or_dynamic_match)."""
    if not spec_endpoint or not consumer_endpoint:
        return False, False
    if consumer_endpoint == "<dynamic>":
        return False, True

    # Strip HTTP method prefix if present on spec_endpoint ("GET /v1/users/{id}")
    spec_path = spec_endpoint.split(" ", 1)[1] if " " in spec_endpoint else spec_endpoint
    if not spec_path.startswith("/"):
        return False, False

    if consumer_endpoint.startswith("sdk://"):
        # Heuristic match for SDK calls: check if resource token from spec path appears in SDK path
        tokens = [
            t.lower().rstrip("s") for t in spec_path.split("/") if t and not t.startswith("{")
        ]
        sdk_lower = consumer_endpoint.lower()
        return False, any(tok in sdk_lower for tok in tokens if len(tok) >= 3)

    norm_spec = normalize_path_template(spec_path).rstrip("/") or "/"
    norm_cons = normalize_path_template(consumer_endpoint).rstrip("/") or "/"
    if norm_spec == norm_cons:
        return True, False

    # Segment-by-segment check allowing concrete literal IDs to match {param_N}
    s_segs = [s for s in norm_spec.split("/") if s]
    c_segs = [s for s in norm_cons.split("/") if s]
    if len(s_segs) == len(c_segs) and s_segs:
        matched = all(
            (ss == cs) or (ss.startswith("{") and bool(cs)) or (cs.startswith("{") and bool(ss))
            for ss, cs in zip(s_segs, c_segs, strict=True)
        )
        if matched:
            return True, False

    # Suffix/prefix check when consumer stores basePath separately (e.g. /orders vs /v1/orders)
    if norm_spec.endswith(norm_cons) and len(norm_cons) > 1:
        return False, True
    return False, False


def _extract_backtick_identifiers(message: str) -> list[str]:
    ignored = {"200", "201", "400", "404", "GET", "POST", "PUT", "DELETE", "PATCH"}
    return [tok for tok in re.findall(r"`([A-Za-z0-9_.-]+)`", message) if tok not in ignored]


def match_change_to_references(
    change: ContractChange,
    scan_result: ConsumerScanResult,
) -> tuple[ReferenceStatus, list[ConsumerReference], str]:
    """Match a deterministic ContractChange to statically extracted ConsumerReferences."""
    exact_matches: list[ConsumerReference] = []
    possible_matches: list[ConsumerReference] = []
    unsupported_refs = [
        r for r in scan_result.references if r.status == ReferenceStatus.ANALYSIS_UNSUPPORTED
    ]

    for ref in scan_result.references:
        if ref.status == ReferenceStatus.ANALYSIS_UNSUPPORTED:
            continue
        is_exact, is_partial = _endpoints_match(change.endpoint, ref.endpoint_candidate)
        method_compatible = (
            not change.method
            or not ref.http_method
            or ref.http_method == "SDK_CALL"
            or change.method.upper() == ref.http_method.upper()
        )
        if is_exact and method_compatible:
            exact_matches.append(ref)
        elif is_partial and method_compatible:
            possible_matches.append(ref)

    if exact_matches:
        # Refine with parameter / response / body identifier check when applicable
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
                return (
                    ReferenceStatus.CONFIRMED_REFERENCE,
                    field_confirmed,
                    f"Matched endpoint and identifier(s): {sorted(target_ids)}",
                )
        return (
            ReferenceStatus.CONFIRMED_REFERENCE,
            exact_matches,
            "Matched consumer endpoint and HTTP method statically",
        )

    if possible_matches:
        return (
            ReferenceStatus.POSSIBLE_REFERENCE,
            possible_matches,
            "Partial, SDK, or dynamic endpoint match requires manual inspection",
        )

    if unsupported_refs or (scan_result.unsupported_files and scan_result.scanned_files == 0):
        return (
            ReferenceStatus.ANALYSIS_UNSUPPORTED,
            unsupported_refs,
            "Unsupported language files or dynamic metaprogramming prevent static verification",
        )

    return (
        ReferenceStatus.NO_REFERENCE_FOUND,
        [],
        "No static reference found in scanned files (does not prove absence of runtime dependency)",
    )


def analyze_consumer_workspace(
    workspace_dir: Path,
    *,
    consumer_repo_id: str | None = None,
    settings: TraceGuardSettings | None = None,
) -> tuple[ConsumerScanResult, dict[str, str]]:
    """Safely scan a consumer repository directory with Tree-sitter without executing code.

    Returns (ConsumerScanResult, sanitized_files_by_relpath).
    """
    cfg = settings or get_settings()
    repo_id = consumer_repo_id or workspace_dir.name
    references: list[ConsumerReference] = []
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

        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        sec_res = scan_and_redact_secrets(raw_text)
        redacted_secrets += sec_res.findings_count
        clean_text = sec_res.redacted_text
        files_map[rel_path] = clean_text
        scanned_count += 1

        refs = extract_references_from_source(
            clean_text,
            file_path=rel_path,
            language=_EXT_TO_LANG[suffix],
        )
        references.extend(refs)

    return (
        ConsumerScanResult(
            consumer_repo_id=repo_id,
            scanned_files=scanned_count,
            unsupported_files=sorted(unsupported_files),
            redacted_secrets_count=redacted_secrets,
            references=references,
        ),
        files_map,
    )
