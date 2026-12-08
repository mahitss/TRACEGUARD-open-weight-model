"""Independent auditing and strict Level-D parity remediation (M003.2.1 & M003.2.1.1 H-08)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TypeGuard

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import normalize_path_template
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.miner import (
    _EXT_TO_TS_LANG,
    _ref_matches_operation,
    _spec_has_operation,
    has_secrets_or_pii,
    match_consumer_ref_to_spec_endpoint,
    sha256_hex,
)
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerReference,
    GroundTruthEvidence,
    GroundTruthStatus,
    MigrationAuditEntry,
    MigrationEvidenceAuditReport,
    MigrationMapping,
    RealConsumerBenchmarkRecord,
    ReferenceStatus,
)

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")

FileFetcher = Callable[[str, str, str], bytes | None]


def _is_strict_int(value: Any) -> TypeGuard[int]:
    """Return True iff value is an int (never a bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _norm_path(path: str) -> str:
    stripped = path.strip()
    if not stripped:
        return ""
    return normalize_path_template(stripped).rstrip("/") or "/"


def _read_cached_blob(
    cache_dir: Path | None, *, repo_slug: str, commit_sha: str, file_path: str
) -> bytes | None:
    """Read locally cached GitHub file bytes if present (100% offline, never hits network)."""
    if cache_dir is None or not cache_dir.exists() or not _HEX_40_RE.match(commit_sha.strip()):
        return None
    norm_path = file_path.lstrip("/")
    sha_l = commit_sha.strip().lower()
    key = hashlib.sha256(f"{repo_slug}@{sha_l}:{norm_path}".encode()).hexdigest()[:20]
    cached = cache_dir / f"{repo_slug.replace('/', '_')}__{sha_l[:12]}__{key}.bin"
    if cached.exists():
        return cached.read_bytes()
    return None


def _fetch_pinned_bytes(
    *,
    cache_dir: Path | None,
    file_fetcher: FileFetcher | None,
    repo_slug: str,
    commit_sha: str,
    file_path: str,
) -> bytes | None:
    """Resolve pinned file bytes from injected offline fetcher or local cache directory."""
    if not _HEX_40_RE.match(commit_sha):
        return None
    if file_fetcher is not None:
        fetched = file_fetcher(repo_slug, commit_sha, file_path)
        if fetched is not None:
            return fetched
    return _read_cached_blob(
        cache_dir, repo_slug=repo_slug, commit_sha=commit_sha, file_path=file_path
    )


def _is_migration_record_payload(raw: dict[str, Any]) -> bool:
    """Return True if a record or candidate payload asserts or references migration evidence."""
    ev = raw.get("ground_truth_evidence")
    ev_dict = ev if isinstance(ev, dict) else {}
    return bool(
        str(raw.get("migration_commit") or "").strip()
        or str(raw.get("migration_evidence_url") or "").strip()
        or str(raw.get("ground_truth_status") or "") == GroundTruthStatus.CONFIRMED_MIGRATION.value
        or str(raw.get("label_provenance") or "") == "real_source_migration_verified"
        or str(ev_dict.get("evidence_level_achieved") or "") == "A_B_D_MIGRATION"
        or "mig" in str(raw.get("record_id") or "").lower()
    )


def _is_migration_candidate_payload(raw: dict[str, Any]) -> bool:
    cid = str(raw.get("candidate_id") or "").lower()
    reason = str(raw.get("reason") or "").lower()
    return "mig" in cid or "migration" in reason or "a_b_d_migration" in reason


def _spec_diff_confirms_old_op_impact(
    old_spec_dict: dict[str, Any],
    new_spec_dict: dict[str, Any],
    *,
    method: str,
    path: str,
) -> bool:
    """Confirm old vs new pinned specs show a contract change or operation evolution."""
    if not old_spec_dict or not new_spec_dict or old_spec_dict == new_spec_dict:
        return False
    if not _spec_has_operation(new_spec_dict, method=method, path=path):
        return True
    norm_target = _norm_path(path)
    want_m = method.strip().lower()
    old_paths = old_spec_dict.get("paths") or {}
    new_paths = new_spec_dict.get("paths") or {}
    for raw_p, item in old_paths.items():
        if _norm_path(str(raw_p)) == norm_target and isinstance(item, dict):
            old_op = item.get(want_m)
            for new_raw_p, new_item in new_paths.items():
                if _norm_path(str(new_raw_p)) == norm_target and isinstance(new_item, dict):
                    return new_item.get(want_m) != old_op
    return old_spec_dict != new_spec_dict


def _validate_stored_ref_lines(
    *,
    label: str,
    start_val: Any,
    end_val: Any,
    require_present: bool,
    total_lines: int | None,
    matched_refs: list[ConsumerReference],
) -> tuple[bool, list[str]]:
    """Validate stored reference line ranges against bounds and verified AST matches."""
    reasons: list[str] = []
    if start_val is None and end_val is None:
        if require_present:
            reasons.append(f"missing {label}_line_start/end for A_B_D_MIGRATION claim")
            return False, reasons
        return True, reasons

    if not _is_strict_int(start_val) or not _is_strict_int(end_val):
        reasons.append(f"non-integer {label}_line_start/end ({start_val}, {end_val})")
        return False, reasons

    start_i = int(start_val)
    end_i = int(end_val)
    if start_i < 1 or end_i < start_i:
        reasons.append(f"invalid {label} line range {start_i}-{end_i}")
        return False, reasons

    if total_lines is not None and end_i > total_lines:
        reasons.append(
            f"{label} line range {start_i}-{end_i} exceeds source line count ({total_lines})"
        )
        return False, reasons

    if matched_refs and not any(
        r.start_line <= start_i <= end_i <= r.end_line for r in matched_refs
    ):
        reasons.append(
            f"{label} line range {start_i}-{end_i} does not match any verified AST reference"
        )
        return False, reasons

    return True, reasons


def _collect_contradictions(
    *,
    raw_record: dict[str, Any],
    raw_ev: dict[str, Any],
    mapping_obj: MigrationMapping | None,
    ast_target: str,
    mig_commit: str,
    computed_before_sha: str,
    computed_after_sha: str,
    after_bytes_present: bool,
) -> list[str]:
    """Detect conflicting evidence metadata across record, mapping, and evidence fields."""
    contradictions: list[str] = []
    mig_url = str(raw_record.get("migration_evidence_url") or "").strip().lower()
    if mig_url and _HEX_40_RE.match(mig_commit) and mig_commit not in mig_url:
        contradictions.append(
            f"migration_evidence_url does not reference pinned migration_commit {mig_commit[:12]}"
        )

    if mapping_obj is not None:
        if ast_target and _norm_path(ast_target) != _norm_path(mapping_obj.old_operation_path):
            contradictions.append(
                f"ast_matched_endpoint '{ast_target}' contradicts mapping old_operation_path "
                f"'{mapping_obj.old_operation_path}'"
            )
        ev_map_id = str(raw_ev.get("migration_mapping_id") or "").strip()
        if ev_map_id and ev_map_id != mapping_obj.mapping_id:
            contradictions.append(
                f"evidence migration_mapping_id '{ev_map_id}' contradicts mapping "
                f"'{mapping_obj.mapping_id}'"
            )
        for ev_key, map_val, is_path in (
            ("old_operation_method", mapping_obj.old_operation_method, False),
            ("old_operation_path", mapping_obj.old_operation_path, True),
            ("new_operation_method", mapping_obj.new_operation_method, False),
            ("new_operation_path", mapping_obj.new_operation_path, True),
        ):
            ev_raw = str(raw_ev.get(ev_key) or "").strip()
            if not ev_raw:
                continue
            mismatch = (
                (_norm_path(ev_raw) != _norm_path(map_val))
                if is_path
                else (ev_raw.upper() != map_val.strip().upper())
            )
            if mismatch:
                contradictions.append(
                    f"evidence {ev_key} '{ev_raw}' contradicts mapping '{map_val}'"
                )

    ev_b_sha = str(raw_ev.get("before_file_sha256") or "").strip().lower()
    if ev_b_sha and computed_before_sha and ev_b_sha != computed_before_sha:
        contradictions.append(
            "evidence before_file_sha256 contradicts computed pre-migration SHA-256"
        )
    ev_a_sha = str(raw_ev.get("after_file_sha256") or "").strip().lower()
    if ev_a_sha and computed_after_sha and ev_a_sha != computed_after_sha:
        contradictions.append(
            "evidence after_file_sha256 contradicts computed post-migration SHA-256"
        )
    if ev_a_sha and not after_bytes_present:
        contradictions.append(
            "evidence after_file_sha256 present despite missing post-migration source bytes"
        )

    if "verified 1 reference" in str(raw_ev.get("level_b_consumer_impact") or "") and (
        "matched_refs before=0 -> after=0" in str(raw_ev.get("level_d_observed_migration") or "")
    ):
        contradictions.append(
            "contradictory historical evidence (level_b claimed verified reference while "
            "level_d reported matched_refs before=0 -> after=0)"
        )

    if (
        raw_record.get("ground_truth_status") == GroundTruthStatus.CONFIRMED_MIGRATION.value
        and raw_record.get("expected_breaking") is False
    ):
        contradictions.append("CONFIRMED_MIGRATION contradicts expected_breaking=False")

    return contradictions


def _safe_sha64(val: str) -> str:
    cleaned = val.strip().lower()
    return cleaned if _HEX_64_RE.match(cleaned) else ""


def _malformed_audit_entry(
    *, record_id: str, source_artifact: str, reason: str
) -> MigrationAuditEntry:
    return MigrationAuditEntry(
        record_id=record_id,
        source_artifact=source_artifact,
        consumer_repository="",
        migration_commit="",
        parent_commit="",
        consumer_file_path="",
        before_file_sha256="",
        after_file_sha256="",
        old_operation_evidence={"verified": False},
        new_operation_evidence={"verified": False},
        operation_mapping=None,
        verification_outcome="REJECTED",
        reason=reason,
        original_ground_truth_status="MALFORMED_RECORD",
        original_confidence_level="UNVERIFIED",
        final_ground_truth_status=GroundTruthStatus.UNVERIFIED,
        final_confidence_level=ConfidenceLevel.UNVERIFIED,
    )


def audit_historical_real_record_migration(
    raw_record: dict[str, Any],
    *,
    case_root: Path,
    cache_dir: Path | None = Path("data/raw/m003_2_cache"),
    file_fetcher: FileFetcher | None = None,
) -> tuple[RealConsumerBenchmarkRecord, MigrationAuditEntry | None]:
    """Audit one real OSS consumer payload and enforce full H-08 Level-D parity.

    Performs independent pre- and post-migration contract + AST verification, ignores
    stored ``verification_status == "VALIDATED"`` unless recomputed proof passes all
    checks, verifies removal of the old operation after migration, checks coordinate-
    system line alignment, and fails closed on missing or contradictory evidence.
    """
    rid = str(raw_record.get("record_id") or "")
    if not _is_migration_record_payload(raw_record):
        return RealConsumerBenchmarkRecord.model_validate(raw_record), None

    orig_status = str(raw_record.get("ground_truth_status") or "")
    orig_conf = str(raw_record.get("confidence_level") or "")
    mig_commit = str(raw_record.get("migration_commit") or "").strip().lower()
    parent_commit = str(raw_record.get("before_migration_commit") or "").strip().lower()
    repo_slug = str(raw_record.get("consumer_repository") or "")
    file_path = str(raw_record.get("consumer_file_path") or "")
    lang = str(raw_record.get("consumer_language") or "javascript")
    ts_lang = _EXT_TO_TS_LANG.get(Path(file_path).suffix.lower(), lang)
    if ts_lang not in ("python", "typescript", "javascript"):
        ts_lang = "javascript"

    cdir = case_root / rid
    excerpt_path = cdir / "consumer" / Path(file_path).name
    old_spec_path = cdir / "v1.json"
    new_spec_path = cdir / "v2.json"

    old_spec_dict: dict[str, Any] = {}
    new_spec_dict: dict[str, Any] = {}
    spec_parse_errors: list[str] = []
    if old_spec_path.exists():
        try:
            old_spec_dict = parse_openapi_bytes(
                old_spec_path.read_bytes(), spec_id=f"{rid}_old"
            ).canonical_spec
        except Exception as exc:
            spec_parse_errors.append(f"failed parsing pinned v1.json: {exc}")
    if new_spec_path.exists():
        try:
            new_spec_dict = parse_openapi_bytes(
                new_spec_path.read_bytes(), spec_id=f"{rid}_new"
            ).canonical_spec
        except Exception as exc:
            spec_parse_errors.append(f"failed parsing pinned v2.json: {exc}")

    excerpt_text = (
        excerpt_path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        if excerpt_path.exists()
        else ""
    )
    before_bytes = _fetch_pinned_bytes(
        cache_dir=cache_dir,
        file_fetcher=file_fetcher,
        repo_slug=repo_slug,
        commit_sha=parent_commit,
        file_path=file_path,
    )
    after_bytes = _fetch_pinned_bytes(
        cache_dir=cache_dir,
        file_fetcher=file_fetcher,
        repo_slug=repo_slug,
        commit_sha=mig_commit,
        file_path=file_path,
    )

    recorded_before_sha = str(raw_record.get("consumer_file_sha256") or "").strip().lower()
    computed_before_sha = sha256_hex(before_bytes) if before_bytes is not None else ""
    computed_after_sha = sha256_hex(after_bytes) if after_bytes is not None else ""
    before_sha = computed_before_sha or recorded_before_sha
    after_sha = computed_after_sha

    before_text = (
        before_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n")
        if before_bytes is not None
        else ""
    )
    after_text = (
        after_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n")
        if after_bytes is not None
        else ""
    )
    before_lines = before_text.splitlines()
    after_lines = after_text.splitlines()
    excerpt_lines = excerpt_text.splitlines()

    before_refs: list[ConsumerReference] = (
        extract_references_from_source(before_text, file_path=file_path, language=ts_lang)
        if before_text
        else []
    )
    excerpt_refs: list[ConsumerReference] = (
        extract_references_from_source(excerpt_text, file_path=file_path, language=ts_lang)
        if excerpt_text
        else []
    )
    after_refs: list[ConsumerReference] = (
        extract_references_from_source(after_text, file_path=file_path, language=ts_lang)
        if after_text
        else []
    )

    raw_map = raw_record.get("migration_mapping")
    mapping_obj: MigrationMapping | None = None
    mapping_parse_error = ""
    if isinstance(raw_map, dict):
        try:
            mapping_obj = MigrationMapping.model_validate(raw_map)
        except Exception as exc:
            mapping_parse_error = str(exc)

    raw_ev_obj = raw_record.get("ground_truth_evidence")
    raw_ev: dict[str, Any] = dict(raw_ev_obj) if isinstance(raw_ev_obj, dict) else {}
    ast_target = str(raw_record.get("ast_matched_endpoint") or "").strip()

    failure_reasons: list[str] = list(spec_parse_errors)
    mig_commit_ok = bool(_HEX_40_RE.match(mig_commit))
    parent_commit_ok = bool(_HEX_40_RE.match(parent_commit))
    has_pinned_pair = mig_commit_ok and parent_commit_ok and mig_commit != parent_commit
    if not has_pinned_pair:
        failure_reasons.append(
            "missing or non-distinct 40-hex parent/migration commit SHA pair"
        )

    before_sha_ok = before_bytes is not None and (
        not recorded_before_sha or computed_before_sha == recorded_before_sha
    )
    if before_bytes is None:
        failure_reasons.append(
            f"pre-migration full source bytes absent at parent {parent_commit[:12] or 'unknown'}"
        )
    elif recorded_before_sha and computed_before_sha != recorded_before_sha:
        failure_reasons.append(
            "pinned consumer_file_sha256 mismatch against fetched pre-migration file bytes"
        )

    if after_bytes is None:
        failure_reasons.append(
            f"after-migration full source bytes absent at commit {mig_commit[:12] or 'unknown'}"
        )
    elif computed_before_sha and computed_before_sha == computed_after_sha:
        failure_reasons.append("before and after file SHA-256 digests are identical")
    has_distinct_hashes = bool(
        computed_before_sha and computed_after_sha and computed_before_sha != computed_after_sha
    )

    for lbl, src_txt in (("pre-migration", before_text), ("post-migration", after_text)):
        if src_txt:
            bad_sec, sec_msg = has_secrets_or_pii(src_txt)
            if bad_sec:
                failure_reasons.append(f"secret/PII rejected in {lbl} source: {sec_msg}")

    mapping_status_ok = True
    if mapping_obj is None:
        mapping_status_ok = False
        failure_reasons.append(
            f"missing or invalid explicit MigrationMapping ({mapping_parse_error or 'absent'})"
        )
    elif mapping_obj.verification_status in ("REJECTED", "CONTRADICTORY"):
        mapping_status_ok = False
        failure_reasons.append(
            f"explicit MigrationMapping has blocking status={mapping_obj.verification_status}"
        )

    # H-08.1 / H-08.2 / H-08.3 / H-08.4: never trust stored mapping_obj.verification_status;
    # recompute exact operation matches and old-operation removal strictly from source & specs.
    old_spec_ok = False
    new_spec_ok = False
    before_op_matched: list[ConsumerReference] = []
    excerpt_op_matched: list[ConsumerReference] = []
    new_op_matched: list[ConsumerReference] = []
    old_still_in_after: list[ConsumerReference] = []

    if mapping_obj is not None:
        old_m = mapping_obj.old_operation_method
        old_p = mapping_obj.old_operation_path
        new_m = mapping_obj.new_operation_method
        new_p = mapping_obj.new_operation_path

        old_spec_ok = bool(old_spec_dict) and _spec_has_operation(
            old_spec_dict, method=old_m, path=old_p
        )
        new_spec_ok = bool(new_spec_dict) and _spec_has_operation(
            new_spec_dict, method=new_m, path=new_p
        )
        if not old_spec_ok:
            failure_reasons.append(
                f"old operation '{old_m.upper()} {old_p}' absent from pinned old OpenAPI contract"
            )
        if not new_spec_ok:
            failure_reasons.append(
                f"replacement operation '{new_m.upper()} {new_p}' absent from pinned new contract"
            )

        if old_spec_dict:
            before_op_matched = [
                r
                for r in before_refs
                if _ref_matches_operation(r, method=old_m, path=old_p, spec_dict=old_spec_dict)
            ]
            excerpt_op_matched = [
                r
                for r in excerpt_refs
                if _ref_matches_operation(r, method=old_m, path=old_p, spec_dict=old_spec_dict)
            ]
            old_still_in_after = [
                r
                for r in after_refs
                if _ref_matches_operation(r, method=old_m, path=old_p, spec_dict=old_spec_dict)
            ]

        if new_spec_dict:
            new_op_matched = [
                r
                for r in after_refs
                if _ref_matches_operation(r, method=new_m, path=new_p, spec_dict=new_spec_dict)
            ]

        if not before_op_matched:
            failure_reasons.append(
                f"old operation '{old_m.upper()} {old_p}' AST reference absent at parent "
                f"{parent_commit[:12] or 'unknown'} (matched_refs before=0)"
            )
        if not excerpt_op_matched:
            failure_reasons.append(
                f"stored consumer excerpt ({raw_record.get('excerpt_start_line')}-"
                f"{raw_record.get('excerpt_end_line')}) contains 0 matched AST refs for "
                f"'{old_m.upper()} {old_p}'"
            )
        if not new_op_matched:
            failure_reasons.append(
                f"replacement operation '{new_m.upper()} {new_p}' AST reference absent at commit "
                f"{mig_commit[:12] or 'unknown'} (matched_refs after=0)"
            )
        if old_still_in_after:
            failure_reasons.append(
                f"old operation '{old_m.upper()} {old_p}' still referenced in post-migration "
                f"source ({len(old_still_in_after)} call(s))"
            )
    elif ast_target and old_spec_dict:
        # Generic fallback only recorded diagnostically (never validates CONFIRMED_MIGRATION)
        generic_before = [
            r
            for r in before_refs
            if match_consumer_ref_to_spec_endpoint(
                r, target_paths=[ast_target], spec_dict=old_spec_dict
            )[0]
        ]
        if not generic_before:
            failure_reasons.append(
                f"old API AST reference absent at parent {parent_commit[:12] or 'unknown'}"
            )

    # H-08.5: coordinate-system verification across full file and stored 1-indexed excerpt
    ex_start_raw = raw_record.get("excerpt_start_line")
    ex_end_raw = raw_record.get("excerpt_end_line")
    ex_start_opt: int | None = int(ex_start_raw) if _is_strict_int(ex_start_raw) else None
    ex_end_opt: int | None = int(ex_end_raw) if _is_strict_int(ex_end_raw) else None
    excerpt_bounds_ok = (
        ex_start_opt is not None
        and ex_end_opt is not None
        and 1 <= ex_start_opt <= ex_end_opt
        and bool(excerpt_text.strip())
    )
    if not excerpt_bounds_ok:
        failure_reasons.append(
            f"invalid or empty stored consumer excerpt bounds ({ex_start_raw}-{ex_end_raw})"
        )
    elif before_bytes is not None and ex_start_opt is not None and ex_end_opt is not None:
        if ex_end_opt > len(before_lines):
            excerpt_bounds_ok = False
            failure_reasons.append(
                f"excerpt_end_line ({ex_end_opt}) exceeds source line count ({len(before_lines)})"
            )
        else:
            expected_slice = [ln.rstrip() for ln in before_lines[ex_start_opt - 1 : ex_end_opt]]
            actual_excerpt = [ln.rstrip() for ln in excerpt_lines]
            if expected_slice != actual_excerpt:
                excerpt_bounds_ok = False
                failure_reasons.append(
                    f"stored consumer excerpt content contradicts lines "
                    f"{ex_start_opt}-{ex_end_opt} of pre-migration source"
                )

    aligned_old_pairs: list[tuple[ConsumerReference, ConsumerReference]] = []
    if (
        excerpt_bounds_ok
        and ex_start_opt is not None
        and ex_end_opt is not None
        and before_op_matched
        and excerpt_op_matched
    ):
        for b_ref in before_op_matched:
            for e_ref in excerpt_op_matched:
                if (
                    b_ref.start_line == e_ref.start_line + ex_start_opt - 1
                    and b_ref.end_line == e_ref.end_line + ex_start_opt - 1
                    and ex_start_opt <= b_ref.start_line <= b_ref.end_line <= ex_end_opt
                ):
                    aligned_old_pairs.append((b_ref, e_ref))
        if not aligned_old_pairs:
            failure_reasons.append(
                "stored excerpt coordinates do not align with full-file AST reference line numbers"
            )

    claim_abd = str(raw_ev.get("evidence_level_achieved") or "") == "A_B_D_MIGRATION"
    before_lines_ok, before_line_errs = _validate_stored_ref_lines(
        label="before_reference",
        start_val=raw_ev.get("before_reference_line_start"),
        end_val=raw_ev.get("before_reference_line_end"),
        require_present=claim_abd,
        total_lines=(len(before_lines) if before_bytes is not None else None),
        matched_refs=before_op_matched,
    )
    after_lines_ok, after_line_errs = _validate_stored_ref_lines(
        label="after_reference",
        start_val=raw_ev.get("after_reference_line_start"),
        end_val=raw_ev.get("after_reference_line_end"),
        require_present=claim_abd,
        total_lines=(len(after_lines) if after_bytes is not None else None),
        matched_refs=new_op_matched,
    )
    failure_reasons.extend(before_line_errs)
    failure_reasons.extend(after_line_errs)

    contradictions = _collect_contradictions(
        raw_record=raw_record,
        raw_ev=raw_ev,
        mapping_obj=mapping_obj,
        ast_target=ast_target,
        mig_commit=mig_commit,
        computed_before_sha=computed_before_sha,
        computed_after_sha=computed_after_sha,
        after_bytes_present=(after_bytes is not None),
    )
    failure_reasons.extend(contradictions)

    # Deduplicate reasons while preserving deterministic order
    failure_reasons = list(dict.fromkeys(failure_reasons))

    top_old_ref = aligned_old_pairs[0][0] if aligned_old_pairs else (
        before_op_matched[0] if before_op_matched else None
    )
    top_new_ref = new_op_matched[0] if new_op_matched else None

    line_coords_ok = bool(
        excerpt_bounds_ok and aligned_old_pairs and before_lines_ok and after_lines_ok
    )
    mig_url = str(raw_record.get("migration_evidence_url") or "").strip()
    strict_verified = bool(
        has_pinned_pair
        and before_sha_ok
        and has_distinct_hashes
        and mapping_obj is not None
        and mapping_status_ok
        and old_spec_ok
        and new_spec_ok
        and before_op_matched
        and excerpt_op_matched
        and new_op_matched
        and len(old_still_in_after) == 0
        and line_coords_ok
        and bool(mig_url and mig_commit in mig_url.lower())
        and not failure_reasons
    )

    old_ev_dict = {
        "verified": bool(
            old_spec_ok and before_op_matched and excerpt_op_matched and line_coords_ok
        ),
        "method": mapping_obj.old_operation_method.strip().upper() if mapping_obj else "",
        "path": mapping_obj.old_operation_path.strip() if mapping_obj else ast_target,
        "contract_operation_verified": old_spec_ok,
        "pinned_commit": parent_commit,
        "line_start": top_old_ref.start_line if top_old_ref else None,
        "line_end": top_old_ref.end_line if top_old_ref else None,
        "coordinate_system": "full_file_1_indexed",
        "excerpt_line_start": ex_start_opt,
        "excerpt_line_end": ex_end_opt,
        "excerpt_coordinate_system": "full_file_1_indexed_slice",
        "before_file_sha256_verified": before_sha_ok,
        "matched_refs_full_file": len(before_op_matched),
        "matched_refs_stored_excerpt": len(excerpt_op_matched),
        "extracted_endpoints": sorted({r.endpoint_candidate for r in before_refs}),
    }
    new_ev_dict = {
        "verified": bool(new_spec_ok and new_op_matched and len(old_still_in_after) == 0),
        "method": mapping_obj.new_operation_method.strip().upper() if mapping_obj else "",
        "path": mapping_obj.new_operation_path.strip() if mapping_obj else "",
        "contract_operation_verified": new_spec_ok,
        "pinned_commit": mig_commit,
        "line_start": top_new_ref.start_line if top_new_ref else None,
        "line_end": top_new_ref.end_line if top_new_ref else None,
        "coordinate_system": "full_file_1_indexed",
        "matched_refs_full_file": len(new_op_matched),
        "old_op_refs_after_migration": len(old_still_in_after),
        "clean_old_operation_removed": len(old_still_in_after) == 0,
        "extracted_endpoints": sorted({r.endpoint_candidate for r in after_refs}),
    }

    if (
        strict_verified
        and mapping_obj is not None
        and top_old_ref is not None
        and top_new_ref is not None
    ):
        validated_map = mapping_obj.model_copy(update={"verification_status": "VALIDATED"})
        clean_limits = [
            lim
            for lim in (raw_ev.get("limitations") or [])
            if isinstance(lim, str) and "M003.2.1 audit:" not in lim and lim.strip()
        ] or [
            "Static real-consumer Level-D migration provenance only; no third-party test run."
        ]
        verified_ev = GroundTruthEvidence(
            level_a_structural_change=(
                str(raw_ev.get("level_a_structural_change") or "").strip()
                or f"Contract evolution {validated_map.old_operation_method.upper()} "
                f"{validated_map.old_operation_path} -> "
                f"{validated_map.new_operation_method.upper()} "
                f"{validated_map.new_operation_path}"
            ),
            level_b_consumer_impact=(
                f"Tree-sitter AST verified {len(before_op_matched)} pre-migration ref(s) at "
                f"{file_path}#L{top_old_ref.start_line}-L{top_old_ref.end_line}"
            ),
            level_c_observed_breakage="",
            level_d_observed_migration=(
                f"Recomputed Level-D transition {mig_commit[:12]} (parent {parent_commit[:12]}): "
                f"{validated_map.old_operation_method.upper()} {validated_map.old_operation_path} "
                f"(refs={len(before_op_matched)}->0) replaced by "
                f"{validated_map.new_operation_method.upper()} {validated_map.new_operation_path} "
                f"(refs={len(new_op_matched)}) [VERIFIED_STRICT_TRANSITION]"
            ),
            evidence_level_achieved="A_B_D_MIGRATION",
            limitations=clean_limits,
            old_operation_method=validated_map.old_operation_method.strip().upper(),
            old_operation_path=validated_map.old_operation_path.strip(),
            new_operation_method=validated_map.new_operation_method.strip().upper(),
            new_operation_path=validated_map.new_operation_path.strip(),
            before_file_sha256=computed_before_sha,
            after_file_sha256=computed_after_sha,
            before_reference_line_start=top_old_ref.start_line,
            before_reference_line_end=top_old_ref.end_line,
            after_reference_line_start=top_new_ref.start_line,
            after_reference_line_end=top_new_ref.end_line,
            before_reference_excerpt=top_old_ref.excerpt,
            after_reference_excerpt=top_new_ref.excerpt,
            migration_mapping_id=validated_map.mapping_id,
            migration_verification_status="VERIFIED_STRICT_TRANSITION",
            analysis_complete=True,
        )
        confirmed_payload = dict(raw_record)
        confirmed_payload.update(
            {
                "dataset_version": "v1.2.1",
                "consumer_file_sha256": computed_before_sha,
                "migration_commit": mig_commit,
                "before_migration_commit": parent_commit,
                "migration_mapping": validated_map,
                "ground_truth_status": GroundTruthStatus.CONFIRMED_MIGRATION,
                "ground_truth_evidence": verified_ev,
                "confidence_level": ConfidenceLevel.HIGH,
                "expected_breaking": True,
                "expected_change_category": ChangeCategory.BREAKING,
                "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
                "expected_abstain": False,
            }
        )
        try:
            rec = RealConsumerBenchmarkRecord.model_validate(confirmed_payload)
        except Exception as exc:
            failure_reasons.append(f"confirmed record schema validation failed: {exc}")
        else:
            audit_entry = MigrationAuditEntry(
                record_id=rid,
                source_artifact="data/tracebench/real_oss_consumers_v1_2.jsonl",
                consumer_repository=repo_slug,
                migration_commit=mig_commit,
                parent_commit=parent_commit,
                consumer_file_path=file_path,
                before_file_sha256=computed_before_sha,
                after_file_sha256=computed_after_sha,
                old_operation_evidence=old_ev_dict,
                new_operation_evidence=new_ev_dict,
                operation_mapping=validated_map,
                verification_outcome="CONFIRMED_MIGRATION",
                reason=(
                    "Recomputed pinned old->new AST, contract, removal, and line-range checks "
                    "passed."
                ),
                original_ground_truth_status=orig_status,
                original_confidence_level=orig_conf,
                final_ground_truth_status=rec.ground_truth_status,
                final_confidence_level=rec.confidence_level,
            )
            return rec, audit_entry

    # H-08.6: Safe fail-closed downgrade without ever fabricating Level-C breakage
    level_a_text = str(raw_ev.get("level_a_structural_change") or "").strip()
    evo_cat_str = str(raw_record.get("evolution_category") or "").lower()
    exp_cat_raw = raw_record.get("expected_change_category")
    exp_cat_is_breaking = (
        exp_cat_raw in (ChangeCategory.BREAKING, ChangeCategory.BREAKING.value)
        or "removed" in evo_cat_str
        or "breaking" in evo_cat_str
    )
    diff_breaking_ok = bool(
        mapping_obj is not None
        and old_spec_ok
        and exp_cat_is_breaking
        and raw_record.get("expected_breaking") is not False
        and bool(level_a_text)
        and "breaking=0" not in level_a_text.lower()
        and (
            not new_spec_dict
            or _spec_diff_confirms_old_op_impact(
                old_spec_dict,
                new_spec_dict,
                method=mapping_obj.old_operation_method,
                path=mapping_obj.old_operation_path,
            )
        )
    )
    identical_hash_pair = bool(computed_before_sha and computed_before_sha == computed_after_sha)
    can_downgrade_possible_breaking = bool(
        has_pinned_pair
        and before_sha_ok
        and not identical_hash_pair
        and mapping_status_ok
        and old_spec_ok
        and before_op_matched
        and excerpt_op_matched
        and line_coords_ok
        and diff_breaking_ok
        and not contradictions
        and not spec_parse_errors
    )

    final_status = (
        GroundTruthStatus.POSSIBLE_BREAKING
        if can_downgrade_possible_breaking
        else GroundTruthStatus.UNCERTAIN
    )
    final_conf = (
        ConfidenceLevel.MEDIUM
        if final_status == GroundTruthStatus.POSSIBLE_BREAKING
        else ConfidenceLevel.LOW
    )
    reason_text = "; ".join(failure_reasons) or "Insufficient Level-D transition proof"

    updated_limits = [
        *[
            lim
            for lim in (raw_ev.get("limitations") or [])
            if isinstance(lim, str) and "M003.2.1 audit:" not in lim and lim.strip()
        ],
        f"M003.2.1 audit: Downgraded from {orig_status or 'CONFIRMED_MIGRATION'} ({reason_text}).",
    ]
    if (
        final_status == GroundTruthStatus.POSSIBLE_BREAKING
        and top_old_ref is not None
        and mapping_obj is not None
    ):
        new_ev = GroundTruthEvidence(
            level_a_structural_change=level_a_text,
            level_b_consumer_impact=(
                f"Tree-sitter AST verified {len(before_op_matched)} pre-migration ref(s) in "
                f"{file_path}#L{top_old_ref.start_line}-L{top_old_ref.end_line} for "
                f"{mapping_obj.old_operation_method.upper()} {mapping_obj.old_operation_path}"
            ),
            level_c_observed_breakage="",
            level_d_observed_migration=(
                f"Downgraded from CONFIRMED_MIGRATION (parent {parent_commit[:12]}, "
                f"commit {mig_commit[:12]}): {reason_text}"
            ),
            evidence_level_achieved="A_PLUS_B_STATIC",
            limitations=updated_limits,
            before_file_sha256=_safe_sha64(before_sha),
            after_file_sha256=_safe_sha64(after_sha),
            migration_verification_status="DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE",
            analysis_complete=True,
        )
        exp_impact = ReferenceStatus.CONFIRMED_REFERENCE
        exp_abstain = False
    else:
        new_ev = GroundTruthEvidence(
            level_a_structural_change=level_a_text,
            level_b_consumer_impact=(
                f"Tree-sitter scanned {file_path}: old_op_refs={len(before_op_matched)}, "
                f"excerpt_op_refs={len(excerpt_op_matched)}, "
                f"extracted={old_ev_dict['extracted_endpoints']}; Level-D verification incomplete"
            ),
            level_c_observed_breakage="",
            level_d_observed_migration=(
                f"Not confirmed migration: {mig_commit[:12] or 'unknown'} "
                f"(parent {parent_commit[:12] or 'unknown'}); {reason_text}"
            ),
            evidence_level_achieved="A_ONLY",
            limitations=updated_limits,
            before_file_sha256=_safe_sha64(before_sha),
            after_file_sha256=_safe_sha64(after_sha),
            migration_verification_status="DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE",
            analysis_complete=False,
        )
        exp_impact = ReferenceStatus.POSSIBLE_REFERENCE
        exp_abstain = True

    remediated_payload = dict(raw_record)
    remediated_payload.update(
        {
            "dataset_version": "v1.2.1",
            "before_migration_commit": parent_commit if parent_commit_ok else "",
            "migration_mapping": None,
            "ground_truth_status": final_status,
            "ground_truth_evidence": new_ev,
            "confidence_level": final_conf,
            "expected_breaking": True,
            "expected_change_category": ChangeCategory.BREAKING,
            "expected_consumer_impact": exp_impact,
            "expected_abstain": exp_abstain,
            "notes": (
                f"{raw_record.get('notes', '')} "
                "[M003.2.1.1 H-08 Remediation: Downgraded under strict Level-D audit parity.]"
            ).strip(),
        }
    )
    clean_rec = RealConsumerBenchmarkRecord.model_validate(remediated_payload)
    audit_entry = MigrationAuditEntry(
        record_id=rid,
        source_artifact=(
            "data/tracebench/real_oss_consumers_v1_2.jsonl + "
            "data/tracebench/tracebench_dev_v1_2.jsonl"
        ),
        consumer_repository=repo_slug,
        migration_commit=mig_commit,
        parent_commit=parent_commit,
        consumer_file_path=file_path,
        before_file_sha256=before_sha,
        after_file_sha256=after_sha,
        old_operation_evidence=old_ev_dict,
        new_operation_evidence=new_ev_dict,
        operation_mapping=None,
        verification_outcome="DOWNGRADED",
        reason=reason_text,
        original_ground_truth_status=orig_status,
        original_confidence_level=orig_conf,
        final_ground_truth_status=clean_rec.ground_truth_status,
        final_confidence_level=clean_rec.confidence_level,
    )
    return clean_rec, audit_entry


def run_migration_evidence_audit(
    *,
    real_jsonl: Path = Path("data/tracebench/real_oss_consumers_v1_2.jsonl"),
    candidates_jsonl: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
    dev_v1_2_jsonl: Path = Path("data/tracebench/tracebench_dev_v1_2.jsonl"),
    test_v1_2_jsonl: Path = Path("data/tracebench/tracebench_test_quarantined_v1_2.jsonl"),
    case_root: Path = Path("data/tracebench/real_oss_consumers_v1_2"),
    cache_dir: Path | None = Path("data/raw/m003_2_cache"),
    file_fetcher: FileFetcher | None = None,
) -> tuple[list[RealConsumerBenchmarkRecord], MigrationEvidenceAuditReport]:
    """Audit all v1.2 migration records and candidate entries without mutating source files."""
    remediated_records: list[RealConsumerBenchmarkRecord] = []
    entries: list[MigrationAuditEntry] = []
    seen_ids: set[str] = set()

    if real_jsonl.exists():
        for line_no, line in enumerate(
            real_jsonl.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                mal_id = f"malformed__real_line_{line_no}"
                seen_ids.add(mal_id)
                entries.append(
                    _malformed_audit_entry(
                        record_id=mal_id,
                        source_artifact=real_jsonl.as_posix(),
                        reason=f"Malformed JSON in {real_jsonl.name} line {line_no}: {exc}",
                    )
                )
                continue
            if not isinstance(raw, dict) or not str(raw.get("record_id") or "").strip():
                mal_id = f"malformed__real_line_{line_no}"
                seen_ids.add(mal_id)
                entries.append(
                    _malformed_audit_entry(
                        record_id=mal_id,
                        source_artifact=real_jsonl.as_posix(),
                        reason=f"Corrupted object without record_id at line {line_no}",
                    )
                )
                continue
            try:
                rec, entry = audit_historical_real_record_migration(
                    raw, case_root=case_root, cache_dir=cache_dir, file_fetcher=file_fetcher
                )
            except Exception as exc:
                rid = str(raw["record_id"])
                if rid not in seen_ids:
                    seen_ids.add(rid)
                    entries.append(
                        _malformed_audit_entry(
                            record_id=rid,
                            source_artifact=real_jsonl.as_posix(),
                            reason=f"Schema validation failure at line {line_no}: {exc}",
                        )
                    )
                continue
            remediated_records.append(rec)
            if entry is not None and entry.record_id not in seen_ids:
                seen_ids.add(entry.record_id)
                entries.append(entry)

    # Check dev/test v1.2 splits for any additional or malformed migration claims
    orig_count = 0
    for tb_path in (dev_v1_2_jsonl, test_v1_2_jsonl):
        if not tb_path.exists():
            continue
        for line_no, line in enumerate(tb_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            orig_count += 1
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                mal_id = f"malformed__{tb_path.name}__line_{line_no}"
                if mal_id not in seen_ids:
                    seen_ids.add(mal_id)
                    entries.append(
                        _malformed_audit_entry(
                            record_id=mal_id,
                            source_artifact=tb_path.as_posix(),
                            reason=f"Malformed JSON in {tb_path.name} line {line_no}: {exc}",
                        )
                    )
                continue
            if not isinstance(obj, dict):
                mal_id = f"malformed__{tb_path.name}__line_{line_no}"
                if mal_id not in seen_ids:
                    seen_ids.add(mal_id)
                    entries.append(
                        _malformed_audit_entry(
                            record_id=mal_id,
                            source_artifact=tb_path.as_posix(),
                            reason=f"Non-object JSON in {tb_path.name} line {line_no}",
                        )
                    )
                continue
            rid = str(obj.get("record_id") or "")
            if _is_migration_record_payload(obj) and rid not in seen_ids:
                seen_ids.add(rid)
                entries.append(
                    MigrationAuditEntry(
                        record_id=rid,
                        source_artifact=tb_path.as_posix(),
                        consumer_repository=str(obj.get("consumer_repo_id") or ""),
                        migration_commit=str(obj.get("migration_commit") or ""),
                        consumer_file_path=str(obj.get("consumer_file_path") or ""),
                        verification_outcome="UNCERTAIN",
                        reason="Unexpected migration claim outside real_oss_consumers_v1_2",
                        original_ground_truth_status=str(obj.get("ground_truth_status") or ""),
                        original_confidence_level=str(obj.get("confidence_level") or ""),
                        final_ground_truth_status=GroundTruthStatus.UNCERTAIN,
                        final_confidence_level=ConfidenceLevel.LOW,
                    )
                )

    # Audit migration candidates in real_consumer_candidates_v1_2.jsonl
    if candidates_jsonl.exists():
        for line_no, line in enumerate(
            candidates_jsonl.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                cand = json.loads(line)
            except json.JSONDecodeError as exc:
                mal_id = f"malformed__candidate_line_{line_no}"
                if mal_id not in seen_ids:
                    seen_ids.add(mal_id)
                    entries.append(
                        _malformed_audit_entry(
                            record_id=mal_id,
                            source_artifact=candidates_jsonl.as_posix(),
                            reason=f"Malformed candidate JSON at line {line_no}: {exc}",
                        )
                    )
                continue
            if not isinstance(cand, dict):
                mal_id = f"malformed__candidate_line_{line_no}"
                if mal_id not in seen_ids:
                    seen_ids.add(mal_id)
                    entries.append(
                        _malformed_audit_entry(
                            record_id=mal_id,
                            source_artifact=candidates_jsonl.as_posix(),
                            reason=f"Non-object candidate entry at line {line_no}",
                        )
                    )
                continue
            cid = str(cand.get("candidate_id") or "")
            if not _is_migration_candidate_payload(cand) or cid in seen_ids:
                continue
            seen_ids.add(cid)
            outcome_raw = str(cand.get("outcome") or "")
            outcome_val: Literal["REJECTED", "UNCERTAIN"] = (
                "REJECTED"
                if (outcome_raw.startswith(("REJECTED", "QUARANTINED")) or not outcome_raw)
                else "UNCERTAIN"
            )
            entries.append(
                MigrationAuditEntry(
                    record_id=cid,
                    source_artifact=candidates_jsonl.as_posix(),
                    consumer_repository=str(cand.get("consumer_repository") or ""),
                    migration_commit="",
                    parent_commit="",
                    consumer_file_path=str(cand.get("consumer_file_path") or ""),
                    before_file_sha256="",
                    after_file_sha256="",
                    old_operation_evidence={"verified": False},
                    new_operation_evidence={"verified": False},
                    operation_mapping=None,
                    verification_outcome=outcome_val,
                    reason=(
                        f"Candidate excluded during mining ({outcome_raw}): "
                        f"{cand.get('reason')}"
                    ),
                    original_ground_truth_status="CANDIDATE_" + outcome_raw,
                    original_confidence_level="UNVERIFIED",
                    final_ground_truth_status=(
                        GroundTruthStatus.UNVERIFIED
                        if outcome_val == "REJECTED"
                        else GroundTruthStatus.UNCERTAIN
                    ),
                    final_confidence_level=(
                        ConfidenceLevel.UNVERIFIED
                        if outcome_val == "REJECTED"
                        else ConfidenceLevel.LOW
                    ),
                )
            )

    confirmed_n = sum(1 for e in entries if e.verification_outcome == "CONFIRMED_MIGRATION")
    downgraded_n = sum(1 for e in entries if e.verification_outcome == "DOWNGRADED")
    rejected_n = sum(1 for e in entries if e.verification_outcome == "REJECTED")
    uncertain_n = sum(1 for e in entries if e.verification_outcome == "UNCERTAIN")
    possible_mig_n = sum(
        1 for e in entries if e.final_ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING
    )
    final_status_counts: dict[str, int] = {}
    for e in entries:
        key = e.final_ground_truth_status.value
        final_status_counts[key] = final_status_counts.get(key, 0) + 1

    changed = [
        {
            "record_id": e.record_id,
            "original_ground_truth_status": e.original_ground_truth_status,
            "final_ground_truth_status": e.final_ground_truth_status.value,
            "original_confidence_level": e.original_confidence_level,
            "final_confidence_level": e.final_confidence_level.value,
            "verification_outcome": e.verification_outcome,
            "reason": e.reason,
        }
        for e in entries
        if e.verification_outcome in ("DOWNGRADED", "REJECTED", "UNCERTAIN")
    ]
    report = MigrationEvidenceAuditReport(
        audit_version="v1.2.1",
        source_manifest_version="v1.2",
        generated_at=datetime.now(UTC).isoformat(),
        original_v1_2_record_count=orig_count or len(remediated_records),
        total_migration_candidates_audited=len(entries),
        confirmed_migrations_count=confirmed_n,
        downgraded_count=downgraded_n,
        rejected_count=rejected_n,
        uncertain_count=uncertain_n,
        possible_migrations_count=possible_mig_n,
        final_ground_truth_status_counts=final_status_counts,
        changed_records=changed,
        entries=entries,
    )
    return remediated_records, report
