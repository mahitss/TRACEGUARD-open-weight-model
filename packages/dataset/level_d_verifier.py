"""Strict Level-D Migration Verification v2 building on M003.2.1.1 H-08 (Workstream B).

Requirements enforced strictly:
1. Establishes genuine Git commit parent/ancestry relationship (rejects unrelated commits).
2. Authenticates pre- and post-migration source bytes via Git blob SHA-1 and SHA-256.
3. Supports HTTP AST references AND verified SDK-to-operation mappings (never ambiguous SDKs).
4. Enforces old operation present before, replacement present after, and old operation absent after.
5. Detects partial migrations, identical old/new operations, altered excerpts, and forged flags.
6. Tracks confirmed, downgraded, rejected, uncertain, incomplete, and retrieval failure outcomes.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import normalize_exact_path, normalize_path_template
from packages.dataset.github_client import (
    authenticate_cached_blob,
    git_blob_sha1_hex,
    sha256_hex,
)
from packages.dataset.miner import (
    _EXT_TO_TS_LANG,
    _ref_matches_operation,
    _spec_has_operation,
    has_secrets_or_pii,
)
from packages.dataset.sdk_registry import resolve_sdk_call_with_registry
from packages.domain.models import (
    ConfidenceLevel,
    ConsumerReference,
    GroundTruthStatus,
    MigrationAuditEntry,
    MigrationMapping,
    SdkOperationMappingEntry,
    SourceBlobProvenance,
    StrictModel,
)

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")

CommitInfoFetcher = Callable[[str, str], dict[str, Any] | None]
CommitCompareFetcher = Callable[[str, str, str], dict[str, Any] | None]
AuthenticatedBlobFetcher = Callable[[str, str, str], tuple[bytes, SourceBlobProvenance] | None]


class LevelDCandidateInput(StrictModel):
    """Structured migration candidate submitted to M003.5 strict Level-D verification."""

    record_id: str
    source_artifact: str = ""
    api_family_id: str
    consumer_repository: str
    before_commit: str
    migration_commit: str
    file_path: str
    after_file_path: str = ""
    consumer_language: Literal["python", "typescript", "javascript"]
    before_file_sha256: str = ""
    after_file_sha256: str = ""
    expected_before_git_blob_sha1: str = ""
    expected_after_git_blob_sha1: str = ""
    before_excerpt: str = ""
    before_excerpt_start_line: int | None = None
    before_excerpt_end_line: int | None = None
    after_excerpt: str = ""
    after_excerpt_start_line: int | None = None
    after_excerpt_end_line: int | None = None
    migration_evidence_url: str = ""
    migration_mapping: MigrationMapping | None = None
    old_spec_dict: dict[str, Any] = Field(default_factory=dict)
    new_spec_dict: dict[str, Any] = Field(default_factory=dict)
    sdk_package_name: str = ""
    sdk_version: str = ""
    merge_commit_parent_role: str = ""


class LevelDAuditV2Report(StrictModel):
    """Machine-readable Level-D verification report with reconciled outcome buckets."""

    audit_version: str = "v1.5"
    generated_at: str
    total_candidates_audited: int
    confirmed_migrations_count: int
    downgraded_count: int
    rejected_count: int
    uncertain_count: int
    incomplete_count: int
    source_retrieval_failures_count: int
    partial_migration_count: int
    entries: list[MigrationAuditEntry]


def verify_git_commit_relationship(
    *,
    repo_slug: str,
    before_commit: str,
    migration_commit: str,
    commit_info_fetcher: CommitInfoFetcher | None = None,
    commit_compare_fetcher: CommitCompareFetcher | None = None,
    max_ancestor_hops: int = 50,
) -> tuple[bool, str, str, list[str]]:
    """Verify before_commit is a true parent or close linear ancestor of migration_commit.

    Returns (verified, role_description, failure_reason, changed_files_in_mig).
    """
    clean_b = before_commit.strip().lower()
    clean_m = migration_commit.strip().lower()
    if not _HEX_40_RE.match(clean_b) or not _HEX_40_RE.match(clean_m):
        return False, "", "Missing 40-hex commit SHA on before_commit or migration_commit", []
    if clean_b == clean_m:
        return False, "", "before_commit and migration_commit must be distinct commits", []

    if commit_info_fetcher is None:
        return (
            False,
            "",
            "Git commit ancestry fetcher unavailable; cannot verify parent relationship",
            [],
        )

    cinfo = commit_info_fetcher(repo_slug, clean_m)
    if not isinstance(cinfo, dict):
        return (
            False,
            "",
            f"Migration commit '{clean_m[:12]}' not found in repository '{repo_slug}'",
            [],
        )

    parents = [
        str(p.get("sha") or "").strip().lower()
        for p in (cinfo.get("parents") or [])
        if isinstance(p, dict) and p.get("sha")
    ]
    changed_files = [
        str(f.get("filename") or "").strip()
        for f in (cinfo.get("files") or [])
        if isinstance(f, dict) and f.get("filename")
    ]
    if clean_b in parents:
        if len(parents) == 1:
            return True, "direct_parent", "", changed_files
        idx = parents.index(clean_b)
        role = f"merge_commit_parent_{idx}_of_{len(parents)}"
        return True, role, "", changed_files

    if commit_compare_fetcher is not None:
        cmp_info = commit_compare_fetcher(repo_slug, clean_b, clean_m)
        if isinstance(cmp_info, dict):
            status = str(cmp_info.get("status") or "").lower()
            ahead_by = int(cmp_info.get("ahead_by") or 0)
            behind_by = int(cmp_info.get("behind_by") or 0)
            if status == "ahead" and 1 <= ahead_by <= max_ancestor_hops and behind_by == 0:
                cmp_files = [
                    str(f.get("filename") or "").strip()
                    for f in (cmp_info.get("files") or [])
                    if isinstance(f, dict) and f.get("filename")
                ]
                return True, f"linear_ancestor_ahead_{ahead_by}", "", cmp_files or changed_files
            return (
                False,
                "",
                f"Commits {clean_b[:12]} and {clean_m[:12]} have invalid relationship "
                f"(compare status='{status}', ahead_by={ahead_by}, behind_by={behind_by})",
                changed_files,
            )

    return (
        False,
        "",
        f"Commit '{clean_b[:12]}' is not a verified parent or ancestor of '{clean_m[:12]}'",
        changed_files,
    )


def _match_refs_http_or_verified_sdk(
    refs: list[ConsumerReference],
    *,
    method: str,
    path: str,
    spec_dict: dict[str, Any],
    sdk_registry: list[SdkOperationMappingEntry] | None = None,
    sdk_package_name: str = "",
    sdk_version: str = "",
) -> tuple[list[ConsumerReference], list[str], str]:
    """Match consumer AST refs via exact HTTP operation OR verified SDK registry."""
    http_hits = [
        r for r in refs if _ref_matches_operation(r, method=method, path=path, spec_dict=spec_dict)
    ]
    if http_hits or not sdk_registry:
        return http_hits, [], ""

    want_m = method.strip().upper()
    want_p = normalize_path_template(normalize_exact_path(path)).rstrip("/") or "/"
    sdk_hits: list[ConsumerReference] = []
    used_ids: list[str] = []
    notes: list[str] = []
    for ref in refs:
        if not ref.endpoint_candidate.startswith("sdk://"):
            continue
        res = resolve_sdk_call_with_registry(
            ref.endpoint_candidate,
            sdk_registry,
            sdk_package_name=sdk_package_name,
            sdk_version=sdk_version,
            spec_dict=spec_dict,
        )
        if not res.resolved or res.operation_identity is None:
            if res.mapping_status.value == "AMBIGUOUS":
                notes.append(res.reason)
            continue
        if (
            res.operation_identity.method == want_m
            and res.operation_identity.normalized_path == want_p
        ):
            sdk_hits.append(ref)
            if res.mapping_id:
                used_ids.append(res.mapping_id)

    return sdk_hits, used_ids, "; ".join(notes)


def verify_level_d_migration_strict(
    cand: LevelDCandidateInput,
    *,
    cache_dir: Path | None = Path("data/raw/m003_2_cache"),
    blob_fetcher: AuthenticatedBlobFetcher | None = None,
    commit_info_fetcher: CommitInfoFetcher | None = None,
    commit_compare_fetcher: CommitCompareFetcher | None = None,
    sdk_registry: list[SdkOperationMappingEntry] | None = None,
    require_authenticated_cache: bool = True,
) -> tuple[
    MigrationAuditEntry,
    Literal["CONFIRMED", "DOWNGRADED", "REJECTED", "UNCERTAIN", "INCOMPLETE", "RETRIEVAL_FAILURE"],
]:
    """Perform strict M003.5 Level-D verification across commit ancestry, blobs, and AST."""
    failures: list[str] = []
    after_path = (cand.after_file_path or cand.file_path).strip()
    clean_b = cand.before_commit.strip().lower()
    clean_m = cand.migration_commit.strip().lower()
    mapping = cand.migration_mapping

    mapping_contradictory = False
    if mapping is None:
        failures.append("Missing explicit MigrationMapping between old and replacement operations")
    else:
        same_m = mapping.old_operation_method.strip().upper() == (
            mapping.new_operation_method.strip().upper()
        )
        same_p = (
            normalize_path_template(normalize_exact_path(mapping.old_operation_path)).rstrip("/")
            == normalize_path_template(normalize_exact_path(mapping.new_operation_path)).rstrip("/")
        )
        if same_m and same_p:
            mapping_contradictory = True
            failures.append(
                "MigrationMapping is contradictory: old and replacement operations are identical"
            )

    if cand.migration_evidence_url.strip():
        ev_low = cand.migration_evidence_url.strip().lower()
        if clean_m and clean_m not in ev_low:
            failures.append("migration_evidence_url does not reference pinned migration_commit")
    else:
        failures.append("Missing migration_evidence_url")

    # 2. Verify Git commit relationship (unless no fetcher AND commits malformed)
    rel_ok, rel_role, rel_err, changed_files = verify_git_commit_relationship(
        repo_slug=cand.consumer_repository,
        before_commit=clean_b,
        migration_commit=clean_m,
        commit_info_fetcher=commit_info_fetcher,
        commit_compare_fetcher=commit_compare_fetcher,
    )
    if not rel_ok:
        failures.append(rel_err)
    elif rel_role.startswith("merge_commit_parent_") and (
        cand.merge_commit_parent_role.strip() != rel_role
    ):
        failures.append(
            f"Multi-parent merge commit relationship '{rel_role}' requires explicit "
            "merge_commit_parent_role disambiguation"
        )
    elif changed_files and cand.file_path not in changed_files and after_path not in changed_files:
        failures.append(f"Migration commit {clean_m[:12]} did not modify '{cand.file_path}'")

    # 3. Fetch and cryptographically authenticate before/after source bytes
    def _load_blob(
        commit: str, fpath: str, expected_git_sha1: str, expected_sha256: str
    ) -> tuple[bytes | None, SourceBlobProvenance, str]:
        if not _HEX_40_RE.match(commit) or not fpath.strip():
            return (
                None,
                SourceBlobProvenance(
                    repo_slug=cand.consumer_repository,
                    commit_sha=commit,
                    file_path=fpath,
                    retrieval_mode="missing",
                    authenticated_against_git_object=False,
                ),
                f"Invalid commit '{commit}' or file path '{fpath}'",
            )
        if blob_fetcher is not None:
            got = blob_fetcher(cand.consumer_repository, commit, fpath)
            if got is not None:
                raw_b, prov = got
                computed_g = git_blob_sha1_hex(raw_b)
                computed_s = sha256_hex(raw_b)
                if expected_git_sha1 and computed_g != expected_git_sha1.lower():
                    return (
                        None,
                        prov.model_copy(
                            update={
                                "authenticated_against_git_object": False,
                                "retrieval_mode": "unauthenticated_cache_rejected",
                            }
                        ),
                        f"Git blob SHA-1 mismatch for {fpath}@{commit[:12]}",
                    )
                if expected_sha256 and computed_s != expected_sha256.lower():
                    return (
                        None,
                        prov.model_copy(
                            update={
                                "authenticated_against_git_object": False,
                                "retrieval_mode": "unauthenticated_cache_rejected",
                            }
                        ),
                        f"SHA-256 mismatch for {fpath}@{commit[:12]}",
                    )
                return raw_b, prov, ""

        cached_b, prov = authenticate_cached_blob(
            cache_dir,
            repo_slug=cand.consumer_repository,
            commit_sha=commit,
            file_path=fpath,
            require_authenticated=require_authenticated_cache,
        )
        if cached_b is None:
            return None, prov, prov.notes or f"Missing pinned blob {fpath}@{commit[:12]}"
        computed_g = git_blob_sha1_hex(cached_b)
        computed_s = sha256_hex(cached_b)
        if expected_git_sha1 and computed_g != expected_git_sha1.lower():
            return (
                None,
                prov.model_copy(update={"authenticated_against_git_object": False}),
                f"Git blob SHA-1 mismatch vs expected '{expected_git_sha1[:12]}' for {fpath}",
            )
        if expected_sha256 and computed_s != expected_sha256.lower():
            return (
                None,
                prov.model_copy(update={"authenticated_against_git_object": False}),
                f"SHA-256 mismatch vs recorded '{expected_sha256[:12]}' for {fpath}",
            )
        return cached_b, prov, ""

    b_bytes, b_prov, b_err = _load_blob(
        clean_b, cand.file_path, cand.expected_before_git_blob_sha1, cand.before_file_sha256
    )
    a_bytes, a_prov, a_err = _load_blob(
        clean_m, after_path, cand.expected_after_git_blob_sha1, cand.after_file_sha256
    )

    retrieval_failed = False
    if b_bytes is None:
        failures.append(b_err)
        if "Missing" in b_err or "unauthenticated" in b_err:
            retrieval_failed = True
    if a_bytes is None:
        failures.append(a_err)
        if "Missing" in a_err or "unauthenticated" in a_err:
            retrieval_failed = True

    b_sha = sha256_hex(b_bytes) if b_bytes is not None else cand.before_file_sha256.lower()
    a_sha = sha256_hex(a_bytes) if a_bytes is not None else cand.after_file_sha256.lower()

    if b_bytes is not None and a_bytes is not None and b_sha == a_sha:
        failures.append("Before and after source files are byte-identical")

    b_text = b_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n") if b_bytes else ""
    a_text = a_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n") if a_bytes else ""
    for lbl, txt in (("pre-migration", b_text), ("post-migration", a_text)):
        if txt:
            bad, msg = has_secrets_or_pii(txt)
            if bad:
                failures.append(f"Secret/PII in {lbl} source: {msg}")

    ts_lang = _EXT_TO_TS_LANG.get(Path(cand.file_path).suffix.lower(), cand.consumer_language)
    b_refs = (
        extract_references_from_source(
            b_text, file_path=cand.file_path, language=ts_lang, resolve_wrappers=True
        )
        if b_text
        else []
    )
    a_refs = (
        extract_references_from_source(
            a_text, file_path=after_path, language=ts_lang, resolve_wrappers=True
        )
        if a_text
        else []
    )

    old_op_matched: list[ConsumerReference] = []
    new_op_matched: list[ConsumerReference] = []
    old_still_in_after: list[ConsumerReference] = []
    old_spec_ok = False
    new_spec_ok = False
    sdk_ids: list[str] = []
    partial_mig = False

    if mapping is not None:
        if mapping.verification_status in ("REJECTED", "CONTRADICTORY"):
            failures.append(f"Mapping status is '{mapping.verification_status}'")
        old_m = mapping.old_operation_method
        old_p = mapping.old_operation_path
        new_m = mapping.new_operation_method
        new_p = mapping.new_operation_path

        if cand.old_spec_dict:
            old_spec_ok = _spec_has_operation(cand.old_spec_dict, method=old_m, path=old_p)
            if not old_spec_ok:
                failures.append(
                    f"Old operation '{old_m.upper()} {old_p}' absent in pinned old spec"
                )
        else:
            failures.append("Missing pinned old OpenAPI spec")

        active_new = cand.new_spec_dict or cand.old_spec_dict
        if active_new:
            new_spec_ok = _spec_has_operation(active_new, method=new_m, path=new_p)
            if not new_spec_ok:
                failures.append(
                    f"Replacement operation '{new_m.upper()} {new_p}' absent in pinned new spec"
                )
        else:
            failures.append("Missing pinned new OpenAPI spec")

        if b_text and cand.old_spec_dict:
            old_op_matched, old_sdk_ids, old_sdk_note = _match_refs_http_or_verified_sdk(
                b_refs,
                method=old_m,
                path=old_p,
                spec_dict=cand.old_spec_dict,
                sdk_registry=sdk_registry,
                sdk_package_name=cand.sdk_package_name,
                sdk_version=cand.sdk_version,
            )
            sdk_ids.extend(old_sdk_ids)
            if old_sdk_note:
                failures.append(f"Ambiguous SDK call in pre-migration source: {old_sdk_note}")
            if not old_op_matched:
                failures.append(
                    f"Old operation '{old_m.upper()} {old_p}' not verified in pre-migration source"
                )

        if a_text and active_new:
            new_op_matched, new_sdk_ids, new_sdk_note = _match_refs_http_or_verified_sdk(
                a_refs,
                method=new_m,
                path=new_p,
                spec_dict=active_new,
                sdk_registry=sdk_registry,
                sdk_package_name=cand.sdk_package_name,
                sdk_version=cand.sdk_version,
            )
            sdk_ids.extend(new_sdk_ids)
            if new_sdk_note:
                failures.append(f"Ambiguous SDK call in post-migration source: {new_sdk_note}")
            if not new_op_matched:
                failures.append(
                    f"Replacement operation '{new_m.upper()} {new_p}' not verified post-migration"
                )

        if a_text and cand.old_spec_dict:
            old_still_in_after, _, _ = _match_refs_http_or_verified_sdk(
                a_refs,
                method=old_m,
                path=old_p,
                spec_dict=cand.old_spec_dict,
                sdk_registry=sdk_registry,
                sdk_package_name=cand.sdk_package_name,
                sdk_version=cand.sdk_version,
            )
            if old_still_in_after:
                partial_mig = True
                failures.append(
                    f"Partial migration: old operation '{old_m.upper()} {old_p}' remains "
                    f"referenced {len(old_still_in_after)} time(s) after migration"
                )

    # 4. Line coordinates & excerpt verification against pinned bytes
    def _verify_excerpt(
        full_text: str,
        excerpt: str,
        s_line: int | None,
        e_line: int | None,
        matched: list[ConsumerReference],
        label: str,
    ) -> None:
        if not excerpt and s_line is None and e_line is None:
            return
        if not excerpt.strip() or s_line is None or e_line is None or s_line < 1 or e_line < s_line:
            failures.append(f"Invalid or incomplete {label} excerpt line range ({s_line}-{e_line})")
            return
        all_lines = full_text.splitlines()
        if e_line > len(all_lines):
            failures.append(
                f"{label} excerpt end_line ({e_line}) exceeds file line count ({len(all_lines)})"
            )
            return
        expected_slice = [ln.rstrip() for ln in all_lines[s_line - 1 : e_line]]
        actual_slice = [ln.rstrip() for ln in excerpt.replace("\r\n", "\n").splitlines()]
        if expected_slice != actual_slice:
            failures.append(
                f"Altered {label} excerpt: stored text disagrees with lines {s_line}-{e_line}"
            )
            return
        if matched and not any(s_line <= r.start_line and r.end_line <= e_line for r in matched):
            failures.append(
                f"{label} line coordinates {s_line}-{e_line} do not enclose any verified AST ref"
            )

    if b_text:
        _verify_excerpt(
            b_text,
            cand.before_excerpt,
            cand.before_excerpt_start_line,
            cand.before_excerpt_end_line,
            old_op_matched,
            "pre-migration",
        )
    if a_text:
        _verify_excerpt(
            a_text,
            cand.after_excerpt,
            cand.after_excerpt_start_line,
            cand.after_excerpt_end_line,
            new_op_matched,
            "post-migration",
        )

    failures = list(dict.fromkeys(failures))
    strict_ok = bool(
        rel_ok
        and b_prov.authenticated_against_git_object
        and a_prov.authenticated_against_git_object
        and mapping is not None
        and old_spec_ok
        and new_spec_ok
        and old_op_matched
        and new_op_matched
        and not old_still_in_after
        and not failures
    )

    if strict_ok and mapping is not None:
        validated_map = mapping.model_copy(update={"verification_status": "VALIDATED"})
        entry = MigrationAuditEntry(
            record_id=cand.record_id,
            source_artifact=cand.source_artifact or "m003_5_level_d",
            consumer_repository=cand.consumer_repository,
            migration_commit=clean_m,
            parent_commit=clean_b,
            consumer_file_path=cand.file_path,
            before_file_sha256=b_sha,
            after_file_sha256=a_sha,
            old_operation_evidence={
                "verified": True,
                "method": mapping.old_operation_method.upper(),
                "path": mapping.old_operation_path,
                "matched_refs": len(old_op_matched),
                "line_start": old_op_matched[0].start_line,
                "line_end": old_op_matched[0].end_line,
                "pinned_commit": clean_b,
                "git_blob_sha1": b_prov.git_blob_sha1,
            },
            new_operation_evidence={
                "verified": True,
                "method": mapping.new_operation_method.upper(),
                "path": mapping.new_operation_path,
                "matched_refs": len(new_op_matched),
                "line_start": new_op_matched[0].start_line,
                "line_end": new_op_matched[0].end_line,
                "pinned_commit": clean_m,
                "git_blob_sha1": a_prov.git_blob_sha1,
                "old_op_refs_after_migration": 0,
            },
            operation_mapping=validated_map,
            verification_outcome="CONFIRMED_MIGRATION",
            reason=(
                f"Strict Level-D migration verified ({rel_role}): "
                f"{mapping.old_operation_method.upper()} {mapping.old_operation_path} -> "
                f"{mapping.new_operation_method.upper()} {mapping.new_operation_path}; "
                f"old_op_removed=True; git_blobs_authenticated=True."
            ),
            original_ground_truth_status="CANDIDATE_MIGRATION",
            original_confidence_level="UNVERIFIED",
            final_ground_truth_status=GroundTruthStatus.CONFIRMED_MIGRATION,
            final_confidence_level=ConfidenceLevel.HIGH,
            commit_relationship_verified=True,
            merge_commit_parent_role=rel_role,
            is_partial_migration=False,
            old_operation_absent_after=True,
            before_blob_provenance=b_prov,
            after_blob_provenance=a_prov,
            sdk_mapping_id_used=sdk_ids[0] if sdk_ids else "",
        )
        return entry, "CONFIRMED"

    # Reconciled failure taxonomy (never silently upgrades)
    if retrieval_failed:
        bucket: Literal[
            "REJECTED", "INCOMPLETE", "RETRIEVAL_FAILURE", "DOWNGRADED", "UNCERTAIN"
        ] = "RETRIEVAL_FAILURE"
        v_outcome: Literal["REJECTED", "DOWNGRADED", "UNCERTAIN"] = "REJECTED"
        gt_status = GroundTruthStatus.UNVERIFIED
        conf = ConfidenceLevel.UNVERIFIED
    elif any(
        msg.startswith(
            ("Altered ", "Git blob SHA-1 mismatch", "SHA-256 mismatch", "Commit ", "Invalid ")
        )
        or "Secret/PII" in msg
        or "identical" in msg
        or "unrelated" in msg
        or "did not modify" in msg
        for msg in failures
    ):
        bucket = "REJECTED"
        v_outcome = "REJECTED"
        gt_status = GroundTruthStatus.UNVERIFIED
        conf = ConfidenceLevel.UNVERIFIED
    elif partial_mig or (old_op_matched and old_spec_ok):
        bucket = "DOWNGRADED"
        v_outcome = "DOWNGRADED"
        gt_status = (
            GroundTruthStatus.POSSIBLE_BREAKING
            if old_op_matched and old_spec_ok
            else GroundTruthStatus.UNCERTAIN
        )
        conf = ConfidenceLevel.MEDIUM if old_op_matched else ConfidenceLevel.LOW
    elif mapping is None:
        bucket = "INCOMPLETE"
        v_outcome = "UNCERTAIN"
        gt_status = GroundTruthStatus.UNCERTAIN
        conf = ConfidenceLevel.LOW
    else:
        bucket = "UNCERTAIN"
        v_outcome = "UNCERTAIN"
        gt_status = GroundTruthStatus.UNCERTAIN
        conf = ConfidenceLevel.LOW

    downgraded_map = (
        mapping.model_copy(update={"verification_status": "UNVERIFIED"})
        if mapping is not None and not mapping_contradictory
        else None
    )
    entry = MigrationAuditEntry(
        record_id=cand.record_id,
        source_artifact=cand.source_artifact or "m003_5_level_d",
        consumer_repository=cand.consumer_repository,
        migration_commit=clean_m,
        parent_commit=clean_b,
        consumer_file_path=cand.file_path,
        before_file_sha256=b_sha,
        after_file_sha256=a_sha,
        old_operation_evidence={
            "verified": bool(old_op_matched and old_spec_ok),
            "matched_refs": len(old_op_matched),
        },
        new_operation_evidence={
            "verified": bool(new_op_matched and new_spec_ok and not old_still_in_after),
            "matched_refs": len(new_op_matched),
            "old_op_refs_after_migration": len(old_still_in_after),
        },
        operation_mapping=downgraded_map,
        verification_outcome=v_outcome,
        reason="; ".join(failures) or "Insufficient Level-D migration evidence",
        original_ground_truth_status="CANDIDATE_MIGRATION",
        original_confidence_level="UNVERIFIED",
        final_ground_truth_status=gt_status,
        final_confidence_level=conf,
        commit_relationship_verified=rel_ok,
        merge_commit_parent_role=rel_role,
        is_partial_migration=partial_mig,
        old_operation_absent_after=bool(a_text and not old_still_in_after),
        before_blob_provenance=b_prov,
        after_blob_provenance=a_prov,
        sdk_mapping_id_used=sdk_ids[0] if sdk_ids else "",
    )
    return entry, bucket
