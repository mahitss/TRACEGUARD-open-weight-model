"""Independent auditing and remediation of Level-D migration claims (M003.2.1 H-01/H-02/H-04)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.miner import (
    _EXT_TO_TS_LANG,
    _ref_matches_operation,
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

_HEX_40 = 40


def _read_cached_blob(
    cache_dir: Path | None, *, repo_slug: str, commit_sha: str, file_path: str
) -> bytes | None:
    """Read locally cached GitHub file bytes if present (100% offline, never hits network)."""
    if cache_dir is None or not cache_dir.exists() or len(commit_sha.strip()) != _HEX_40:
        return None
    norm_path = file_path.lstrip("/")
    sha_l = commit_sha.strip().lower()
    key = hashlib.sha256(f"{repo_slug}@{sha_l}:{norm_path}".encode()).hexdigest()[:20]
    cached = cache_dir / f"{repo_slug.replace('/', '_')}__{sha_l[:12]}__{key}.bin"
    if cached.exists():
        return cached.read_bytes()
    return None


def _is_migration_record_payload(raw: dict[str, Any]) -> bool:
    """Return True if a record or candidate payload asserts or references migration evidence."""
    ev = raw.get("ground_truth_evidence") or {}
    return bool(
        str(raw.get("migration_commit") or "").strip()
        or str(raw.get("migration_evidence_url") or "").strip()
        or str(raw.get("ground_truth_status") or "") == GroundTruthStatus.CONFIRMED_MIGRATION.value
        or str(raw.get("label_provenance") or "") == "real_source_migration_verified"
        or str(ev.get("evidence_level_achieved") or "") == "A_B_D_MIGRATION"
        or "mig" in str(raw.get("record_id") or "").lower()
    )


def _is_migration_candidate_payload(raw: dict[str, Any]) -> bool:
    cid = str(raw.get("candidate_id") or "").lower()
    reason = str(raw.get("reason") or "").lower()
    return "mig" in cid or "migration" in reason or "a_b_d_migration" in reason


def audit_historical_real_record_migration(
    raw_record: dict[str, Any],
    *,
    case_root: Path,
    cache_dir: Path | None = Path("data/raw/m003_2_cache"),
) -> tuple[RealConsumerBenchmarkRecord, MigrationAuditEntry | None]:
    """Audit one raw real OSS consumer payload and enforce strict Level-D H-01/H-04 rules.

    Never mutates historical files on disk and never fabricates missing evidence.
    """
    rid = str(raw_record["record_id"])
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
    if old_spec_path.exists():
        old_spec_dict = parse_openapi_bytes(
            old_spec_path.read_bytes(), spec_id=f"{rid}_old"
        ).canonical_spec
    if new_spec_path.exists():
        new_spec_dict = parse_openapi_bytes(
            new_spec_path.read_bytes(), spec_id=f"{rid}_new"
        ).canonical_spec

    excerpt_text = (
        excerpt_path.read_text(encoding="utf-8", errors="replace")
        if excerpt_path.exists()
        else ""
    )
    before_bytes = _read_cached_blob(
        cache_dir, repo_slug=repo_slug, commit_sha=parent_commit, file_path=file_path
    )
    after_bytes = _read_cached_blob(
        cache_dir, repo_slug=repo_slug, commit_sha=mig_commit, file_path=file_path
    )
    before_sha = (
        sha256_hex(before_bytes)
        if before_bytes is not None
        else str(raw_record.get("consumer_file_sha256") or "")
    )
    after_sha = sha256_hex(after_bytes) if after_bytes is not None else ""

    before_source = (
        before_bytes.decode("utf-8", errors="replace") if before_bytes is not None else excerpt_text
    )
    before_refs: list[ConsumerReference] = (
        extract_references_from_source(before_source, file_path=file_path, language=ts_lang)
        if before_source
        else []
    )
    excerpt_refs: list[ConsumerReference] = (
        extract_references_from_source(excerpt_text, file_path=file_path, language=ts_lang)
        if excerpt_text
        else []
    )
    after_refs: list[ConsumerReference] = (
        extract_references_from_source(
            after_bytes.decode("utf-8", errors="replace"),
            file_path=file_path,
            language=ts_lang,
        )
        if after_bytes is not None
        else []
    )

    ast_target = str(raw_record.get("ast_matched_endpoint") or "")
    target_paths = [ast_target] if ast_target else []
    before_matched = [
        r
        for r in before_refs
        if target_paths
        and match_consumer_ref_to_spec_endpoint(
            r, target_paths=target_paths, spec_dict=old_spec_dict
        )[0]
    ]
    excerpt_matched = [
        r
        for r in excerpt_refs
        if target_paths
        and match_consumer_ref_to_spec_endpoint(
            r, target_paths=target_paths, spec_dict=old_spec_dict
        )[0]
    ]

    raw_map = raw_record.get("migration_mapping")
    mapping_obj: MigrationMapping | None = None
    if isinstance(raw_map, dict):
        try:
            mapping_obj = MigrationMapping.model_validate(raw_map)
        except Exception:
            mapping_obj = None

    raw_ev = dict(raw_record.get("ground_truth_evidence") or {})
    new_op_matched: list[ConsumerReference] = []
    if mapping_obj is not None and new_spec_dict:
        new_op_matched = [
            r
            for r in after_refs
            if _ref_matches_operation(
                r,
                method=mapping_obj.new_operation_method,
                path=mapping_obj.new_operation_path,
                spec_dict=new_spec_dict,
            )
        ]

    has_pinned_pair = bool(mig_commit and parent_commit and mig_commit != parent_commit)
    has_distinct_hashes = bool(before_sha and after_sha and before_sha != after_sha)
    has_mapping = mapping_obj is not None and mapping_obj.verification_status == "VALIDATED"
    strict_verified = bool(
        has_pinned_pair
        and has_distinct_hashes
        and has_mapping
        and before_matched
        and new_op_matched
        and excerpt_matched
    )

    failure_reasons: list[str] = []
    if not has_mapping:
        failure_reasons.append("missing explicit validated MigrationMapping")
    if not before_matched:
        failure_reasons.append(
            f"old API AST reference absent at parent {parent_commit[:12] or 'unknown'} "
            "(matched_refs before=0)"
        )
    if not excerpt_matched:
        failure_reasons.append(
            f"stored consumer excerpt ({raw_record.get('excerpt_start_line')}-"
            f"{raw_record.get('excerpt_end_line')}) contains 0 matched AST operation references "
            "(wrapper helper lines only)"
        )
    if not new_op_matched:
        failure_reasons.append(
            f"replacement API AST reference absent at commit {mig_commit[:12] or 'unknown'} "
            "(matched_refs after=0)"
        )
    if not after_sha:
        failure_reasons.append("after-migration file SHA-256 absent from tracked bundle")
    elif before_sha == after_sha:
        failure_reasons.append("before and after file SHA-256 hashes are identical")
    if "verified 1 reference" in str(raw_ev.get("level_b_consumer_impact") or "") and (
        "matched_refs before=0 -> after=0" in str(raw_ev.get("level_d_observed_migration") or "")
    ):
        failure_reasons.append(
            "contradictory historical evidence (level_b claimed verified reference while "
            "level_d reported matched_refs before=0 -> after=0)"
        )

    old_ev_dict = {
        "verified": bool(before_matched and excerpt_matched),
        "pinned_commit": parent_commit,
        "matched_refs_full_file": len(before_matched),
        "matched_refs_stored_excerpt": len(excerpt_matched),
        "extracted_endpoints": sorted({r.endpoint_candidate for r in before_refs}),
    }
    new_ev_dict = {
        "verified": bool(new_op_matched),
        "pinned_commit": mig_commit,
        "matched_refs_full_file": len(new_op_matched),
        "extracted_endpoints": sorted({r.endpoint_candidate for r in after_refs}),
    }

    if strict_verified:
        rec = RealConsumerBenchmarkRecord.model_validate(raw_record)
        audit_entry = MigrationAuditEntry(
            record_id=rid,
            source_artifact="data/tracebench/real_oss_consumers_v1_2.jsonl",
            consumer_repository=repo_slug,
            migration_commit=mig_commit,
            parent_commit=parent_commit,
            consumer_file_path=file_path,
            before_file_sha256=before_sha,
            after_file_sha256=after_sha,
            old_operation_evidence=old_ev_dict,
            new_operation_evidence=new_ev_dict,
            operation_mapping=mapping_obj,
            verification_outcome="CONFIRMED_MIGRATION",
            reason="Verified pinned old->new AST transition and explicit validated mapping.",
            original_ground_truth_status=orig_status,
            original_confidence_level=orig_conf,
            final_ground_truth_status=rec.ground_truth_status,
            final_confidence_level=rec.confidence_level,
        )
        return rec, audit_entry

    # Fail closed: downgrade strictly to UNCERTAIN (LOW) when AST operation pair is unverified
    final_status = (
        GroundTruthStatus.POSSIBLE_BREAKING
        if before_matched and excerpt_matched and not failure_reasons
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
            if isinstance(lim, str) and "M003.2.1 audit:" not in lim
        ],
        (
            "M003.2.1 audit: Downgraded from CONFIRMED_MIGRATION because commit message alone "
            f"is insufficient ({reason_text})."
        ),
    ]
    new_ev = GroundTruthEvidence(
        level_a_structural_change=str(raw_ev.get("level_a_structural_change") or ""),
        level_b_consumer_impact=(
            f"Tree-sitter scanned {file_path} stored excerpt: 0 matched operation refs "
            f"(extracted={old_ev_dict['extracted_endpoints']}); wrapper/helper reference uncertain"
        ),
        level_c_observed_breakage="",
        level_d_observed_migration=(
            f"Supporting commit note only (NOT confirmed migration): {mig_commit[:12]} "
            f"(parent {parent_commit[:12]}); {reason_text}"
        ),
        evidence_level_achieved="A_ONLY",
        limitations=updated_limits,
        before_file_sha256=before_sha,
        after_file_sha256=after_sha,
        migration_verification_status="DOWNGRADED_INSUFFICIENT_OPERATION_EVIDENCE",
        analysis_complete=False,
    )

    remediated_payload = dict(raw_record)
    remediated_payload.update(
        {
            "dataset_version": "v1.2.1",
            "migration_mapping": None,
            "ground_truth_status": final_status,
            "ground_truth_evidence": new_ev,
            "confidence_level": final_conf,
            "expected_breaking": True,
            "expected_change_category": ChangeCategory.BREAKING,
            "expected_consumer_impact": ReferenceStatus.POSSIBLE_REFERENCE,
            "expected_abstain": True,
            "notes": (
                f"{raw_record.get('notes', '')} "
                "[M003.2.1 Remediation: Downgraded from historical v1.2 CONFIRMED_MIGRATION "
                "due to unverified before/after AST operation pair.]"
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
) -> tuple[list[RealConsumerBenchmarkRecord], MigrationEvidenceAuditReport]:
    """Audit all v1.2 migration records and candidate entries without mutating source files."""
    real_raw = [
        json.loads(line)
        for line in real_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    remediated_records: list[RealConsumerBenchmarkRecord] = []
    entries: list[MigrationAuditEntry] = []
    seen_ids: set[str] = set()

    for raw in real_raw:
        rec, entry = audit_historical_real_record_migration(
            raw, case_root=case_root, cache_dir=cache_dir
        )
        remediated_records.append(rec)
        if entry is not None and entry.record_id not in seen_ids:
            seen_ids.add(entry.record_id)
            entries.append(entry)

    # Check dev/test v1.2 splits for any additional migration claims not in real_jsonl
    orig_count = 0
    for tb_path in (dev_v1_2_jsonl, test_v1_2_jsonl):
        if not tb_path.exists():
            continue
        for line in tb_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            orig_count += 1
            obj = json.loads(line)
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
        for line in candidates_jsonl.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            cand = json.loads(line)
            cid = str(cand.get("candidate_id") or "")
            if not _is_migration_candidate_payload(cand) or cid in seen_ids:
                continue
            seen_ids.add(cid)
            outcome_raw = str(cand.get("outcome") or "")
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
                    verification_outcome="REJECTED",
                    reason=(
                        f"Candidate excluded during mining ({outcome_raw}): "
                        f"{cand.get('reason')}"
                    ),
                    original_ground_truth_status="CANDIDATE_" + outcome_raw,
                    original_confidence_level="UNVERIFIED",
                    final_ground_truth_status=GroundTruthStatus.UNVERIFIED,
                    final_confidence_level=ConfidenceLevel.UNVERIFIED,
                )
            )

    confirmed_n = sum(1 for e in entries if e.verification_outcome == "CONFIRMED_MIGRATION")
    downgraded_n = sum(1 for e in entries if e.verification_outcome == "DOWNGRADED")
    rejected_n = sum(1 for e in entries if e.verification_outcome == "REJECTED")
    uncertain_n = sum(
        1 for e in entries if e.final_ground_truth_status == GroundTruthStatus.UNCERTAIN
    )
    possible_mig_n = sum(
        1 for e in entries if e.final_ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING
    )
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
        changed_records=changed,
        entries=entries,
    )
    return remediated_records, report
