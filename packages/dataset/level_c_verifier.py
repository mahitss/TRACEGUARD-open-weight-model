"""Strict deterministic Level-C observed consumer breakage verifier (M003.5 / M003.5.1 H-01+H-02).

Causal Evidence Graph:
  Old API -> New API -> Affected Consumer -> Auth Failure Artifact -> Causal Evidence -> Label

Conservative discipline:
- Never infers runtime breakage from static OpenAPI diffs alone.
- Never accepts synthetic fixtures or provider self-tests as consumer Level-C breakage.
- Never accepts unauthenticated local text/hash alone as authentic external evidence.
- Never matches unrelated operations, conflicting HTTP methods, or bare fields without schema proof.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import (
    extract_spec_server_base_paths,
    normalize_exact_path,
    normalize_path_template,
    paths_match_ignoring_method,
)
from packages.dataset.attestation import (
    DEFAULT_PRODUCTION_TRUST_POLICY,
    verify_capture_attestation,
)
from packages.diff_engine.schema_compat import resolve_local_schema_ref
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureTrustPolicy,
    CausalEvidenceReference,
    ConfidenceLevel,
    EmpiricalEvidenceLevel,
    FailureArtifactKind,
    GroundTruthStatus,
    LevelCArtifactProvenance,
    LevelCBreakageCandidate,
    LevelCBreakageVerificationResult,
    OperationIdentity,
    StrictModel,
)
from packages.security.secrets import scan_and_redact_secrets

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_GENERIC_FAILURE_ONLY_RE = re.compile(
    r"^(?:api\s+(?:integration\s+)?is\s+broken|something\s+broke|integration\s+failed|"
    r"broken|failed|error)[.!\s]*$",
    re.IGNORECASE,
)
_UNRELATED_CAUSE_MARKERS: tuple[str, ...] = (
    "fixed by bumping",
    "unrelated dependency update",
    "unrelated dependency upgrade",
    "dependency upgrade",
    "upgraded dependency",
    "lockfile bump",
    "network outage",
    "dns resolution failed",
    "expired local ssl",
    "syntaxerror in unrelated",
    "resource not accessible by integration",
    "http 403",
    "403 forbidden",
    " - 403 ",
    "permission denied",
    "missing write permission",
    "insufficient permissions",
    "bad credentials",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_BENIGN_EMAILS = frozenset({"example.com", "example.org", "users.noreply.github.com"})

_EXPLICIT_METHOD_PATH_RE = re.compile(
    r"(?<![A-Za-z])(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+"
    r"(?:https?://[^\s/\"'<>]+)?(/[A-Za-z0-9_./{}-]+)"
)
_STANDALONE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.{}-]+)*)"
)


def _parse_iso_dt(raw: str) -> datetime | None:
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _spec_operation_obj(
    spec_dict: dict[str, Any], op: OperationIdentity
) -> dict[str, Any] | None:
    if not isinstance(spec_dict, dict):
        return None
    paths = spec_dict.get("paths") or {}
    if not isinstance(paths, dict):
        return None
    pfxs = extract_spec_server_base_paths(spec_dict)
    m_low = op.method.lower()
    for raw_p, p_item in paths.items():
        if not isinstance(p_item, dict):
            continue
        rel = paths_match_ignoring_method(str(raw_p), op.path, server_base_paths=pfxs)
        if rel in ("EXACT", "SERVER_PREFIX_EXACT"):
            cand_op = p_item.get(m_low)
            if isinstance(cand_op, dict):
                return cand_op
    return None


def _collect_operation_property_names(
    spec_dict: dict[str, Any], op_obj: dict[str, Any]
) -> dict[str, tuple[str, bool]]:
    """Extract property -> (type, required) across responses and requestBody of an operation."""
    out: dict[str, tuple[str, bool]] = {}

    def _visit_schema(schema_node: Any, depth: int = 0) -> None:
        if depth > 8 or not isinstance(schema_node, dict):
            return
        resolved, _, _ = resolve_local_schema_ref(spec_dict, schema_node)
        if not resolved:
            return
        raw_props = resolved.get("properties")
        props = raw_props if isinstance(raw_props, dict) else {}
        raw_req = resolved.get("required")
        req_set = {str(x) for x in raw_req} if isinstance(raw_req, list) else set()
        for pname, p_schema in props.items():
            p_res, _, _ = resolve_local_schema_ref(spec_dict, p_schema)
            ptype = str(p_res.get("type") or "")
            out[str(pname)] = (ptype, str(pname) in req_set)
            _visit_schema(p_schema, depth + 1)
        items = resolved.get("items")
        if isinstance(items, dict):
            _visit_schema(items, depth + 1)
        for comb in ("allOf", "oneOf", "anyOf"):
            sub_list = resolved.get(comb)
            if isinstance(sub_list, list):
                for item in sub_list:
                    _visit_schema(item, depth + 1)

    resps = op_obj.get("responses") or {}
    if isinstance(resps, dict):
        for r_obj in resps.values():
            if isinstance(r_obj, dict):
                for m_obj in (r_obj.get("content") or {}).values():
                    if isinstance(m_obj, dict):
                        _visit_schema(m_obj.get("schema"))
                if "schema" in r_obj:
                    _visit_schema(r_obj.get("schema"))
    rb = op_obj.get("requestBody")
    if isinstance(rb, dict):
        for m_obj in (rb.get("content") or {}).values():
            if isinstance(m_obj, dict):
                _visit_schema(m_obj.get("schema"))
    return out


def _verify_schema_property_transition(
    candidate: LevelCBreakageCandidate,
) -> tuple[bool, str]:
    """Verify claimed_changed_schema_property actually changed between pinned old/new specs."""
    prop = candidate.claimed_changed_schema_property.strip()
    if not prop:
        return True, "No schema property transition claimed"
    if not candidate.old_spec_dict or not candidate.new_spec_dict:
        return (
            False,
            f"Claimed schema property '{prop}' lacks old_spec_dict/new_spec_dict verification",
        )
    if candidate.affected_operation is None:
        return False, "Missing affected_operation for schema property check"
    old_op = _spec_operation_obj(candidate.old_spec_dict, candidate.affected_operation)
    if old_op is None:
        return (
            False,
            f"Operation '{candidate.affected_operation.canonical_key}' absent from old spec",
        )
    new_op = _spec_operation_obj(candidate.new_spec_dict, candidate.affected_operation)
    old_props = _collect_operation_property_names(candidate.old_spec_dict, old_op)
    if prop not in old_props:
        return (
            False,
            f"Claimed property '{prop}' not defined on old operation schema",
        )
    if new_op is None:
        return True, f"Operation removed along with property '{prop}'"
    new_props = _collect_operation_property_names(candidate.new_spec_dict, new_op)
    if prop not in new_props:
        return True, f"Property '{prop}' removed in new contract schema"
    if old_props[prop] != new_props[prop]:
        return (
            True,
            f"Property '{prop}' transitioned from {old_props[prop]} to {new_props[prop]}",
        )
    return (
        False,
        f"Property '{prop}' is unchanged between old and new contract schemas",
    )


def _evaluate_exact_operation_linkage(
    text: str,
    candidate: LevelCBreakageCandidate,
) -> tuple[bool, str, list[CausalEvidenceReference]]:
    """Strict H-02 operation/method/property linkage verification without substring heuristics."""
    op = candidate.affected_operation
    if op is None:
        return False, "Affected OpenAPI operation identity missing", []

    refs_out: list[CausalEvidenceReference] = []
    if _GENERIC_FAILURE_ONLY_RE.match(candidate.failure_artifact_excerpt.strip()) or (
        _GENERIC_FAILURE_ONLY_RE.match(candidate.failure_artifact_title.strip())
        and not candidate.failure_artifact_excerpt.strip()
    ):
        return False, "Generic failure message does not prove contract causality", refs_out

    pfxs: list[str] = []
    for sd in (candidate.old_spec_dict, candidate.new_spec_dict):
        if sd:
            pfxs.extend(extract_spec_server_base_paths(sd))
    if "/api" not in pfxs and (
        "/api/" in text.lower() or op.path in ("/channels.list", "/files.upload")
    ):
        pfxs.append("/api")

    # 1. Inspect explicit METHOD + /path references first so conflicting HTTP methods fail closed
    explicit_pairs = [
        (m.upper(), normalize_exact_path(p)) for m, p in _EXPLICIT_METHOD_PATH_RE.findall(text)
    ]
    matched_explicit_method_path = False
    conflicting_methods: list[str] = []
    for cited_m, cited_p in explicit_pairs:
        p_rel = paths_match_ignoring_method(op.path, cited_p, server_base_paths=tuple(pfxs))
        if p_rel in ("EXACT", "SERVER_PREFIX_EXACT"):
            if cited_m == op.method:
                matched_explicit_method_path = True
            else:
                conflicting_methods.append(f"{cited_m} {cited_p}")

    if conflicting_methods and not matched_explicit_method_path:
        refs_out.append(
            CausalEvidenceReference(
                operation_key=op.canonical_key,
                evidence_kind="HTTP_OPERATION_MATCH",
                contract_pointer_or_property=op.canonical_key,
                artifact_location=",".join(conflicting_methods),
                verified=False,
                notes=(
                    f"Conflicting HTTP method(s) {conflicting_methods} cited for '{op.path}' "
                    f"(expected {op.method})"
                ),
            )
        )
        return (
            False,
            f"Failure artifact cites path '{op.path}' with conflicting HTTP method "
            f"{conflicting_methods} instead of '{op.method}'",
            refs_out,
        )

    # 2. Check exact path occurrence (never fuzzy substrings like /v1/users vs /v1/users_v2)
    standalone_paths = [normalize_exact_path(p) for p in _STANDALONE_PATH_RE.findall(text)]
    matched_exact_path = matched_explicit_method_path or any(
        paths_match_ignoring_method(op.path, sp, server_base_paths=tuple(pfxs))
        in ("EXACT", "SERVER_PREFIX_EXACT")
        for sp in standalone_paths
    )

    # 3. Allow dot-RPC exact match ONLY when operation path itself is single RPC-like segment
    # e.g. /channels.list <-> channels.list (must not match channels.list_v2 or unrelated attrs)
    raw_rpc = op.path.lstrip("/").lower()
    matched_rpc = bool(
        "." in raw_rpc
        and "/" not in raw_rpc
        and re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(raw_rpc)}(?![A-Za-z0-9_.])",
            text,
            re.IGNORECASE,
        )
    )

    # 4. Also check schema-property transition if candidate declares one
    prop_ok, prop_reason = _verify_schema_property_transition(candidate)
    if candidate.claimed_changed_schema_property.strip() and not prop_ok:
        refs_out.append(
            CausalEvidenceReference(
                operation_key=op.canonical_key,
                evidence_kind="SCHEMA_PROPERTY_TRANSITION",
                contract_pointer_or_property=candidate.claimed_changed_schema_property.strip(),
                verified=False,
                notes=prop_reason,
            )
        )
        return False, prop_reason, refs_out

    op_evidence_found = matched_explicit_method_path or matched_exact_path or matched_rpc
    if not op_evidence_found and candidate.claimed_changed_schema_property.strip() and prop_ok:
        # Property failure only counts when artifact also names the exact changed property cleanly
        prop_tok = candidate.claimed_changed_schema_property.strip()
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(prop_tok)}(?![A-Za-z0-9_])", text):
            op_evidence_found = True

    if not op_evidence_found or not candidate.contract_change_evidence.strip():
        refs_out.append(
            CausalEvidenceReference(
                operation_key=op.canonical_key,
                evidence_kind="HTTP_OPERATION_MATCH",
                contract_pointer_or_property=op.canonical_key,
                verified=False,
                notes=(
                    "Artifact does not match exact operation method/path or verified schema change"
                ),
            )
        )
        return (
            False,
            "Failure artifact lacks exact changed API operation or verified schema transition",
            refs_out,
        )

    refs_out.append(
        CausalEvidenceReference(
            operation_key=op.canonical_key,
            evidence_kind="HTTP_OPERATION_MATCH",
            contract_pointer_or_property=op.canonical_key,
            artifact_location="issue_or_ci_excerpt",
            verified=True,
            notes=(
                "Matched exact (method, path)"
                if matched_explicit_method_path
                else "Matched normalized operation path/RPC identifier"
            ),
        )
    )
    if candidate.claimed_changed_schema_property.strip() and prop_ok:
        refs_out.append(
            CausalEvidenceReference(
                operation_key=op.canonical_key,
                evidence_kind="SCHEMA_PROPERTY_TRANSITION",
                contract_pointer_or_property=candidate.claimed_changed_schema_property.strip(),
                verified=True,
                notes=prop_reason,
            )
        )
    return True, "OK", refs_out


def sanitize_failure_artifact_excerpt(text: str) -> tuple[str, int]:
    """Redact any credentials or personal email PII from issue/CI logs before storage."""
    sec = scan_and_redact_secrets(text)
    cleaned = sec.redacted_text
    redactions = sec.findings_count

    def _repl_email(m: re.Match[str]) -> str:
        nonlocal redactions
        dom = m.group(1).lower()
        if dom in _BENIGN_EMAILS:
            return m.group(0)
        redactions += 1
        return "[REDACTED_EMAIL]"

    cleaned = _EMAIL_RE.sub(_repl_email, cleaned)
    return cleaned, redactions


def _evaluate_artifact_authenticity(
    candidate: LevelCBreakageCandidate,
    artifact_bytes: bytes | None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    reference_time: datetime | None = None,
) -> tuple[
    ArtifactAuthenticityStatus,
    bool,
    str,
    LevelCArtifactProvenance | None,
    bool,
    bool,
    bool,
    bool,
]:
    """Verify H-01/H-02 authenticity & attestation, keeping all security properties distinct.

    Returns:
        `(status, auth_ok, reason, resolved_prov, byte_ok, source_id_ok, retrieval_ok, custody_ok)`
    """
    now_iso = datetime.now(UTC).isoformat()
    ex_sha = hashlib.sha256(candidate.failure_artifact_excerpt.encode("utf-8")).hexdigest().lower()
    recorded_sha = candidate.failure_artifact_sha256.strip().lower()

    byte_ok_local = False
    if artifact_bytes is not None:
        computed = hashlib.sha256(artifact_bytes).hexdigest().lower()
        if _HEX_64_RE.match(recorded_sha) and computed != recorded_sha:
            return (
                ArtifactAuthenticityStatus.CONTRADICTORY,
                False,
                "Failure artifact bytes contradict recorded failure_artifact_sha256",
                candidate.artifact_provenance,
                False,
                False,
                False,
                False,
            )
        byte_ok_local = True

    prov = candidate.artifact_provenance
    if prov is None:
        # Local bytes or local hash alone NEVER establishes external source authenticity!
        synthetic_prov = LevelCArtifactProvenance(
            artifact_provider="local_supply",
            repository_identity=candidate.failure_artifact_repo,
            artifact_type=candidate.failure_artifact_kind,
            artifact_url=candidate.failure_artifact_url,
            retrieval_method="local_text_only",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            byte_integrity_verified=byte_ok_local,
            source_identity_verified=False,
            retrieval_authenticity_verified=False,
            archive_custody_verified=False,
            attestation_verified=False,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason=(
                "No verified upstream API response or capture attestation supplied; local text/"
                "hash alone proves at most byte consistency, not source authenticity"
            ),
        )
        return (
            ArtifactAuthenticityStatus.UNAUTHENTICATED,
            False,
            synthetic_prov.authenticity_reason,
            synthetic_prov,
            byte_ok_local,
            False,
            False,
            False,
        )

    # Cross-check provenance identity against candidate claims
    if prov.repository_identity.strip().lower() != candidate.failure_artifact_repo.strip().lower():
        upd = prov.model_copy(
            update={
                "authenticity_status": ArtifactAuthenticityStatus.CONTRADICTORY,
                "excerpt_verified_in_retrieved_bytes": False,
                "source_identity_verified": False,
                "archive_custody_verified": False,
                "attestation_verified": False,
            }
        )
        return (
            ArtifactAuthenticityStatus.CONTRADICTORY,
            False,
            f"Provenance repo '{prov.repository_identity}' disagrees with candidate "
            f"'{candidate.failure_artifact_repo}'",
            upd,
            prov.byte_integrity_verified,
            False,
            False,
            False,
        )
    if prov.artifact_url.strip().rstrip("/") != candidate.failure_artifact_url.strip().rstrip("/"):
        upd = prov.model_copy(
            update={
                "authenticity_status": ArtifactAuthenticityStatus.CONTRADICTORY,
                "excerpt_verified_in_retrieved_bytes": False,
                "source_identity_verified": False,
                "archive_custody_verified": False,
                "attestation_verified": False,
            }
        )
        return (
            ArtifactAuthenticityStatus.CONTRADICTORY,
            False,
            f"Provenance URL '{prov.artifact_url}' disagrees with candidate "
            f"'{candidate.failure_artifact_url}'",
            upd,
            prov.byte_integrity_verified,
            False,
            False,
            False,
        )
    if prov.excerpt_sha256.strip().lower() != ex_sha:
        upd = prov.model_copy(
            update={
                "authenticity_status": ArtifactAuthenticityStatus.CONTRADICTORY,
                "excerpt_verified_in_retrieved_bytes": False,
                "byte_integrity_verified": False,
                "archive_custody_verified": False,
                "attestation_verified": False,
            }
        )
        return (
            ArtifactAuthenticityStatus.CONTRADICTORY,
            False,
            "Provenance excerpt_sha256 disagrees with candidate failure_artifact_excerpt",
            upd,
            False,
            prov.source_identity_verified,
            False,
            False,
        )

    # Never trust stored authenticity_status/attestation_verified without verifying attestation!
    if prov.attestation is None:
        if (
            prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
            or prov.retrieval_method.startswith("offline_")
        ):
            downgrade_st = (
                prov.authenticity_status
                if prov.authenticity_status
                in (
                    ArtifactAuthenticityStatus.UNAVAILABLE,
                    ArtifactAuthenticityStatus.CONTRADICTORY,
                )
                else ArtifactAuthenticityStatus.UNAUTHENTICATED
            )
            reason = (
                prov.authenticity_reason
                if downgrade_st != ArtifactAuthenticityStatus.UNAUTHENTICATED
                else (
                    "Unsigned provenance lacks detached cryptographic capture attestation; "
                    "downgraded from AUTHENTICATED"
                )
            )
            upd = prov.model_copy(
                update={
                    "authenticity_status": downgrade_st,
                    "retrieval_authenticity_verified": False,
                    "archive_custody_verified": False,
                    "attestation_verified": False,
                    "authenticity_reason": reason,
                }
            )
            return (
                downgrade_st,
                False,
                reason,
                upd,
                prov.byte_integrity_verified,
                prov.source_identity_verified,
                False,
                False,
            )
        return (
            prov.authenticity_status,
            False,
            prov.authenticity_reason
            or f"Artifact authenticity status is '{prov.authenticity_status.value}'",
            prov,
            prov.byte_integrity_verified,
            prov.source_identity_verified,
            prov.retrieval_authenticity_verified,
            False,
        )

    att_res = verify_capture_attestation(
        prov.attestation,
        trust_policy=trust_policy,
        reference_time=reference_time,
    )
    if not att_res.valid or att_res.payload is None:
        upd = prov.model_copy(
            update={
                "authenticity_status": att_res.recommended_status,
                "retrieval_authenticity_verified": False,
                "archive_custody_verified": False,
                "attestation_verified": False,
                "authenticity_reason": att_res.reason,
            }
        )
        return (
            att_res.recommended_status,
            False,
            att_res.reason,
            upd,
            prov.byte_integrity_verified,
            prov.source_identity_verified,
            False,
            False,
        )

    pl = att_res.payload
    bindings: list[tuple[bool, str]] = [
        (
            pl.repository_identity.strip().lower() == prov.repository_identity.strip().lower(),
            "Signed attestation repository_identity disagrees with provenance",
        ),
        (
            pl.canonical_api_url.strip().rstrip("/").lower()
            == prov.canonical_api_url.strip().rstrip("/").lower(),
            "Signed attestation canonical_api_url disagrees with provenance",
        ),
        (
            pl.immutable_artifact_identity.strip() == prov.immutable_artifact_identity.strip(),
            "Signed attestation immutable_artifact_identity disagrees with provenance",
        ),
        (
            pl.retrieval_timestamp.strip() == prov.retrieval_timestamp.strip(),
            "Provenance retrieval_timestamp tampered vs signed attestation",
        ),
        (
            pl.http_status == 200 and prov.http_status == 200,
            f"Attested capture http_status must be 200 (got {pl.http_status}/{prov.http_status})",
        ),
        (
            pl.raw_response_sha256.lower() == prov.raw_response_sha256.strip().lower(),
            "Provenance raw_response_sha256 disagrees with signed attestation",
        ),
        (
            not prov.comments_response_sha256
            or not pl.comments_response_sha256
            or pl.comments_response_sha256.lower() == prov.comments_response_sha256.strip().lower(),
            "Provenance comments_response_sha256 disagrees with signed attestation",
        ),
        (
            pl.canonical_extracted_content_sha256.lower()
            == prov.canonical_extracted_content_sha256.strip().lower(),
            "Provenance canonical_extracted_content_sha256 disagrees with signed attestation",
        ),
        (
            pl.verified_excerpt_sha256.lower() == ex_sha,
            "Candidate excerpt SHA-256 disagrees with signed attestation",
        ),
    ]
    for ok, err in bindings:
        if not ok:
            upd = prov.model_copy(
                update={
                    "authenticity_status": ArtifactAuthenticityStatus.CONTRADICTORY,
                    "archive_custody_verified": False,
                    "attestation_verified": False,
                    "authenticity_reason": err,
                }
            )
            return (
                ArtifactAuthenticityStatus.CONTRADICTORY,
                False,
                err,
                upd,
                False,
                False,
                False,
                False,
            )

    if (
        prov.authenticity_status == ArtifactAuthenticityStatus.AUTHENTICATED
        and prov.excerpt_verified_in_retrieved_bytes
        and prov.http_status == 200
        and prov.retrieval_method != "local_text_only"
    ):
        upd = prov.model_copy(
            update={
                "byte_integrity_verified": True,
                "source_identity_verified": True,
                "retrieval_authenticity_verified": True,
                "archive_custody_verified": True,
                "attestation_verified": True,
            }
        )
        return (
            ArtifactAuthenticityStatus.AUTHENTICATED,
            True,
            upd.authenticity_reason or att_res.reason,
            upd,
            True,
            True,
            True,
            True,
        )

    return (
        prov.authenticity_status,
        False,
        prov.authenticity_reason
        or f"Artifact authenticity status is '{prov.authenticity_status.value}'",
        prov,
        prov.byte_integrity_verified,
        prov.source_identity_verified,
        prov.retrieval_authenticity_verified,
        False,
    )


def verify_level_c_breakage(
    candidate: LevelCBreakageCandidate,
    *,
    artifact_bytes: bytes | None = None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    reference_time: datetime | None = None,
) -> LevelCBreakageVerificationResult:
    """Strictly evaluate whether an authenticated failure artifact proves Level-C breakage."""
    failures: list[str] = []

    if candidate.is_synthetic:
        return LevelCBreakageVerificationResult(
            candidate_id=candidate.candidate_id,
            record_id=candidate.record_id,
            api_family_id=candidate.api_family_id,
            consumer_repository=candidate.consumer_repository,
            affected_operation=candidate.affected_operation,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            artifact_authenticity_verified=False,
            is_synthetic=True,
            failure_artifact_kind=candidate.failure_artifact_kind,
            failure_artifact_url=candidate.failure_artifact_url,
            failure_artifact_sha256=candidate.failure_artifact_sha256,
            final_level=EmpiricalEvidenceLevel.UNVERIFIED,
            final_ground_truth_status=GroundTruthStatus.UNVERIFIED,
            final_confidence_level=ConfidenceLevel.UNVERIFIED,
            verification_outcome="REJECTED",
            rejection_or_downgrade_reason=(
                "Synthetic fixture is never permitted as Level-C evidence"
            ),
        )

    if candidate.is_provider_self_test:
        failures.append("Provider's own self-test does not establish downstream consumer breakage")

    old_pin = bool(
        _HEX_40_RE.match(candidate.old_api_spec_commit.strip().lower())
        and _HEX_64_RE.match(candidate.old_spec_sha256.strip().lower())
    )
    new_pin = bool(
        _HEX_40_RE.match(candidate.new_api_spec_commit.strip().lower())
        and _HEX_64_RE.match(candidate.new_spec_sha256.strip().lower())
        and candidate.old_spec_sha256.strip().lower() != candidate.new_spec_sha256.strip().lower()
    )
    cons_pin = bool(
        _HEX_40_RE.match(candidate.consumer_commit.strip().lower())
        and candidate.consumer_file_path.strip()
        and _HEX_64_RE.match(candidate.consumer_file_sha256.strip().lower())
    )
    if not old_pin:
        failures.append("Missing pinned old API contract commit SHA-1 and spec SHA-256")
    if not new_pin:
        failures.append("Missing distinct pinned new API contract commit SHA-1 and spec SHA-256")
    if not cons_pin:
        failures.append("Missing pinned consumer commit SHA, path, or consumer_file_sha256")

    op_ok = candidate.affected_operation is not None
    if not op_ok:
        failures.append("Affected OpenAPI operation identity could not be identified")

    art_sha = candidate.failure_artifact_sha256.strip().lower()
    art_hash_ok = bool(_HEX_64_RE.match(art_sha))
    if artifact_bytes is not None:
        computed_art_sha = hashlib.sha256(artifact_bytes).hexdigest().lower()
        if not art_hash_ok:
            art_sha = computed_art_sha
            art_hash_ok = True
        elif computed_art_sha != art_sha:
            art_hash_ok = False
            failures.append("Failure artifact bytes contradict recorded failure_artifact_sha256")

    art_accessible = bool(
        candidate.failure_artifact_kind != FailureArtifactKind.UNVERIFIED_FAILURE_REPORT
        and candidate.failure_artifact_url.strip().startswith("https://")
        and candidate.failure_artifact_excerpt.strip()
        and art_hash_ok
    )
    if candidate.failure_artifact_kind == FailureArtifactKind.UNVERIFIED_FAILURE_REPORT:
        failures.append("Failure artifact classified as UNVERIFIED_FAILURE_REPORT")
    elif not art_accessible:
        failures.append("Failure artifact lacks accessible HTTPS URL, excerpt, or valid SHA-256")

    # H-01/H-02 Strict external source authenticity + attestation verification
    (
        auth_status,
        auth_ok,
        auth_reason,
        resolved_prov,
        byte_ok,
        src_id_ok,
        ret_auth_ok,
        custody_ok,
    ) = _evaluate_artifact_authenticity(
        candidate,
        artifact_bytes,
        trust_policy=trust_policy,
        reference_time=reference_time,
    )
    if not auth_ok:
        failures.append(auth_reason)

    repo_mismatch = (
        candidate.failure_artifact_kind
        in (
            FailureArtifactKind.CI_FAILURE,
            FailureArtifactKind.CONSUMER_TEST_FAILURE,
            FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        )
        and candidate.failure_artifact_repo.strip().lower()
        != candidate.consumer_repository.strip().lower()
    )
    if repo_mismatch:
        failures.append(
            f"Failure artifact repo '{candidate.failure_artifact_repo}' does not match "
            f"consumer repository '{candidate.consumer_repository}'"
        )

    rel_dt = _parse_iso_dt(candidate.api_release_timestamp)
    fail_dt = _parse_iso_dt(candidate.failure_artifact_timestamp)
    temporal_ok = bool(rel_dt is not None and fail_dt is not None and fail_dt >= rel_dt)
    if not temporal_ok:
        failures.append("Failure timestamp missing or precedes API contract evolution timestamp")

    combined_failure_text = (
        f"{candidate.failure_artifact_title}\n{candidate.failure_artifact_excerpt}"
    )
    concerns_op, op_reason, causal_refs = _evaluate_exact_operation_linkage(
        combined_failure_text, candidate
    )
    if not concerns_op:
        failures.append(op_reason)

    # Consumer revision source check when inline consumer text is provided
    if candidate.consumer_source_text.strip() and candidate.affected_operation is not None:
        ext = Path(candidate.consumer_file_path).suffix.lower()
        lang_map = {".py": "python", ".ts": "typescript", ".tsx": "typescript"}
        c_lang = lang_map.get(ext, "javascript")
        crefs = extract_references_from_source(
            candidate.consumer_source_text,
            file_path=candidate.consumer_file_path,
            language=c_lang,
            resolve_wrappers=True,
        )
        has_cons_use = any(
            (
                r.operation_identity is not None
                and r.operation_identity.method == candidate.affected_operation.method
            )
            or (
                normalize_path_template(normalize_exact_path(candidate.affected_operation.path))
                in r.endpoint_candidate
            )
            or (
                "." in candidate.affected_operation.path
                and candidate.affected_operation.path.lstrip("/") in r.endpoint_candidate
            )
            for r in crefs
        )
        notes_msg = (
            "Consumer AST scan verified operation usage"
            if has_cons_use
            else "Operation not statically confirmed in consumer excerpt"
        )
        causal_refs.append(
            CausalEvidenceReference(
                operation_key=candidate.affected_operation.canonical_key,
                evidence_kind="CONSUMER_CALL_MATCH",
                consumer_location=candidate.consumer_file_path,
                verified=has_cons_use,
                notes=notes_msg,
            )
        )

    unrelated_hit = bool(candidate.unrelated_cause_detected.strip()) or any(
        marker in combined_failure_text.lower() or marker in candidate.causal_explanation.lower()
        for marker in _UNRELATED_CAUSE_MARKERS
    )
    unrelated_excluded = not unrelated_hit
    op_key = candidate.affected_operation.canonical_key if candidate.affected_operation else ""
    if unrelated_hit:
        det = candidate.unrelated_cause_detected
        failures.append(
            "Plausible unrelated cause detected: "
            f"{det or 'non-API permission/fix/dependency marker in artifact'}"
        )
    causal_refs.append(
        CausalEvidenceReference(
            operation_key=op_key,
            evidence_kind="UNRELATED_CAUSE_EXCLUSION",
            verified=unrelated_excluded,
            notes="Unrelated causes excluded" if unrelated_excluded else "Unrelated cause detected",
        )
    )

    fix_or_expl_ok = bool(
        candidate.causal_explanation.strip()
        and (bool(_HEX_40_RE.match(candidate.resolution_commit.strip().lower())) or concerns_op)
    )
    if not candidate.causal_explanation.strip():
        failures.append("Missing explicit causal explanation linking API contract diff to failure")

    causal_refs.append(
        CausalEvidenceReference(
            operation_key=op_key,
            evidence_kind="ARTIFACT_CAUSAL_EXCERPT",
            artifact_location=(
                resolved_prov.content_range_or_comment_id
                if resolved_prov is not None
                else "unauthenticated"
            ),
            verified=auth_ok and concerns_op and unrelated_excluded,
            notes=auth_reason,
        )
    )

    # Never trust caller claimed_causally_linked or local hash without ALL gates + auth!
    causally_linked = bool(
        old_pin
        and new_pin
        and cons_pin
        and op_ok
        and art_accessible
        and auth_ok
        and temporal_ok
        and concerns_op
        and fix_or_expl_ok
        and unrelated_excluded
        and not candidate.is_provider_self_test
        and not candidate.is_synthetic
        and not repo_mismatch
        and not failures
    )
    reproducible = bool(old_pin and new_pin and cons_pin and art_accessible and auth_ok)

    if causally_linked and candidate.affected_operation is not None:
        edges = [
            {
                "from": f"old_contract:{candidate.old_api_spec_commit[:12]}",
                "to": f"new_contract:{candidate.new_api_spec_commit[:12]}",
                "relation": "CONTRACT_EVOLUTION",
                "evidence_sha256": candidate.new_spec_sha256,
            },
            {
                "from": f"new_contract:{candidate.new_api_spec_commit[:12]}",
                "to": candidate.affected_operation.canonical_key,
                "relation": "AFFECTS_OPERATION",
                "change_evidence": candidate.contract_change_evidence,
            },
            {
                "from": (
                    f"consumer:{candidate.consumer_repository}@{candidate.consumer_commit[:12]}"
                ),
                "to": f"failure:{art_sha[:16]}",
                "relation": "AUTHENTICATED_OBSERVED_FAILURE",
                "artifact_url": candidate.failure_artifact_url,
            },
            {
                "from": f"failure:{art_sha[:16]}",
                "to": f"label:{candidate.record_id}:CONFIRMED_BREAKING",
                "relation": "VERIFIED_LEVEL_C",
                "evidence_sha256": art_sha,
            },
        ]
        return LevelCBreakageVerificationResult(
            candidate_id=candidate.candidate_id,
            record_id=candidate.record_id,
            api_family_id=candidate.api_family_id,
            consumer_repository=candidate.consumer_repository,
            affected_operation=candidate.affected_operation,
            old_contract_pinned=old_pin,
            new_contract_pinned=new_pin,
            consumer_source_pinned=cons_pin,
            affected_operation_identifiable=op_ok,
            failure_artifact_accessible=art_accessible,
            authenticity_status=auth_status,
            artifact_authenticity_verified=True,
            byte_integrity_verified=byte_ok,
            source_identity_verified=src_id_ok,
            retrieval_authenticity_verified=ret_auth_ok,
            archive_custody_verified=custody_ok,
            causal_evidence_verified=True,
            artifact_provenance=resolved_prov,
            causal_evidence_refs=causal_refs,
            temporally_consistent=temporal_ok,
            concerns_changed_operation=concerns_op,
            causally_linked=True,
            fix_or_api_explanation_verified=fix_or_expl_ok,
            unrelated_causes_excluded=unrelated_excluded,
            reproducible_from_pinned=reproducible,
            is_provider_self_test=candidate.is_provider_self_test,
            is_synthetic=candidate.is_synthetic,
            failure_artifact_kind=candidate.failure_artifact_kind,
            failure_artifact_url=candidate.failure_artifact_url,
            failure_artifact_sha256=art_sha,
            evidence_graph_edges=edges,
            final_level=EmpiricalEvidenceLevel.LEVEL_C_OBSERVED_BREAKAGE,
            final_ground_truth_status=GroundTruthStatus.CONFIRMED_BREAKING,
            final_confidence_level=ConfidenceLevel.HIGH,
            verification_outcome="VERIFIED_LEVEL_C",
            rejection_or_downgrade_reason="",
        )

    hard_reject = (
        not art_accessible
        or not old_pin
        or not new_pin
        or not cons_pin
        or repo_mismatch
        or auth_status == ArtifactAuthenticityStatus.CONTRADICTORY
    )
    return LevelCBreakageVerificationResult(
        candidate_id=candidate.candidate_id,
        record_id=candidate.record_id,
        api_family_id=candidate.api_family_id,
        consumer_repository=candidate.consumer_repository,
        affected_operation=candidate.affected_operation,
        old_contract_pinned=old_pin,
        new_contract_pinned=new_pin,
        consumer_source_pinned=cons_pin,
        affected_operation_identifiable=op_ok,
        failure_artifact_accessible=art_accessible,
        authenticity_status=auth_status,
        artifact_authenticity_verified=auth_ok,
        byte_integrity_verified=byte_ok,
        source_identity_verified=src_id_ok,
        retrieval_authenticity_verified=ret_auth_ok,
        archive_custody_verified=custody_ok,
        causal_evidence_verified=False,
        artifact_provenance=resolved_prov,
        causal_evidence_refs=causal_refs,
        temporally_consistent=temporal_ok,
        concerns_changed_operation=concerns_op,
        causally_linked=False,
        fix_or_api_explanation_verified=fix_or_expl_ok,
        unrelated_causes_excluded=unrelated_excluded,
        reproducible_from_pinned=reproducible,
        is_provider_self_test=candidate.is_provider_self_test,
        is_synthetic=candidate.is_synthetic,
        failure_artifact_kind=candidate.failure_artifact_kind,
        failure_artifact_url=candidate.failure_artifact_url,
        failure_artifact_sha256=art_sha,
        evidence_graph_edges=[],
        final_level=(
            EmpiricalEvidenceLevel.UNVERIFIED if hard_reject else EmpiricalEvidenceLevel.UNCERTAIN
        ),
        final_ground_truth_status=(
            GroundTruthStatus.UNVERIFIED if hard_reject else GroundTruthStatus.UNCERTAIN
        ),
        final_confidence_level=(ConfidenceLevel.UNVERIFIED if hard_reject else ConfidenceLevel.LOW),
        verification_outcome="REJECTED" if hard_reject else "DOWNGRADED_UNCERTAIN",
        rejection_or_downgrade_reason="; ".join(dict.fromkeys(failures)),
    )


class LevelCAuditReport(StrictModel):
    """Machine-readable audit summary for all evaluated Level-C breakage candidates."""

    audit_version: str = "v1.5"
    generated_at: str
    total_candidates_audited: int
    verified_level_c_count: int
    downgraded_uncertain_count: int
    rejected_count: int
    counts_by_artifact_kind: dict[str, int]
    counts_by_authenticity_status: dict[str, int] = Field(default_factory=dict)
    entries: list[LevelCBreakageVerificationResult]


def run_level_c_audit_batch(
    candidates: list[LevelCBreakageCandidate],
    *,
    audit_version: str = "v1.5",
    output_path: Path | None = None,
) -> LevelCAuditReport:
    """Audit all Level-C breakage candidates deterministically and write manifest if given."""
    import json
    from collections import Counter
    from datetime import UTC

    results = [verify_level_c_breakage(c) for c in candidates]
    kind_counts = Counter(r.failure_artifact_kind.value for r in results)
    auth_counts = Counter(r.authenticity_status.value for r in results)
    report = LevelCAuditReport(
        audit_version=audit_version,
        generated_at=datetime.now(UTC).isoformat(),
        total_candidates_audited=len(results),
        verified_level_c_count=sum(
            1 for r in results if r.verification_outcome == "VERIFIED_LEVEL_C"
        ),
        downgraded_uncertain_count=sum(
            1 for r in results if r.verification_outcome == "DOWNGRADED_UNCERTAIN"
        ),
        rejected_count=sum(1 for r in results if r.verification_outcome == "REJECTED"),
        counts_by_artifact_kind=dict(sorted(kind_counts.items())),
        counts_by_authenticity_status=dict(sorted(auth_counts.items())),
        entries=results,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
    return report
