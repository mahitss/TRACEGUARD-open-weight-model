"""Strict deterministic Level-C observed consumer breakage verifier (Workstream C).

Causal Evidence Graph:
  Old API -> New API -> Affected Consumer -> Failure Artifact -> Causal Evidence -> Label

Conservative discipline:
- Never infers runtime breakage from static OpenAPI diffs alone.
- Never accepts synthetic fixtures or provider self-tests as consumer Level-C breakage.
- Never upgrades timestamp correlation or generic 'API broken' messages without explicit
  operation/contract causality and exclusion of unrelated causes.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from pathlib import Path

from packages.contracts.normalizer import normalize_exact_path, normalize_path_template
from packages.domain.models import (
    ConfidenceLevel,
    EmpiricalEvidenceLevel,
    FailureArtifactKind,
    GroundTruthStatus,
    LevelCBreakageCandidate,
    LevelCBreakageVerificationResult,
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
    "lockfile bump",
    "network outage",
    "dns resolution failed",
    "expired local ssl",
    "syntaxerror in unrelated",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_BENIGN_EMAILS = frozenset({"example.com", "example.org", "users.noreply.github.com"})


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


def _text_mentions_operation(text: str, op_path: str, contract_evidence: str) -> bool:
    low = text.lower()
    norm_p = normalize_path_template(normalize_exact_path(op_path)).lower()
    static_segments = [
        seg for seg in norm_p.split("/") if seg and not seg.startswith("{") and len(seg) >= 3
    ]
    raw_segments = [
        seg
        for seg in op_path.lower().split("/")
        if seg and not seg.startswith("{") and len(seg) >= 3
    ]
    if any(seg in low for seg in static_segments + raw_segments):
        return True
    # Also accept backticked / field tokens explicitly cited in contract_change_evidence
    field_tokens = [
        tok.lower()
        for tok in re.findall(r"`([A-Za-z0-9_.-]{4,})`", contract_evidence)
        if tok.lower() not in {"get", "post", "put", "delete", "patch", "json", "http"}
    ]
    return any(tok in low for tok in field_tokens)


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
        return "<REDACTED_EMAIL>"

    cleaned = _EMAIL_RE.sub(_repl_email, cleaned)
    return cleaned, redactions


def verify_level_c_breakage(
    candidate: LevelCBreakageCandidate,
    *,
    artifact_bytes: bytes | None = None,
) -> LevelCBreakageVerificationResult:
    """Strictly evaluate whether an external failure artifact proves Level-C API breakage."""
    failures: list[str] = []

    if candidate.is_synthetic:
        return LevelCBreakageVerificationResult(
            candidate_id=candidate.candidate_id,
            record_id=candidate.record_id,
            api_family_id=candidate.api_family_id,
            consumer_repository=candidate.consumer_repository,
            affected_operation=candidate.affected_operation,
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

    if (
        candidate.failure_artifact_kind
        in (
            FailureArtifactKind.CI_FAILURE,
            FailureArtifactKind.CONSUMER_TEST_FAILURE,
            FailureArtifactKind.RUNTIME_ERROR_ISSUE,
        )
        and candidate.failure_artifact_repo.strip().lower()
        != candidate.consumer_repository.strip().lower()
    ):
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
    is_generic_only = bool(
        _GENERIC_FAILURE_ONLY_RE.match(candidate.failure_artifact_excerpt.strip())
        or _GENERIC_FAILURE_ONLY_RE.match(candidate.failure_artifact_title.strip())
    )
    concerns_op = bool(
        candidate.affected_operation is not None
        and not is_generic_only
        and bool(candidate.contract_change_evidence.strip())
        and _text_mentions_operation(
            combined_failure_text,
            candidate.affected_operation.path,
            candidate.contract_change_evidence,
        )
    )
    if not concerns_op:
        failures.append(
            "Failure artifact does not reference the changed API operation or contract field"
        )

    unrelated_hit = bool(candidate.unrelated_cause_detected.strip()) or any(
        marker in combined_failure_text.lower() or marker in candidate.causal_explanation.lower()
        for marker in _UNRELATED_CAUSE_MARKERS
    )
    unrelated_excluded = not unrelated_hit
    if unrelated_hit:
        failures.append(
            f"Plausible unrelated cause detected: "
            f"{candidate.unrelated_cause_detected or 'non-API fix/dependency marker in artifact'}"
        )

    fix_or_expl_ok = bool(
        candidate.causal_explanation.strip()
        and (bool(_HEX_40_RE.match(candidate.resolution_commit.strip().lower())) or concerns_op)
    )
    if not candidate.causal_explanation.strip():
        failures.append("Missing explicit causal explanation linking API contract diff to failure")

    # Never trust caller-supplied claimed_causally_linked without passing every underlying gate
    causally_linked = bool(
        old_pin
        and new_pin
        and cons_pin
        and op_ok
        and art_accessible
        and temporal_ok
        and concerns_op
        and fix_or_expl_ok
        and unrelated_excluded
        and not candidate.is_provider_self_test
        and not candidate.is_synthetic
        and not failures
    )
    reproducible = bool(old_pin and new_pin and cons_pin and art_accessible)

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
                "to": f"consumer:{candidate.consumer_repository}@{candidate.consumer_commit[:12]}",
                "relation": "AFFECTS_OPERATION",
                "operation": candidate.affected_operation.canonical_key,
            },
            {
                "from": (
                    f"consumer:{candidate.consumer_repository}@{candidate.consumer_commit[:12]}"
                ),
                "to": f"failure:{art_sha[:16]}",
                "relation": "OBSERVED_FAILURE",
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
        or (
            candidate.failure_artifact_repo.strip().lower()
            != candidate.consumer_repository.strip().lower()
            and candidate.failure_artifact_kind
            in (
                FailureArtifactKind.CI_FAILURE,
                FailureArtifactKind.CONSUMER_TEST_FAILURE,
                FailureArtifactKind.RUNTIME_ERROR_ISSUE,
            )
        )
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
    entries: list[LevelCBreakageVerificationResult]


def run_level_c_audit_batch(
    candidates: list[LevelCBreakageCandidate],
    *,
    output_path: Path | None = None,
) -> LevelCAuditReport:
    """Audit all Level-C breakage candidates deterministically and write manifest if given."""
    import json
    from collections import Counter
    from datetime import UTC

    results = [verify_level_c_breakage(c) for c in candidates]
    kind_counts = Counter(r.failure_artifact_kind.value for r in results)
    report = LevelCAuditReport(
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
        entries=results,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
    return report
