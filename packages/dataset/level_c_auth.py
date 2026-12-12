"""Authenticated Level-C GitHub issue and CI provenance verification + detached DSSE attestation.

M003.5.1 / M003.5.1.1 (H-01, H-02, H-03, H-04):
- Separates byte integrity, source identity, retrieval authenticity, and archive custody.
- Never promotes plain SHA-256 sidecars (or local text/hash) to AUTHENTICATED.
- Offline replay requires a valid detached DSSE Ed25519 capture attestation verified
  against an explicit CaptureTrustPolicy (default fail-closed: zero test keys accepted).
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.dataset.attestation import (
    DEFAULT_PRODUCTION_TRUST_POLICY,
    CaptureSigner,
    public_key_pem_to_key_id,
    sign_capture_attestation,
    verify_capture_attestation,
)
from packages.dataset.github_client import (
    GitHubHttpStatusError,
    GitHubRateLimitError,
    ResilientGitHubClient,
    sha256_hex,
)
from packages.domain.errors import SecurityViolationError
from packages.domain.models import (
    ArtifactAuthenticityStatus,
    CaptureAttestationPayload,
    CaptureTrustPolicy,
    DetachedCaptureAttestation,
    FailureArtifactKind,
    LevelCArtifactProvenance,
)
from packages.security.secrets import scan_and_redact_secrets

_GITHUB_ISSUE_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(\d+)"
    r"(?:#issuecomment-(\d+))?$"
)
_GITHUB_CI_RUN_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/actions/runs/(\d+)"
    r"(?:/jobs?/(\d+))?$"
)
_LEGACY_CACHE_SCHEMA = "level_c_auth_cache_v1"
_ATTESTED_CACHE_SCHEMA = "level_c_auth_cache_v2"


def parse_github_issue_url(url: str) -> tuple[str, int, str] | None:
    """Parse canonical GitHub issue HTML URL into (owner/repo, issue_number, comment_id)."""
    m = _GITHUB_ISSUE_URL_RE.match(url.strip())
    if not m:
        return None
    return m.group(1), int(m.group(2)), (m.group(3) or "")


def parse_github_ci_url(url: str) -> tuple[str, str, str] | None:
    """Parse canonical GitHub Actions run URL into (owner/repo, run_id, job_id)."""
    m = _GITHUB_CI_RUN_URL_RE.match(url.strip())
    if not m:
        return None
    return m.group(1), m.group(2), (m.group(3) or "")


def _norm_nl(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _excerpt_contained_in_source(claimed_excerpt: str, canonical_source: str) -> bool:
    """Return True iff non-trivial claimed excerpt appears strictly in retrieved source text."""
    clean_ex = _norm_nl(claimed_excerpt).strip()
    if len(clean_ex) < 8:
        return False
    clean_src = _norm_nl(canonical_source)
    if clean_ex in clean_src:
        return True
    redacted_src = _norm_nl(scan_and_redact_secrets(clean_src).redacted_text)
    if clean_ex in redacted_src:
        return True
    lines_ex = "\n".join(ln.rstrip() for ln in clean_ex.splitlines())
    lines_src = "\n".join(ln.rstrip() for ln in clean_src.splitlines())
    lines_red = "\n".join(ln.rstrip() for ln in redacted_src.splitlines())
    return lines_ex in lines_src or lines_ex in lines_red


def _sanitize_login(raw_login: Any) -> str:
    txt = str(raw_login or "").strip()
    if not txt or "@" in txt:
        return ""
    return txt[:64]


def _issue_cache_paths(cache_dir: Path, cache_key: str) -> tuple[Path, Path, Path, Path]:
    safe_key = re.sub(r"[^A-Za-z0-9_.-]", "_", cache_key.strip())
    return (
        cache_dir / f"{safe_key}.raw.json",
        cache_dir / f"{safe_key}.comments.json",
        cache_dir / f"{safe_key}.meta.json",
        cache_dir / f"{safe_key}.attestation.json",
    )


def write_level_c_authenticated_cache(
    cache_dir: Path,
    *,
    cache_key: str,
    raw_issue_bytes: bytes,
    raw_comments_bytes: bytes = b"[]",
    provenance: LevelCArtifactProvenance,
    attestation: DetachedCaptureAttestation | None = None,
) -> Path:
    """Persist API bytes, metadata sidecar, and detached attestation when signed."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    raw_p, com_p, meta_p, att_p = _issue_cache_paths(cache_dir, cache_key)
    raw_p.write_bytes(raw_issue_bytes)
    com_p.write_bytes(raw_comments_bytes)
    prov_dump = provenance.model_copy(update={"attestation": None}).model_dump(mode="json")
    sidecar = {
        "schema_version": _ATTESTED_CACHE_SCHEMA if attestation else _LEGACY_CACHE_SCHEMA,
        "cache_key": cache_key,
        "raw_issue_sha256": sha256_hex(raw_issue_bytes),
        "raw_comments_sha256": sha256_hex(raw_comments_bytes),
        "attestation_file": att_p.name if attestation else "",
        "provenance": prov_dump,
    }
    meta_p.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    if attestation is not None:
        att_p.write_text(attestation.model_dump_json(indent=2) + "\n", encoding="utf-8")
    elif att_p.exists():
        att_p.unlink()
    return meta_p


def load_level_c_authenticated_cache(
    cache_dir: Path,
    *,
    cache_key: str,
    expected_repo: str,
    expected_url: str,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    require_attestation: bool = True,
    reference_time: datetime | None = None,
) -> tuple[
    bytes | None,
    bytes,
    dict[str, Any] | None,
    DetachedCaptureAttestation | None,
    ArtifactAuthenticityStatus,
    str,
    bool,
]:
    """Load offline archived API response ONLY if integrity sidecar + detached attestation pass.

    Returns `(raw_bytes, comments_bytes, sidecar_dict, attestation_obj, status, reason, byte_ok)`.
    Unsigned archives NEVER return `AUTHENTICATED`.
    """
    if not cache_dir.exists():
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.UNAVAILABLE,
            "Authenticated Level-C cache directory unavailable",
            False,
        )
    raw_p, com_p, meta_p, att_p = _issue_cache_paths(cache_dir, cache_key)
    if not raw_p.exists() or not meta_p.exists():
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.UNAVAILABLE,
            f"Authenticated API cache missing for '{cache_key}'",
            False,
        )

    try:
        sidecar = json.loads(meta_p.read_text(encoding="utf-8"))
        raw_bytes = raw_p.read_bytes()
        com_bytes = com_p.read_bytes() if com_p.exists() else b"[]"
    except Exception as exc:
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Corrupted Level-C cache archive '{cache_key}': {exc}",
            False,
        )

    if not isinstance(sidecar, dict):
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Malformed sidecar metadata for '{cache_key}'",
            False,
        )

    actual_raw_sha = sha256_hex(raw_bytes)
    actual_com_sha = sha256_hex(com_bytes)
    if actual_raw_sha != str(sidecar.get("raw_issue_sha256") or "").lower():
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Raw API response byte SHA-256 mismatch in cache '{cache_key}'",
            False,
        )
    if actual_com_sha != str(sidecar.get("raw_comments_sha256") or "").lower():
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Comments API response byte SHA-256 mismatch in cache '{cache_key}'",
            False,
        )

    prov_meta = sidecar.get("provenance") or {}
    if not isinstance(prov_meta, dict):
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Missing provenance block in sidecar '{cache_key}'",
            False,
        )
    if str(prov_meta.get("repository_identity") or "").strip().lower() != expected_repo.lower():
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            "Cached artifact repository_identity disagrees with candidate repository",
            True,
        )
    if str(prov_meta.get("artifact_url") or "").strip().rstrip("/") != expected_url.strip().rstrip(
        "/"
    ):
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            "Cached artifact_url disagrees with candidate artifact URL",
            True,
        )
    if prov_meta.get("retrieval_method") == "local_text_only":
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.UNAUTHENTICATED,
            "Cached entry represents unauthenticated local text only",
            False,
        )
    if prov_meta.get("http_status") != 200:
        return (
            None,
            b"",
            None,
            None,
            ArtifactAuthenticityStatus.UNAUTHENTICATED,
            (
                "Cached entry did not originate from HTTP 200 response "
                f"({prov_meta.get('http_status')})"
            ),
            True,
        )

    # M003.5.1.1 H-03: Unsigned sidecar SHA-256 caches MUST NEVER be promoted to AUTHENTICATED!
    if not att_p.exists():
        is_legacy = str(sidecar.get("schema_version") or "") == _LEGACY_CACHE_SCHEMA
        if prov_meta.get("attestation_verified") is True:
            return (
                None,
                b"",
                sidecar,
                None,
                ArtifactAuthenticityStatus.CONTRADICTORY,
                f"Sidecar claims attested capture for '{cache_key}' but {att_p.name} is missing",
                True,
            )
        reason = (
            "Unsigned legacy archive (SHA-256 sidecar only; lacks detached cryptographic "
            "capture attestation); byte consistency verified, independent origin not established."
            if is_legacy
            else "Missing detached cryptographic capture attestation (.attestation.json)."
        )
        if require_attestation or trust_policy.require_signature:
            return (
                None,
                b"",
                sidecar,
                None,
                ArtifactAuthenticityStatus.UNAUTHENTICATED,
                reason,
                True,
            )

    try:
        att_obj = DetachedCaptureAttestation.model_validate_json(
            att_p.read_text(encoding="utf-8")
        )
    except Exception as exc:
        return (
            None,
            b"",
            sidecar,
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Malformed or corrupted detached attestation '{att_p.name}': {exc}",
            True,
        )

    att_res = verify_capture_attestation(
        att_obj,
        trust_policy=trust_policy,
        reference_time=reference_time,
    )
    if not att_res.valid or att_res.payload is None:
        return (
            None,
            b"",
            sidecar,
            att_obj,
            att_res.recommended_status,
            att_res.reason,
            True,
        )

    pl = att_res.payload
    parsed_expected = parse_github_issue_url(expected_url)
    expected_canonical_api = (
        f"https://api.github.com/repos/{parsed_expected[0]}/issues/{parsed_expected[1]}"
        if parsed_expected is not None
        else ""
    )

    # Cross-check signed payload against disk archives, candidate identity, AND sidecar claims
    checks: list[tuple[bool, str]] = [
        (
            pl.raw_response_sha256.lower() == actual_raw_sha,
            "Attested raw_response_sha256 disagrees with archived .raw.json bytes",
        ),
        (
            not pl.comments_response_sha256
            or pl.comments_response_sha256.lower() == actual_com_sha,
            "Attested comments_response_sha256 disagrees with archived .comments.json bytes",
        ),
        (
            pl.repository_identity.strip().lower() == expected_repo.strip().lower(),
            f"Attested repo '{pl.repository_identity}' disagrees with expected '{expected_repo}'",
        ),
        (
            not expected_canonical_api
            or pl.canonical_api_url.rstrip("/").lower()
            == expected_canonical_api.rstrip("/").lower(),
            (
                f"Attested canonical_api_url '{pl.canonical_api_url}' disagrees "
                "with expected issue URL"
            ),
        ),
        (
            pl.http_status == 200,
            f"Attested capture http_status is {pl.http_status}, expected 200",
        ),
        (
            str(prov_meta.get("repository_identity") or "").strip().lower()
            == pl.repository_identity.strip().lower(),
            "Sidecar repository_identity modified vs signed attestation",
        ),
        (
            str(prov_meta.get("canonical_api_url") or "").strip().rstrip("/").lower()
            == pl.canonical_api_url.strip().rstrip("/").lower(),
            "Sidecar canonical_api_url modified vs signed attestation",
        ),
        (
            str(prov_meta.get("immutable_artifact_identity") or "").strip()
            == pl.immutable_artifact_identity.strip(),
            "Sidecar immutable_artifact_identity modified vs signed attestation",
        ),
        (
            str(prov_meta.get("retrieval_timestamp") or "").strip()
            == pl.retrieval_timestamp.strip(),
            "Sidecar retrieval_timestamp modified vs signed attestation",
        ),
        (
            prov_meta.get("http_status") == pl.http_status,
            "Sidecar http_status modified vs signed attestation",
        ),
        (
            str(prov_meta.get("raw_response_sha256") or "").strip().lower()
            == pl.raw_response_sha256.lower(),
            "Sidecar raw_response_sha256 modified vs signed attestation",
        ),
        (
            str(prov_meta.get("canonical_extracted_content_sha256") or "").strip().lower()
            == pl.canonical_extracted_content_sha256.lower(),
            "Sidecar canonical_extracted_content_sha256 modified vs signed attestation",
        ),
        (
            str(prov_meta.get("excerpt_sha256") or "").strip().lower()
            == pl.verified_excerpt_sha256.lower(),
            "Sidecar excerpt_sha256 modified vs signed attestation",
        ),
    ]
    for ok, err in checks:
        if not ok:
            return (
                None,
                b"",
                sidecar,
                att_obj,
                ArtifactAuthenticityStatus.CONTRADICTORY,
                err,
                False,
            )

    return (
        raw_bytes,
        com_bytes,
        sidecar,
        att_obj,
        ArtifactAuthenticityStatus.AUTHENTICATED,
        att_res.reason,
        True,
    )


def authenticate_github_issue_artifact(
    *,
    artifact_url: str,
    expected_repo: str,
    claimed_excerpt: str,
    artifact_kind: FailureArtifactKind = FailureArtifactKind.RUNTIME_ERROR_ISSUE,
    client: ResilientGitHubClient | None = None,
    cache_dir: Path | None = None,
    cache_key: str = "",
    offline_only: bool = True,
    signer: CaptureSigner | None = None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    require_attestation: bool = True,
    reference_time: datetime | None = None,
) -> LevelCArtifactProvenance:
    """Authenticate a GitHub issue/comment artifact from live API or attested offline archive."""
    now_iso = datetime.now(UTC).isoformat()
    parsed = parse_github_issue_url(artifact_url)
    ex_sha = sha256_hex(claimed_excerpt.encode("utf-8"))
    if parsed is None:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            retrieval_method="url_validation",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason=(
                "Artifact URL is not a canonical GitHub issue URL "
                "(https://github.com/owner/repo/issues/<n>)"
            ),
        )

    url_repo, issue_number, target_comment_id = parsed
    canonical_api_url = f"https://api.github.com/repos/{url_repo}/issues/{issue_number}"
    if url_repo.lower() != expected_repo.strip().lower():
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="identity_check",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"Issue URL repository '{url_repo}' disagrees with claimed repo '{expected_repo}'"
            ),
        )

    eff_key = cache_key or f"{url_repo.replace('/', '_')}_issue_{issue_number}"
    raw_issue_bytes: bytes | None = None
    raw_comments_bytes = b"[]"
    retrieval_method = "github_issue_rest_api"
    http_status = 200
    retrieval_ts = now_iso
    loaded_att: DetachedCaptureAttestation | None = None

    if offline_only or client is None:
        if cache_dir is None:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="offline_cache_lookup",
                retrieval_timestamp=now_iso,
                excerpt_sha256=ex_sha,
                authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
                authenticity_reason="Offline mode active without authenticated Level-C cache",
            )
        (
            raw_issue_bytes,
            raw_comments_bytes,
            sidecar,
            loaded_att,
            cache_st,
            cache_msg,
            byte_ok,
        ) = load_level_c_authenticated_cache(
            cache_dir,
            cache_key=eff_key,
            expected_repo=expected_repo,
            expected_url=artifact_url,
            trust_policy=trust_policy,
            require_attestation=require_attestation,
            reference_time=reference_time,
        )
        if raw_issue_bytes is None or sidecar is None:
            raw_prov = sidecar.get("provenance") if isinstance(sidecar, dict) else None
            archived_prov: dict[str, Any] = raw_prov if isinstance(raw_prov, dict) else {}
            fallback_ts = str(archived_prov.get("retrieval_timestamp") or now_iso)
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="offline_signed_attestation_cache",
                retrieval_timestamp=fallback_ts,
                excerpt_sha256=ex_sha,
                byte_integrity_verified=byte_ok,
                source_identity_verified=False,
                retrieval_authenticity_verified=False,
                archive_custody_verified=False,
                attestation_verified=False,
                attestation=loaded_att,
                signer_key_id=loaded_att.key_id if loaded_att else "",
                signer_identity=loaded_att.signer_identity if loaded_att else "",
                attestation_algorithm=loaded_att.algorithm if loaded_att else "",
                authenticity_status=cache_st,
                authenticity_reason=cache_msg,
            )
        retrieval_method = "offline_signed_attestation_cache"
        retrieval_ts = str((sidecar.get("provenance") or {}).get("retrieval_timestamp") or now_iso)
    else:
        try:
            raw_issue_bytes, issue_tmp, http_status = client.get_raw_bytes_and_json(
                f"repos/{url_repo}/issues/{issue_number}"
            )
            if isinstance(issue_tmp, dict) and (
                int(issue_tmp.get("comments") or 0) > 0 or target_comment_id
            ):
                raw_comments_bytes, _, _ = client.get_raw_bytes_and_json(
                    f"repos/{url_repo}/issues/{issue_number}/comments?per_page=50"
                )
        except SecurityViolationError as exc:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="github_issue_rest_api",
                retrieval_timestamp=now_iso,
                excerpt_sha256=ex_sha,
                authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
                authenticity_reason=f"Security policy blocked issue retrieval: {exc}",
            )
        except GitHubRateLimitError as exc:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="github_issue_rest_api",
                retrieval_timestamp=now_iso,
                http_status=403,
                excerpt_sha256=ex_sha,
                authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
                authenticity_reason=str(exc),
            )
        except GitHubHttpStatusError as exc:
            st = (
                ArtifactAuthenticityStatus.UNAUTHENTICATED
                if exc.status_code == 403
                else ArtifactAuthenticityStatus.UNAVAILABLE
            )
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="github_issue_rest_api",
                retrieval_timestamp=now_iso,
                http_status=exc.status_code,
                excerpt_sha256=ex_sha,
                authenticity_status=st,
                authenticity_reason=str(exc),
            )
        except Exception as exc:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="github_issue_rest_api",
                retrieval_timestamp=now_iso,
                excerpt_sha256=ex_sha,
                authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
                authenticity_reason=f"GitHub issue retrieval failed: {exc}",
            )

    try:
        issue_obj = json.loads(raw_issue_bytes.decode("utf-8"))
        comments_obj = json.loads(raw_comments_bytes.decode("utf-8"))
    except Exception as exc:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=sha256_hex(raw_issue_bytes),
            comments_response_sha256=sha256_hex(raw_comments_bytes),
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=f"Malformed GitHub issue API JSON: {exc}",
        )

    if not isinstance(issue_obj, dict) or "number" not in issue_obj or "html_url" not in issue_obj:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=sha256_hex(raw_issue_bytes),
            comments_response_sha256=sha256_hex(raw_comments_bytes),
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="GitHub issue API response missing required number/html_url fields",
        )

    ret_number = issue_obj.get("number")
    ret_html = str(issue_obj.get("html_url") or "").strip().rstrip("/")
    ret_repo_url = str(issue_obj.get("repository_url") or "").strip().rstrip("/")
    expected_prefix = f"https://github.com/{url_repo.lower()}/issues/{issue_number}"
    raw_iss_sha = sha256_hex(raw_issue_bytes)
    raw_com_sha = sha256_hex(raw_comments_bytes)

    if (
        ret_number is None
        or isinstance(ret_number, bool)
        or not isinstance(ret_number, int)
        or ret_number != issue_number
    ):
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            excerpt_sha256=ex_sha,
            byte_integrity_verified=True,
            source_identity_verified=False,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"API returned issue #{ret_number}, contradicting URL issue #{issue_number}"
            ),
        )
    if not ret_html.lower().startswith(expected_prefix) or (
        ret_repo_url and not ret_repo_url.lower().endswith(f"/repos/{url_repo.lower()}")
    ):
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            excerpt_sha256=ex_sha,
            byte_integrity_verified=True,
            source_identity_verified=False,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason="GitHub API html_url/repository_url contradicts expected issue URL",
        )

    node_or_id = str(issue_obj.get("node_id") or issue_obj.get("id") or "")
    if not node_or_id:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            excerpt_sha256=ex_sha,
            byte_integrity_verified=True,
            source_identity_verified=False,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="GitHub issue API response lacks immutable id/node_id",
        )

    immutable_id = f"issue:{node_or_id}#{issue_number}"
    issue_title = str(issue_obj.get("title") or "")
    issue_body = str(issue_obj.get("body") or "")
    canonical_issue_content = (
        f"{issue_title}\n\n{issue_body}"
        if issue_title and issue_body
        else (issue_title or issue_body)
    )
    author_login = _sanitize_login((issue_obj.get("user") or {}).get("login"))
    matched_location = ""
    canonical_matched_text = ""

    if target_comment_id:
        if not isinstance(comments_obj, list):
            comments_obj = []
        matched_c = None
        for cm in comments_obj:
            if not isinstance(cm, dict):
                continue
            cm_id = cm.get("id")
            if cm_id is not None and str(cm_id) == target_comment_id:
                matched_c = cm
                break
        if matched_c is None or not matched_c.get("id"):
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                immutable_artifact_identity=immutable_id,
                retrieval_method=retrieval_method,
                retrieval_timestamp=retrieval_ts,
                http_status=http_status,
                raw_response_sha256=raw_iss_sha,
                comments_response_sha256=raw_com_sha,
                excerpt_sha256=ex_sha,
                byte_integrity_verified=True,
                source_identity_verified=False,
                authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
                authenticity_reason=(
                    f"Target comment #issuecomment-{target_comment_id} missing or lacks comment ID"
                ),
            )
        c_body = str(matched_c.get("body") or "")
        if _excerpt_contained_in_source(claimed_excerpt, c_body):
            matched_location = f"comment:{target_comment_id}"
            canonical_matched_text = c_body
            author_login = _sanitize_login((matched_c.get("user") or {}).get("login"))
    else:
        if _excerpt_contained_in_source(claimed_excerpt, canonical_issue_content):
            matched_location = "issue_body"
            canonical_matched_text = canonical_issue_content
        elif isinstance(comments_obj, list):
            for cm in comments_obj:
                if not isinstance(cm, dict):
                    continue
                cm_id = cm.get("id")
                c_body = str(cm.get("body") or "")
                if cm_id is None:
                    continue
                if _excerpt_contained_in_source(claimed_excerpt, c_body):
                    matched_location = f"comment:{cm_id}"
                    canonical_matched_text = c_body
                    author_login = _sanitize_login((cm.get("user") or {}).get("login"))
                    break

    if not matched_location:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=immutable_id,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            http_status=http_status,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            canonical_extracted_content_sha256=sha256_hex(
                _norm_nl(canonical_issue_content).encode("utf-8")
            ),
            excerpt_sha256=ex_sha,
            content_range_or_comment_id="issue_body",
            author_login=author_login,
            excerpt_verified_in_retrieved_bytes=False,
            byte_integrity_verified=True,
            source_identity_verified=True,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                "Claimed excerpt is absent from retrieved GitHub issue body and comments"
            ),
        )

    canon_sha = sha256_hex(_norm_nl(canonical_matched_text).encode("utf-8"))

    # Case M/J: In offline attested replay, verify immutable_id, extracted hash & excerpt hash
    if loaded_att is not None:
        recheck = verify_capture_attestation(
            loaded_att,
            trust_policy=trust_policy,
            reference_time=reference_time,
        )
        if not recheck.valid or recheck.payload is None:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                immutable_artifact_identity=immutable_id,
                retrieval_method=retrieval_method,
                retrieval_timestamp=retrieval_ts,
                http_status=http_status,
                raw_response_sha256=raw_iss_sha,
                comments_response_sha256=raw_com_sha,
                canonical_extracted_content_sha256=canon_sha,
                excerpt_sha256=ex_sha,
                content_range_or_comment_id=matched_location,
                author_login=author_login,
                excerpt_verified_in_retrieved_bytes=True,
                byte_integrity_verified=True,
                source_identity_verified=True,
                retrieval_authenticity_verified=False,
                archive_custody_verified=False,
                attestation_verified=False,
                attestation=loaded_att,
                authenticity_status=recheck.recommended_status,
                authenticity_reason=recheck.reason,
            )
        pl = recheck.payload
        replay_mismatches = [
            (
                pl.immutable_artifact_identity == immutable_id,
                f"Attested immutable identity '{pl.immutable_artifact_identity}' disagrees with "
                f"archive '{immutable_id}'",
            ),
            (
                pl.canonical_extracted_content_sha256.lower() == canon_sha,
                "Attested canonical extracted content SHA-256 disagrees with excerpt source",
            ),
            (
                pl.verified_excerpt_sha256.lower() == ex_sha,
                "Claimed excerpt SHA-256 disagrees with capture attestation",
            ),
        ]
        for ok, err in replay_mismatches:
            if not ok:
                return LevelCArtifactProvenance(
                    artifact_provider="github_issue",
                    repository_identity=expected_repo,
                    artifact_type=artifact_kind,
                    artifact_url=artifact_url,
                    canonical_api_url=canonical_api_url,
                    immutable_artifact_identity=immutable_id,
                    retrieval_method=retrieval_method,
                    retrieval_timestamp=retrieval_ts,
                    http_status=http_status,
                    raw_response_sha256=raw_iss_sha,
                    comments_response_sha256=raw_com_sha,
                    canonical_extracted_content_sha256=canon_sha,
                    excerpt_sha256=ex_sha,
                    content_range_or_comment_id=matched_location,
                    author_login=author_login,
                    excerpt_verified_in_retrieved_bytes=False,
                    byte_integrity_verified=False,
                    source_identity_verified=True,
                    retrieval_authenticity_verified=False,
                    archive_custody_verified=False,
                    attestation_verified=False,
                    attestation=loaded_att,
                    authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
                    authenticity_reason=err,
                )
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=immutable_id,
            retrieval_method=retrieval_method,
            retrieval_timestamp=pl.retrieval_timestamp,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            canonical_extracted_content_sha256=canon_sha,
            excerpt_sha256=ex_sha,
            content_range_or_comment_id=matched_location,
            author_login=author_login,
            http_status=http_status,
            excerpt_verified_in_retrieved_bytes=True,
            byte_integrity_verified=True,
            source_identity_verified=True,
            retrieval_authenticity_verified=True,
            archive_custody_verified=True,
            attestation_verified=True,
            signer_key_id=loaded_att.key_id,
            signer_identity=loaded_att.signer_identity,
            attestation_algorithm=loaded_att.algorithm,
            attestation=loaded_att,
            authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
            authenticity_reason=recheck.reason,
        )

    # Online acquisition step: create & verify detached attestation when a signer is supplied
    signed_att: DetachedCaptureAttestation | None = None
    if signer is not None:
        payload = CaptureAttestationPayload(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            canonical_api_url=canonical_api_url,
            artifact_type=artifact_kind,
            immutable_artifact_identity=immutable_id,
            http_status=http_status,
            retrieval_timestamp=retrieval_ts,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            canonical_extracted_content_sha256=canon_sha,
            verified_excerpt_sha256=ex_sha,
            signer_identity=signer.signer_identity,
            key_id=signer.key_id,
        )
        signed_att = sign_capture_attestation(payload, signer)
        pol_res = verify_capture_attestation(
            signed_att,
            trust_policy=trust_policy,
            reference_time=reference_time,
        )
        if not pol_res.valid:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                immutable_artifact_identity=immutable_id,
                retrieval_method=retrieval_method,
                retrieval_timestamp=retrieval_ts,
                raw_response_sha256=raw_iss_sha,
                comments_response_sha256=raw_com_sha,
                canonical_extracted_content_sha256=canon_sha,
                excerpt_sha256=ex_sha,
                content_range_or_comment_id=matched_location,
                author_login=author_login,
                http_status=http_status,
                excerpt_verified_in_retrieved_bytes=True,
                byte_integrity_verified=True,
                source_identity_verified=True,
                retrieval_authenticity_verified=True,
                archive_custody_verified=False,
                attestation_verified=False,
                signer_key_id=signer.key_id,
                signer_identity=signer.signer_identity,
                attestation_algorithm=signed_att.algorithm,
                attestation=signed_att,
                authenticity_status=pol_res.recommended_status,
                authenticity_reason=pol_res.reason,
            )
        prov = LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=immutable_id,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            canonical_extracted_content_sha256=canon_sha,
            excerpt_sha256=ex_sha,
            content_range_or_comment_id=matched_location,
            author_login=author_login,
            http_status=http_status,
            excerpt_verified_in_retrieved_bytes=True,
            byte_integrity_verified=True,
            source_identity_verified=True,
            retrieval_authenticity_verified=True,
            archive_custody_verified=True,
            attestation_verified=True,
            signer_key_id=signer.key_id,
            signer_identity=signer.signer_identity,
            attestation_algorithm=signed_att.algorithm,
            attestation=signed_att,
            authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
            authenticity_reason=(
                f"Authenticated via GitHub issue API ({matched_location}) + DSSE Ed25519 "
                f"capture attestation ({signer.key_id[:19]})."
            ),
        )
    else:
        # Fail-closed online-only path when no trusted capture signer was configured
        prov = LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=immutable_id,
            retrieval_method=retrieval_method,
            retrieval_timestamp=retrieval_ts,
            raw_response_sha256=raw_iss_sha,
            comments_response_sha256=raw_com_sha,
            canonical_extracted_content_sha256=canon_sha,
            excerpt_sha256=ex_sha,
            content_range_or_comment_id=matched_location,
            author_login=author_login,
            http_status=http_status,
            excerpt_verified_in_retrieved_bytes=True,
            byte_integrity_verified=True,
            source_identity_verified=True,
            retrieval_authenticity_verified=True,
            archive_custody_verified=False,
            attestation_verified=False,
            authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED_WITH_LIMITATIONS,
            authenticity_reason=(
                f"Live GitHub API HTTP 200 verified ({matched_location}) without detached "
                "capture attestation signer; archive cannot replay as AUTHENTICATED offline."
            ),
        )

    if client is not None and not offline_only and cache_dir is not None:
        write_level_c_authenticated_cache(
            cache_dir,
            cache_key=eff_key,
            raw_issue_bytes=raw_issue_bytes,
            raw_comments_bytes=raw_comments_bytes,
            provenance=prov,
            attestation=signed_att,
        )
    return prov


def authenticate_github_ci_artifact(
    *,
    artifact_url: str,
    expected_repo: str,
    claimed_commit: str = "",
    claimed_excerpt: str = "",
    client: ResilientGitHubClient | None = None,
    offline_only: bool = True,
    signer: CaptureSigner | None = None,
    trust_policy: CaptureTrustPolicy = DEFAULT_PRODUCTION_TRUST_POLICY,
    reference_time: datetime | None = None,
) -> LevelCArtifactProvenance:
    """Authenticate a GitHub Actions workflow run/job failure artifact via REST API."""
    now_iso = datetime.now(UTC).isoformat()
    parsed = parse_github_ci_url(artifact_url)
    ex_sha = sha256_hex(claimed_excerpt.encode("utf-8"))
    if parsed is None:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            retrieval_method="url_validation",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="URL is not a canonical GitHub Actions workflow run URL",
        )

    url_repo, run_id, job_id = parsed
    canonical_api_url = f"https://api.github.com/repos/{url_repo}/actions/runs/{run_id}"
    if url_repo.lower() != expected_repo.strip().lower():
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="identity_check",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"CI run URL repository '{url_repo}' does not match '{expected_repo}'"
            ),
        )

    if offline_only or client is None:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
            authenticity_reason="Offline mode active and no signed CI run archive supplied",
        )

    try:
        raw_run, run_obj, http_status = client.get_raw_bytes_and_json(
            f"repos/{url_repo}/actions/runs/{run_id}"
        )
        raw_jobs, jobs_obj, _ = client.get_raw_bytes_and_json(
            f"repos/{url_repo}/actions/runs/{run_id}/jobs"
        )
    except SecurityViolationError as exc:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=f"Security check blocked CI retrieval: {exc}",
        )
    except GitHubHttpStatusError as exc:
        st = (
            ArtifactAuthenticityStatus.UNAUTHENTICATED
            if exc.status_code == 403
            else ArtifactAuthenticityStatus.UNAVAILABLE
        )
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            http_status=exc.status_code,
            excerpt_sha256=ex_sha,
            authenticity_status=st,
            authenticity_reason=str(exc),
        )
    except Exception as exc:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
            authenticity_reason=f"GitHub Actions retrieval failed: {exc}",
        )

    raw_run_sha = sha256_hex(raw_run)
    raw_jobs_sha = sha256_hex(raw_jobs)
    if not isinstance(run_obj, dict) or str(run_obj.get("id") or "") != run_id:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            http_status=http_status,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason="GitHub Actions API run ID or structure mismatch",
        )

    head_sha = str(run_obj.get("head_sha") or "").strip().lower()
    run_repo = str(((run_obj.get("repository") or {}).get("full_name")) or "").strip().lower()
    if run_repo and run_repo != url_repo.lower():
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            http_status=http_status,
            source_revision=head_sha,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"CI run repository '{run_repo}' contradicts expected '{url_repo}'"
            ),
        )
    if claimed_commit and head_sha != claimed_commit.strip().lower():
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            http_status=http_status,
            source_revision=head_sha,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            excerpt_sha256=ex_sha,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"CI run head_sha '{head_sha}' contradicts claimed commit '{claimed_commit}'"
            ),
        )

    combined_jobs_text = json.dumps(jobs_obj, sort_keys=True)
    canon_jobs_sha = sha256_hex(combined_jobs_text.encode("utf-8"))
    excerpt_in_jobs = bool(
        claimed_excerpt.strip()
        and _excerpt_contained_in_source(claimed_excerpt, combined_jobs_text)
    )
    job_ident = f"run:{run_id}:job:{job_id or 'summary'}"
    if claimed_excerpt.strip() and not excerpt_in_jobs:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=job_ident,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            canonical_extracted_content_sha256=canon_jobs_sha,
            excerpt_sha256=ex_sha,
            content_range_or_comment_id=f"job:{job_id or 'all'}",
            http_status=http_status,
            source_revision=head_sha,
            excerpt_verified_in_retrieved_bytes=False,
            byte_integrity_verified=True,
            source_identity_verified=True,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                "Claimed CI failure excerpt is not present in retrieved workflow run/job payload"
            ),
        )
    if not claimed_excerpt.strip():
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=job_ident,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            canonical_extracted_content_sha256=canon_jobs_sha,
            excerpt_sha256=sha256_hex(b""),
            content_range_or_comment_id=f"job:{job_id or 'all'}",
            http_status=http_status,
            source_revision=head_sha,
            excerpt_verified_in_retrieved_bytes=False,
            byte_integrity_verified=True,
            source_identity_verified=True,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="CI run metadata retrieved without verified failure log excerpt",
        )

    if signer is not None:
        payload = CaptureAttestationPayload(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            canonical_api_url=canonical_api_url,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            immutable_artifact_identity=job_ident,
            http_status=http_status,
            retrieval_timestamp=now_iso,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            canonical_extracted_content_sha256=canon_jobs_sha,
            verified_excerpt_sha256=ex_sha,
            signer_identity=signer.signer_identity,
            key_id=signer.key_id,
        )
        signed_att = sign_capture_attestation(payload, signer)
        pol_res = verify_capture_attestation(
            signed_att,
            trust_policy=trust_policy,
            reference_time=reference_time,
        )
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            canonical_api_url=canonical_api_url,
            immutable_artifact_identity=job_ident,
            retrieval_method="github_actions_rest_api",
            retrieval_timestamp=now_iso,
            raw_response_sha256=raw_run_sha,
            comments_response_sha256=raw_jobs_sha,
            canonical_extracted_content_sha256=canon_jobs_sha,
            excerpt_sha256=ex_sha,
            content_range_or_comment_id=f"job:{job_id or 'all'}",
            http_status=http_status,
            source_revision=head_sha,
            excerpt_verified_in_retrieved_bytes=True,
            byte_integrity_verified=True,
            source_identity_verified=True,
            retrieval_authenticity_verified=True,
            archive_custody_verified=pol_res.valid,
            attestation_verified=pol_res.valid,
            signer_key_id=signer.key_id,
            signer_identity=signer.signer_identity,
            attestation_algorithm=signed_att.algorithm,
            attestation=signed_att,
            authenticity_status=(
                ArtifactAuthenticityStatus.AUTHENTICATED
                if pol_res.valid
                else pol_res.recommended_status
            ),
            authenticity_reason=(
                pol_res.reason
                if not pol_res.valid
                else "Authenticated CI run/job metadata + DSSE Ed25519 capture attestation."
            ),
        )

    return LevelCArtifactProvenance(
        artifact_provider="github_actions",
        repository_identity=expected_repo,
        artifact_type=FailureArtifactKind.CI_FAILURE,
        artifact_url=artifact_url,
        canonical_api_url=canonical_api_url,
        immutable_artifact_identity=job_ident,
        retrieval_method="github_actions_rest_api",
        retrieval_timestamp=now_iso,
        raw_response_sha256=raw_run_sha,
        comments_response_sha256=raw_jobs_sha,
        canonical_extracted_content_sha256=canon_jobs_sha,
        excerpt_sha256=ex_sha,
        content_range_or_comment_id=f"job:{job_id or 'all'}",
        http_status=http_status,
        source_revision=head_sha,
        excerpt_verified_in_retrieved_bytes=True,
        byte_integrity_verified=True,
        source_identity_verified=True,
        retrieval_authenticity_verified=True,
        archive_custody_verified=False,
        attestation_verified=False,
        authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED_WITH_LIMITATIONS,
        authenticity_reason=(
            "Live CI run/job API HTTP 200 verified without detached capture attestation signer."
        ),
    )


__all__ = [
    "authenticate_github_ci_artifact",
    "authenticate_github_issue_artifact",
    "load_level_c_authenticated_cache",
    "parse_github_ci_url",
    "parse_github_issue_url",
    "public_key_pem_to_key_id",
    "write_level_c_authenticated_cache",
]
