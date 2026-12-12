"""Authenticated Level-C GitHub issue and CI artifact provenance verification (M003.5.1 H-01)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.dataset.github_client import (
    GitHubHttpStatusError,
    GitHubRateLimitError,
    ResilientGitHubClient,
    sha256_hex,
)
from packages.domain.errors import SecurityViolationError
from packages.domain.models import (
    ArtifactAuthenticityStatus,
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
    # Also accept secret-redacted equivalence when stored excerpt had PII/tokens scrubbed
    redacted_src = _norm_nl(scan_and_redact_secrets(clean_src).redacted_text)
    if clean_ex in redacted_src:
        return True
    # Strip leading/trailing whitespace per line to tolerate line-wrapping normalization only
    lines_ex = "\n".join(ln.rstrip() for ln in clean_ex.splitlines())
    lines_src = "\n".join(ln.rstrip() for ln in clean_src.splitlines())
    lines_red = "\n".join(ln.rstrip() for ln in redacted_src.splitlines())
    return lines_ex in lines_src or lines_ex in lines_red


def _sanitize_login(raw_login: Any) -> str:
    txt = str(raw_login or "").strip()
    if not txt or "@" in txt:
        return ""
    return txt[:64]


def _issue_cache_paths(cache_dir: Path, cache_key: str) -> tuple[Path, Path, Path]:
    safe_key = re.sub(r"[^A-Za-z0-9_.-]", "_", cache_key.strip())
    return (
        cache_dir / f"{safe_key}.raw.json",
        cache_dir / f"{safe_key}.comments.json",
        cache_dir / f"{safe_key}.meta.json",
    )


def write_level_c_authenticated_cache(
    cache_dir: Path,
    *,
    cache_key: str,
    raw_issue_bytes: bytes,
    raw_comments_bytes: bytes = b"[]",
    provenance: LevelCArtifactProvenance,
) -> Path:
    """Persist authenticated Level-C API response bytes alongside integrity sidecar."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    raw_p, com_p, meta_p = _issue_cache_paths(cache_dir, cache_key)
    raw_p.write_bytes(raw_issue_bytes)
    com_p.write_bytes(raw_comments_bytes)
    sidecar = {
        "schema_version": "level_c_auth_cache_v1",
        "cache_key": cache_key,
        "raw_issue_sha256": sha256_hex(raw_issue_bytes),
        "raw_comments_sha256": sha256_hex(raw_comments_bytes),
        "provenance": provenance.model_dump(mode="json"),
    }
    meta_p.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    return meta_p


def load_level_c_authenticated_cache(
    cache_dir: Path,
    *,
    cache_key: str,
    expected_repo: str,
    expected_url: str,
) -> tuple[bytes | None, bytes, dict[str, Any] | None, ArtifactAuthenticityStatus, str]:
    """Load offline archived API response ONLY if integrity sidecar and identity verify."""
    if not cache_dir.exists():
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.UNAVAILABLE,
            "Authenticated Level-C cache directory unavailable",
        )
    raw_p, com_p, meta_p = _issue_cache_paths(cache_dir, cache_key)
    if not raw_p.exists() or not meta_p.exists():
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.UNAVAILABLE,
            f"Authenticated API cache missing for '{cache_key}'",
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
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Corrupted Level-C cache archive '{cache_key}': {exc}",
        )

    if not isinstance(sidecar, dict):
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Malformed sidecar metadata for '{cache_key}'",
        )
    if sha256_hex(raw_bytes) != str(sidecar.get("raw_issue_sha256") or "").lower():
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Raw API response byte SHA-256 mismatch in cache '{cache_key}'",
        )
    if sha256_hex(com_bytes) != str(sidecar.get("raw_comments_sha256") or "").lower():
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Comments API response byte SHA-256 mismatch in cache '{cache_key}'",
        )

    prov_meta = sidecar.get("provenance") or {}
    if not isinstance(prov_meta, dict):
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            f"Missing provenance block in sidecar '{cache_key}'",
        )
    if str(prov_meta.get("repository_identity") or "").strip().lower() != expected_repo.lower():
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            "Cached artifact repository_identity disagrees with candidate repository",
        )
    if str(prov_meta.get("artifact_url") or "").strip().rstrip("/") != expected_url.strip().rstrip(
        "/"
    ):
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.CONTRADICTORY,
            "Cached artifact_url disagrees with candidate artifact URL",
        )
    if prov_meta.get("retrieval_method") == "local_text_only":
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.UNAUTHENTICATED,
            "Cached entry represents unauthenticated local text only",
        )
    if prov_meta.get("http_status") != 200:
        return (
            None,
            b"",
            None,
            ArtifactAuthenticityStatus.UNAUTHENTICATED,
            (
                "Cached entry did not originate from HTTP 200 response "
                f"({prov_meta.get('http_status')})"
            ),
        )

    return raw_bytes, com_bytes, sidecar, ArtifactAuthenticityStatus.AUTHENTICATED, "OK"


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
) -> LevelCArtifactProvenance:
    """Authenticate a GitHub issue/comment artifact from live API or signed offline archive."""
    now_iso = datetime.now(UTC).isoformat()
    parsed = parse_github_issue_url(artifact_url)
    if parsed is None:
        return LevelCArtifactProvenance(
            artifact_provider="github_issue",
            repository_identity=expected_repo,
            artifact_type=artifact_kind,
            artifact_url=artifact_url,
            retrieval_method="url_validation",
            retrieval_timestamp=now_iso,
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason=(
                "Artifact URL is not a canonical GitHub issue URL (https://github.com/owner/repo/issues/<n>)"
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
                authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
                authenticity_reason="Offline mode active without authenticated Level-C cache",
            )
        raw_issue_bytes, raw_comments_bytes, sidecar, cache_st, cache_msg = (
            load_level_c_authenticated_cache(
                cache_dir,
                cache_key=eff_key,
                expected_repo=expected_repo,
                expected_url=artifact_url,
            )
        )
        if raw_issue_bytes is None or sidecar is None:
            return LevelCArtifactProvenance(
                artifact_provider="github_issue",
                repository_identity=expected_repo,
                artifact_type=artifact_kind,
                artifact_url=artifact_url,
                canonical_api_url=canonical_api_url,
                retrieval_method="offline_authenticated_cache",
                retrieval_timestamp=now_iso,
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
                authenticity_status=cache_st,
                authenticity_reason=cache_msg,
            )
        retrieval_method = "offline_authenticated_cache"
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
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="GitHub issue API response missing required number/html_url fields",
        )

    ret_number = issue_obj.get("number")
    ret_html = str(issue_obj.get("html_url") or "").strip().rstrip("/")
    ret_repo_url = str(issue_obj.get("repository_url") or "").strip().rstrip("/")
    expected_prefix = f"https://github.com/{url_repo.lower()}/issues/{issue_number}"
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
            raw_response_sha256=sha256_hex(raw_issue_bytes),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            raw_response_sha256=sha256_hex(raw_issue_bytes),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason="GitHub issue API repository/html_url identity mismatch",
        )

    node_or_id = str(issue_obj.get("node_id") or issue_obj.get("id") or "").strip()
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
            raw_response_sha256=sha256_hex(raw_issue_bytes),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="GitHub issue API response missing immutable node_id/id",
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
    raw_resp_sha = sha256_hex(raw_issue_bytes)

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
                raw_response_sha256=sha256_hex(raw_comments_bytes),
                excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            raw_resp_sha = sha256_hex(raw_issue_bytes + b"\n" + raw_comments_bytes)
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
                    raw_resp_sha = sha256_hex(raw_issue_bytes + b"\n" + raw_comments_bytes)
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
            raw_response_sha256=raw_resp_sha,
            canonical_extracted_content_sha256=sha256_hex(
                _norm_nl(canonical_issue_content).encode("utf-8")
            ),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            content_range_or_comment_id="issue_body",
            author_login=author_login,
            excerpt_verified_in_retrieved_bytes=False,
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                "Claimed excerpt is absent from retrieved GitHub issue body and comments"
            ),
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
        raw_response_sha256=raw_resp_sha,
        canonical_extracted_content_sha256=sha256_hex(
            _norm_nl(canonical_matched_text).encode("utf-8")
        ),
        excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
        content_range_or_comment_id=matched_location,
        author_login=author_login,
        http_status=http_status,
        excerpt_verified_in_retrieved_bytes=True,
        authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        authenticity_reason=(
            f"Authenticated via GitHub issue API ({matched_location}) with verified raw SHA-256 "
            "and exact excerpt containment."
        ),
    )
    if client is not None and not offline_only and cache_dir is not None:
        write_level_c_authenticated_cache(
            cache_dir,
            cache_key=eff_key,
            raw_issue_bytes=raw_issue_bytes,
            raw_comments_bytes=raw_comments_bytes,
            provenance=prov,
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
) -> LevelCArtifactProvenance:
    """Authenticate a GitHub Actions workflow run/job failure artifact via REST API."""
    now_iso = datetime.now(UTC).isoformat()
    parsed = parse_github_ci_url(artifact_url)
    if parsed is None:
        return LevelCArtifactProvenance(
            artifact_provider="github_actions",
            repository_identity=expected_repo,
            artifact_type=FailureArtifactKind.CI_FAILURE,
            artifact_url=artifact_url,
            retrieval_method="url_validation",
            retrieval_timestamp=now_iso,
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
            authenticity_reason="Offline mode active and no cached CI run archive supplied",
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.UNAVAILABLE,
            authenticity_reason=f"GitHub Actions retrieval failed: {exc}",
        )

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
            raw_response_sha256=sha256_hex(raw_run),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            raw_response_sha256=sha256_hex(raw_run),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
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
            raw_response_sha256=sha256_hex(raw_run),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            authenticity_status=ArtifactAuthenticityStatus.CONTRADICTORY,
            authenticity_reason=(
                f"CI run head_sha '{head_sha}' contradicts claimed commit '{claimed_commit}'"
            ),
        )

    combined_jobs_text = json.dumps(jobs_obj, sort_keys=True)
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
            raw_response_sha256=sha256_hex(raw_run + b"\n" + raw_jobs),
            canonical_extracted_content_sha256=sha256_hex(combined_jobs_text.encode("utf-8")),
            excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
            content_range_or_comment_id=f"job:{job_id or 'all'}",
            http_status=http_status,
            source_revision=head_sha,
            excerpt_verified_in_retrieved_bytes=False,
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
            raw_response_sha256=sha256_hex(raw_run + b"\n" + raw_jobs),
            canonical_extracted_content_sha256=sha256_hex(combined_jobs_text.encode("utf-8")),
            excerpt_sha256=sha256_hex(b""),
            content_range_or_comment_id=f"job:{job_id or 'all'}",
            http_status=http_status,
            source_revision=head_sha,
            excerpt_verified_in_retrieved_bytes=False,
            authenticity_status=ArtifactAuthenticityStatus.UNAUTHENTICATED,
            authenticity_reason="CI run metadata retrieved without verified failure log excerpt",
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
        raw_response_sha256=sha256_hex(raw_run + b"\n" + raw_jobs),
        canonical_extracted_content_sha256=sha256_hex(combined_jobs_text.encode("utf-8")),
        excerpt_sha256=sha256_hex(claimed_excerpt.encode("utf-8")),
        content_range_or_comment_id=f"job:{job_id or 'all'}",
        http_status=http_status,
        source_revision=head_sha,
        excerpt_verified_in_retrieved_bytes=True,
        authenticity_status=ArtifactAuthenticityStatus.AUTHENTICATED,
        authenticity_reason="Authenticated CI run/job metadata + excerpt match.",
    )
