"""Resilient, token-optional GitHub REST client & authenticated Git-blob provenance cache.

Implements M003.5 Workstreams A & G:
- Core workflow never requires a GitHub token (works unauthenticated, stops safely on rate limit).
- Never logs or persists credentials/tokens to manifests, artifacts, or exceptions.
- Authenticates fetched blobs and cached artifacts against exact Git blob SHA-1 + SHA-256.
- Rejects unauthenticated or corrupted local cache files under strict M003.5 verification.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from packages.domain.errors import SecurityViolationError
from packages.domain.models import SourceBlobProvenance

_HEX_40_RE_CHARS = frozenset("0123456789abcdef")


def git_blob_sha1_hex(raw: bytes) -> str:
    """Compute canonical Git object SHA-1 digest: sha1(b'blob <len>\\0' + raw)."""
    header = f"blob {len(raw)}\x00".encode("ascii")
    return hashlib.sha1(header + raw, usedforsecurity=False).hexdigest().lower()


def sha256_hex(raw: bytes) -> str:
    """Return lowercase 64-hex SHA-256 digest."""
    return hashlib.sha256(raw).hexdigest().lower()


def _is_hex40(val: str) -> bool:
    s = val.strip().lower()
    return len(s) == 40 and all(ch in _HEX_40_RE_CHARS for ch in s)


class GitHubRateLimitError(RuntimeError):
    """Raised when GitHub API quota is exhausted so discovery stops cleanly."""

    def __init__(self, message: str, *, remaining: int = 0, reset_epoch: int | None = None) -> None:
        super().__init__(message)
        self.remaining = remaining
        self.reset_epoch = reset_epoch


class GitHubHttpStatusError(RuntimeError):
    """Raised when GitHub API returns an explicit HTTP error status (e.g. 403 or 404)."""

    def __init__(self, status_code: int, api_path: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.api_path = api_path


class GitHubInvalidResponseError(SecurityViolationError):
    """Raised when an HTTP 200 response violates JSON/content integrity."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="INVALID_API_RESPONSE", details=details or {})


class CacheIntegrityError(SecurityViolationError):
    """Raised when cached bytes fail Git blob SHA-1 or SHA-256 authentication."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="CACHE_INTEGRITY_ERROR", details=details or {})


@dataclass
class GitHubFetchStats:
    """Tracks retry, rate-limit, and retrieval failure counts cleanly."""

    requests_total: int = 0
    retry_attempts: int = 0
    rate_limit_hits: int = 0
    cache_hits_authenticated: int = 0
    cache_rejected_unauthenticated: int = 0
    cache_rejected_corrupted: int = 0
    failed_requests: int = 0
    last_rate_limit_remaining: int | None = None
    last_rate_limit_reset: int | None = None


def validate_safe_github_api_path(path_or_url: str) -> str:
    """Restrict outgoing API requests strictly to safe api.github.com relative paths."""
    raw = path_or_url.strip()
    if not raw:
        raise SecurityViolationError("Empty GitHub API path", code="INVALID_API_URL")
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme != "https" or parsed.netloc.lower() != "api.github.com":
            raise SecurityViolationError(
                f"Blocked non-GitHub-API URL: '{parsed.scheme}://{parsed.netloc}'",
                code="INVALID_API_URL",
            )
        rel = parsed.path.lstrip("/")
        if parsed.query:
            rel = f"{rel}?{parsed.query}"
    else:
        rel = raw.lstrip("/")
    if raw.startswith("//"):
        raise SecurityViolationError(
            f"Blocked protocol-relative GitHub API path '{raw}'",
            code="INVALID_API_URL",
        )
    if ".." in rel.split("/") or any(c.isspace() for c in rel.split("?", 1)[0]):
        raise SecurityViolationError(
            f"Unsafe characters or path traversal in GitHub API path '{rel}'",
            code="INVALID_API_URL",
        )
    return rel


def cache_paths_for(
    cache_dir: Path, repo_slug: str, commit_sha: str, file_path: str
) -> tuple[Path, Path]:
    """Return deterministic (.bin, .meta.json) cache paths for a pinned repo file."""
    norm_path = file_path.lstrip("/")
    sha_l = commit_sha.strip().lower()
    key = hashlib.sha256(f"{repo_slug}@{sha_l}:{norm_path}".encode()).hexdigest()[:20]
    stem = f"{repo_slug.replace('/', '_')}__{sha_l[:12]}__{key}"
    return cache_dir / f"{stem}.bin", cache_dir / f"{stem}.meta.json"


def authenticate_cached_blob(
    cache_dir: Path | None,
    *,
    repo_slug: str,
    commit_sha: str,
    file_path: str,
    require_authenticated: bool = True,
) -> tuple[bytes | None, SourceBlobProvenance]:
    """Read local cache bytes ONLY when cryptographic sidecar metadata validates them."""
    norm_path = file_path.lstrip("/")
    sha_l = commit_sha.strip().lower()
    if cache_dir is None or not cache_dir.exists() or not _is_hex40(sha_l):
        return None, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            retrieval_mode="missing",
            authenticated_against_git_object=False,
        )

    bin_path, meta_path = cache_paths_for(cache_dir, repo_slug, sha_l, norm_path)
    if not bin_path.exists():
        return None, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            retrieval_mode="missing",
            authenticated_against_git_object=False,
        )

    raw = bin_path.read_bytes()
    actual_sha256 = sha256_hex(raw)
    actual_git_sha1 = git_blob_sha1_hex(raw)

    if not meta_path.exists():
        if require_authenticated:
            return None, SourceBlobProvenance(
                repo_slug=repo_slug,
                commit_sha=sha_l,
                file_path=norm_path,
                git_blob_sha1=actual_git_sha1,
                content_sha256=actual_sha256,
                byte_length=len(raw),
                retrieval_mode="unauthenticated_cache_rejected",
                authenticated_against_git_object=False,
                notes=(
                    "Cached .bin file lacks signed git_blob_sha1/sha256 sidecar metadata; "
                    "rejected as unauthenticated source evidence."
                ),
            )
        return raw, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            git_blob_sha1=actual_git_sha1,
            content_sha256=actual_sha256,
            byte_length=len(raw),
            retrieval_mode="unauthenticated_cache_rejected",
            authenticated_against_git_object=False,
            notes="Legacy cache read permitted without git_blob_sha1 sidecar authentication.",
        )

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception:
        return None, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            retrieval_mode="unauthenticated_cache_rejected",
            authenticated_against_git_object=False,
            notes="Malformed cache metadata sidecar.",
        )

    expected_sha256 = str(meta.get("content_sha256") or "").strip().lower()
    expected_git_sha1 = str(meta.get("git_blob_sha1") or "").strip().lower()
    meta_repo = str(meta.get("repo_slug") or "").strip().lower()
    meta_commit = str(meta.get("commit_sha") or "").strip().lower()
    meta_path_str = str(meta.get("file_path") or "").strip().lstrip("/")
    matches = (
        bool(expected_sha256)
        and bool(expected_git_sha1)
        and actual_sha256 == expected_sha256
        and actual_git_sha1 == expected_git_sha1
        and meta_repo == repo_slug.strip().lower()
        and meta_commit == sha_l
        and meta_path_str == norm_path
    )
    if not matches:
        return None, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            git_blob_sha1=actual_git_sha1,
            content_sha256=actual_sha256,
            byte_length=len(raw),
            retrieval_mode="unauthenticated_cache_rejected",
            authenticated_against_git_object=False,
            notes="Cached blob digest or metadata disagrees with recorded Git object identity.",
        )

    return raw, SourceBlobProvenance(
        repo_slug=repo_slug,
        commit_sha=sha_l,
        file_path=norm_path,
        git_blob_sha1=actual_git_sha1,
        content_sha256=actual_sha256,
        byte_length=len(raw),
        retrieval_mode="authenticated_cache",
        authenticated_against_git_object=True,
        notes="Authenticated locally against pinned git_blob_sha1 and content_sha256 sidecar.",
    )


def write_authenticated_cache(
    cache_dir: Path,
    *,
    repo_slug: str,
    commit_sha: str,
    file_path: str,
    raw: bytes,
    git_blob_sha1: str,
) -> SourceBlobProvenance:
    """Persist bytes alongside verified git_blob_sha1 & content_sha256 sidecar metadata."""
    norm_path = file_path.lstrip("/")
    sha_l = commit_sha.strip().lower()
    computed_git = git_blob_sha1_hex(raw)
    computed_sha256 = sha256_hex(raw)
    if git_blob_sha1 and computed_git != git_blob_sha1.strip().lower():
        raise CacheIntegrityError(
            f"Fetched blob hash mismatch for {repo_slug}@{sha_l}:{norm_path}",
            details={"expected_git_sha1": git_blob_sha1, "actual_git_sha1": computed_git},
        )
    bin_path, meta_path = cache_paths_for(cache_dir, repo_slug, sha_l, norm_path)
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    bin_path.write_bytes(raw)
    meta_payload = {
        "repo_slug": repo_slug,
        "commit_sha": sha_l,
        "file_path": norm_path,
        "git_blob_sha1": computed_git,
        "content_sha256": computed_sha256,
        "byte_length": len(raw),
        "authenticated_at": datetime.now(UTC).isoformat(),
    }
    meta_path.write_text(json.dumps(meta_payload, indent=2) + "\n", encoding="utf-8")
    return SourceBlobProvenance(
        repo_slug=repo_slug,
        commit_sha=sha_l,
        file_path=norm_path,
        git_blob_sha1=computed_git,
        content_sha256=computed_sha256,
        byte_length=len(raw),
        retrieval_mode="git_blob_api",
        authenticated_against_git_object=True,
        notes="Fetched via GitHub API and authenticated against exact Git blob SHA-1.",
    )


def _discover_optional_token(*, allow_gh_cli: bool = True) -> str:
    """Obtain optional read-only token from env or keyring without failing if absent."""
    env_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if env_tok.strip():
        return env_tok.strip()
    if allow_gh_cli:
        gh_bin = shutil.which("gh")
        if gh_bin:
            try:
                proc = subprocess.run(  # noqa: S603
                    [gh_bin, "auth", "token"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return proc.stdout.strip()
            except Exception:
                return ""
    return ""


class ResilientGitHubClient:
    """Token-optional, pooled, retry- and rate-limit-aware read-only GitHub client."""

    def __init__(
        self,
        *,
        cache_dir: Path | None = None,
        timeout_seconds: float = 20.0,
        max_retries: int = 3,
        max_blob_bytes: int = 10_485_760,
        allow_gh_cli_token: bool = True,
        http_client: httpx.Client | None = None,
        offline_only: bool = False,
    ) -> None:
        self._cache_dir = cache_dir
        self._timeout = timeout_seconds
        self._max_retries = max_retries
        self._max_blob_bytes = max_blob_bytes
        self._offline_only = offline_only
        self.stats = GitHubFetchStats()
        token = (
            _discover_optional_token(allow_gh_cli=allow_gh_cli_token) if not offline_only else ""
        )
        headers = {
            "User-Agent": "TRACEGUARD-Dataset-Auditor/0.4",
            "Accept": "application/vnd.github+json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url="https://api.github.com",
            headers=headers,
            timeout=timeout_seconds,
            follow_redirects=False,
        )

    def close(self) -> None:
        """Close underlying HTTP pool if owned."""
        if self._owns_client:
            self._client.close()

    def get_raw_bytes_and_json(self, path: str) -> tuple[bytes, Any, int]:
        """Perform bounded GET request against https://api.github.com returning raw bytes."""
        if self._offline_only:
            raise RuntimeError(f"Offline mode active; blocked network call to '{path}'")
        rel = validate_safe_github_api_path(path)
        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            self.stats.requests_total += 1
            try:
                resp = self._client.get(f"/{rel}", follow_redirects=False)
            except httpx.TimeoutException as exc:
                last_exc = exc
                self.stats.retry_attempts += 1
                if attempt < self._max_retries:
                    time.sleep(0.5 * (2**attempt))
                    continue
                self.stats.failed_requests += 1
                raise RuntimeError(f"GitHub API timeout for '{rel}': {exc}") from exc
            except httpx.HTTPError as exc:
                self.stats.failed_requests += 1
                raise RuntimeError(f"GitHub HTTP error for '{rel}': {exc}") from exc

            if resp.url.host and resp.url.host.lower() != "api.github.com":
                self.stats.failed_requests += 1
                raise SecurityViolationError(
                    f"Blocked unexpected upstream host '{resp.url.host}'",
                    code="UNTRUSTED_REDIRECT",
                )

            rem_hdr = resp.headers.get("X-RateLimit-Remaining")
            rst_hdr = resp.headers.get("X-RateLimit-Reset")
            if rem_hdr is not None and rem_hdr.isdigit():
                self.stats.last_rate_limit_remaining = int(rem_hdr)
            if rst_hdr is not None and rst_hdr.isdigit():
                self.stats.last_rate_limit_reset = int(rst_hdr)

            if resp.status_code in (301, 302, 303, 307, 308):
                loc = str(resp.headers.get("Location") or "").strip()
                parsed_loc = urllib.parse.urlparse(loc)
                if (
                    not loc.startswith("//")
                    and (
                        loc.startswith("/")
                        or (
                            parsed_loc.scheme == "https"
                            and parsed_loc.netloc.lower() == "api.github.com"
                        )
                    )
                ):
                    rel = validate_safe_github_api_path(loc)
                    continue
                self.stats.failed_requests += 1
                raise SecurityViolationError(
                    f"Blocked unsafe redirect from '{rel}' to '{loc}'",
                    code="UNTRUSTED_REDIRECT",
                )

            if resp.status_code in (403, 429) and (
                self.stats.last_rate_limit_remaining == 0 or "rate limit" in resp.text.lower()
            ):
                self.stats.rate_limit_hits += 1
                raise GitHubRateLimitError(
                    f"GitHub API rate limit exceeded at '{rel}' (HTTP {resp.status_code})",
                    remaining=self.stats.last_rate_limit_remaining or 0,
                    reset_epoch=self.stats.last_rate_limit_reset,
                )

            if resp.status_code >= 500:
                last_exc = RuntimeError(f"HTTP {resp.status_code}")
                self.stats.retry_attempts += 1
                if attempt < self._max_retries:
                    time.sleep(0.5 * (2**attempt))
                    continue
                self.stats.failed_requests += 1
                raise GitHubHttpStatusError(
                    resp.status_code,
                    rel,
                    f"GitHub API server error for '{rel}': HTTP {resp.status_code}",
                )

            if resp.status_code >= 400:
                self.stats.failed_requests += 1
                raise GitHubHttpStatusError(
                    resp.status_code,
                    rel,
                    f"GitHub API HTTP {resp.status_code} for '{rel}': {resp.text[:200]}",
                )

            cl_hdr = str(resp.headers.get("Content-Length") or "").strip()
            if cl_hdr.isdigit() and int(cl_hdr) > self._max_blob_bytes:
                raise SecurityViolationError(
                    f"Declared Content-Length {cl_hdr} exceeds max_blob_bytes="
                    f"{self._max_blob_bytes}",
                    code="SOURCE_BLOB_TOO_LARGE",
                )
            raw_bytes = bytes(resp.content)
            if len(raw_bytes) > self._max_blob_bytes:
                raise SecurityViolationError(
                    f"API response size {len(raw_bytes)} exceeds max_blob_bytes="
                    f"{self._max_blob_bytes}",
                    code="SOURCE_BLOB_TOO_LARGE",
                )
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except Exception as exc:
                self.stats.failed_requests += 1
                raise GitHubInvalidResponseError(
                    f"Invalid JSON API response from '{rel}': {exc}"
                ) from exc
            return raw_bytes, parsed, int(resp.status_code)

        self.stats.failed_requests += 1
        raise RuntimeError(f"GitHub API exhausted retries for '{rel}': {last_exc}")

    def get_json(self, path: str) -> Any:
        """Perform bounded GET request against https://api.github.com with retries & rate guard."""
        _, parsed, _ = self.get_raw_bytes_and_json(path)
        return parsed

    def fetch_file_bytes_with_provenance(
        self,
        repo_slug: str,
        commit_sha: str,
        file_path: str,
        *,
        require_authenticated_cache: bool = True,
    ) -> tuple[bytes, SourceBlobProvenance]:
        """Fetch exact pinned bytes and verify cryptographic Git blob SHA-1."""
        norm_path = file_path.lstrip("/")
        sha_l = commit_sha.strip().lower()
        if not _is_hex40(sha_l):
            raise SecurityViolationError(
                f"commit_sha must be 40-hex SHA, got '{commit_sha}'",
                code="UNPINNED_COMMIT",
            )

        cached_bytes, cached_prov = authenticate_cached_blob(
            self._cache_dir,
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            require_authenticated=require_authenticated_cache,
        )
        if cached_bytes is not None:
            if len(cached_bytes) > self._max_blob_bytes:
                raise SecurityViolationError(
                    f"Cached blob size {len(cached_bytes)} exceeds max_blob_bytes="
                    f"{self._max_blob_bytes}",
                    code="SOURCE_BLOB_TOO_LARGE",
                )
            if cached_prov.authenticated_against_git_object:
                self.stats.cache_hits_authenticated += 1
            return cached_bytes, cached_prov

        if cached_prov.retrieval_mode == "unauthenticated_cache_rejected":
            if "disagrees" in cached_prov.notes:
                self.stats.cache_rejected_corrupted += 1
            else:
                self.stats.cache_rejected_unauthenticated += 1

        enc_path = urllib.parse.quote(norm_path, safe="/")
        payload = self.get_json(f"repos/{repo_slug}/contents/{enc_path}?ref={sha_l}")
        if not isinstance(payload, dict) or not payload.get("sha"):
            raise RuntimeError(f"GitHub contents response missing Git blob SHA for '{norm_path}'")

        expected_blob_sha = str(payload["sha"]).strip().lower()
        size_val = int(payload.get("size") or 0)
        if size_val > self._max_blob_bytes:
            raise SecurityViolationError(
                f"Source blob size {size_val} exceeds max_blob_bytes={self._max_blob_bytes}",
                code="SOURCE_BLOB_TOO_LARGE",
            )

        if payload.get("content"):
            raw = base64.b64decode(payload["content"])
        else:
            blob_payload = self.get_json(f"repos/{repo_slug}/git/blobs/{expected_blob_sha}")
            raw = base64.b64decode(blob_payload["content"])

        if len(raw) > self._max_blob_bytes:
            raise SecurityViolationError(
                f"Decoded blob size {len(raw)} exceeds max_blob_bytes={self._max_blob_bytes}",
                code="SOURCE_BLOB_TOO_LARGE",
            )

        actual_git_sha1 = git_blob_sha1_hex(raw)
        if actual_git_sha1 != expected_blob_sha:
            raise CacheIntegrityError(
                f"Fetched Git blob SHA-1 mismatch for {repo_slug}@{sha_l}:{norm_path}",
                details={"expected": expected_blob_sha, "actual": actual_git_sha1},
            )

        if self._cache_dir is not None:
            return raw, write_authenticated_cache(
                self._cache_dir,
                repo_slug=repo_slug,
                commit_sha=sha_l,
                file_path=norm_path,
                raw=raw,
                git_blob_sha1=expected_blob_sha,
            )

        return raw, SourceBlobProvenance(
            repo_slug=repo_slug,
            commit_sha=sha_l,
            file_path=norm_path,
            git_blob_sha1=actual_git_sha1,
            content_sha256=sha256_hex(raw),
            byte_length=len(raw),
            retrieval_mode="git_blob_api",
            authenticated_against_git_object=True,
            notes="Fetched directly from pinned GitHub API content/blob and verified.",
        )

    def fetch_file_bytes(self, repo_slug: str, commit_sha: str, file_path: str) -> bytes:
        """GitHubApiClient-compatible wrapper requiring authenticated cache or live Git blob."""
        raw, _ = self.fetch_file_bytes_with_provenance(
            repo_slug,
            commit_sha,
            file_path,
            require_authenticated_cache=True,
        )
        return raw
