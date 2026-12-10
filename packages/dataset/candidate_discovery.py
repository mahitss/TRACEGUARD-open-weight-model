"""Bounded, reproducible, rate-limit-aware M003.5 candidate discovery (Workstream A).

Discovers real open-source repositories, migration commits, and failure artifacts without
requiring a GitHub token, downloading/executing third-party repositories, or exposing secrets.
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from packages.dataset.github_client import (
    GitHubRateLimitError,
    ResilientGitHubClient,
    sha256_hex,
)
from packages.dataset.miner import is_vendored_or_generated_path
from packages.dataset.registry import verify_consumer_repo_license_and_origin
from packages.domain.models import (
    DiscoveryCandidateV2,
    EmpiricalEvidenceLevel,
    StrictModel,
)

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_SUPPORTED_CODE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})


class DiscoveryTaskSpec(StrictModel):
    """Targeted discovery query bundle for one ecosystem / API family."""

    api_family_id: str
    api_spec_repository: str
    sdk_source_repository: str = ""
    code_queries: list[str] = Field(default_factory=list)
    commit_queries: list[str] = Field(default_factory=list)
    issue_queries: list[str] = Field(default_factory=list)
    per_query_limit: int = 8
    max_file_bytes: int = 1_048_576


class DiscoveryRunSummary(StrictModel):
    """Aggregate audit report of candidate discovery, rejections, retries, and rate limits."""

    discovery_version: str = "v1.5"
    generated_at: str
    total_candidates_discovered: int
    accepted_count: int
    rejected_count: int
    downgraded_uncertain_count: int
    rate_limited_stopped: bool = False
    outcome_counts: dict[str, int]
    requests_total: int = 0
    retry_attempts: int = 0
    rate_limit_hits: int = 0
    failed_requests: int = 0
    candidates: list[DiscoveryCandidateV2]


def _cand_id(prefix: str, repo_slug: str, ref: str) -> str:
    clean = re.sub(r"[^a-z0-9]+", "_", f"{prefix}_{repo_slug}".lower()).strip("_")
    h = hashlib.sha256(f"{repo_slug}:{ref}".encode()).hexdigest()[:8]
    return f"{clean[:44]}_{h}"


def run_bounded_candidate_discovery(
    client: ResilientGitHubClient,
    *,
    tasks: list[DiscoveryTaskSpec],
    excluded_repos: set[str] | None = None,
    max_candidates_total: int = 200,
    pause_seconds_between_search: float = 0.0,
) -> DiscoveryRunSummary:
    """Discover real OSS candidates cleanly, stopping safely on GitHub rate limits."""
    import time
    from collections import Counter

    now_iso = datetime.now(UTC).isoformat()
    blocked = {r.lower() for r in (excluded_repos or set())}
    seen_keys: set[tuple[str, str, str]] = set()
    records: list[DiscoveryCandidateV2] = []
    rate_limited = False

    def _check_repo_license(repo_slug: str) -> tuple[bool, str, str, bool, str, str]:
        repo_info = client.get_json(f"repos/{repo_slug}")
        lic_payload: dict[str, Any] | None
        try:
            got_lic = client.get_json(f"repos/{repo_slug}/license")
            lic_payload = got_lic if isinstance(got_lic, dict) else None
        except GitHubRateLimitError:
            raise
        except Exception:
            lic_payload = None
        ok, spdx, url, _, is_fork, parent, reason = verify_consumer_repo_license_and_origin(
            repo_info if isinstance(repo_info, dict) else {},
            lic_payload,
        )
        return ok, spdx, url, is_fork, parent, reason

    try:
        for task in tasks:
            if len(records) >= max_candidates_total:
                break

            # 1. Code search queries (Level A/B/SDK static discovery)
            for cq in task.code_queries:
                if len(records) >= max_candidates_total:
                    break
                if pause_seconds_between_search > 0:
                    time.sleep(pause_seconds_between_search)
                res = client.get_json(
                    f"search/code?q={urllib.parse.quote(cq)}&per_page={task.per_query_limit}"
                )
                for it in (res.get("items") or []) if isinstance(res, dict) else []:
                    if not isinstance(it, dict):
                        continue
                    repo_slug = str((it.get("repository") or {}).get("full_name") or "").strip()
                    fpath = str(it.get("path") or "").strip()
                    if not repo_slug or not fpath:
                        continue
                    dkey = (repo_slug.lower(), fpath, "code")
                    if dkey in seen_keys:
                        continue
                    seen_keys.add(dkey)
                    cid = _cand_id(f"m035_code_{task.api_family_id}", repo_slug, fpath)

                    if repo_slug.lower() in blocked:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                relevant_source_paths=[fpath],
                                api_spec_repository=task.api_spec_repository,
                                sdk_source_repository=task.sdk_source_repository,
                                discovery_method="github_code_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="QUARANTINED_LEAKAGE_RISK",
                                acceptance_or_rejection_reason=(
                                    "Excluded split repo to prevent leakage"
                                ),
                                evidence_completeness=0.2,
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue
                    if is_vendored_or_generated_path(fpath, repo_slug):
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                relevant_source_paths=[fpath],
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_code_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_VENDORED_OR_GENERATED",
                                acceptance_or_rejection_reason=f"Vendored/generated path '{fpath}'",
                                evidence_completeness=0.1,
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue
                    if Path(fpath).suffix.lower() not in _SUPPORTED_CODE_EXTS:
                        continue

                    try:
                        ok, spdx, lic_url, is_fork, parent, reason = _check_repo_license(repo_slug)
                    except GitHubRateLimitError:
                        raise
                    except Exception as exc:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                relevant_source_paths=[fpath],
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_code_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FETCH_OR_LIMIT",
                                acceptance_or_rejection_reason=f"Metadata lookup error: {exc}",
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    if not ok:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                license_spdx=spdx,
                                license_evidence_url=lic_url,
                                is_fork=is_fork,
                                fork_parent=parent,
                                relevant_source_paths=[fpath],
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_code_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FORK_OR_MIRROR"
                                if is_fork
                                else "REJECTED_LICENSE",
                                acceptance_or_rejection_reason=reason,
                                evidence_completeness=0.3,
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    records.append(
                        DiscoveryCandidateV2(
                            candidate_id=cid,
                            api_family_id=task.api_family_id,
                            consumer_repository=repo_slug,
                            repository_url=f"https://github.com/{repo_slug}",
                            license_spdx=spdx,
                            license_evidence_url=lic_url,
                            relevant_source_paths=[fpath],
                            api_spec_repository=task.api_spec_repository,
                            sdk_source_repository=task.sdk_source_repository,
                            discovery_method="github_code_search",
                            candidate_classification=EmpiricalEvidenceLevel.LEVEL_A_STATIC,
                            outcome="ACCEPTED",
                            acceptance_or_rejection_reason=(
                                "Passed permissive SPDX, non-fork, and static path gates"
                            ),
                            evidence_completeness=0.6,
                            retry_attempts=client.stats.retry_attempts,
                            rate_limit_remaining=client.stats.last_rate_limit_remaining,
                            checked_at=now_iso,
                        )
                    )

            # 2. Commit search queries (Level-D migration candidates)
            for cmq in task.commit_queries:
                if len(records) >= max_candidates_total:
                    break
                if pause_seconds_between_search > 0:
                    time.sleep(pause_seconds_between_search)
                res = client.get_json(
                    f"search/commits?q={urllib.parse.quote(cmq)}&per_page={task.per_query_limit}"
                )
                for it in (res.get("items") or []) if isinstance(res, dict) else []:
                    if not isinstance(it, dict):
                        continue
                    repo_slug = str((it.get("repository") or {}).get("full_name") or "").strip()
                    sha = str(it.get("sha") or "").strip().lower()
                    if not repo_slug or not _HEX_40_RE.match(sha):
                        continue
                    dkey = (repo_slug.lower(), sha, "commit")
                    if dkey in seen_keys:
                        continue
                    seen_keys.add(dkey)
                    cid = _cand_id(f"m035_mig_{task.api_family_id}", repo_slug, sha)

                    try:
                        ok, spdx, lic_url, is_fork, parent, reason = _check_repo_license(repo_slug)
                    except GitHubRateLimitError:
                        raise
                    except Exception as exc:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                relevant_commit_shas=[sha],
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_commit_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FETCH_OR_LIMIT",
                                acceptance_or_rejection_reason=f"Repo/commit lookup failed: {exc}",
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    if not ok:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                license_spdx=spdx,
                                license_evidence_url=lic_url,
                                is_fork=is_fork,
                                fork_parent=parent,
                                relevant_commit_shas=[sha],
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_commit_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FORK_OR_MIRROR"
                                if is_fork
                                else "REJECTED_LICENSE",
                                acceptance_or_rejection_reason=reason,
                                evidence_completeness=0.3,
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    cinfo = client.get_json(f"repos/{repo_slug}/commits/{sha}")
                    files = [
                        str(f.get("filename") or "")
                        for f in (cinfo.get("files") or [])
                        if isinstance(f, dict)
                        and Path(str(f.get("filename") or "")).suffix.lower()
                        in _SUPPORTED_CODE_EXTS
                    ]
                    parents = [
                        str(p.get("sha") or "").lower()
                        for p in (cinfo.get("parents") or [])
                        if isinstance(p, dict) and p.get("sha")
                    ]
                    records.append(
                        DiscoveryCandidateV2(
                            candidate_id=cid,
                            api_family_id=task.api_family_id,
                            consumer_repository=repo_slug,
                            repository_url=f"https://github.com/{repo_slug}",
                            license_spdx=spdx,
                            license_evidence_url=lic_url,
                            relevant_source_paths=files[:8],
                            relevant_commit_shas=[sha, *parents[:2]],
                            api_spec_repository=task.api_spec_repository,
                            sdk_source_repository=task.sdk_source_repository,
                            discovery_method="github_commit_search",
                            candidate_classification=EmpiricalEvidenceLevel.UNCERTAIN,
                            outcome="ACCEPTED" if files and parents else "DOWNGRADED_UNCERTAIN",
                            acceptance_or_rejection_reason=(
                                "Migration commit pinned; pending strict Level-D AST audit"
                                if files and parents
                                else "Commit lacked supported source file diff or parent SHA"
                            ),
                            evidence_completeness=0.7 if files and parents else 0.3,
                            retry_attempts=client.stats.retry_attempts,
                            rate_limit_remaining=client.stats.last_rate_limit_remaining,
                            checked_at=now_iso,
                        )
                    )

            # 3. Issue search queries (Level-C breakage candidates)
            for iq in task.issue_queries:
                if len(records) >= max_candidates_total:
                    break
                if pause_seconds_between_search > 0:
                    time.sleep(pause_seconds_between_search)
                res = client.get_json(
                    f"search/issues?q={urllib.parse.quote(iq)}&per_page={task.per_query_limit}"
                )
                for it in (res.get("items") or []) if isinstance(res, dict) else []:
                    if not isinstance(it, dict):
                        continue
                    rurl = str(it.get("repository_url") or "")
                    if "/repos/" not in rurl:
                        continue
                    repo_slug = rurl.split("/repos/", 1)[-1].strip()
                    num = str(it.get("number") or "")
                    html_url = str(it.get("html_url") or "")
                    dkey = (repo_slug.lower(), f"issue#{num}", "issue")
                    if dkey in seen_keys:
                        continue
                    seen_keys.add(dkey)
                    cid = _cand_id(f"m035_iss_{task.api_family_id}", repo_slug, num)

                    try:
                        ok, spdx, lic_url, is_fork, parent, reason = _check_repo_license(repo_slug)
                    except GitHubRateLimitError:
                        raise
                    except Exception as exc:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_issue_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FETCH_OR_LIMIT",
                                acceptance_or_rejection_reason=f"Issue repo lookup failed: {exc}",
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    if not ok:
                        records.append(
                            DiscoveryCandidateV2(
                                candidate_id=cid,
                                api_family_id=task.api_family_id,
                                consumer_repository=repo_slug,
                                repository_url=f"https://github.com/{repo_slug}",
                                license_spdx=spdx,
                                license_evidence_url=lic_url,
                                is_fork=is_fork,
                                fork_parent=parent,
                                api_spec_repository=task.api_spec_repository,
                                discovery_method="github_issue_search",
                                candidate_classification=EmpiricalEvidenceLevel.UNVERIFIED,
                                outcome="REJECTED_FORK_OR_MIRROR"
                                if is_fork
                                else "REJECTED_LICENSE",
                                acceptance_or_rejection_reason=reason,
                                evidence_completeness=0.25,
                                retry_attempts=client.stats.retry_attempts,
                                rate_limit_remaining=client.stats.last_rate_limit_remaining,
                                checked_at=now_iso,
                            )
                        )
                        continue

                    body = str(it.get("body") or "")
                    records.append(
                        DiscoveryCandidateV2(
                            candidate_id=cid,
                            api_family_id=task.api_family_id,
                            consumer_repository=repo_slug,
                            repository_url=f"https://github.com/{repo_slug}",
                            license_spdx=spdx,
                            license_evidence_url=lic_url,
                            relevant_source_paths=[f"issue#{num}"],
                            api_spec_repository=task.api_spec_repository,
                            sdk_source_repository=task.sdk_source_repository,
                            discovery_method="github_issue_search",
                            candidate_classification=EmpiricalEvidenceLevel.UNCERTAIN,
                            outcome="DOWNGRADED_UNCERTAIN",
                            acceptance_or_rejection_reason=(
                                f"Issue artifact {html_url} pinned; awaiting causal audit"
                            ),
                            evidence_completeness=0.5,
                            source_hashes={
                                "issue_excerpt_sha256": sha256_hex(body.encode("utf-8"))
                            },
                            retry_attempts=client.stats.retry_attempts,
                            rate_limit_remaining=client.stats.last_rate_limit_remaining,
                            checked_at=now_iso,
                        )
                    )
    except GitHubRateLimitError:
        rate_limited = True

    counts = Counter(r.outcome for r in records)
    return DiscoveryRunSummary(
        generated_at=now_iso,
        total_candidates_discovered=len(records),
        accepted_count=sum(1 for r in records if r.outcome == "ACCEPTED"),
        rejected_count=sum(1 for r in records if r.outcome.startswith("REJECTED")),
        downgraded_uncertain_count=sum(1 for r in records if r.outcome == "DOWNGRADED_UNCERTAIN"),
        rate_limited_stopped=rate_limited,
        outcome_counts=dict(sorted(counts.items())),
        requests_total=client.stats.requests_total,
        retry_attempts=client.stats.retry_attempts,
        rate_limit_hits=client.stats.rate_limit_hits,
        failed_requests=client.stats.failed_requests,
        candidates=records,
    )
