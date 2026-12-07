"""Candidate upstream dataset source registry and explicit SPDX license verification."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx

from packages.domain.errors import SecurityViolationError
from packages.domain.models import SourceLicenseRecord

PERMISSIVE_SPDX_ALLOWLIST = frozenset(
    {"MIT", "Apache-2.0", "CC0-1.0", "BSD-2-Clause", "BSD-3-Clause", "CC-BY-4.0", "CC-BY-3.0"}
)

# Verified against GitHub REST API /license on 2026-12-07; re-verified dynamically when online.
CANDIDATE_SOURCES: tuple[SourceLicenseRecord, ...] = (
    SourceLicenseRecord(
        source_id="stripe-openapi",
        repo_slug="stripe/openapi",
        repo_url="https://github.com/stripe/openapi",
        role="spec_repo",
        api_family_id="stripe_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Tagged OpenAPI 3.x releases (e.g. openapi/spec3.sdk.json, ~11.5 MB).",
    ),
    SourceLicenseRecord(
        source_id="stripe-python",
        repo_slug="stripe/stripe-python",
        repo_url="https://github.com/stripe/stripe-python",
        role="consumer_sdk_repo",
        api_family_id="stripe_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official Python SDK paired with stripe/openapi.",
    ),
    SourceLicenseRecord(
        source_id="github-rest-api-description",
        repo_slug="github/rest-api-description",
        repo_url="https://github.com/github/rest-api-description",
        role="spec_repo",
        api_family_id="github_rest",
        license_spdx="MIT",
        license_file_path="LICENSE.md",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Calendar-versioned OpenAPI 3.0.3 specs (~14.5 MB).",
    ),
    SourceLicenseRecord(
        source_id="octokit-js",
        repo_slug="octokit/octokit.js",
        repo_url="https://github.com/octokit/octokit.js",
        role="consumer_sdk_repo",
        api_family_id="github_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official TypeScript/JS SDK paired with GitHub REST API.",
    ),
    SourceLicenseRecord(
        source_id="twilio-oai",
        repo_slug="twilio/twilio-oai",
        repo_url="https://github.com/twilio/twilio-oai",
        role="spec_repo",
        api_family_id="twilio_multi_service",
        license_spdx="MIT",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes=(
            "60 per-service OpenAPI 3.x specs (spec/json/twilio_*.json) "
            "across 100+ tagged releases."
        ),
    ),
    SourceLicenseRecord(
        source_id="twilio-python",
        repo_slug="twilio/twilio-python",
        repo_url="https://github.com/twilio/twilio-python",
        role="consumer_sdk_repo",
        api_family_id="twilio_multi_service",
        license_spdx="MIT",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official Python SDK paired with twilio/twilio-oai.",
    ),
    SourceLicenseRecord(
        source_id="digitalocean-openapi",
        repo_slug="digitalocean/openapi",
        repo_url="https://github.com/digitalocean/openapi",
        role="spec_repo",
        api_family_id="digitalocean_rest",
        license_spdx="Apache-2.0",
        license_file_path="LICENSE",
        redistributable=True,
        verified_at="2026-12-07",
        notes=(
            "Multi-file YAML with relative $refs (specification/DigitalOcean-public.v2.yaml); "
            "unbundled external refs quarantined by default."
        ),
    ),
)


def verify_github_repo_license(
    repo_slug: str,
    *,
    timeout_seconds: float = 10.0,
) -> tuple[str, str, bool]:
    """Query GitHub API /license endpoint and verify SPDX license against allowlist.

    Returns (spdx_id, license_path, is_permissive).
    Raises SecurityViolationError if license is missing or non-permissive.
    """
    url = f"https://api.github.com/repos/{repo_slug}/license"
    resp = httpx.get(
        url,
        headers={
            "User-Agent": "TRACEGUARD-Dataset-Auditor/0.2",
            "Accept": "application/vnd.github+json",
        },
        timeout=timeout_seconds,
    )
    resp.raise_for_status()
    payload = resp.json()
    lic = payload.get("license") or {}
    spdx = str(lic.get("spdx_id") or "NOASSERTION")
    path = str(payload.get("path") or "")
    is_ok = spdx in PERMISSIVE_SPDX_ALLOWLIST
    if not is_ok:
        raise SecurityViolationError(
            f"Repository '{repo_slug}' has non-allowlisted license '{spdx}'",
            code="UNLICENSED_OR_RESTRICTED_SOURCE",
            details={"repo": repo_slug, "spdx_id": spdx},
        )
    return spdx, path, is_ok


def refresh_registry_licenses(
    sources: tuple[SourceLicenseRecord, ...] = CANDIDATE_SOURCES,
) -> list[SourceLicenseRecord]:
    """Re-verify licenses via GitHub API for all candidate sources."""
    today = datetime.now(UTC).date().isoformat()
    verified: list[SourceLicenseRecord] = []
    for src in sources:
        spdx, path, is_ok = verify_github_repo_license(src.repo_slug)
        verified.append(
            src.model_copy(
                update={
                    "license_spdx": spdx,
                    "license_file_path": path or src.license_file_path,
                    "redistributable": is_ok,
                    "verified_at": today,
                }
            )
        )
    return verified
