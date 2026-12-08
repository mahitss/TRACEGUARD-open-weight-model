"""Candidate upstream dataset source registry and explicit SPDX license verification."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx

from packages.domain.errors import SecurityViolationError
from packages.domain.models import SourceLicenseRecord

PERMISSIVE_SPDX_ALLOWLIST = frozenset(
    {"MIT", "Apache-2.0", "CC0-1.0", "BSD-2-Clause", "BSD-3-Clause", "CC-BY-4.0", "CC-BY-3.0"}
)

EXCLUDED_OR_RESTRICTED_SOURCES: tuple[dict[str, str], ...] = (
    {
        "repo_slug": "openai/openai-openapi",
        "license_spdx": "MIT",
        "pinned_commit_sha": "0c432eb66fd0",
        "reason": (
            "openapi.yaml uses YAML anchors/aliases, rejected fail-closed by TRACEGUARD's "
            "anti-Billion-Laughs YAML parser limit."
        ),
    },
    {
        "repo_slug": "slackapi/slack-api-specs",
        "license_spdx": "MIT",
        "pinned_commit_sha": "dfea73e06d",
        "reason": (
            "Swagger 2.0 web-api JSON triggers oasdiff v1.42.0 unmarshal failure (exit code 102) "
            "and lacks machine-verified structural evolution."
        ),
    },
    {
        "repo_slug": "digitalocean/openapi",
        "license_spdx": "Apache-2.0",
        "pinned_commit_sha": "cb3daa6d1b93",
        "reason": (
            "Specification root uses multi-file relative $refs blocked by "
            "allow_external_refs=False and lacks release tags on GitHub."
        ),
    },
    {
        "repo_slug": "cloudflare/api-schemas",
        "license_spdx": "BSD-3-Clause",
        "pinned_commit_sha": "0ed6c8116035",
        "reason": (
            "Monolithic 1.24 GB repo without paired OSS consumer code in TraceBench v1.1 scope."
        ),
    },
    {
        "repo_slug": "kubernetes/kubernetes",
        "license_spdx": "Apache-2.0",
        "pinned_commit_sha": "1713caffe1c7",
        "reason": "Swagger 2.0 schema size/structure deferred out of M003.1 TraceBench v1.1 scope.",
    },
)

# Verified against GitHub REST API /license and raw SPDX files on 2026-12-07.
CANDIDATE_SOURCES: tuple[SourceLicenseRecord, ...] = (
    SourceLicenseRecord(
        source_id="stripe-openapi",
        repo_slug="stripe/openapi",
        repo_url="https://github.com/stripe/openapi",
        canonical_url="https://github.com/stripe/openapi/tree/3ecf9b6dc639",
        role="spec_repo",
        api_family_id="stripe_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="The MIT License",
        license_sha256="8c1ce883f4eee7b5",
        pinned_commit_sha="3ecf9b6dc639",
        pinned_tag="v1800 -> v2603",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes="Copyright (c) Stripe, Inc. (MIT LICENSE).",
        normalization_notes=(
            "Scoped self-contained endpoint slices preserving full upstream SHA-256."
        ),
        notes=(
            "Tagged OpenAPI 3.0.0 releases (v1800 sha=9db020d19b15 -> "
            "v2603 sha=3ecf9b6dc639)."
        ),
    ),
    SourceLicenseRecord(
        source_id="stripe-python",
        repo_slug="stripe/stripe-python",
        repo_url="https://github.com/stripe/stripe-python",
        canonical_url="https://github.com/stripe/stripe-python/tree/659aa57bad2f",
        role="consumer_sdk_repo",
        api_family_id="stripe_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="The MIT License",
        license_sha256="8b28bcffabe88a72",
        pinned_commit_sha="659aa57bad2f",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes="Official MIT Python SDK paired with stripe/openapi.",
        notes="Official Python SDK paired with stripe/openapi.",
    ),
    SourceLicenseRecord(
        source_id="stripe-node",
        repo_slug="stripe/stripe-node",
        repo_url="https://github.com/stripe/stripe-node",
        canonical_url="https://github.com/stripe/stripe-node/tree/f4d501c787ee",
        role="consumer_sdk_repo",
        api_family_id="stripe_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="Copyright (C) 2011 Ask Bjorn Hansen / MIT text",
        license_sha256="b36d54d51ac6f20b",
        pinned_commit_sha="f4d501c787ee",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes="MIT permission grant verified in raw LICENSE lines 1-6.",
        notes="Official JS/TS SDK paired with stripe/openapi.",
    ),
    SourceLicenseRecord(
        source_id="github-rest-api-description",
        repo_slug="github/rest-api-description",
        repo_url="https://github.com/github/rest-api-description",
        canonical_url="https://github.com/github/rest-api-description/tree/c8142ac6c70b",
        role="spec_repo",
        api_family_id="github_rest",
        license_spdx="MIT",
        license_file_path="LICENSE.md",
        license_first_line="MIT License",
        license_sha256="3243761cbac07e6d",
        pinned_commit_sha="c8142ac6c70b",
        pinned_tag="v1.1.4 -> v2.1.0",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes=(
            "GitHub OpenAPI description (MIT); exclusively quarantined in TraceBench-Test."
        ),
        normalization_notes=(
            "Scoped self-contained single-endpoint OpenAPI extracts (v1.1.4->v2.1.0)."
        ),
        notes="Used exclusively for unseen-ecosystem test_quarantined generalization splits.",
    ),
    SourceLicenseRecord(
        source_id="octokit-rest-js",
        repo_slug="octokit/rest.js",
        repo_url="https://github.com/octokit/rest.js",
        canonical_url="https://github.com/octokit/rest.js/tree/8537cf478f55",
        role="consumer_sdk_repo",
        api_family_id="github_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="The MIT License",
        license_sha256="89e57da97f98de04",
        pinned_commit_sha="8537cf478f55",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes="MIT Octokit TypeScript/JS REST request interface.",
        notes="Used exclusively in test_quarantined.",
    ),
    SourceLicenseRecord(
        source_id="octokit-js",
        repo_slug="octokit/octokit.js",
        repo_url="https://github.com/octokit/octokit.js",
        canonical_url="https://github.com/octokit/octokit.js/tree/fa21b9e783c2",
        role="consumer_sdk_repo",
        api_family_id="github_rest",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="The MIT License",
        license_sha256="209154c5fbc1efe9",
        pinned_commit_sha="fa21b9e783c2",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official TypeScript/JS SDK paired with GitHub REST API.",
    ),
    SourceLicenseRecord(
        source_id="twilio-oai",
        repo_slug="twilio/twilio-oai",
        repo_url="https://github.com/twilio/twilio-oai",
        canonical_url="https://github.com/twilio/twilio-oai/tree/67eef840d693",
        role="spec_repo",
        api_family_id="twilio_multi_service",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="MIT License",
        license_sha256="282418d5a4ca0a6c",
        pinned_commit_sha="67eef840d693",
        pinned_tag="2.0.0 -> 2.12.0",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        attribution_notes="60 per-service standalone OpenAPI 3.0.1 specs (MIT).",
        normalization_notes="Service endpoints sliced cleanly across 2.0.0->2.12.0 tags.",
        notes=(
            "Per-service OpenAPI specs with real breaking & uncertain evolutions "
            "across 2.0.0->2.12.0."
        ),
    ),
    SourceLicenseRecord(
        source_id="twilio-python",
        repo_slug="twilio/twilio-python",
        repo_url="https://github.com/twilio/twilio-python",
        canonical_url="https://github.com/twilio/twilio-python/tree/249b365dd7c0",
        role="consumer_sdk_repo",
        api_family_id="twilio_multi_service",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="MIT License",
        license_sha256="f142b5f67e4b6d50",
        pinned_commit_sha="249b365dd7c0",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official Python SDK paired with twilio/twilio-oai.",
    ),
    SourceLicenseRecord(
        source_id="twilio-node",
        repo_slug="twilio/twilio-node",
        repo_url="https://github.com/twilio/twilio-node",
        canonical_url="https://github.com/twilio/twilio-node/tree/7866e5e43057",
        role="consumer_sdk_repo",
        api_family_id="twilio_multi_service",
        license_spdx="MIT",
        license_file_path="LICENSE",
        license_first_line="MIT License",
        license_sha256="f142b5f67e4b6d50",
        pinned_commit_sha="7866e5e43057",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        notes="Official TypeScript/JS SDK paired with twilio/twilio-oai.",
    ),
    SourceLicenseRecord(
        source_id="digitalocean-openapi",
        repo_slug="digitalocean/openapi",
        repo_url="https://github.com/digitalocean/openapi",
        canonical_url="https://github.com/digitalocean/openapi/tree/cb3daa6d1b93",
        role="spec_repo",
        api_family_id="digitalocean_rest",
        license_spdx="Apache-2.0",
        license_file_path="LICENSE",
        license_first_line="Apache License",
        license_sha256="c71d239df91726fc",
        pinned_commit_sha="cb3daa6d1b93",
        pinned_tag="HEAD",
        retrieved_at="2026-12-07",
        redistributable=True,
        verified_at="2026-12-07",
        notes=(
            "Audited permissive Apache-2.0 spec; quarantined from automated ingestion because "
            "specification/DigitalOcean-public.v2.yaml uses unbundled relative $refs."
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
            "User-Agent": "TRACEGUARD-Dataset-Auditor/0.3",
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
