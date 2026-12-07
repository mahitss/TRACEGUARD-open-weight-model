"""Reproducible TraceBench acquisition, version-pair discovery, and manifest builder."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.leakage import audit_no_leakage, deduplicate_records, split_by_api_family
from packages.dataset.registry import (
    CANDIDATE_SOURCES,
    PERMISSIVE_SPDX_ALLOWLIST,
    refresh_registry_licenses,
)
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.models import (
    ChangeCategory,
    ReferenceStatus,
    SourceLicenseRecord,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.validator import spec_evidence_from_document, validate_report_citations


@dataclass(frozen=True)
class UpstreamSpecPairSpec:
    """Pinned upstream permissive OpenAPI pair specification for reproducible fetching."""

    api_family_id: str
    provider_id: str
    repo_slug: str
    license_spdx: str
    old_ref: str
    new_ref: str
    spec_path_old: str
    spec_path_new: str
    consumer_repo_id: str


# Real MIT-licensed Twilio & GitHub service pairs (small fast JSON files, zero external $refs)
PINNED_UPSTREAM_PAIRS: tuple[UpstreamSpecPairSpec, ...] = (
    UpstreamSpecPairSpec(
        api_family_id="twilio_accounts_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_accounts_v1.json",
        spec_path_new="spec/json/twilio_accounts_v1.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_lookups_v2",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_lookups_v2.json",
        spec_path_new="spec/json/twilio_lookups_v2.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_events_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_events_v1.json",
        spec_path_new="spec/json/twilio_events_v1.json",
        consumer_repo_id="none",
    ),
    UpstreamSpecPairSpec(
        api_family_id="twilio_monitor_v1",
        provider_id="twilio",
        repo_slug="twilio/twilio-oai",
        license_spdx="MIT",
        old_ref="2.10.0",
        new_ref="2.12.0",
        spec_path_old="spec/json/twilio_monitor_v1.json",
        spec_path_new="spec/json/twilio_monitor_v1.json",
        consumer_repo_id="none",
    ),
)


def discover_github_spec_pairs(
    repo_slug: str,
    *,
    limit: int = 5,
    timeout_seconds: float = 10.0,
) -> list[tuple[str, str]]:
    """Discover consecutive tagged release pairs from an upstream GitHub OpenAPI repo."""
    url = f"https://api.github.com/repos/{repo_slug}/tags?per_page={limit + 1}"
    resp = httpx.get(url, headers={"User-Agent": "TRACEGUARD-Dataset/0.2"}, timeout=timeout_seconds)
    resp.raise_for_status()
    tags = [str(item["name"]) for item in resp.json()]
    pairs: list[tuple[str, str]] = []
    for i in range(len(tags) - 1):
        # tags API returns newest first: (older, newer)
        pairs.append((tags[i + 1], tags[i]))
    return pairs[:limit]


def _fetch_raw_github_file(
    repo_slug: str,
    ref: str,
    file_path: str,
    cache_dir: Path,
) -> bytes:
    """Fetch a pinned versioned file from GitHub raw content with local gitignored cache."""
    safe_name = f"{repo_slug.replace('/', '_')}__{ref}__{Path(file_path).name}"
    cached = cache_dir / safe_name
    if cached.exists():
        return cached.read_bytes()

    url = f"https://raw.githubusercontent.com/{repo_slug}/{ref}/{file_path}"
    resp = httpx.get(
        url,
        headers={"User-Agent": "TRACEGUARD-Dataset/0.2"},
        timeout=30.0,
        follow_redirects=True,
    )
    if resp.status_code != 200:
        # Fallback via GitHub Contents API if raw CDN drops TLS
        api_url = f"https://api.github.com/repos/{repo_slug}/contents/{file_path}?ref={ref}"
        api_resp = httpx.get(
            api_url,
            headers={
                "User-Agent": "TRACEGUARD-Dataset/0.2",
                "Accept": "application/vnd.github.raw+json",
            },
            timeout=30.0,
        )
        api_resp.raise_for_status()
        data = api_resp.content
    else:
        data = resp.content

    cache_dir.mkdir(parents=True, exist_ok=True)
    cached.write_bytes(data)
    return data


def _process_fixture_case(
    case_dir: Path,
    *,
    settings: TraceGuardSettings,
) -> TraceBenchRecord:
    """Build a human-reviewed TraceBenchRecord from a curated permissive fixture case."""
    meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
    old_bytes = (case_dir / meta["old_spec_file"]).read_bytes()
    new_bytes = (case_dir / meta["new_spec_file"]).read_bytes()

    old_doc = parse_openapi_bytes(old_bytes, spec_id=f"{meta['record_id']}_old", settings=settings)
    new_doc = parse_openapi_bytes(new_bytes, spec_id=f"{meta['record_id']}_new", settings=settings)

    return TraceBenchRecord(
        record_id=meta["record_id"],
        split="dev_train",
        api_family_id=meta["api_family_id"],
        provider_id=meta["provider_id"],
        license_spdx=meta["license_spdx"],
        label_provenance="human_reviewed_execution_verified",
        old_spec_uri=f"fixture://{case_dir.name}/{meta['old_spec_file']}",
        new_spec_uri=f"fixture://{case_dir.name}/{meta['new_spec_file']}",
        old_spec_sha256=old_doc.canonical_sha256,
        new_spec_sha256=new_doc.canonical_sha256,
        consumer_repo_id=meta["consumer_repo_id"],
        expected_breaking=bool(meta["expected_breaking"]),
        expected_change_category=ChangeCategory(meta["expected_change_category"]),
        expected_consumer_impact=ReferenceStatus(meta["expected_consumer_impact"]),
        expected_abstain=bool(meta["expected_abstain"]),
        required_evidence_pointers=list(meta.get("required_evidence_pointers", [])),
        notes=str(meta.get("notes", "")),
    )


def _process_upstream_pair(
    pair: UpstreamSpecPairSpec,
    *,
    cache_dir: Path,
    settings: TraceGuardSettings,
) -> TraceBenchRecord:
    """Fetch permissive upstream OpenAPI pair into gitignored cache and label via oasdiff."""
    if pair.license_spdx not in PERMISSIVE_SPDX_ALLOWLIST:
        raise ValueError(f"Refusing non-permissive source {pair.repo_slug} ({pair.license_spdx})")

    old_bytes = _fetch_raw_github_file(pair.repo_slug, pair.old_ref, pair.spec_path_old, cache_dir)
    new_bytes = _fetch_raw_github_file(pair.repo_slug, pair.new_ref, pair.spec_path_new, cache_dir)

    old_doc = parse_openapi_bytes(
        old_bytes, spec_id=f"{pair.api_family_id}@{pair.old_ref}", settings=settings
    )
    new_doc = parse_openapi_bytes(
        new_bytes, spec_id=f"{pair.api_family_id}@{pair.new_ref}", settings=settings
    )
    diff = diff_specs(old_doc, new_doc, settings=settings)

    if diff.breaking_count > 0:
        cat = ChangeCategory.BREAKING
        is_breaking = True
    elif diff.uncertain_count > 0:
        cat = ChangeCategory.UNCERTAIN
        is_breaking = False
    elif diff.non_breaking_count > 0:
        cat = ChangeCategory.NON_BREAKING
        is_breaking = False
    elif diff.description_only_count > 0:
        cat = ChangeCategory.DESCRIPTION_ONLY
        is_breaking = False
    else:
        cat = ChangeCategory.NO_OP
        is_breaking = False

    pointers = [c.json_path for c in diff.changes[:10]]
    return TraceBenchRecord(
        record_id=f"tb-oss-{pair.api_family_id}-{pair.old_ref}-to-{pair.new_ref}",
        split="dev_train",
        api_family_id=pair.api_family_id,
        provider_id=pair.provider_id,
        license_spdx=pair.license_spdx,
        label_provenance="rule_generated",
        old_spec_uri=f"https://github.com/{pair.repo_slug}/blob/{pair.old_ref}/{pair.spec_path_old}",
        new_spec_uri=f"https://github.com/{pair.repo_slug}/blob/{pair.new_ref}/{pair.spec_path_new}",
        old_spec_sha256=old_doc.canonical_sha256,
        new_spec_sha256=new_doc.canonical_sha256,
        consumer_repo_id=pair.consumer_repo_id,
        expected_breaking=is_breaking,
        expected_change_category=cat,
        expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
        expected_abstain=False,
        required_evidence_pointers=pointers,
        notes=(
            f"Rule-generated from {pair.repo_slug} {pair.old_ref}->{pair.new_ref} "
            f"via oasdiff {diff.oasdiff_version}"
        ),
    )


def build_tracebench_corpus(
    *,
    fixtures_root: Path = Path("tests/fixtures/tracebench_cases"),
    output_dir: Path = Path("data"),
    raw_cache_dir: Path = Path("data/raw"),
    fetch_upstream: bool = True,
    verify_licenses_live: bool = True,
    settings: TraceGuardSettings | None = None,
) -> dict[str, Any]:
    """Build TraceBench-Dev, quarantined TraceBench-Test, manifests, and leakage report."""
    cfg = settings or get_settings()
    sources: list[SourceLicenseRecord]
    if verify_licenses_live:
        try:
            sources = refresh_registry_licenses(CANDIDATE_SOURCES)
            license_mode = "live_github_api_verified"
        except httpx.HTTPError:
            sources = list(CANDIDATE_SOURCES)
            license_mode = "cached_registry_fallback"
    else:
        sources = list(CANDIDATE_SOURCES)
        license_mode = "offline_registry"

    records: list[TraceBenchRecord] = []
    if fixtures_root.exists():
        for case_dir in sorted(p for p in fixtures_root.iterdir() if p.is_dir()):
            records.append(_process_fixture_case(case_dir, settings=cfg))

    upstream_fetched = 0
    upstream_errors: list[str] = []
    if fetch_upstream:
        for pair in PINNED_UPSTREAM_PAIRS:
            try:
                records.append(_process_upstream_pair(pair, cache_dir=raw_cache_dir, settings=cfg))
                upstream_fetched += 1
            except Exception as exc:
                upstream_errors.append(f"{pair.api_family_id}: {exc}")

    unique_records, dropped_dups = deduplicate_records(records)

    # Explicit non-overlapping API-family partitions
    quarantined_families = {
        "orders_api_v1",
        "auth_gateway_v1",
        "billing_sdk_v1",
        "twilio_monitor_v1",
    }
    val_families = {"users_api_v1", "inventory_ts_v1", "twilio_events_v1"}
    split_records = split_by_api_family(
        unique_records,
        quarantined_families=quarantined_families,
        val_families=val_families,
    )
    leakage_report = audit_no_leakage(split_records)

    manifests_dir = output_dir / "manifests"
    tb_dir = output_dir / "tracebench"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    tb_dir.mkdir(parents=True, exist_ok=True)

    dev_records = [r for r in split_records if r.split in ("dev_train", "dev_val")]
    test_records = [r for r in split_records if r.split == "test_quarantined"]

    (tb_dir / "tracebench_dev.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in dev_records) + ("\n" if dev_records else ""),
        encoding="utf-8",
    )
    (tb_dir / "tracebench_test_quarantined.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in test_records) + ("\n" if test_records else ""),
        encoding="utf-8",
    )

    (manifests_dir / "source_licenses.json").write_text(
        json.dumps([s.model_dump(mode="json") for s in sources], indent=2),
        encoding="utf-8",
    )
    (manifests_dir / "leakage_audit.json").write_text(
        json.dumps(leakage_report, indent=2),
        encoding="utf-8",
    )

    provenance_counts = {
        "human_reviewed_execution_verified": sum(
            1 for r in split_records if r.label_provenance == "human_reviewed_execution_verified"
        ),
        "rule_generated": sum(1 for r in split_records if r.label_provenance == "rule_generated"),
    }
    manifest = {
        "generated_at": datetime.now(UTC).isoformat(),
        "license_verification_mode": license_mode,
        "total_records": len(split_records),
        "duplicates_removed": dropped_dups,
        "upstream_pairs_fetched": upstream_fetched,
        "upstream_errors": upstream_errors,
        "provenance_counts": provenance_counts,
        "splits": {
            "dev_train": leakage_report["dev_train_count"],
            "dev_val": leakage_report["dev_val_count"],
            "test_quarantined": leakage_report["test_quarantined_count"],
        },
        "leakage_status": leakage_report["status"],
    }
    (manifests_dir / "tracebench_manifest.json").write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    return manifest


def run_end_to_end_case(
    old_spec_bytes: bytes,
    new_spec_bytes: bytes,
    consumer_dir: Path | None,
    *,
    consumer_repo_id: str,
    settings: TraceGuardSettings | None = None,
) -> tuple[Any, Any, list[Any]]:
    """Execute full deterministic parse -> diff -> AST scan -> evidence validation pipeline."""
    cfg = settings or get_settings()
    old_doc = parse_openapi_bytes(old_spec_bytes, spec_id="old_spec", settings=cfg)
    new_doc = parse_openapi_bytes(new_spec_bytes, spec_id="new_spec", settings=cfg)
    diff = diff_specs(old_doc, new_doc, settings=cfg)

    if consumer_dir is not None and consumer_dir.exists():
        scan_res, files_map = analyze_consumer_workspace(
            consumer_dir, consumer_repo_id=consumer_repo_id, settings=cfg
        )
    else:
        from packages.domain.models import ConsumerScanResult

        scan_res = ConsumerScanResult(consumer_repo_id=consumer_repo_id)
        files_map = {}

    findings = build_findings(diff, scan_res, files_map, old_spec=old_doc, new_spec=new_doc)
    validated = validate_report_citations(
        findings,
        files_map,
        old_spec=spec_evidence_from_document(old_doc),
        new_spec=spec_evidence_from_document(new_doc),
        strict=False,
    )
    return diff, scan_res, validated
