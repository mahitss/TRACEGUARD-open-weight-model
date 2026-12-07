"""Deduplication, group-stratified splitting by API family, and pairwise leakage auditing."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from itertools import combinations
from typing import Literal

from packages.domain.errors import LeakageDetectedError
from packages.domain.models import TraceBenchRecord

SPLIT_ORDER: tuple[Literal["dev_train", "dev_val", "test_quarantined"], ...] = (
    "dev_train",
    "dev_val",
    "test_quarantined",
)

PLACEHOLDER_CONSUMER_IDS: frozenset[str] = frozenset(
    {"", "none", "null", "na", "n/a", "unknown", "unspecified", "-"}
)


def normalize_consumer_repo_id(consumer_repo_id: str | None) -> str | None:
    """Normalize consumer repo identifier, returning None for missing or placeholder values."""
    cleaned = (consumer_repo_id or "").strip().lower()
    if cleaned in PLACEHOLDER_CONSUMER_IDS:
        return None
    return cleaned


def deduplicate_records(records: list[TraceBenchRecord]) -> tuple[list[TraceBenchRecord], int]:
    """Remove duplicate records sharing identical (old_sha, new_sha, consumer_repo_id, endpoint)."""
    seen: set[str] = set()
    unique: list[TraceBenchRecord] = []
    dropped = 0

    for rec in records:
        norm_consumer = normalize_consumer_repo_id(rec.consumer_repo_id) or "<placeholder>"
        key_str = "|".join(
            [
                rec.old_spec_sha256,
                rec.new_spec_sha256,
                norm_consumer,
                ",".join(sorted(rec.required_evidence_pointers)),
                rec.expected_change_category.value,
            ]
        )
        fp = hashlib.sha256(key_str.encode("utf-8")).hexdigest()
        if fp in seen:
            dropped += 1
            continue
        seen.add(fp)
        unique.append(rec)

    return unique, dropped


def split_by_api_family(
    records: list[TraceBenchRecord],
    *,
    quarantined_families: set[str] | None = None,
    val_families: set[str] | None = None,
) -> list[TraceBenchRecord]:
    """Assign splits strictly by api_family_id so all versions of an API stay in one partition."""
    quarantined = quarantined_families or set()
    validation = val_families or set()

    by_family: dict[str, list[TraceBenchRecord]] = defaultdict(list)
    for rec in records:
        by_family[rec.api_family_id].append(rec)

    assigned: list[TraceBenchRecord] = []
    for family_id in sorted(by_family.keys()):
        target_split: Literal["dev_train", "dev_val", "test_quarantined"]
        if family_id in quarantined:
            target_split = "test_quarantined"
        elif family_id in validation:
            target_split = "dev_val"
        else:
            if not quarantined and not validation:
                bucket = int(hashlib.sha256(family_id.encode("utf-8")).hexdigest()[:8], 16) % 10
                if bucket < 2:
                    target_split = "test_quarantined"
                elif bucket < 4:
                    target_split = "dev_val"
                else:
                    target_split = "dev_train"
            else:
                target_split = "dev_train"

        for rec in by_family[family_id]:
            assigned.append(rec.model_copy(update={"split": target_split}))

    return assigned


def audit_no_leakage(records: list[TraceBenchRecord]) -> dict[str, object]:
    """Verify zero pairwise family, spec-pair, or consumer leakage across all three partitions.

    Compares every pair of (dev_train, dev_val, test_quarantined) for:
    - api_family_id overlap
    - (old_spec_sha256, new_spec_sha256) hash-pair overlap
    - normalized consumer_repo_id overlap (ignoring missing/placeholder IDs)

    Raises LeakageDetectedError with exact overlapping identifiers on any violation.
    """
    split_families: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_pairs: dict[str, set[tuple[str, str]]] = {s: set() for s in SPLIT_ORDER}
    split_consumers: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_counts: dict[str, int] = {s: 0 for s in SPLIT_ORDER}

    for rec in records:
        split = rec.split
        split_counts[split] = split_counts.get(split, 0) + 1
        split_families[split].add(rec.api_family_id)
        split_spec_pairs[split].add((rec.old_spec_sha256, rec.new_spec_sha256))
        norm_consumer = normalize_consumer_repo_id(rec.consumer_repo_id)
        if norm_consumer is not None:
            split_consumers[split].add(norm_consumer)

    pairwise_overlap: dict[str, dict[str, list[str]]] = {}
    violations: dict[str, dict[str, list[str]]] = {}

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        fam_overlap = sorted(split_families[left] & split_families[right])
        pair_overlap = sorted(
            f"{old_h}:{new_h}"
            for old_h, new_h in (split_spec_pairs[left] & split_spec_pairs[right])
        )
        cons_overlap = sorted(split_consumers[left] & split_consumers[right])

        pair_result = {
            "api_family_overlap": fam_overlap,
            "spec_pair_overlap": pair_overlap,
            "consumer_overlap": cons_overlap,
        }
        pairwise_overlap[pair_key] = pair_result
        if fam_overlap or pair_overlap or cons_overlap:
            violations[pair_key] = pair_result

    if violations:
        raise LeakageDetectedError(
            "Dataset split leakage detected across partitions",
            details={"pairwise_overlaps": violations},
        )

    dev_families = sorted(split_families["dev_train"] | split_families["dev_val"])
    return {
        "status": "PASS",
        "total_records": len(records),
        "dev_train_count": split_counts["dev_train"],
        "dev_val_count": split_counts["dev_val"],
        "test_quarantined_count": split_counts["test_quarantined"],
        "splits_checked": list(SPLIT_ORDER),
        "pairs_checked": list(pairwise_overlap.keys()),
        "dev_families": dev_families,
        "dev_train_families": sorted(split_families["dev_train"]),
        "dev_val_families": sorted(split_families["dev_val"]),
        "test_families": sorted(split_families["test_quarantined"]),
        "api_family_overlap": [],
        "spec_pair_overlap_count": 0,
        "spec_pair_overlap": [],
        "consumer_overlap": [],
        "pairwise_overlap": pairwise_overlap,
    }
