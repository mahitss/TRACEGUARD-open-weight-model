"""Deduplication, group-stratified splitting by API family, and leakage auditing."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Literal

from packages.domain.errors import LeakageDetectedError
from packages.domain.models import TraceBenchRecord


def deduplicate_records(records: list[TraceBenchRecord]) -> tuple[list[TraceBenchRecord], int]:
    """Remove duplicate records sharing identical (old_sha, new_sha, consumer_repo_id, endpoint)."""
    seen: set[str] = set()
    unique: list[TraceBenchRecord] = []
    dropped = 0

    for rec in records:
        key_str = "|".join(
            [
                rec.old_spec_sha256,
                rec.new_spec_sha256,
                rec.consumer_repo_id,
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

    # Deterministic fallback assignment by hash if explicit family sets leave unassigned families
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
            # If user didn't assign explicit test/val sets, use deterministic hash bucket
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
    """Verify zero API-family, spec-pair hash, or consumer-repo leakage across partitions.

    Raises LeakageDetectedError if any violation is detected.
    """
    split_families: dict[str, set[str]] = defaultdict(set)
    split_spec_pairs: dict[str, set[tuple[str, str]]] = defaultdict(set)
    split_consumers: dict[str, set[str]] = defaultdict(set)

    for rec in records:
        split_families[rec.split].add(rec.api_family_id)
        split_spec_pairs[rec.split].add((rec.old_spec_sha256, rec.new_spec_sha256))
        if rec.consumer_repo_id and rec.consumer_repo_id != "none":
            split_consumers[rec.split].add(rec.consumer_repo_id)

    dev_families = split_families["dev_train"] | split_families["dev_val"]
    test_families = split_families["test_quarantined"]

    overlap_dev_test = sorted(dev_families & test_families)
    overlap_train_val = sorted(split_families["dev_train"] & split_families["dev_val"])
    if overlap_dev_test or overlap_train_val:
        raise LeakageDetectedError(
            "API-family leakage detected across dataset partitions",
            details={"dev_vs_test": overlap_dev_test, "train_vs_val": overlap_train_val},
        )

    dev_pairs = split_spec_pairs["dev_train"] | split_spec_pairs["dev_val"]
    test_pairs = split_spec_pairs["test_quarantined"]
    pair_overlap = dev_pairs & test_pairs
    if pair_overlap:
        raise LeakageDetectedError(
            "Identical (old_spec_sha256, new_spec_sha256) pair leaked between Dev and Test",
            details={"overlapping_pairs": len(pair_overlap)},
        )

    dev_consumers = split_consumers["dev_train"] | split_consumers["dev_val"]
    test_consumers = split_consumers["test_quarantined"]
    consumer_overlap = sorted(dev_consumers & test_consumers)
    if consumer_overlap:
        raise LeakageDetectedError(
            "Consumer repository leakage detected between TraceBench-Dev and TraceBench-Test",
            details={"overlapping_consumers": consumer_overlap},
        )

    return {
        "status": "PASS",
        "total_records": len(records),
        "dev_train_count": sum(1 for r in records if r.split == "dev_train"),
        "dev_val_count": sum(1 for r in records if r.split == "dev_val"),
        "test_quarantined_count": sum(1 for r in records if r.split == "test_quarantined"),
        "dev_families": sorted(dev_families),
        "test_families": sorted(test_families),
        "api_family_overlap": [],
        "spec_pair_overlap_count": 0,
        "consumer_overlap": [],
    }
