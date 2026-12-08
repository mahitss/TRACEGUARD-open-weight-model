"""Deduplication, group-stratified splitting, leakage auditing, and dataset quality summaries."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from itertools import combinations
from typing import Any, Literal

from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    ChangeCategory,
    DatasetQualitySummary,
    ExecutionOracleStatus,
    ProvenanceAttribute,
    TraceBenchRecord,
)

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


def _normalized_pointer_signature(rec: TraceBenchRecord) -> str | None:
    """Canonical fingerprint of target endpoint + category for near-duplicate template check."""
    ptrs = [
        p.strip().lower()
        for p in rec.required_evidence_pointers
        if p.strip() and p.strip() != "$"
    ]
    if not ptrs:
        return None
    # File basenames alone shouldn't trigger; require endpoint/JSONPath tokens if present
    ep_tokens = sorted(
        p for p in ptrs if p.startswith(("get ", "post ", "put ", "delete ", "patch ", "$."))
    )
    if not ep_tokens:
        return None
    return f"{rec.expected_change_category.value}:{'|'.join(ep_tokens)}"


def audit_no_leakage(records: list[TraceBenchRecord]) -> dict[str, object]:
    """Verify zero pairwise family, spec, template, or consumer leakage across splits."""
    split_families: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_pairs: dict[str, set[tuple[str, str]]] = {s: set() for s in SPLIT_ORDER}
    split_spec_hashes: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_consumers: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_templates: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_counts: dict[str, int] = {s: 0 for s in SPLIT_ORDER}

    for rec in records:
        split = rec.split
        split_counts[split] = split_counts.get(split, 0) + 1
        split_families[split].add(rec.api_family_id)
        split_spec_pairs[split].add((rec.old_spec_sha256, rec.new_spec_sha256))
        if rec.old_spec_sha256.strip():
            split_spec_hashes[split].add(rec.old_spec_sha256.strip())
        if rec.new_spec_sha256.strip():
            split_spec_hashes[split].add(rec.new_spec_sha256.strip())
        norm_consumer = normalize_consumer_repo_id(rec.consumer_repo_id)
        if norm_consumer is not None:
            split_consumers[split].add(norm_consumer)
        tpl_sig = _normalized_pointer_signature(rec)
        if tpl_sig is not None:
            split_templates[split].add(tpl_sig)

    pairwise_overlap: dict[str, dict[str, list[str]]] = {}
    violations: dict[str, dict[str, list[str]]] = {}

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        fam_overlap = sorted(split_families[left] & split_families[right])
        pair_overlap = sorted(
            f"{old_h}:{new_h}"
            for old_h, new_h in (split_spec_pairs[left] & split_spec_pairs[right])
        )
        hash_overlap = sorted(split_spec_hashes[left] & split_spec_hashes[right])
        cons_overlap = sorted(split_consumers[left] & split_consumers[right])
        tpl_overlap = sorted(split_templates[left] & split_templates[right])

        pair_result = {
            "api_family_overlap": fam_overlap,
            "spec_pair_overlap": pair_overlap,
            "spec_hash_overlap": hash_overlap,
            "consumer_overlap": cons_overlap,
            "template_overlap": tpl_overlap,
        }
        pairwise_overlap[pair_key] = pair_result
        if fam_overlap or pair_overlap or hash_overlap or cons_overlap or tpl_overlap:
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
        "spec_hash_overlap": [],
        "consumer_overlap": [],
        "template_overlap": [],
        "pairwise_overlap": pairwise_overlap,
    }


def compute_dataset_quality_summary(
    records: list[TraceBenchRecord],
    *,
    dataset_version: str = "v1.1",
    excluded_or_skipped: list[dict[str, str]] | None = None,
) -> DatasetQualitySummary:
    """Compute strictly separated provenance, origin, pairing, oracle, and split counts."""
    lang_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    prov_counts: Counter[str] = Counter()
    spec_origin_counts: Counter[str] = Counter()
    cons_origin_counts: Counter[str] = Counter()
    exec_artifacts: list[dict[str, Any]] = []

    synthetic_n = 0
    syn_static_n = 0
    syn_exec_n = 0
    real_derived_n = 0
    real_static_n = 0
    real_spec_only_n = 0
    real_exec_n = 0
    spec_only_n = 0
    paired_n = 0
    human_rev_n = 0
    exec_ver_n = 0
    exec_unver_n = 0
    inconc_oracle_n = 0
    abstain_n = 0
    train_n = 0
    val_n = 0
    test_n = 0

    for rec in records:
        attrs = set(rec.provenance_attributes)
        if rec.is_synthetic or ProvenanceAttribute.SYNTHETIC_AUTHORED in attrs:
            synthetic_n += 1
        if ProvenanceAttribute.REAL_SOURCE_DERIVED in attrs or not rec.is_synthetic:
            real_derived_n += 1

        norm_c = normalize_consumer_repo_id(rec.consumer_repo_id)
        is_spec_only = rec.is_spec_only or norm_c is None
        if is_spec_only:
            spec_only_n += 1
        else:
            paired_n += 1

        has_exec = ProvenanceAttribute.EXECUTION_VERIFIED in attrs
        if rec.is_synthetic:
            if has_exec:
                syn_exec_n += 1
            else:
                syn_static_n += 1
        else:
            if is_spec_only:
                real_spec_only_n += 1
            else:
                real_static_n += 1
            if has_exec:
                real_exec_n += 1

        if (
            ProvenanceAttribute.HUMAN_REVIEWED in attrs
            or rec.human_review_status in ("REVIEWED", "DISPUTED_RESOLVED")
        ):
            human_rev_n += 1
        if has_exec:
            exec_ver_n += 1
            exec_artifacts.append(
                {
                    "record_id": rec.record_id,
                    "artifact": rec.execution_oracle_artifact,
                    "transcript_sha256": rec.execution_oracle_sha256,
                    "oracle_status": rec.execution_oracle_status.value,
                    "execution_evidence_scope": rec.execution_evidence_scope,
                    "is_synthetic": rec.is_synthetic,
                }
            )
        else:
            exec_unver_n += 1
        if rec.execution_oracle_status == ExecutionOracleStatus.INCONCLUSIVE:
            inconc_oracle_n += 1
        if rec.expected_abstain or rec.expected_change_category == ChangeCategory.UNCERTAIN:
            abstain_n += 1

        if rec.split == "dev_train":
            train_n += 1
        elif rec.split == "dev_val":
            val_n += 1
        elif rec.split == "test_quarantined":
            test_n += 1

        lang_counts[rec.consumer_language] += 1
        cat_counts[rec.evolution_category_tag or rec.expected_change_category.value] += 1
        for a in attrs:
            prov_counts[a.value] += 1
        spec_origin_counts[rec.spec_origin_classification.value] += 1
        cons_origin_counts[rec.consumer_origin_classification.value] += 1

    return DatasetQualitySummary(
        dataset_version=dataset_version,
        total_records=len(records),
        synthetic_records=synthetic_n,
        synthetic_authored_static_records=syn_static_n,
        synthetic_execution_oracle_records=syn_exec_n,
        real_source_derived_records=real_derived_n,
        real_source_derived_static_records=real_static_n,
        real_source_spec_only_records=real_spec_only_n,
        real_source_derived_execution_verified_records=real_exec_n,
        spec_only_records=spec_only_n,
        consumer_paired_records=paired_n,
        human_reviewed_records=human_rev_n,
        execution_verified_records=exec_ver_n,
        execution_unverified_records=exec_unver_n,
        inconclusive_oracle_records=inconc_oracle_n,
        abstain_uncertain_records=abstain_n,
        dev_train_records=train_n,
        dev_val_records=val_n,
        test_quarantined_records=test_n,
        by_language=dict(sorted(lang_counts.items())),
        by_evolution_category=dict(sorted(cat_counts.items())),
        by_provenance_attribute=dict(sorted(prov_counts.items())),
        by_spec_origin=dict(sorted(spec_origin_counts.items())),
        by_consumer_origin=dict(sorted(cons_origin_counts.items())),
        execution_evidence_artifacts=sorted(
            exec_artifacts, key=lambda item: str(item["record_id"])
        ),
        excluded_or_skipped_records=list(excluded_or_skipped or []),
    )
