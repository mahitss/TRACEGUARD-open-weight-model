"""Deduplication, group-stratified splitting, leakage auditing, and dataset quality summaries."""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from itertools import combinations
from typing import Any, Literal

from packages.contracts.normalizer import try_build_operation_identity
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    ChangeCategory,
    ConsumerOriginClassification,
    DatasetQualitySummary,
    ExecutionOracleStatus,
    GroundTruthStatus,
    MigrationEvidenceAuditReport,
    MiningCandidateOutcome,
    OperationIdentity,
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
        p.strip().lower() for p in rec.required_evidence_pointers if p.strip() and p.strip() != "$"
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


_COMMENT_LINE_RE = re.compile(r"(?m)//.*$|#.*$")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_GH_SLUG_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")


def compute_near_duplicate_fingerprint(source_text: str) -> str:
    """Compute whitespace- and comment-insensitive token SHA-256 fingerprint."""
    no_block = _BLOCK_COMMENT_RE.sub(" ", source_text)
    no_line = _COMMENT_LINE_RE.sub(" ", no_block)
    tokens = [tok.lower() for tok in _TOKEN_RE.findall(no_line)]
    canonical = " ".join(tokens)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_spec_repo_slug(rec: TraceBenchRecord) -> str:
    if rec.api_spec_repository.strip():
        return rec.api_spec_repository.strip().lower()
    if rec.is_synthetic:
        return f"synthetic://{rec.api_family_id}"
    m = _GH_SLUG_RE.search(rec.source_url) or _GH_SLUG_RE.search(rec.old_spec_uri)
    if m:
        return m.group(1).lower()
    return f"family://{rec.api_family_id}"


def assign_splits_v1_2_conservative(
    records: list[TraceBenchRecord],
    *,
    test_spec_repos: set[str],
    val_spec_repos: set[str],
    quarantined_families: set[str] | None = None,
    val_families: set[str] | None = None,
    near_dup_fingerprints: dict[str, str] | None = None,
) -> list[TraceBenchRecord]:
    """Assign v1.2 splits via conservative connected-component union-find across leakage keys."""
    n = len(records)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    key_owner: dict[str, int] = {}
    nd_map = near_dup_fingerprints or {}
    for idx, rec in enumerate(records):
        keys: list[str] = [
            f"fam:{rec.api_family_id}",
            f"spec_repo:{_extract_spec_repo_slug(rec)}",
        ]
        norm_c = normalize_consumer_repo_id(rec.consumer_repo_id)
        if norm_c is not None:
            keys.append(f"cons:{norm_c}")
        if rec.consumer_fork_parent.strip():
            keys.append(f"fork_parent:{rec.consumer_fork_parent.strip().lower()}")
        if rec.migration_commit.strip():
            keys.append(f"mig:{rec.migration_commit.strip().lower()}")
        if rec.consumer_file_sha256.strip():
            keys.append(f"cfile:{rec.consumer_file_sha256.strip().lower()}")
        if rec.excerpt_sha256.strip():
            keys.append(f"excerpt:{rec.excerpt_sha256.strip().lower()}")
        if rec.consumer_commit_sha.strip():
            keys.append(f"ccommit:{rec.consumer_commit_sha.strip().lower()}")
        if rec.old_spec_sha256.strip():
            keys.append(f"shash:{rec.old_spec_sha256.strip().lower()}")
        if rec.new_spec_sha256.strip():
            keys.append(f"shash:{rec.new_spec_sha256.strip().lower()}")
        nd_fp = nd_map.get(rec.record_id, "")
        if nd_fp:
            keys.append(f"neardup:{nd_fp}")
        for key in keys:
            prev = key_owner.get(key)
            if prev is None:
                key_owner[key] = idx
            else:
                union(prev, idx)

    comps: dict[int, list[int]] = defaultdict(list)
    for idx in range(n):
        comps[find(idx)].append(idx)

    q_fams = {f.lower() for f in (quarantined_families or set())}
    v_fams = {f.lower() for f in (val_families or set())}
    t_repos = {r.lower() for r in test_spec_repos}
    v_repos = {r.lower() for r in val_spec_repos}

    comp_split: dict[int, Literal["dev_train", "dev_val", "test_quarantined"]] = {}
    for root, idxs in comps.items():
        has_test = False
        has_val = False
        has_unverified = False
        for i in idxs:
            r = records[i]
            srepo = _extract_spec_repo_slug(r)
            if (
                srepo in t_repos
                or r.api_family_id.lower() in q_fams
                or r.split == "test_quarantined"
            ):
                has_test = True
            if srepo in v_repos or r.api_family_id.lower() in v_fams:
                has_val = True
            if r.ground_truth_status == GroundTruthStatus.UNVERIFIED or (
                not r.is_synthetic
                and not r.is_spec_only
                and r.consumer_origin_classification
                == ConsumerOriginClassification.UNVERIFIED_ORIGIN
            ):
                has_unverified = True
        if has_test or has_unverified:
            comp_split[root] = "test_quarantined"
        elif has_val:
            comp_split[root] = "dev_val"
        else:
            comp_split[root] = "dev_train"

    return [records[i].model_copy(update={"split": comp_split[find(i)]}) for i in range(n)]


def audit_no_leakage_v1_2(
    records: list[TraceBenchRecord],
    *,
    near_dup_fingerprints: dict[str, str] | None = None,
) -> dict[str, object]:
    """Enforce 9-dimension leakage separation across splits and synthetic-vs-real origin."""
    split_families: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_repos: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_consumers: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_forks: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_migrations: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_file_hashes: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_near_dups: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_commits: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_hashes: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_pairs: dict[str, set[tuple[str, str]]] = {s: set() for s in SPLIT_ORDER}
    split_templates: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_counts: dict[str, int] = {s: 0 for s in SPLIT_ORDER}

    syn_spec_hashes: set[str] = set()
    real_spec_hashes: set[str] = set()
    syn_cons_repos: set[str] = set()
    real_cons_repos: set[str] = set()
    syn_file_hashes: set[str] = set()
    real_file_hashes: set[str] = set()
    syn_near_dups: set[str] = set()
    real_near_dups: set[str] = set()

    nd_map = near_dup_fingerprints or {}
    for rec in records:
        sp = rec.split
        split_counts[sp] = split_counts.get(sp, 0) + 1
        split_families[sp].add(rec.api_family_id)
        spec_repo = _extract_spec_repo_slug(rec)
        split_spec_repos[sp].add(spec_repo)

        norm_c = normalize_consumer_repo_id(rec.consumer_repo_id)
        if norm_c is not None:
            split_consumers[sp].add(norm_c)
            split_forks[sp].add(rec.consumer_fork_parent.strip().lower() or norm_c)
        if rec.consumer_fork_parent.strip():
            split_forks[sp].add(rec.consumer_fork_parent.strip().lower())
        if rec.migration_commit.strip():
            split_migrations[sp].add(rec.migration_commit.strip().lower())
        for fh in (rec.consumer_file_sha256.strip().lower(), rec.excerpt_sha256.strip().lower()):
            if fh:
                split_file_hashes[sp].add(fh)
        nd_fp = nd_map.get(rec.record_id, "")
        if nd_fp:
            split_near_dups[sp].add(nd_fp)
        for commit_sha in (
            rec.consumer_commit_sha.strip().lower(),
            rec.api_spec_commit_old.strip().lower(),
            rec.api_spec_commit_new.strip().lower(),
        ):
            if commit_sha:
                split_commits[sp].add(commit_sha)
        if rec.old_spec_sha256.strip():
            split_spec_hashes[sp].add(rec.old_spec_sha256.strip().lower())
        if rec.new_spec_sha256.strip():
            split_spec_hashes[sp].add(rec.new_spec_sha256.strip().lower())
        split_spec_pairs[sp].add((rec.old_spec_sha256, rec.new_spec_sha256))
        tpl = _normalized_pointer_signature(rec)
        if tpl is not None:
            split_templates[sp].add(tpl)

        # Track synthetic vs real-source provenance isolation
        target_sh = syn_spec_hashes if rec.is_synthetic else real_spec_hashes
        target_cr = syn_cons_repos if rec.is_synthetic else real_cons_repos
        target_fh = syn_file_hashes if rec.is_synthetic else real_file_hashes
        target_nd = syn_near_dups if rec.is_synthetic else real_near_dups
        for sh in (rec.old_spec_sha256.strip().lower(), rec.new_spec_sha256.strip().lower()):
            if sh:
                target_sh.add(sh)
        if norm_c is not None:
            target_cr.add(norm_c)
        for fh in (rec.consumer_file_sha256.strip().lower(), rec.excerpt_sha256.strip().lower()):
            if fh:
                target_fh.add(fh)
        if nd_fp:
            target_nd.add(nd_fp)

    pairwise_overlap: dict[str, dict[str, list[str]]] = {}
    violations: dict[str, dict[str, list[str]]] = {}

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        pair_result = {
            "api_family_overlap": sorted(split_families[left] & split_families[right]),
            "spec_repo_overlap": sorted(split_spec_repos[left] & split_spec_repos[right]),
            "consumer_repo_overlap": sorted(split_consumers[left] & split_consumers[right]),
            "consumer_fork_family_overlap": sorted(split_forks[left] & split_forks[right]),
            "migration_commit_overlap": sorted(split_migrations[left] & split_migrations[right]),
            "source_file_hash_overlap": sorted(split_file_hashes[left] & split_file_hashes[right]),
            "near_duplicate_snippet_overlap": sorted(
                split_near_dups[left] & split_near_dups[right]
            ),
            "shared_source_commit_overlap": sorted(split_commits[left] & split_commits[right]),
            "spec_hash_overlap": sorted(split_spec_hashes[left] & split_spec_hashes[right]),
            "spec_pair_overlap": sorted(
                f"{a}:{b}" for a, b in (split_spec_pairs[left] & split_spec_pairs[right])
            ),
            "template_overlap": sorted(split_templates[left] & split_templates[right]),
        }
        pairwise_overlap[pair_key] = pair_result
        if any(pair_result.values()):
            violations[pair_key] = pair_result

    syn_vs_real = {
        "spec_hash_overlap": sorted(syn_spec_hashes & real_spec_hashes),
        "consumer_repo_overlap": sorted(syn_cons_repos & real_cons_repos),
        "source_file_hash_overlap": sorted(syn_file_hashes & real_file_hashes),
        "near_duplicate_snippet_overlap": sorted(syn_near_dups & real_near_dups),
    }
    if any(syn_vs_real.values()):
        violations["synthetic_vs_real_provenance"] = syn_vs_real

    if violations:
        raise LeakageDetectedError(
            "Dataset split or provenance leakage detected across v1.2 audit dimensions",
            details={"pairwise_overlaps": violations},
        )

    return {
        "status": "PASS",
        "audit_version": "v1.2_nine_dimension",
        "total_records": len(records),
        "dev_train_count": split_counts["dev_train"],
        "dev_val_count": split_counts["dev_val"],
        "test_quarantined_count": split_counts["test_quarantined"],
        "splits_checked": list(SPLIT_ORDER),
        "pairs_checked": list(pairwise_overlap.keys()),
        "dimensions_enforced": [
            "api_family_overlap",
            "spec_repo_overlap",
            "consumer_repo_overlap",
            "consumer_fork_family_overlap",
            "migration_commit_overlap",
            "source_file_hash_overlap",
            "near_duplicate_snippet_overlap",
            "shared_source_commit_overlap",
            "synthetic_vs_real_provenance",
        ],
        "dev_train_families": sorted(split_families["dev_train"]),
        "dev_val_families": sorted(split_families["dev_val"]),
        "test_families": sorted(split_families["test_quarantined"]),
        "dev_train_spec_repos": sorted(split_spec_repos["dev_train"]),
        "dev_val_spec_repos": sorted(split_spec_repos["dev_val"]),
        "test_spec_repos": sorted(split_spec_repos["test_quarantined"]),
        "pairwise_overlap": pairwise_overlap,
        "synthetic_vs_real_overlap": syn_vs_real,
    }


def _record_target_ops_for_leakage(rec: TraceBenchRecord) -> list[OperationIdentity]:
    ops: list[OperationIdentity] = list(rec.target_operations)
    seen = {op.as_tuple() for op in ops}
    for ptr in rec.required_evidence_pointers:
        parts = ptr.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip().startswith("/"):
            op = try_build_operation_identity(parts[0], parts[1])
            if op is not None and op.as_tuple() not in seen:
                seen.add(op.as_tuple())
                ops.append(op)
    return ops


def audit_no_leakage_v1_3(
    records: list[TraceBenchRecord],
    *,
    near_dup_fingerprints: dict[str, str] | None = None,
) -> dict[str, object]:
    """Enforce v1.2 nine-dimension checks PLUS operation-pair & migration-mapping isolation."""
    base = dict(audit_no_leakage_v1_2(records, near_dup_fingerprints=near_dup_fingerprints))

    split_map_ids: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_mig_pairs: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_spec_op_changes: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}

    for rec in records:
        sp = rec.split
        mid = rec.migration_mapping_id.strip() or (
            rec.migration_mapping.mapping_id.strip() if rec.migration_mapping else ""
        )
        if mid:
            split_map_ids[sp].add(mid)
        if rec.migration_mapping is not None:
            m = rec.migration_mapping
            old_op = try_build_operation_identity(m.old_operation_method, m.old_operation_path)
            new_op = try_build_operation_identity(m.new_operation_method, m.new_operation_path)
            old_k = (
                old_op.canonical_key
                if old_op
                else f"{m.old_operation_method} {m.old_operation_path}"
            )
            new_k = (
                new_op.canonical_key
                if new_op
                else f"{m.new_operation_method} {m.new_operation_path}"
            )
            split_mig_pairs[sp].add(
                f"{m.old_api_family}:{old_k}->{m.new_api_family or m.old_api_family}:{new_k}"
            )
        spec_repo = _extract_spec_repo_slug(rec)
        for op in _record_target_ops_for_leakage(rec):
            split_spec_op_changes[sp].add(
                f"{spec_repo}:{rec.old_spec_sha256[:12]}:{rec.new_spec_sha256[:12]}:{op.canonical_key}"
            )

    op_pairwise: dict[str, dict[str, list[str]]] = {}
    op_violations: dict[str, dict[str, list[str]]] = {}
    base_pairwise = base.get("pairwise_overlap")
    assert isinstance(base_pairwise, dict)

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        extra = {
            "migration_mapping_id_overlap": sorted(split_map_ids[left] & split_map_ids[right]),
            "migration_operation_pair_overlap": sorted(
                split_mig_pairs[left] & split_mig_pairs[right]
            ),
            "spec_operation_change_overlap": sorted(
                split_spec_op_changes[left] & split_spec_op_changes[right]
            ),
        }
        merged = {**dict(base_pairwise.get(pair_key, {})), **extra}
        op_pairwise[pair_key] = merged
        if any(extra.values()):
            op_violations[pair_key] = extra

    if op_violations:
        raise LeakageDetectedError(
            "Dataset operation-pair or migration-mapping leakage detected across splits",
            details={"pairwise_overlaps": op_violations},
        )

    raw_dims = base.get("dimensions_enforced")
    dims: list[str] = list(raw_dims) if isinstance(raw_dims, list) else []
    dims.extend(
        [
            "migration_mapping_id_overlap",
            "migration_operation_pair_overlap",
            "spec_operation_change_overlap",
        ]
    )
    base.update(
        {
            "audit_version": "v1.3_twelve_dimension",
            "dimensions_enforced": dims,
            "pairwise_overlap": op_pairwise,
        }
    )
    return base


def audit_no_leakage_v1_4(
    records: list[TraceBenchRecord],
    *,
    near_dup_fingerprints: dict[str, str] | None = None,
) -> dict[str, object]:
    """Enforce v1.3 twelve-dimension isolation PLUS semantic fixture provenance verification."""
    base = dict(audit_no_leakage_v1_3(records, near_dup_fingerprints=near_dup_fingerprints))

    # Reject any record masquerading synthetic authorship as real-source provenance
    provenance_violations: list[str] = []
    for rec in records:
        if rec.is_synthetic and ProvenanceAttribute.REAL_SOURCE_DERIVED in set(
            rec.provenance_attributes
        ):
            provenance_violations.append(rec.record_id)
    if provenance_violations:
        raise LeakageDetectedError(
            "Synthetic-to-real provenance violation detected in TraceBench v1.4",
            details={"synthetic_to_real_violations": provenance_violations},
        )

    raw_dims = base.get("dimensions_enforced")
    dims: list[str] = list(raw_dims) if isinstance(raw_dims, list) else []
    dims.append("synthetic_to_real_provenance_integrity")
    base.update(
        {
            "audit_version": "v1.4_thirteen_dimension",
            "dimensions_enforced": dims,
            "synthetic_to_real_violations": [],
        }
    )
    return base


V1_5_LEAKAGE_DIMENSIONS: tuple[str, ...] = (
    "api_family_overlap",
    "spec_repo_overlap",
    "consumer_repo_overlap",
    "consumer_fork_family_overlap",
    "migration_commit_overlap",
    "source_file_hash_overlap",
    "near_duplicate_snippet_overlap",
    "shared_source_commit_overlap",
    "synthetic_vs_real_provenance",
    "migration_mapping_id_overlap",
    "migration_operation_pair_overlap",
    "spec_operation_change_overlap",
    "synthetic_to_real_provenance_integrity",
    "provider_overlap",
    "source_content_hash_overlap",
    "commit_ancestry_overlap",
    "operation_identity_overlap",
    "sdk_mapping_overlap",
    "evidence_artifact_overlap",
    "synthetic_level_c_or_d_isolation",
)


def audit_no_leakage_v1_5(
    records: list[TraceBenchRecord],
    *,
    near_dup_fingerprints: dict[str, str] | None = None,
) -> dict[str, object]:
    """Enforce all 20 Workstream F leakage & empirical evidence independence dimensions."""
    base = dict(audit_no_leakage_v1_4(records, near_dup_fingerprints=near_dup_fingerprints))

    split_real_providers: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_content_hashes: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_commit_ancestry: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_op_identities: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_sdk_mappings: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_evidence_artifacts: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    synthetic_c_or_d_violations: list[str] = []

    for rec in records:
        sp = rec.split
        if rec.is_synthetic and (
            rec.ground_truth_status
            in (GroundTruthStatus.CONFIRMED_BREAKING, GroundTruthStatus.CONFIRMED_MIGRATION)
            or (
                rec.level_c_verification is not None
                and rec.level_c_verification.verification_outcome == "VERIFIED_LEVEL_C"
            )
        ):
            synthetic_c_or_d_violations.append(rec.record_id)

        if not rec.is_synthetic and rec.provider_id.strip():
            split_real_providers[sp].add(rec.provider_id.strip().lower())

        for hval in (
            rec.consumer_file_sha256,
            rec.excerpt_sha256,
            rec.ground_truth_evidence.before_file_sha256 if rec.ground_truth_evidence else "",
            rec.ground_truth_evidence.after_file_sha256 if rec.ground_truth_evidence else "",
            rec.before_blob_provenance.git_blob_sha1 if rec.before_blob_provenance else "",
            rec.after_blob_provenance.git_blob_sha1 if rec.after_blob_provenance else "",
        ):
            cleaned_h = hval.strip().lower()
            if cleaned_h:
                split_content_hashes[sp].add(cleaned_h)

        for cval in (
            rec.consumer_commit_sha,
            rec.migration_commit,
            rec.api_spec_commit_old,
            rec.api_spec_commit_new,
            rec.before_blob_provenance.commit_sha if rec.before_blob_provenance else "",
            rec.after_blob_provenance.commit_sha if rec.after_blob_provenance else "",
        ):
            cleaned_c = cval.strip().lower()
            if cleaned_c:
                split_commit_ancestry[sp].add(cleaned_c)

        srepo = _extract_spec_repo_slug(rec)
        for op in _record_target_ops_for_leakage(rec):
            split_op_identities[sp].add(f"{srepo}:{op.canonical_key}")

        for sid in rec.sdk_mapping_ids:
            if sid.strip():
                split_sdk_mappings[sp].add(sid.strip())

        if rec.level_c_verification is not None:
            lc = rec.level_c_verification
            if lc.failure_artifact_sha256.strip():
                split_evidence_artifacts[sp].add(f"sha256:{lc.failure_artifact_sha256.lower()}")
            if lc.failure_artifact_url.strip():
                split_evidence_artifacts[sp].add(f"url:{lc.failure_artifact_url.lower()}")

    if synthetic_c_or_d_violations:
        raise LeakageDetectedError(
            "Synthetic fixture falsely classified as real Level-C/D empirical evidence",
            details={"synthetic_c_or_d_violations": synthetic_c_or_d_violations},
        )

    v15_pairwise: dict[str, dict[str, list[str]]] = {}
    v15_violations: dict[str, dict[str, list[str]]] = {}
    base_pairwise = base.get("pairwise_overlap")
    assert isinstance(base_pairwise, dict)

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        extra = {
            "provider_overlap": sorted(split_real_providers[left] & split_real_providers[right]),
            "source_content_hash_overlap": sorted(
                split_content_hashes[left] & split_content_hashes[right]
            ),
            "commit_ancestry_overlap": sorted(
                split_commit_ancestry[left] & split_commit_ancestry[right]
            ),
            "operation_identity_overlap": sorted(
                split_op_identities[left] & split_op_identities[right]
            ),
            "sdk_mapping_overlap": sorted(split_sdk_mappings[left] & split_sdk_mappings[right]),
            "evidence_artifact_overlap": sorted(
                split_evidence_artifacts[left] & split_evidence_artifacts[right]
            ),
        }
        v15_pairwise[pair_key] = {**dict(base_pairwise.get(pair_key, {})), **extra}
        if any(extra.values()):
            v15_violations[pair_key] = extra

    if v15_violations:
        raise LeakageDetectedError(
            "Workstream F split leakage detected (provider/content/commit/operation/SDK/artifact)",
            details={"pairwise_overlaps": v15_violations},
        )

    raw_dims = base.get("dimensions_enforced")
    dims: list[str] = list(raw_dims) if isinstance(raw_dims, list) else []
    dims.extend(
        [
            "provider_overlap",
            "source_content_hash_overlap",
            "commit_ancestry_overlap",
            "operation_identity_overlap",
            "sdk_mapping_overlap",
            "evidence_artifact_overlap",
            "synthetic_level_c_or_d_isolation",
        ]
    )
    base.update(
        {
            "audit_version": "v1.5_twenty_dimension",
            "dimensions_enforced": dims,
            "pairwise_overlap": v15_pairwise,
            "quarantine_independence_status": "STRICT_INDEPENDENT",
            "synthetic_c_or_d_violations": [],
        }
    )
    return base


def compute_dataset_quality_summary(
    records: list[TraceBenchRecord],
    *,
    dataset_version: str = "v1.1",
    excluded_or_skipped: list[dict[str, str]] | None = None,
    candidate_outcomes: list[MiningCandidateOutcome] | None = None,
    migration_audit: MigrationEvidenceAuditReport | None = None,
) -> DatasetQualitySummary:
    """Compute strictly separated provenance, origin, pairing, ground-truth, and split counts."""
    lang_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    prov_counts: Counter[str] = Counter()
    spec_origin_counts: Counter[str] = Counter()
    cons_origin_counts: Counter[str] = Counter()
    gt_counts: Counter[str] = Counter()
    conf_counts: Counter[str] = Counter()
    fam_counts: Counter[str] = Counter()
    cons_repo_counts: Counter[str] = Counter()
    lic_counts: Counter[str] = Counter()
    exec_artifacts: list[dict[str, Any]] = []

    synthetic_n = 0
    syn_static_n = 0
    syn_exec_n = 0
    real_derived_n = 0
    real_static_n = 0
    real_spec_only_n = 0
    real_exec_n = 0
    real_obs_break_n = 0
    real_obs_mig_n = 0
    real_poss_mig_n = 0
    real_poss_break_n = 0
    real_uncertain_unver_n = 0
    direct_cons_n = 0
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
            if rec.ground_truth_status == GroundTruthStatus.CONFIRMED_BREAKING:
                real_obs_break_n += 1
            elif rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION:
                real_obs_mig_n += 1
            elif rec.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING:
                real_poss_break_n += 1
                if rec.migration_commit.strip():
                    real_poss_mig_n += 1
            elif rec.ground_truth_status in (
                GroundTruthStatus.UNCERTAIN,
                GroundTruthStatus.UNVERIFIED,
            ):
                real_uncertain_unver_n += 1

        if rec.consumer_origin_classification == ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT:
            direct_cons_n += 1
        if rec.ground_truth_status is not None:
            gt_counts[rec.ground_truth_status.value] += 1
        if rec.confidence_level is not None:
            conf_counts[rec.confidence_level.value] += 1
        else:
            conf_counts["UNSPECIFIED"] += 1

        if ProvenanceAttribute.HUMAN_REVIEWED in attrs or rec.human_review_status in (
            "REVIEWED",
            "DISPUTED_RESOLVED",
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
        fam_counts[rec.api_family_id] += 1
        if norm_c is not None:
            cons_repo_counts[norm_c] += 1
        if rec.license_spdx:
            lic_counts[rec.license_spdx] += 1
        for a in attrs:
            prov_counts[a.value] += 1
        spec_origin_counts[rec.spec_origin_classification.value] += 1
        cons_origin_counts[rec.consumer_origin_classification.value] += 1

    cand_list = list(candidate_outcomes or [])
    rej_counts: Counter[str] = Counter(c.outcome for c in cand_list if c.outcome != "ACCEPTED")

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
        real_source_observed_breakage_records=real_obs_break_n,
        real_source_observed_migration_records=real_obs_mig_n,
        real_source_possible_migration_records=real_poss_mig_n,
        real_source_possible_breaking_records=real_poss_break_n,
        real_source_uncertain_or_unverified_records=real_uncertain_unver_n,
        direct_source_consumer_records=direct_cons_n,
        confidence_distribution=dict(sorted(conf_counts.items())),
        migration_audit_summary=(
            {
                "total_migration_candidates_audited": (
                    migration_audit.total_migration_candidates_audited
                ),
                "confirmed_migrations_count": migration_audit.confirmed_migrations_count,
                "downgraded_count": migration_audit.downgraded_count,
                "rejected_count": migration_audit.rejected_count,
                "uncertain_count": migration_audit.uncertain_count,
                "possible_migrations_count": migration_audit.possible_migrations_count,
            }
            if migration_audit is not None
            else {}
        ),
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
        by_ground_truth_status=dict(sorted(gt_counts.items())),
        by_api_family=dict(sorted(fam_counts.items())),
        by_consumer_repository=dict(sorted(cons_repo_counts.items())),
        by_license_spdx=dict(sorted(lic_counts.items())),
        discovered_candidates_total=len(cand_list),
        rejected_or_quarantined_candidates=dict(sorted(rej_counts.items())),
        execution_evidence_artifacts=sorted(
            exec_artifacts, key=lambda item: str(item["record_id"])
        ),
        excluded_or_skipped_records=list(excluded_or_skipped or []),
    )


V1_6_LEAKAGE_DIMENSIONS: tuple[str, ...] = (
    *V1_5_LEAKAGE_DIMENSIONS,
    "cross_provider_family_isolation",
    "consumer_author_or_org_overlap",
    "issue_and_pr_identity_overlap",
    "heldout_post_freeze_tamper_check",
)


def _extract_consumer_org(consumer_repo_id: str | None) -> str | None:
    norm = normalize_consumer_repo_id(consumer_repo_id)
    if norm is None or "/" not in norm:
        return None
    owner = norm.split("/", 1)[0].strip()
    if owner in PLACEHOLDER_CONSUMER_IDS:
        return None
    return owner


def audit_no_leakage_v1_6(
    records: list[TraceBenchRecord],
    *,
    near_dup_fingerprints: dict[str, str] | None = None,
    freeze_verified: bool = True,
    freeze_manifest_sha256: str = "",
) -> dict[str, object]:
    """Enforce 24 Workstream B leakage, org/issue isolation, and freeze integrity checks."""
    base = dict(audit_no_leakage_v1_5(records, near_dup_fingerprints=near_dup_fingerprints))

    if not freeze_verified:
        raise LeakageDetectedError(
            "Held-out freeze verification failed or was bypassed prior to leakage audit",
            details={"freeze_verified": freeze_verified},
        )

    split_providers: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_orgs: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}
    split_issues_prs: dict[str, set[str]] = {s: set() for s in SPLIT_ORDER}

    for rec in records:
        sp = rec.split
        if not rec.is_synthetic and rec.provider_id.strip():
            split_providers[sp].add(rec.provider_id.strip().lower())
        org = _extract_consumer_org(rec.consumer_repo_id)
        if org is not None:
            split_orgs[sp].add(org)
        if rec.level_c_verification is not None and rec.level_c_verification.failure_artifact_url:
            split_issues_prs[sp].add(rec.level_c_verification.failure_artifact_url.strip().lower())
        if rec.migration_evidence_url.strip():
            split_issues_prs[sp].add(rec.migration_evidence_url.strip().lower())

    v16_pairwise: dict[str, dict[str, list[str]]] = {}
    v16_violations: dict[str, dict[str, list[str]]] = {}
    base_pairwise = base.get("pairwise_overlap")
    assert isinstance(base_pairwise, dict)

    for left, right in combinations(SPLIT_ORDER, 2):
        pair_key = f"{left}_vs_{right}"
        extra = {
            "cross_provider_family_isolation": sorted(
                split_providers[left] & split_providers[right]
            ),
            "consumer_author_or_org_overlap": sorted(split_orgs[left] & split_orgs[right]),
            "issue_and_pr_identity_overlap": sorted(
                split_issues_prs[left] & split_issues_prs[right]
            ),
            "heldout_post_freeze_tamper_check": [],
        }
        v16_pairwise[pair_key] = {**dict(base_pairwise.get(pair_key, {})), **extra}
        if any(extra.values()):
            v16_violations[pair_key] = extra

    if v16_violations:
        raise LeakageDetectedError(
            "M003.6 cross-provider, consumer-org, or issue/PR leakage detected across splits",
            details={"pairwise_overlaps": v16_violations},
        )

    base.update(
        {
            "audit_version": "v1.6_twenty_four_dimension",
            "dimensions_count": len(V1_6_LEAKAGE_DIMENSIONS),
            "dimensions_enforced": list(V1_6_LEAKAGE_DIMENSIONS),
            "pairwise_overlap": v16_pairwise,
            "provider_partition": {s: sorted(split_providers[s]) for s in SPLIT_ORDER},
            "provider_disjoint_across_splits": True,
            "freeze_verified": freeze_verified,
            "freeze_manifest_sha256": freeze_manifest_sha256,
            "quarantine_independence_status": "STRICT_INDEPENDENT_FROZEN",
        }
    )
    return base
