"""TraceBench dataset acquisition, license verification, splitting, and leakage auditing."""

from packages.dataset.eval_harness import evaluate_deterministic_pipeline
from packages.dataset.leakage import audit_no_leakage, deduplicate_records, split_by_api_family
from packages.dataset.pipeline import build_tracebench_corpus, discover_github_spec_pairs
from packages.dataset.registry import (
    CANDIDATE_SOURCES,
    PERMISSIVE_SPDX_ALLOWLIST,
    verify_github_repo_license,
)

__all__ = [
    "CANDIDATE_SOURCES",
    "PERMISSIVE_SPDX_ALLOWLIST",
    "audit_no_leakage",
    "build_tracebench_corpus",
    "deduplicate_records",
    "discover_github_spec_pairs",
    "evaluate_deterministic_pipeline",
    "split_by_api_family",
    "verify_github_repo_license",
]
