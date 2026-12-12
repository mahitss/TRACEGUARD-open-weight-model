"""CLI runner for M003.5.1 reproducibility audits & readiness governance (₹0 offline)."""

from __future__ import annotations

import argparse
from pathlib import Path

from packages.dataset.audit_v1_5_1 import (
    DEFAULT_V1_5_1_AUTH_CACHE_DIR,
    run_all_m003_5_1_audits,
)
from packages.dataset.pipeline_v1_5 import DEFAULT_V1_5_REAL_EVIDENCE_ROOT


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run M003.5.1 offline reproducibility & governance audits (v1.5.1)"
    )
    parser.add_argument(
        "--bundle-root",
        type=Path,
        default=DEFAULT_V1_5_REAL_EVIDENCE_ROOT,
        help="Path to real_oss_evidence_v1_5 bundle",
    )
    parser.add_argument(
        "--auth-cache-dir",
        type=Path,
        default=DEFAULT_V1_5_1_AUTH_CACHE_DIR,
        help="Path to archived authenticated Level-C API responses",
    )
    parser.add_argument(
        "--tracebench-dir",
        type=Path,
        default=Path("data/tracebench"),
        help="Path to TraceBench JSONL directory",
    )
    parser.add_argument(
        "--manifests-dir",
        type=Path,
        default=Path("data/manifests"),
        help="Path to manifests directory",
    )
    args = parser.parse_args()
    rep = run_all_m003_5_1_audits(
        bundle_root=args.bundle_root,
        auth_cache_dir=args.auth_cache_dir,
        tracebench_dir=args.tracebench_dir,
        manifests_dir=args.manifests_dir,
    )
    print(
        f"M003.5.1 audit complete | gate={rep.model_training_gate} | "
        f"level_c={rep.confirmed_level_c_total} | level_d={rep.confirmed_level_d_total} | "
        f"held_out_c={rep.held_out_test_quarantined_confirmed_level_c_count} | "
        f"held_out_d={rep.held_out_test_quarantined_confirmed_level_d_count} | "
        f"leakage_dims={rep.leakage_dimensions_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
