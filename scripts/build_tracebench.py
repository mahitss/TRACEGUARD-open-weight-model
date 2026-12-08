"""Reproducible script to build TraceBench-Dev, TraceBench-Test, manifests, and leakage report."""

from __future__ import annotations

import argparse
import json

from packages.dataset.pipeline import build_tracebench_corpus


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build reproducible TraceBench v1.1 manifests and splits."
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip network fetches and use curated/real-derived local fixtures only.",
    )
    args = parser.parse_args()

    manifest = build_tracebench_corpus(
        fetch_upstream=not args.offline,
        verify_licenses_live=not args.offline,
    )
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
