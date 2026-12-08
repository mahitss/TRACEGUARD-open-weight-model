"""Build reproducible TraceBench v1.2 corpus and manifests without touching v1.0 or v1.1."""

from __future__ import annotations

import argparse
import json

from packages.dataset.pipeline import build_tracebench_v1_2_corpus


def main() -> None:
    parser = argparse.ArgumentParser(description="Build TraceBench v1.2 splits and manifests.")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip GitHub API network calls and build from local fixtures + mined v1.2 excerpts.",
    )
    args = parser.parse_args()

    manifest = build_tracebench_v1_2_corpus(
        fetch_upstream=not args.offline,
        verify_licenses_live=not args.offline,
    )
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
