"""CLI entrypoint to run non-mutating M003.7 independent scientific audit on TraceBench v1.6."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.dataset.audit_v1_6 import run_independent_audit  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run read-only M003.7 independent scientific audit on TraceBench v1.6."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path (recommended outside data/) to write full JSON audit output.",
    )
    args = parser.parse_args()
    summary = run_independent_audit(repo_root=ROOT)
    text = json.dumps(summary, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
