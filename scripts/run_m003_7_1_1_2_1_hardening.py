"""CLI runner for M003.7.1.1.2.1 Failed-Gate Artifact Rollback & Verification Gate Integrity."""

from __future__ import annotations

import runpy
from pathlib import Path

if __name__ == "__main__":
    runpy.run_path(
        str(Path(__file__).with_name("run_m003_7_1_1_2_hardening.py")),
        run_name="__main__",
    )
