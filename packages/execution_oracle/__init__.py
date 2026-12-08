"""Controlled local execution-oracle harness for TRACEGUARD TraceBench verification."""

from packages.execution_oracle.runner import (
    APPROVED_ORACLE_FIXTURES_ROOT,
    DEFAULT_ORACLE_FIXTURES_ROOT,
    OracleContractSpec,
    canonical_transcript_sha256,
    load_and_verify_oracle_transcript,
    run_execution_oracle_fixture,
    write_verified_oracle_transcript,
)

__all__ = [
    "APPROVED_ORACLE_FIXTURES_ROOT",
    "DEFAULT_ORACLE_FIXTURES_ROOT",
    "OracleContractSpec",
    "canonical_transcript_sha256",
    "load_and_verify_oracle_transcript",
    "run_execution_oracle_fixture",
    "write_verified_oracle_transcript",
]
