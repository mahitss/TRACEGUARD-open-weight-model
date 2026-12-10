"""Environment-driven settings for TRACEGUARD."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class TraceGuardSettings(BaseSettings):
    """Application settings configured strictly through TRACEGUARD_* env vars."""

    model_config = SettingsConfigDict(
        env_prefix="TRACEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    sqlite_db_path: Path = Field(default=Path("data/artifacts/traceguard.db"))
    artifacts_dir: Path = Field(default=Path("data/artifacts"))

    # Security and parser bounds (25 MiB default supports Stripe/GitHub specs safely)
    max_spec_bytes: int = Field(default=26_214_400, ge=1024)
    max_archive_bytes: int = Field(default=52_428_800, ge=1024)
    max_archive_files: int = Field(default=500, ge=1)
    max_yaml_depth: int = Field(default=64, ge=4)
    max_yaml_nodes: int = Field(default=500_000, ge=100)
    max_ast_nodes: int = Field(default=25_000, ge=100)
    max_ast_depth: int = Field(default=128, ge=16)
    max_resolution_depth: int = Field(default=8, ge=1)
    max_schema_ref_depth: int = Field(default=32, ge=2)
    max_consumer_file_bytes: int = Field(default=2_097_152, ge=1024)
    subprocess_timeout_seconds: int = Field(default=30, ge=1, le=300)
    max_subprocess_output_bytes: int = Field(default=10_485_760, ge=1024)
    allow_external_refs: bool = False

    # Pinned oasdiff CLI binary settings
    oasdiff_version: str = "1.42.0"
    oasdiff_bin_path: Path | None = None
    oasdiff_bin_sha256: str = ""

    # Pluggable InferenceProvider configuration (CPU-first, zero paid infra)
    inference_mode: Literal[
        "deterministic_only",
        "mock",
        "external_openai_compatible",
        "local_llamacpp",
    ] = "deterministic_only"
    external_inference_url: str = ""
    local_llamacpp_url: str = ""


@lru_cache(maxsize=1)
def get_settings() -> TraceGuardSettings:
    """Return cached TraceGuardSettings instance."""
    return TraceGuardSettings()
