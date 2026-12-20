"""Environment-driven settings and API-key credential primitives for TRACEGUARD."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

ApiKeyEnvironment = Literal["live", "dev", "test"]
AuthMode = Literal["api_key", "disabled_dev_only"]

DEFAULT_API_KEY_RANDOM_BYTES = 32  # 256 bits of CSPRNG entropy
MIN_API_KEY_RANDOM_BYTES = 16  # 128 bits minimum CSPRNG entropy
MAX_API_KEY_RANDOM_BYTES = 96  # Produces <= 128 base64url chars
MIN_API_KEY_TOKEN_CHARS = 22  # 16 random bytes unpadded base64url
MAX_API_KEY_TOKEN_CHARS = 128
MAX_API_KEY_TOTAL_LENGTH = 136  # len("tg_live_") + MAX_API_KEY_TOKEN_CHARS
MAX_API_KEY_FILE_BYTES = 1_048_576  # 1 MiB bound for API-key registry files
LEGACY_UNASSIGNED_TENANT_ID = "legacy-unassigned"

_VALID_KEY_ENVIRONMENTS = frozenset({"live", "dev", "test"})
_API_KEY_RE = re.compile(r"^tg_(live|dev|test)_([A-Za-z0-9_-]{22,128})$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_REDACTED = "[REDACTED]"


class CredentialError(ValueError):
    """Base error for credential failures with opaque, secret-free messages."""


class CredentialFormatError(CredentialError):
    """Raised when a credential fails structural format validation."""


class CredentialAuthenticationError(CredentialError):
    """Raised when a credential cannot be authenticated."""


class CredentialConfigurationError(CredentialError):
    """Raised when credential configuration violates security invariants."""


def _normalize_utc(value: datetime, *, field_name: str) -> datetime:
    """Require a timezone-aware datetime and normalize it to UTC."""
    if not isinstance(value, datetime):
        raise ValueError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(UTC)


def generate_api_key(
    environment: ApiKeyEnvironment = "live",
    num_bytes: int = DEFAULT_API_KEY_RANDOM_BYTES,
) -> str:
    """Generate a CSPRNG-backed API key using ``secrets.token_urlsafe``.

    Default ``num_bytes=32`` provides 256 bits of OS CSPRNG entropy (43
    unpadded base64url characters). The hard minimum is ``16`` bytes (128 bits).
    """
    if environment not in _VALID_KEY_ENVIRONMENTS:
        raise CredentialFormatError("invalid api key environment")
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
        raise CredentialFormatError("num_bytes must be an integer")
    if num_bytes < MIN_API_KEY_RANDOM_BYTES:
        raise CredentialFormatError(
            f"num_bytes must be at least {MIN_API_KEY_RANDOM_BYTES} (128 bits)"
        )
    if num_bytes > MAX_API_KEY_RANDOM_BYTES:
        raise CredentialFormatError(f"num_bytes must not exceed {MAX_API_KEY_RANDOM_BYTES}")

    token = secrets.token_urlsafe(num_bytes)
    key = f"tg_{environment}_{token}"
    validate_api_key_format(key, expected_environment=environment)
    return key


def validate_api_key_format(
    raw_key: str,
    *,
    expected_environment: ApiKeyEnvironment | None = None,
) -> ApiKeyEnvironment:
    """Validate bounded ASCII-only structural format of an API key.

    Note: Structural format validation **cannot** prove randomness or CSPRNG
    entropy. No heuristic Shannon-entropy check is performed or claimed to
    prove randomness; cryptographic strength is guaranteed solely at generation
    time by ``secrets.token_urlsafe(>=16)`` or an equivalent >=128-bit CSPRNG.
    """
    if not isinstance(raw_key, str):
        raise CredentialFormatError("invalid api key format")
    if not raw_key or len(raw_key) > MAX_API_KEY_TOTAL_LENGTH or not raw_key.isascii():
        raise CredentialFormatError("invalid api key format")

    match = _API_KEY_RE.fullmatch(raw_key)
    if match is None:
        raise CredentialFormatError("invalid api key format")

    env_str, token = match.group(1), match.group(2)
    if len(set(token)) <= 1:
        raise CredentialFormatError("invalid api key format")

    env: ApiKeyEnvironment
    if env_str == "live":
        env = "live"
    elif env_str == "dev":
        env = "dev"
    else:
        env = "test"

    if expected_environment is not None and env != expected_environment:
        raise CredentialFormatError("api key environment mismatch")
    return env


def hash_api_key(
    raw_key: str,
    *,
    expected_environment: ApiKeyEnvironment | None = None,
) -> str:
    """Validate key format and return its lowercase SHA-256 hex digest."""
    validate_api_key_format(raw_key, expected_environment=expected_environment)
    return hashlib.sha256(raw_key.encode("ascii")).hexdigest()


class ApiKeyRecord(BaseModel):
    """Digest-only API-key record supporting rotation, expiration, and revocation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
    )

    key_id: str
    tenant_id: str
    environment: ApiKeyEnvironment
    sha256_digest: str
    created_at: datetime
    expires_at: datetime
    revoked: bool = False
    revoked_at: datetime | None = None

    @field_validator("key_id", "tenant_id")
    @classmethod
    def _validate_identifier(cls, value: str, info: ValidationInfo) -> str:
        if not value.isascii() or _IDENTIFIER_RE.fullmatch(value) is None:
            raise CredentialConfigurationError("invalid credential identifier format")
        if info.field_name == "tenant_id" and value == LEGACY_UNASSIGNED_TENANT_ID:
            raise CredentialConfigurationError("reserved tenant identifier is forbidden")
        return value

    @field_validator("sha256_digest", mode="before")
    @classmethod
    def _validate_digest(cls, value: Any) -> str:
        if not isinstance(value, str) or not value.isascii():
            raise CredentialConfigurationError(
                "sha256_digest must be a 64-character lowercase hex string"
            )
        if _SHA256_HEX_RE.fullmatch(value) is None:
            raise CredentialConfigurationError(
                "sha256_digest must be a 64-character lowercase hex string"
            )
        return value

    @field_validator("created_at", "expires_at", mode="after")
    @classmethod
    def _normalize_required_timestamp(cls, value: datetime) -> datetime:
        return _normalize_utc(value, field_name="timestamp")

    @field_validator("revoked_at", mode="after")
    @classmethod
    def _normalize_optional_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _normalize_utc(value, field_name="revoked_at")

    @model_validator(mode="after")
    def _validate_lifecycle(self) -> ApiKeyRecord:
        if self.expires_at <= self.created_at:
            raise CredentialConfigurationError("expires_at must be later than created_at")
        if self.revoked and self.revoked_at is None:
            raise CredentialConfigurationError("revoked_at is required when revoked is True")
        if not self.revoked and self.revoked_at is not None:
            raise CredentialConfigurationError("revoked_at must be None when revoked is False")
        if self.revoked_at is not None and self.revoked_at < self.created_at:
            raise CredentialConfigurationError("revoked_at must not precede created_at")
        return self

    def __repr__(self) -> str:
        revoked_at_repr = self.revoked_at.isoformat() if self.revoked_at is not None else None
        return (
            f"ApiKeyRecord(key_id={self.key_id!r}, tenant_id={self.tenant_id!r}, "
            f"environment={self.environment!r}, sha256_digest={_REDACTED!r}, "
            f"created_at={self.created_at.isoformat()!r}, "
            f"expires_at={self.expires_at.isoformat()!r}, "
            f"revoked={self.revoked!r}, revoked_at={revoked_at_repr!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


def _validate_unique_records(records: Sequence[ApiKeyRecord]) -> tuple[ApiKeyRecord, ...]:
    """Ensure credential records contain unique key IDs and unique digests."""
    seen_ids: set[str] = set()
    seen_digests: set[str] = set()
    for record in records:
        if record.key_id in seen_ids:
            raise CredentialConfigurationError("duplicate key_id in api key configuration")
        seen_ids.add(record.key_id)
        if record.sha256_digest in seen_digests:
            raise CredentialConfigurationError("duplicate sha256_digest in api key configuration")
        seen_digests.add(record.sha256_digest)
    return tuple(records)


def _parse_api_key_records_json(raw_json: str) -> tuple[ApiKeyRecord, ...]:
    """Parse and validate a bounded JSON array of ApiKeyRecord objects."""
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise CredentialConfigurationError("invalid api key configuration JSON") from exc

    if not isinstance(parsed, list):
        raise CredentialConfigurationError("api key configuration JSON must be a list")

    records: list[ApiKeyRecord] = []
    for item in parsed:
        if not isinstance(item, dict):
            raise CredentialConfigurationError("api key configuration entries must be objects")
        try:
            records.append(ApiKeyRecord.model_validate(item))
        except Exception as exc:
            raise CredentialConfigurationError("invalid api key record in configuration") from exc
    return _validate_unique_records(records)


def _load_api_key_records_file(path: Path) -> tuple[ApiKeyRecord, ...]:
    """Read and validate a size-bounded JSON file of ApiKeyRecord objects."""
    try:
        if not path.is_file():
            raise CredentialConfigurationError("api keys file does not exist or is not a file")
        with path.open("rb") as handle:
            raw_bytes = handle.read(MAX_API_KEY_FILE_BYTES + 1)
    except CredentialConfigurationError:
        raise
    except OSError as exc:
        raise CredentialConfigurationError("failed to read api keys file") from exc

    if len(raw_bytes) > MAX_API_KEY_FILE_BYTES:
        raise CredentialConfigurationError("api keys file exceeds maximum allowed size")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CredentialConfigurationError("api keys file must be valid UTF-8") from exc
    return _parse_api_key_records_json(raw_text)


def verify_api_key(
    raw_key: str,
    records: Sequence[ApiKeyRecord],
    *,
    required_environment: ApiKeyEnvironment | None = None,
    now: datetime | None = None,
) -> ApiKeyRecord:
    """Authenticate an API key against digest records without early exit.

    Scans **all** configured records using ``hmac.compare_digest`` before
    evaluating match outcome, environment binding, revocation, and expiry.
    Raises opaque errors that never echo raw keys or SHA-256 digests.
    """
    check_time = datetime.now(UTC) if now is None else _normalize_utc(now, field_name="now")
    try:
        key_env = validate_api_key_format(raw_key)
    except CredentialFormatError as exc:
        raise CredentialAuthenticationError("invalid or expired credential") from exc

    candidate_digest = hashlib.sha256(raw_key.encode("ascii")).hexdigest()

    matched_record: ApiKeyRecord | None = None
    duplicate_match = False
    for record in records:
        if hmac.compare_digest(candidate_digest, record.sha256_digest):
            if matched_record is None:
                matched_record = record
            else:
                duplicate_match = True

    if duplicate_match:
        raise CredentialConfigurationError("duplicate credential digest detected")
    if matched_record is None:
        raise CredentialAuthenticationError("invalid or expired credential")
    if matched_record.environment != key_env:
        raise CredentialAuthenticationError("invalid or expired credential")
    if required_environment is not None and matched_record.environment != required_environment:
        raise CredentialAuthenticationError("invalid or expired credential")
    if matched_record.revoked:
        raise CredentialAuthenticationError("invalid or expired credential")
    if check_time < matched_record.created_at or check_time >= matched_record.expires_at:
        raise CredentialAuthenticationError("invalid or expired credential")
    return matched_record


class TraceGuardSettings(BaseSettings):
    """Application settings configured strictly through TRACEGUARD_* env vars.

    Note: ``env_file=".env"`` loads a local ``.env`` if present in the working
    directory, and ``extra="ignore"`` ignores unknown env vars for offline
    compatibility. Production API startup must call ``validate_for_api_startup``
    to fail closed when no usable ``live`` API key is configured.
    """

    model_config = SettingsConfigDict(
        env_prefix="TRACEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    sqlite_db_path: Path = Field(default=Path("data/artifacts/traceguard.db"))
    artifacts_dir: Path = Field(default=Path("data/artifacts"))
    sqlite_busy_timeout_ms: int = Field(default=5_000, ge=100, le=60_000)

    # Authentication and credential configuration
    # Precedence: exactly one of api_keys, api_keys_json, or api_keys_file may be set.
    auth_mode: AuthMode = "api_key"
    dev_auth_bypass: bool = False
    api_keys: tuple[ApiKeyRecord, ...] = ()
    api_keys_json: str = ""
    api_keys_file: Path | None = None

    # API resource protection bounds
    max_request_body_bytes: int = Field(default=62_914_560, ge=1024)
    rate_limit_enabled: bool = True
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    rate_limit_max_keys: int = Field(default=10_000, ge=1)
    max_concurrent_requests: int = Field(default=16, ge=1)
    allowed_cors_origins: tuple[str, ...] = ()
    trust_proxy_headers: bool = False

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

    _resolved_api_keys: tuple[ApiKeyRecord, ...] = PrivateAttr(default=())

    @model_validator(mode="after")
    def _validate_security_configuration(self) -> TraceGuardSettings:
        # Resolve exactly one credential source to avoid ambiguous precedence.
        has_inline_keys = len(self.api_keys) > 0
        has_json_keys = bool(self.api_keys_json.strip())
        has_file_keys = self.api_keys_file is not None
        configured_sources = sum((has_inline_keys, has_json_keys, has_file_keys))
        if configured_sources > 1:
            raise CredentialConfigurationError(
                "ambiguous api key configuration: specify only one of "
                "api_keys, api_keys_json, or api_keys_file"
            )

        if has_inline_keys:
            resolved = _validate_unique_records(self.api_keys)
        elif has_json_keys:
            resolved = _parse_api_key_records_json(self.api_keys_json)
        elif has_file_keys and self.api_keys_file is not None:
            resolved = _load_api_key_records_file(self.api_keys_file)
        else:
            resolved = ()

        self._resolved_api_keys = resolved

        if self.env == "production":
            if self.dev_auth_bypass:
                raise CredentialConfigurationError("dev_auth_bypass is forbidden in production")
            if self.auth_mode != "api_key":
                raise CredentialConfigurationError("auth_mode must be 'api_key' in production")
            if any(record.environment != "live" for record in resolved):
                raise CredentialConfigurationError(
                    "development and test api keys are forbidden in production"
                )
            if any(origin.strip() == "*" for origin in self.allowed_cors_origins):
                raise CredentialConfigurationError(
                    "wildcard CORS origin is forbidden in production"
                )
        else:
            if self.auth_mode == "disabled_dev_only" and not self.dev_auth_bypass:
                raise CredentialConfigurationError(
                    "disabled_dev_only auth_mode requires explicit dev_auth_bypass=True"
                )
            if self.dev_auth_bypass and self.auth_mode != "disabled_dev_only":
                raise CredentialConfigurationError(
                    "dev_auth_bypass=True requires auth_mode='disabled_dev_only'"
                )
        return self

    def get_api_keys(self) -> tuple[ApiKeyRecord, ...]:
        """Return validated, immutable digest-only API-key records."""
        return self._resolved_api_keys

    def expected_api_key_environment(self) -> ApiKeyEnvironment:
        """Return the expected key environment label for the active runtime env."""
        if self.env == "production":
            return "live"
        if self.env == "test":
            return "test"
        return "dev"

    def validate_for_api_startup(self, *, now: datetime | None = None) -> None:
        """Fail closed for API startup when config or credentials violate security invariants."""
        check_time = datetime.now(UTC) if now is None else _normalize_utc(now, field_name="now")
        if any(
            record.tenant_id == LEGACY_UNASSIGNED_TENANT_ID
            for record in self._resolved_api_keys
        ):
            raise CredentialConfigurationError("reserved tenant identifier is forbidden")
        if self.env == "production":
            if self.dev_auth_bypass:
                raise CredentialConfigurationError("dev_auth_bypass is forbidden in production")
            if self.auth_mode != "api_key":
                raise CredentialConfigurationError("auth_mode must be 'api_key' in production")
            if any(record.environment != "live" for record in self._resolved_api_keys):
                raise CredentialConfigurationError(
                    "development and test api keys are forbidden in production"
                )
            if any(origin.strip() == "*" for origin in self.allowed_cors_origins):
                raise CredentialConfigurationError(
                    "wildcard CORS origin is forbidden in production"
                )
            usable = [
                record
                for record in self._resolved_api_keys
                if record.environment == "live"
                and not record.revoked
                and record.created_at <= check_time < record.expires_at
            ]
            if not usable:
                raise CredentialConfigurationError(
                    "production API startup requires at least one active live api key"
                )
        else:
            if self.auth_mode == "disabled_dev_only" and not self.dev_auth_bypass:
                raise CredentialConfigurationError(
                    "disabled_dev_only auth_mode requires explicit dev_auth_bypass=True"
                )
            if self.dev_auth_bypass and self.auth_mode != "disabled_dev_only":
                raise CredentialConfigurationError(
                    "dev_auth_bypass=True requires auth_mode='disabled_dev_only'"
                )

    def __repr__(self) -> str:
        return (
            f"TraceGuardSettings(env={self.env!r}, auth_mode={self.auth_mode!r}, "
            f"dev_auth_bypass={self.dev_auth_bypass!r}, "
            f"api_keys_count={len(self._resolved_api_keys)}, "
            f"api_keys_json={_REDACTED if self.api_keys_json else ''!r}, "
            f"api_keys_file={str(self.api_keys_file) if self.api_keys_file else None!r})"
        )


@lru_cache(maxsize=1)
def get_settings() -> TraceGuardSettings:
    """Return cached TraceGuardSettings instance."""
    return TraceGuardSettings()


def clear_settings_cache() -> None:
    """Clear the cached TraceGuardSettings instance."""
    get_settings.cache_clear()
