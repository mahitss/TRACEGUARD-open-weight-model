"""WP-2A API authentication foundation for TRACEGUARD.

Scope boundary:
- Handles API-key header extraction, credential-store indirection, trusted
  immutable ``AuthPrincipal`` construction, dual opt-in dev bypass checks,
  opaque authentication errors, and FastAPI dependency enforcement.
- Does **not** implement tenant-scoped database persistence or cross-tenant
  authorization checks (deferred to WP-2B), startup lifespan enforcement
  (WP-2C), request body/rate/concurrency limits (WP-2D / Phase 3), or
  subprocess containment (Phase 4).

Header contract:
- Accepts **exactly one** authentication mechanism per request:
  1. ``Authorization: Bearer <api_key>`` (case-insensitive ``Bearer`` scheme,
     single ASCII space separator), OR
  2. ``X-API-Key: <api_key>``.
- Duplicate headers, simultaneous use of both mechanisms, oversized headers
  (> 256 chars), non-ASCII/control characters, empty/whitespace values, and
  unsupported schemes fail closed with HTTP 401 and an opaque message.
- Client-supplied tenant headers (e.g. ``X-Tenant-ID``) are **never** trusted
  or read to construct ``AuthPrincipal``.

Timing note:
- Digest comparison delegates to Phase 1 ``verify_api_key()``, which calls
  ``hmac.compare_digest`` across all configured records without early exit.
  End-to-end authentication is **not** claimed to be strictly constant-time.
"""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, Protocol

from fastapi import Request
from packages.domain.config import (
    LEGACY_UNASSIGNED_TENANT_ID,
    ApiKeyEnvironment,
    ApiKeyRecord,
    CredentialAuthenticationError,
    CredentialConfigurationError,
    TraceGuardSettings,
    clear_settings_cache,
    get_settings,
    verify_api_key,
)
from packages.domain.errors import TraceGuardError
from packages.domain.logging import get_logger
from pydantic import ValidationError
from starlette.datastructures import Headers

logger = get_logger(__name__)

AuthMethod = Literal["bearer", "x_api_key", "dev_bypass"]

MAX_AUTH_HEADER_LENGTH = 256
DEV_BYPASS_TENANT_ID = "dev-local"
DEV_BYPASS_KEY_ID = "dev-bypass"

_VALID_ENVIRONMENTS = frozenset({"live", "dev", "test"})
_VALID_AUTH_METHODS = frozenset({"bearer", "x_api_key", "dev_bypass"})
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_API_KEY_PREFIX_RE = re.compile(r"^tg_(?:live|dev|test)_")


class AuthenticationError(TraceGuardError):
    """Opaque HTTP 401 error that never echoes credentials or digests."""

    code = "AUTHENTICATION_REQUIRED"
    status_code = 401

    def __init__(self) -> None:
        # Always enforce an opaque message; never accept caller/secret text.
        super().__init__(
            "authentication required",
            code="AUTHENTICATION_REQUIRED",
            status_code=401,
            details={},
        )


def _validate_principal_identifier(value: str, *, field_name: str) -> None:
    if not isinstance(value, str) or not value.isascii() or _IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(f"invalid {field_name}")
    if _API_KEY_PREFIX_RE.match(value):
        raise ValueError(f"{field_name} must not resemble an API key")


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Immutable, secret-free principal constructed from server-verified state."""

    key_id: str
    tenant_id: str
    environment: ApiKeyEnvironment
    auth_method: AuthMethod
    is_dev_bypass: bool = False
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        _validate_principal_identifier(self.key_id, field_name="key_id")
        _validate_principal_identifier(self.tenant_id, field_name="tenant_id")
        if self.tenant_id == LEGACY_UNASSIGNED_TENANT_ID:
            raise ValueError("reserved tenant identifier is forbidden")
        if self.environment not in _VALID_ENVIRONMENTS:
            raise ValueError("invalid environment")
        if self.auth_method not in _VALID_AUTH_METHODS:
            raise ValueError("invalid auth_method")
        if self.is_dev_bypass:
            if self.auth_method != "dev_bypass":
                raise ValueError("dev bypass principal requires auth_method='dev_bypass'")
            if self.environment == "live":
                raise ValueError("dev bypass principal cannot use live environment")
            if self.tenant_id != DEV_BYPASS_TENANT_ID or self.key_id != DEV_BYPASS_KEY_ID:
                raise ValueError("dev bypass principal must use reserved synthetic identifiers")
            if self.expires_at is not None:
                raise ValueError("dev bypass principal must not carry expires_at")
        else:
            if self.auth_method == "dev_bypass":
                raise ValueError("auth_method='dev_bypass' requires is_dev_bypass=True")
            if (
                self.expires_at is None
                or self.expires_at.tzinfo is None
                or self.expires_at.utcoffset() is None
            ):
                raise ValueError("authenticated principal requires timezone-aware expires_at")
            object.__setattr__(self, "expires_at", self.expires_at.astimezone(UTC))


def principal_from_record(record: ApiKeyRecord, *, auth_method: AuthMethod) -> AuthPrincipal:
    """Build a trusted immutable principal from a verified ApiKeyRecord."""
    if auth_method == "dev_bypass":
        raise ValueError("record-backed principal cannot use auth_method='dev_bypass'")
    return AuthPrincipal(
        key_id=record.key_id,
        tenant_id=record.tenant_id,
        environment=record.environment,
        auth_method=auth_method,
        is_dev_bypass=False,
        expires_at=record.expires_at,
    )


def _check_header_value(raw_value: str) -> str:
    if not raw_value:
        raise AuthenticationError()
    if len(raw_value) > MAX_AUTH_HEADER_LENGTH:
        raise AuthenticationError()
    if not raw_value.isascii():
        raise AuthenticationError()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_value):
        raise AuthenticationError()
    return raw_value


def extract_api_key_from_headers(headers: Headers) -> tuple[str, Literal["bearer", "x_api_key"]]:
    """Extract exactly one API key from request headers with strict validation.

    Raises opaque ``AuthenticationError`` on missing, empty, duplicate,
    conflicting, oversized, non-ASCII, control-char, or malformed headers.
    """
    auth_values = headers.getlist("authorization")
    api_key_values = headers.getlist("x-api-key")

    if len(auth_values) > 1 or len(api_key_values) > 1:
        raise AuthenticationError()
    if auth_values and api_key_values:
        raise AuthenticationError()
    if not auth_values and not api_key_values:
        raise AuthenticationError()

    if auth_values:
        header_val = _check_header_value(auth_values[0])
        parts = header_val.split(" ")
        if len(parts) != 2:
            raise AuthenticationError()
        scheme, token = parts[0], parts[1]
        if scheme.lower() != "bearer" or not token:
            raise AuthenticationError()
        return token, "bearer"

    raw_key = _check_header_value(api_key_values[0])
    if any(ch.isspace() for ch in raw_key):
        raise AuthenticationError()
    return raw_key, "x_api_key"


def _validate_unique_records(records: Sequence[ApiKeyRecord]) -> tuple[ApiKeyRecord, ...]:
    seen_ids: set[str] = set()
    seen_digests: set[str] = set()
    for record in records:
        if record.key_id in seen_ids:
            raise CredentialConfigurationError("duplicate key_id in credential store")
        seen_ids.add(record.key_id)
        if record.sha256_digest in seen_digests:
            raise CredentialConfigurationError("duplicate sha256_digest in credential store")
        seen_digests.add(record.sha256_digest)
    return tuple(records)


class CredentialStore(Protocol):
    """Minimal credential-store interface decoupling auth from storage details."""

    def get_records(self) -> tuple[ApiKeyRecord, ...]: ...

    def verify(
        self,
        raw_key: str,
        *,
        required_environment: ApiKeyEnvironment | None = None,
        now: datetime | None = None,
    ) -> ApiKeyRecord: ...

    def reload(self) -> None: ...


class InMemorySettingsCredentialStore:
    """In-process digest-only credential store backed by atomic tuple swaps.

    Consistency guarantees:
    - Single-process readers observe an immutable ``tuple[ApiKeyRecord, ...]``
      snapshot swapped atomically under a writer lock.
    - Not distributed across multiple worker processes.
    - If ``reload()`` or ``replace_records()`` fails validation, the error is
      raised and the previous valid snapshot remains intact.
    """

    def __init__(
        self,
        settings: TraceGuardSettings | None = None,
        *,
        required_environment: ApiKeyEnvironment | None = None,
        reload_fn: Callable[[], Sequence[ApiKeyRecord]] | None = None,
        clear_cache_on_reload: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._required_environment = required_environment
        self._clear_cache_on_reload = clear_cache_on_reload

        if reload_fn is not None:
            self._reload_fn: Callable[[], Sequence[ApiKeyRecord]] | None = reload_fn
        elif settings is None:
            self._reload_fn = self._load_from_global_settings
        elif settings.api_keys_file is not None:
            cfg_env = settings.env
            cfg_auth_mode = settings.auth_mode
            cfg_bypass = settings.dev_auth_bypass
            cfg_file = settings.api_keys_file

            def _reload_from_file() -> Sequence[ApiKeyRecord]:
                refreshed = TraceGuardSettings(
                    _env_file=None,  # type: ignore[call-arg]
                    env=cfg_env,
                    auth_mode=cfg_auth_mode,
                    dev_auth_bypass=cfg_bypass,
                    api_keys_file=cfg_file,
                )
                return refreshed.get_api_keys()

            self._reload_fn = _reload_from_file
        else:
            self._reload_fn = None

        initial_cfg = settings if settings is not None else get_settings()
        if self._required_environment is None and initial_cfg.env == "production":
            self._required_environment = "live"
        self._records: tuple[ApiKeyRecord, ...] = self._validate_records(
            initial_cfg.get_api_keys()
        )

    def _load_from_global_settings(self) -> Sequence[ApiKeyRecord]:
        if self._clear_cache_on_reload:
            clear_settings_cache()
        cfg = get_settings()
        if cfg.env == "production" and self._required_environment != "live":
            self._required_environment = "live"
        return cfg.get_api_keys()

    def _validate_records(self, records: Sequence[ApiKeyRecord]) -> tuple[ApiKeyRecord, ...]:
        validated = _validate_unique_records(records)
        if any(rec.tenant_id == LEGACY_UNASSIGNED_TENANT_ID for rec in validated):
            raise CredentialConfigurationError("reserved tenant identifier is forbidden")
        if self._required_environment == "live" and any(
            rec.environment != "live" for rec in validated
        ):
            raise CredentialConfigurationError(
                "non-live credential records are forbidden in live credential store"
            )
        return validated

    def get_records(self) -> tuple[ApiKeyRecord, ...]:
        """Return current immutable digest-only credential snapshot."""
        return self._records

    def verify(
        self,
        raw_key: str,
        *,
        required_environment: ApiKeyEnvironment | None = None,
        now: datetime | None = None,
    ) -> ApiKeyRecord:
        """Verify an API key against the current immutable credential snapshot."""
        if (
            self._required_environment is not None
            and required_environment is not None
            and required_environment != self._required_environment
        ):
            raise CredentialAuthenticationError("invalid or expired credential")
        effective_env = (
            self._required_environment
            if self._required_environment is not None
            else required_environment
        )
        records = self._records
        return verify_api_key(
            raw_key,
            records,
            required_environment=effective_env,
            now=now,
        )

    def replace_records(self, records: Sequence[ApiKeyRecord]) -> None:
        """Atomically replace stored digest records after validating invariants."""
        validated = self._validate_records(records)
        with self._lock:
            self._records = validated

    def reload(self) -> None:
        """Reload credentials from the configured source into a new snapshot."""
        if self._reload_fn is None:
            return
        with self._lock:
            try:
                loaded = self._reload_fn()
            except CredentialConfigurationError:
                raise
            except ValidationError as exc:
                raise CredentialConfigurationError(
                    "failed to reload credential configuration"
                ) from exc
            self._records = self._validate_records(loaded)


def _is_dev_bypass_active(cfg: TraceGuardSettings) -> bool:
    return (
        cfg.env in ("development", "test")
        and cfg.auth_mode == "disabled_dev_only"
        and cfg.dev_auth_bypass is True
    )


def _safe_request_id(request: Request) -> str:
    existing = getattr(request.state, "request_id", None)
    if (
        isinstance(existing, str)
        and existing
        and _IDENTIFIER_RE.fullmatch(existing)
        and not _API_KEY_PREFIX_RE.match(existing)
    ):
        return existing
    return f"req-{uuid.uuid4().hex[:12]}"


def authenticate_request(
    request: Request,
    *,
    settings: TraceGuardSettings,
    store: CredentialStore,
    now: datetime | None = None,
) -> AuthPrincipal:
    """Authenticate an incoming request using server-side settings and store."""
    request_id = _safe_request_id(request)

    if _is_dev_bypass_active(settings):
        logger.warning(
            "Explicit development authentication bypass active",
            extra={
                "event": "auth_dev_bypass",
                "request_id": request_id,
                "key_id": DEV_BYPASS_KEY_ID,
                "tenant_id": DEV_BYPASS_TENANT_ID,
            },
        )
        return AuthPrincipal(
            key_id=DEV_BYPASS_KEY_ID,
            tenant_id=DEV_BYPASS_TENANT_ID,
            environment=settings.expected_api_key_environment(),
            auth_method="dev_bypass",
            is_dev_bypass=True,
            expires_at=None,
        )

    try:
        raw_key, auth_method = extract_api_key_from_headers(request.headers)
    except AuthenticationError:
        logger.warning(
            "Authentication failed",
            extra={"event": "auth_failed", "reason": "invalid_header", "request_id": request_id},
        )
        raise

    try:
        record = store.verify(
            raw_key,
            required_environment=settings.expected_api_key_environment(),
            now=now,
        )
    except CredentialAuthenticationError as exc:
        logger.warning(
            "Authentication failed",
            extra={
                "event": "auth_failed",
                "reason": "invalid_credential",
                "auth_method": auth_method,
                "request_id": request_id,
            },
        )
        raise AuthenticationError() from exc
    except CredentialConfigurationError as exc:
        logger.error(
            "Authentication configuration error",
            extra={
                "event": "auth_config_error",
                "request_id": request_id,
            },
        )
        raise TraceGuardError(
            "authentication service unavailable",
            code="AUTH_CONFIG_ERROR",
            status_code=500,
        ) from exc
    except Exception as exc:
        logger.error(
            "Unexpected authentication failure",
            extra={
                "event": "auth_internal_error",
                "request_id": request_id,
            },
        )
        raise TraceGuardError(
            "authentication service unavailable",
            code="AUTH_UNAVAILABLE",
            status_code=500,
        ) from exc

    principal = principal_from_record(record, auth_method=auth_method)
    logger.info(
        "Authentication succeeded",
        extra={
            "event": "auth_succeeded",
            "request_id": request_id,
            "key_id": principal.key_id,
            "tenant_id": principal.tenant_id,
            "environment": principal.environment,
            "auth_method": principal.auth_method,
        },
    )
    return principal


def require_auth_principal(request: Request) -> AuthPrincipal:
    """FastAPI dependency returning the verified AuthPrincipal for protected routes."""
    if not getattr(request.app.state, "started", True):
        raise TraceGuardError(
            "service unavailable",
            code="SERVICE_UNAVAILABLE",
            status_code=503,
        )
    cfg: TraceGuardSettings | None = getattr(request.app.state, "settings", None)
    store: CredentialStore | None = getattr(request.app.state, "credential_store", None)
    if cfg is None or store is None:
        raise TraceGuardError(
            "authentication service unavailable",
            code="AUTH_UNAVAILABLE",
            status_code=500,
        )
    return authenticate_request(request, settings=cfg, store=store)
