"""Phase 1 unit tests for M003.7.2.2 config, credentials, and secret-safe logging."""

from __future__ import annotations

import hmac
import json
import logging
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from packages.domain.config import (
    MAX_API_KEY_FILE_BYTES,
    MIN_API_KEY_RANDOM_BYTES,
    ApiKeyRecord,
    CredentialAuthenticationError,
    CredentialConfigurationError,
    CredentialFormatError,
    TraceGuardSettings,
    clear_settings_cache,
    generate_api_key,
    get_settings,
    hash_api_key,
    validate_api_key_format,
    verify_api_key,
)
from packages.domain.logging import (
    REDACTED,
    JsonLogFormatter,
    is_sensitive_field_name,
    redact_text,
    redact_value,
)
from pydantic import ValidationError

pytestmark = pytest.mark.security


def _utc_now() -> datetime:
    return datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _make_record(
    raw_key: str,
    *,
    key_id: str = "k-001",
    tenant_id: str = "tenant-a",
    environment: str = "live",
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
    revoked: bool = False,
    revoked_at: datetime | None = None,
) -> ApiKeyRecord:
    base = created_at or (_utc_now() - timedelta(hours=1))
    exp = expires_at or (_utc_now() + timedelta(days=30))
    return ApiKeyRecord(
        key_id=key_id,
        tenant_id=tenant_id,
        environment=environment,  # type: ignore[arg-type]
        sha256_digest=hash_api_key(raw_key),
        created_at=base,
        expires_at=exp,
        revoked=revoked,
        revoked_at=revoked_at,
    )


def _make_log_record(
    message: str,
    *,
    extra: dict[str, Any] | None = None,
    exc_info: Any = None,
    exc_text: str | None = None,
    stack_info: str | None = None,
) -> logging.LogRecord:
    record = logging.LogRecord(
        name="traceguard.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=(),
        exc_info=exc_info,
    )
    if extra:
        for k, v in extra.items():
            setattr(record, k, v)
    if exc_text is not None:
        record.exc_text = exc_text
    if stack_info is not None:
        record.stack_info = stack_info
    return record


# ---------------------------------------------------------------------------
# CSPRNG generation & format validation
# ---------------------------------------------------------------------------


def test_generate_api_key_defaults_and_uniqueness() -> None:
    keys = [generate_api_key() for _ in range(10)]
    assert len(set(keys)) == 10
    for key in keys:
        assert key.startswith("tg_live_")
        assert len(key) == len("tg_live_") + 43
        assert validate_api_key_format(key, expected_environment="live") == "live"

    dev_key = generate_api_key("dev")
    assert dev_key.startswith("tg_dev_")
    assert len(dev_key) == len("tg_dev_") + 43

    test_key = generate_api_key("test")
    assert test_key.startswith("tg_test_")
    assert len(test_key) == len("tg_test_") + 43


@pytest.mark.parametrize("bad_size", [-1, 0, 8, 15, MIN_API_KEY_RANDOM_BYTES - 1, 97, True])
def test_generate_api_key_rejects_invalid_entropy_size(bad_size: Any) -> None:
    with pytest.raises(CredentialFormatError):
        generate_api_key("live", num_bytes=bad_size)


def test_generate_api_key_accepts_exact_minimum_entropy_size() -> None:
    key = generate_api_key("live", num_bytes=MIN_API_KEY_RANDOM_BYTES)
    assert key.startswith("tg_live_")
    assert len(key.removeprefix("tg_live_")) == 22
    assert validate_api_key_format(key, expected_environment="live") == "live"


def test_generate_api_key_rejects_invalid_environment() -> None:
    with pytest.raises(CredentialFormatError):
        generate_api_key("staging")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        "tg_live_" + ("aB1" * 7),  # 21 random chars (below minimum)
        "tg_live_" + ("a" * 129),  # 129 random chars (above maximum)
        "tg_prod_" + ("aB12" * 8),  # unknown prefix
        "sk_live_" + ("aB12" * 8),  # wrong prefix
        "tg_live_" + ("A" * 43),  # degenerate single repeated char
        "tg_live_" + ("aB12" * 8) + " ",  # trailing whitespace
        "tg_live_" + ("aB12" * 8) + "\n",  # control character
        "tg_live_" + ("aB12" * 8) + "\u00e9",  # non-ASCII
        "tg_live_" + ("aB12" * 7) + "!",  # invalid base64url char
    ],
)
def test_validate_api_key_format_rejects_invalid_inputs_without_echo(candidate: str) -> None:
    with pytest.raises(CredentialFormatError) as exc_info:
        validate_api_key_format(candidate)
    if candidate:
        assert candidate not in str(exc_info.value)


def test_validate_api_key_format_accepts_exact_boundaries() -> None:
    min_key = "tg_dev_" + "AbCdEfGhIjKlMnOpQrStUv"  # 22 chars
    max_key = "tg_live_" + ("Ab12" * 32)  # 128 chars
    assert validate_api_key_format(min_key, expected_environment="dev") == "dev"
    assert validate_api_key_format(max_key, expected_environment="live") == "live"


def test_validate_api_key_format_environment_mismatch_without_echo() -> None:
    dev_key = generate_api_key("dev")
    with pytest.raises(CredentialFormatError) as exc_info:
        validate_api_key_format(dev_key, expected_environment="live")
    assert dev_key not in str(exc_info.value)


# ---------------------------------------------------------------------------
# ApiKeyRecord validation, timestamps, safe repr
# ---------------------------------------------------------------------------


def test_api_key_record_normalizes_aware_timestamps_to_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    created_ist = datetime(2026, 6, 1, 17, 30, 0, tzinfo=ist)
    expires_ist = datetime(2026, 6, 2, 17, 30, 0, tzinfo=ist)
    revoked_ist = datetime(2026, 6, 1, 18, 0, 0, tzinfo=ist)
    raw = generate_api_key("live")

    record = ApiKeyRecord(
        key_id="k-tz",
        tenant_id="tenant-tz",
        environment="live",
        sha256_digest=hash_api_key(raw),
        created_at=created_ist,
        expires_at=expires_ist,
        revoked=True,
        revoked_at=revoked_ist,
    )
    assert record.created_at.tzinfo == UTC
    assert record.created_at == datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    assert record.expires_at == datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)
    assert record.revoked_at == datetime(2026, 6, 1, 12, 30, 0, tzinfo=UTC)


def test_api_key_record_rejects_naive_timestamps() -> None:
    raw = generate_api_key("live")
    digest = hash_api_key(raw)
    naive = datetime(2026, 6, 1, 12, 0, 0)
    aware = _utc_now() + timedelta(days=1)

    with pytest.raises(ValidationError):
        ApiKeyRecord(
            key_id="k-1",
            tenant_id="t-1",
            environment="live",
            sha256_digest=digest,
            created_at=naive,
            expires_at=aware,
        )
    with pytest.raises(ValidationError):
        ApiKeyRecord(
            key_id="k-1",
            tenant_id="t-1",
            environment="live",
            sha256_digest=digest,
            created_at=_utc_now(),
            expires_at=naive,
        )
    with pytest.raises(ValidationError):
        ApiKeyRecord(
            key_id="k-1",
            tenant_id="t-1",
            environment="live",
            sha256_digest=digest,
            created_at=_utc_now(),
            expires_at=aware,
            revoked=True,
            revoked_at=naive,
        )


def test_api_key_record_rejects_inconsistent_lifecycle_and_invalid_digest() -> None:
    raw = generate_api_key("live")
    digest = hash_api_key(raw)
    upper_digest = digest.upper()

    # Uppercase digest rejected without leaking digest text
    with pytest.raises(ValidationError) as exc_info:
        ApiKeyRecord(
            key_id="k-1",
            tenant_id="t-1",
            environment="live",
            sha256_digest=upper_digest,
            created_at=_utc_now(),
            expires_at=_utc_now() + timedelta(days=1),
        )
    assert upper_digest not in str(exc_info.value)

    # Extra plaintext field rejected without leaking raw key
    with pytest.raises(ValidationError) as exc_extra:
        ApiKeyRecord.model_validate(
            {
                "key_id": "k-1",
                "tenant_id": "t-1",
                "environment": "live",
                "sha256_digest": digest,
                "api_key": raw,
                "created_at": _utc_now(),
                "expires_at": _utc_now() + timedelta(days=1),
            }
        )
    assert raw not in str(exc_extra.value)
    assert digest not in str(exc_extra.value)

    # expires_at <= created_at
    with pytest.raises(ValidationError):
        _make_record(raw, created_at=_utc_now(), expires_at=_utc_now())

    # revoked=True without revoked_at
    with pytest.raises(ValidationError):
        _make_record(raw, revoked=True, revoked_at=None)

    # revoked=False with revoked_at
    with pytest.raises(ValidationError):
        _make_record(raw, revoked=False, revoked_at=_utc_now())

    # revoked_at preceding created_at
    with pytest.raises(ValidationError):
        _make_record(
            raw,
            created_at=_utc_now(),
            expires_at=_utc_now() + timedelta(days=1),
            revoked=True,
            revoked_at=_utc_now() - timedelta(minutes=1),
        )


def test_api_key_record_repr_redacts_digest() -> None:
    raw = generate_api_key("live")
    record = _make_record(raw, key_id="k-safe", tenant_id="tenant-safe")
    digest = record.sha256_digest

    rendered_repr = repr(record)
    rendered_str = str(record)
    assert "k-safe" in rendered_repr
    assert "tenant-safe" in rendered_repr
    assert REDACTED in rendered_repr
    assert raw not in rendered_repr
    assert digest not in rendered_repr
    assert digest not in rendered_str


# ---------------------------------------------------------------------------
# Full-scan verification, rotation, expiry, revocation, env binding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("match_index", [0, 2, 4, None])
def test_verify_api_key_scans_all_records_for_every_position(
    monkeypatch: pytest.MonkeyPatch,
    match_index: int | None,
) -> None:
    keys = [generate_api_key("live") for _ in range(5)]
    records = [_make_record(k, key_id=f"k-{i}") for i, k in enumerate(keys)]
    candidate = keys[match_index] if match_index is not None else generate_api_key("live")

    calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def tracking_compare(a: Any, b: Any) -> bool:
        calls.append((str(a), str(b)))
        return bool(real_compare(a, b))

    monkeypatch.setattr(hmac, "compare_digest", tracking_compare)

    if match_index is not None:
        matched = verify_api_key(candidate, records, required_environment="live", now=_utc_now())
        assert matched.key_id == f"k-{match_index}"
    else:
        with pytest.raises(CredentialAuthenticationError) as exc_info:
            verify_api_key(candidate, records, required_environment="live", now=_utc_now())
        assert candidate not in str(exc_info.value)

    assert len(calls) == len(records)
    compared_digests = [b for _, b in calls]
    assert compared_digests == [rec.sha256_digest for rec in records]


@pytest.mark.parametrize("bad_input", ["", "not-a-key", "tg_live_" + ("a" * 200), 12345])
def test_verify_api_key_rejects_malformed_input_without_echo(bad_input: Any) -> None:
    key = generate_api_key("live")
    rec = _make_record(key, key_id="k-only")
    with pytest.raises(CredentialAuthenticationError) as exc_info:
        verify_api_key(bad_input, (rec,), required_environment="live", now=_utc_now())
    if isinstance(bad_input, str) and bad_input:
        assert bad_input not in str(exc_info.value)


def test_verify_api_key_rotation_overlap_expiry_and_revocation() -> None:
    old_key = generate_api_key("live")
    new_key = generate_api_key("live")
    revoked_key = generate_api_key("live")
    now = _utc_now()

    old_rec = _make_record(
        old_key,
        key_id="k-old",
        tenant_id="tenant-rot",
        created_at=now - timedelta(days=10),
        expires_at=now + timedelta(hours=1),
    )
    new_rec = _make_record(
        new_key,
        key_id="k-new",
        tenant_id="tenant-rot",
        created_at=now - timedelta(minutes=5),
        expires_at=now + timedelta(days=30),
    )
    revoked_rec = _make_record(
        revoked_key,
        key_id="k-rev",
        tenant_id="tenant-rot",
        created_at=now - timedelta(days=1),
        expires_at=now + timedelta(days=30),
        revoked=True,
        revoked_at=now - timedelta(minutes=1),
    )
    records = (old_rec, new_rec, revoked_rec)

    # Rotation overlap: both active keys authenticate to same tenant
    assert verify_api_key(old_key, records, required_environment="live", now=now).key_id == "k-old"
    assert verify_api_key(new_key, records, required_environment="live", now=now).key_id == "k-new"

    # At exact expiry boundary, old key is rejected without leaking raw key or digest
    with pytest.raises(CredentialAuthenticationError) as exc_exp:
        verify_api_key(
            old_key, records, required_environment="live", now=old_rec.expires_at
        )
    assert old_key not in str(exc_exp.value)
    assert old_rec.sha256_digest not in str(exc_exp.value)

    # Before created_at, new key is rejected
    with pytest.raises(CredentialAuthenticationError):
        verify_api_key(
            new_key,
            records,
            required_environment="live",
            now=new_rec.created_at - timedelta(seconds=1),
        )

    # Revoked key rejected without leak
    with pytest.raises(CredentialAuthenticationError) as exc_rev:
        verify_api_key(revoked_key, records, required_environment="live", now=now)
    assert revoked_key not in str(exc_rev.value)
    assert revoked_rec.sha256_digest not in str(exc_rev.value)


def test_verify_api_key_enforces_environment_binding_and_rejects_duplicates() -> None:
    dev_key = generate_api_key("dev")
    mismatched_rec = _make_record(dev_key, key_id="k-mis", environment="live")
    dev_rec = _make_record(dev_key, key_id="k-dev", environment="dev")

    # Key prefix dev vs record env live -> rejected
    with pytest.raises(CredentialAuthenticationError) as exc_mis:
        verify_api_key(dev_key, (mismatched_rec,), now=_utc_now())
    assert dev_key not in str(exc_mis.value)

    # Required live vs dev key -> rejected
    with pytest.raises(CredentialAuthenticationError):
        verify_api_key(dev_key, (dev_rec,), required_environment="live", now=_utc_now())

    # Duplicate digest passed directly to verify_api_key fails closed
    dup_a = _make_record(dev_key, key_id="k-a", environment="dev")
    dup_b = _make_record(dev_key, key_id="k-b", environment="dev")
    with pytest.raises(CredentialConfigurationError) as exc_dup:
        verify_api_key(dev_key, (dup_a, dup_b), now=_utc_now())
    assert dev_key not in str(exc_dup.value)
    assert dup_a.sha256_digest not in str(exc_dup.value)

    # Naive `now` rejected
    with pytest.raises(ValueError):
        verify_api_key(dev_key, (dev_rec,), now=datetime(2026, 6, 1, 12, 0, 0))


# ---------------------------------------------------------------------------
# TraceGuardSettings: precedence, duplicates, fail-closed prod, cache clear
# ---------------------------------------------------------------------------


def test_settings_default_offline_compatibility(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRACEGUARD_ENV", raising=False)
    monkeypatch.delenv("TRACEGUARD_API_KEYS_JSON", raising=False)
    monkeypatch.delenv("TRACEGUARD_API_KEYS_FILE", raising=False)
    cfg = TraceGuardSettings(_env_file=None)  # type: ignore[call-arg]
    assert cfg.env == "development"
    assert cfg.auth_mode == "api_key"
    assert cfg.dev_auth_bypass is False
    assert cfg.get_api_keys() == ()


def test_settings_rejects_ambiguous_credential_sources(tmp_path: Path) -> None:
    k1 = generate_api_key("dev")
    k2 = generate_api_key("dev")
    rec1 = _make_record(k1, key_id="k-1", environment="dev")
    rec2 = _make_record(k2, key_id="k-2", environment="dev")
    json_payload = json.dumps([rec2.model_dump(mode="json")])
    key_file = tmp_path / "keys.json"
    key_file.write_text(json_payload, encoding="utf-8")

    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            api_keys=(rec1,),
            api_keys_json=json_payload,
        )
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            api_keys=(rec1,),
            api_keys_file=key_file,
        )
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            api_keys_json=json_payload,
            api_keys_file=key_file,
        )


def test_settings_loads_keys_file_and_rejects_duplicates_and_oversized_file(
    tmp_path: Path,
) -> None:
    key = generate_api_key("test")
    rec = _make_record(key, key_id="k-file", environment="test")
    valid_file = tmp_path / "valid_keys.json"
    valid_file.write_text(json.dumps([rec.model_dump(mode="json")]), encoding="utf-8")

    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        api_keys_file=valid_file,
    )
    assert len(cfg.get_api_keys()) == 1
    assert cfg.get_api_keys()[0].key_id == "k-file"
    assert rec.sha256_digest not in repr(cfg)

    # Duplicate key_id
    other_key = generate_api_key("test")
    dup_id_rec = _make_record(other_key, key_id="k-file", environment="test")
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys=(rec, dup_id_rec),
        )

    # Duplicate digest
    dup_digest_rec = _make_record(key, key_id="k-other", environment="test")
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys=(rec, dup_digest_rec),
        )

    # Oversized keys file
    oversized = tmp_path / "huge.json"
    oversized.write_bytes(b" " * (MAX_API_KEY_FILE_BYTES + 1))
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=oversized,
        )

    # Invalid JSON payload does not leak contents
    secret_marker = generate_api_key("test")
    with pytest.raises(ValidationError) as exc_bad_json:
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_json=f"{{not-json:{secret_marker}",
        )
    assert secret_marker not in str(exc_bad_json.value)


def test_settings_production_fail_closed_and_dev_bypass_dual_opt_in() -> None:
    dev_key = generate_api_key("dev")
    test_key = generate_api_key("test")
    live_key = generate_api_key("live")
    now = _utc_now()

    dev_rec = _make_record(
        dev_key, key_id="k-d", environment="dev", created_at=now - timedelta(hours=1)
    )
    test_rec = _make_record(
        test_key, key_id="k-t", environment="test", created_at=now - timedelta(hours=1)
    )
    live_rec = _make_record(
        live_key, key_id="k-l", environment="live", created_at=now - timedelta(hours=1)
    )

    # Production rejects dev_auth_bypass and disabled_dev_only
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            auth_mode="disabled_dev_only",
            dev_auth_bypass=True,
        )
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            dev_auth_bypass=True,
        )
    # Production rejects dev and test keys
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            api_keys=(dev_rec,),
        )
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            api_keys=(test_rec,),
        )
    # Production rejects wildcard CORS
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            allowed_cors_origins=("*",),
            api_keys=(live_rec,),
        )
    # Production API startup fails closed with zero keys or only revoked/expired keys
    prod_empty = TraceGuardSettings(_env_file=None, env="production")  # type: ignore[call-arg]
    with pytest.raises(CredentialConfigurationError):
        prod_empty.validate_for_api_startup(now=now)

    revoked_live = _make_record(
        live_key,
        key_id="k-lr",
        environment="live",
        created_at=now - timedelta(days=2),
        expires_at=now + timedelta(days=2),
        revoked=True,
        revoked_at=now - timedelta(hours=1),
    )
    prod_revoked = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="production",
        api_keys=(revoked_live,),
    )
    with pytest.raises(CredentialConfigurationError):
        prod_revoked.validate_for_api_startup(now=now)

    # Production API startup succeeds with active live key
    prod_ok = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="production",
        api_keys=(live_rec,),
    )
    prod_ok.validate_for_api_startup(now=now)
    assert prod_ok.expected_api_key_environment() == "live"

    # Dev/test dual opt-in enforcement
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            auth_mode="disabled_dev_only",
            dev_auth_bypass=False,
        )
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            auth_mode="api_key",
            dev_auth_bypass=True,
        )
    bypass_ok = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="development",
        auth_mode="disabled_dev_only",
        dev_auth_bypass=True,
    )
    assert bypass_ok.dev_auth_bypass is True


def test_clear_settings_cache_reloads_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_settings_cache()
    try:
        monkeypatch.setenv("TRACEGUARD_LOG_LEVEL", "INFO")
        first = get_settings()
        second = get_settings()
        assert first is second
        assert first.log_level == "INFO"

        monkeypatch.setenv("TRACEGUARD_LOG_LEVEL", "WARNING")
        assert get_settings().log_level == "INFO"  # still cached

        clear_settings_cache()
        reloaded = get_settings()
        assert reloaded is not first
        assert reloaded.log_level == "WARNING"
    finally:
        clear_settings_cache()


# ---------------------------------------------------------------------------
# Secret-safe structured JSON logging redaction
# ---------------------------------------------------------------------------


def test_json_log_formatter_redacts_messages_nested_extras_and_tracebacks() -> None:
    raw_key = generate_api_key("live")
    digest = hash_api_key(raw_key)
    bearer_val = "header.payload.signature123"
    pem_block = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"
        "-----END PRIVATE KEY-----"
    )

    class CustomObj:
        def __str__(self) -> str:
            return f"CustomObj(api_key={raw_key})"

    try:
        raise RuntimeError(
            f"auth failed for key={raw_key} sha256_digest={digest} Bearer {bearer_val}"
        )
    except RuntimeError:
        import sys

        exc_info = sys.exc_info()

    record = _make_log_record(
        f"request failed with Authorization: Bearer {bearer_val} and key {raw_key} "
        f"https://alice:hunter2@example.com/api",
        extra={
            "key_id": "k-corr-1",
            "tenant_id": "tenant-corr-1",
            "request_id": "req-123",
            "api_key": raw_key,
            "X-API-Key": raw_key,
            "sha256_digest": digest,
            "nested": {
                "safe_count": 42,
                "headers": {"Authorization": f"Bearer {bearer_val}"},
                "items": [
                    raw_key,
                    (f"token={bearer_val}", {"client_secret": "supersecretval"}),
                    {f"prefix-{raw_key}", "safe-item"},
                    frozenset({f"Bearer {bearer_val}"}),
                    b"password=bytepass123",
                    CustomObj(),
                ],
                "pem": pem_block,
            },
        },
        exc_info=exc_info,
    )

    raw_output = JsonLogFormatter().format(record)
    parsed = json.loads(raw_output)

    # Safe correlation identifiers preserved
    assert parsed["key_id"] == "k-corr-1"
    assert parsed["tenant_id"] == "tenant-corr-1"
    assert parsed["request_id"] == "req-123"
    assert parsed["nested"]["safe_count"] == 42

    # Zero sensitive substrings remain anywhere in serialized JSON output
    for forbidden in (
        raw_key,
        digest,
        bearer_val,
        "hunter2",
        "supersecretval",
        "bytepass123",
        "MIIEvQ",
    ):
        assert forbidden not in raw_output

    assert parsed["api_key"] == REDACTED
    assert parsed["X-API-Key"] == REDACTED
    assert parsed["sha256_digest"] == REDACTED
    assert parsed["nested"]["headers"]["Authorization"] == REDACTED
    assert REDACTED in parsed["exception"]


def test_logging_redacts_secret_even_inside_safe_correlation_value_and_handles_cycles() -> None:
    raw_key = generate_api_key("test")
    assert is_sensitive_field_name("key_id") is False
    assert is_sensitive_field_name("tenant_id") is False
    assert is_sensitive_field_name("request_id") is False
    assert is_sensitive_field_name("X-API-Key") is True
    assert is_sensitive_field_name("client_secret") is True

    cyclic: dict[str, Any] = {"ok": "val"}
    cyclic["self"] = cyclic

    record = _make_log_record(
        "cycle test",
        extra={
            "request_id": f"bad-inject-{raw_key}",
            "cyclic": cyclic,
        },
        exc_text=f"exc_text leaked {raw_key}",
        stack_info=f"stack_info leaked {raw_key}",
    )
    rendered = JsonLogFormatter().format(record)
    parsed = json.loads(rendered)
    assert raw_key not in rendered
    assert parsed["cyclic"]["self"] == "[CYCLIC_REF]"
    assert REDACTED in parsed["exception"]
    assert REDACTED in parsed["stack_info"]


def test_redact_value_enforces_max_depth() -> None:
    nested: Any = "leaf"
    for _ in range(25):
        nested = [nested]
    redacted = redact_value(nested)
    assert "MAX_DEPTH_EXCEEDED" in json.dumps(redacted)
    assert "REDACTED" in redact_text(f"api_key={generate_api_key('dev')}")


def test_settings_api_keys_file_exact_boundary_and_read_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = generate_api_key("test")
    rec = _make_record(key, key_id="k-bnd", environment="test")
    base_bytes = json.dumps([rec.model_dump(mode="json")]).encode("utf-8")
    pad_len = MAX_API_KEY_FILE_BYTES - len(base_bytes)
    assert pad_len >= 0

    exact_file = tmp_path / "exact.json"
    exact_file.write_bytes(base_bytes + (b" " * pad_len))
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        api_keys_file=exact_file,
    )
    assert len(cfg.get_api_keys()) == 1
    assert cfg.get_api_keys()[0].key_id == "k-bnd"

    # Missing file
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=missing,
        )

    # Directory path instead of file
    sub_dir = tmp_path / "keys_dir"
    sub_dir.mkdir()
    with pytest.raises(ValidationError):
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=sub_dir,
        )

    # Non-UTF-8 bytes
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe" + base_bytes)
    with pytest.raises(ValidationError) as exc_utf8:
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=bad_utf8,
        )
    assert rec.sha256_digest not in str(exc_utf8.value)

    # Non-list JSON and non-object entries
    dict_json = tmp_path / "dict.json"
    dict_json.write_text(json.dumps({"api_key": key}), encoding="utf-8")
    with pytest.raises(ValidationError) as exc_dict:
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=dict_json,
        )
    assert key not in str(exc_dict.value)

    list_bad_item = tmp_path / "list_bad.json"
    list_bad_item.write_text(json.dumps([key]), encoding="utf-8")
    with pytest.raises(ValidationError) as exc_item:
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=list_bad_item,
        )
    assert key not in str(exc_item.value)

    # PermissionError / OSError does not leak underlying error text or secrets
    secret_marker = generate_api_key("test")

    def raising_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == exact_file:
            raise PermissionError(f"denied reading {secret_marker}")
        return orig_open(self, *args, **kwargs)

    orig_open = Path.open
    monkeypatch.setattr(Path, "open", raising_open)
    with pytest.raises(ValidationError) as exc_perm:
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            api_keys_file=exact_file,
        )
    assert secret_marker not in str(exc_perm.value)


def test_settings_api_keys_file_symlink_behavior(tmp_path: Path) -> None:
    key = generate_api_key("test")
    rec = _make_record(key, key_id="k-sym", environment="test")
    target = tmp_path / "target_keys.json"
    target.write_text(json.dumps([rec.model_dump(mode="json")]), encoding="utf-8")
    link = tmp_path / "link_keys.json"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"OS does not permit unprivileged symlink creation: {exc}")

    # Current implementation follows symlinks to regular files via Path.is_file().
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        api_keys_file=link,
    )
    assert len(cfg.get_api_keys()) == 1
    assert cfg.get_api_keys()[0].key_id == "k-sym"


def test_settings_cache_invalidation_supports_file_rotation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = _utc_now()
    key_a = generate_api_key("live")
    key_b = generate_api_key("live")
    rec_a = _make_record(
        key_a, key_id="k-a", tenant_id="t-rot", created_at=now - timedelta(days=1)
    )
    rec_b = _make_record(
        key_b, key_id="k-b", tenant_id="t-rot", created_at=now - timedelta(minutes=1)
    )
    rec_a_revoked = _make_record(
        key_a,
        key_id="k-a",
        tenant_id="t-rot",
        created_at=now - timedelta(days=1),
        revoked=True,
        revoked_at=now,
    )

    keys_file = tmp_path / "prod_keys.json"
    keys_file.write_text(json.dumps([rec_a.model_dump(mode="json")]), encoding="utf-8")
    monkeypatch.setenv("TRACEGUARD_ENV", "production")
    monkeypatch.setenv("TRACEGUARD_API_KEYS_FILE", str(keys_file))
    monkeypatch.delenv("TRACEGUARD_API_KEYS_JSON", raising=False)
    clear_settings_cache()
    try:
        s1 = get_settings()
        s1.validate_for_api_startup(now=now)
        assert verify_api_key(key_a, s1.get_api_keys(), required_environment="live", now=now)
        with pytest.raises(CredentialAuthenticationError):
            verify_api_key(key_b, s1.get_api_keys(), required_environment="live", now=now)

        # Rotate on disk: overlap A + B
        keys_file.write_text(
            json.dumps([rec_a.model_dump(mode="json"), rec_b.model_dump(mode="json")]),
            encoding="utf-8",
        )
        # Cached instance still lacks B until cache is cleared
        assert len(get_settings().get_api_keys()) == 1

        clear_settings_cache()
        s2 = get_settings()
        assert (
            verify_api_key(key_a, s2.get_api_keys(), required_environment="live", now=now).key_id
            == "k-a"
        )
        assert (
            verify_api_key(key_b, s2.get_api_keys(), required_environment="live", now=now).key_id
            == "k-b"
        )

        # Revoke A, keep B active
        keys_file.write_text(
            json.dumps([rec_a_revoked.model_dump(mode="json"), rec_b.model_dump(mode="json")]),
            encoding="utf-8",
        )
        clear_settings_cache()
        s3 = get_settings()
        with pytest.raises(CredentialAuthenticationError):
            verify_api_key(key_a, s3.get_api_keys(), required_environment="live", now=now)
        assert (
            verify_api_key(key_b, s3.get_api_keys(), required_environment="live", now=now).key_id
            == "k-b"
        )
    finally:
        clear_settings_cache()


def test_json_log_formatter_handles_broken_str_and_cyclic_list() -> None:
    raw_key = generate_api_key("live")

    class BrokenStr:
        def __str__(self) -> str:
            raise RuntimeError(f"boom {raw_key}")

    cyclic_list: list[Any] = ["ok", raw_key]
    cyclic_list.append(cyclic_list)

    record = _make_log_record(
        f"ordinary message with secret {raw_key}",
        extra={
            "key_id": "k-safe-2",
            "tenant_id": "t-safe-2",
            "request_id": "req-safe-2",
            "broken_top": BrokenStr(),
            "broken_nested": [BrokenStr(), {BrokenStr(): BrokenStr()}],
            "cyclic_list": cyclic_list,
        },
    )
    rendered = JsonLogFormatter().format(record)
    parsed = json.loads(rendered)

    assert raw_key not in rendered
    assert parsed["key_id"] == "k-safe-2"
    assert parsed["tenant_id"] == "t-safe-2"
    assert parsed["request_id"] == "req-safe-2"
    assert parsed["broken_top"] == "[UNSERIALIZABLE]"
    assert parsed["broken_nested"][0] == "[UNSERIALIZABLE]"
    assert parsed["broken_nested"][1] == {"[UNSERIALIZABLE]": "[UNSERIALIZABLE]"}
    assert parsed["cyclic_list"][0] == "ok"
    assert parsed["cyclic_list"][1] == REDACTED
    assert parsed["cyclic_list"][2] == "[CYCLIC_REF]"
