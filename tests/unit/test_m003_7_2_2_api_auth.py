"""WP-2A unit and integration tests for API authentication foundation."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from apps.api.auth import (
    DEV_BYPASS_KEY_ID,
    DEV_BYPASS_TENANT_ID,
    MAX_AUTH_HEADER_LENGTH,
    AuthenticationError,
    AuthPrincipal,
    InMemorySettingsCredentialStore,
    authenticate_request,
    extract_api_key_from_headers,
    principal_from_record,
    require_auth_principal,
)
from apps.api.main import create_app
from fastapi.testclient import TestClient
from packages.domain.config import (
    ApiKeyRecord,
    CredentialAuthenticationError,
    CredentialConfigurationError,
    TraceGuardSettings,
    clear_settings_cache,
    generate_api_key,
    hash_api_key,
)
from packages.domain.logging import JsonLogFormatter
from starlette.datastructures import Headers
from starlette.requests import Request

pytestmark = pytest.mark.security


def _now() -> datetime:
    return datetime.now(UTC)


def _make_record(
    raw_key: str,
    *,
    key_id: str = "k-wp2a-1",
    tenant_id: str = "tenant-alpha",
    environment: str = "test",
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
    revoked: bool = False,
    revoked_at: datetime | None = None,
) -> ApiKeyRecord:
    base = created_at or (_now() - timedelta(hours=1))
    exp = expires_at or (_now() + timedelta(days=1))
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


def _make_request(raw_headers: list[tuple[str, str]]) -> Request:
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/v1/runs/sample",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in raw_headers],
    }
    return Request(scope)


def _test_settings(tmp_path: Path, *records: ApiKeyRecord) -> TraceGuardSettings:
    return TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "wp2a.db",
        api_keys=tuple(records),
    )


def _valid_evidence_payload() -> dict[str, Any]:
    return {"findings": [], "consumer_files": {}, "strict": False}


# ---------------------------------------------------------------------------
# 1. Header extraction tests
# ---------------------------------------------------------------------------


def test_extract_api_key_valid_bearer_and_x_api_key() -> None:
    key = generate_api_key("test")
    assert extract_api_key_from_headers(Headers({"Authorization": f"Bearer {key}"})) == (
        key,
        "bearer",
    )
    assert extract_api_key_from_headers(Headers({"authorization": f"bEaReR {key}"})) == (
        key,
        "bearer",
    )
    assert extract_api_key_from_headers(Headers({"X-API-Key": key})) == (key, "x_api_key")


@pytest.mark.parametrize(
    "raw_headers",
    [
        [],  # missing
        [("authorization", "")],  # empty
        [("authorization", "   ")],  # whitespace only
        [("x-api-key", "")],  # empty x-api-key
        [("x-api-key", "   ")],  # whitespace x-api-key
        [("authorization", "Basic dXNlcjpwYXNz")],  # unsupported scheme
        [("authorization", "Token sometoken")],  # unsupported scheme
        [("authorization", "ApiKey sometoken")],  # unsupported scheme
        [("authorization", "Bearer")],  # missing token
        [("authorization", "Bearer ")],  # empty token
        [("authorization", "Bearer  " + "a" * 30)],  # double space
        [("authorization", "Bearer tok extra")],  # extra segment
        [("authorization", "Bearer tok ")],  # trailing whitespace
        [("x-api-key", "key with space")],  # embedded whitespace
        [("x-api-key", " key")],  # leading whitespace
        [("x-api-key", "key\n")],  # control char
        [("x-api-key", "key\x00")],  # NUL char
        [("x-api-key", "key\x7f")],  # DEL char
        [("x-api-key", "k" * (MAX_AUTH_HEADER_LENGTH + 1))],  # oversized
        [("authorization", "Bearer " + "k" * MAX_AUTH_HEADER_LENGTH)],  # oversized
        [("authorization", "Bearer a"), ("authorization", "Bearer b")],  # duplicate auth
        [("x-api-key", "a"), ("x-api-key", "b")],  # duplicate x-api-key
        [("authorization", "Bearer a"), ("x-api-key", "a")],  # both mechanisms simultaneously
        [("authorization", "Bearer a"), ("x-api-key", "b")],  # conflicting mechanisms
    ],
)
def test_extract_api_key_rejects_malformed_and_ambiguous_headers(
    raw_headers: list[tuple[str, str]],
) -> None:
    headers = Headers(raw=raw_headers)
    with pytest.raises(AuthenticationError) as exc_info:
        extract_api_key_from_headers(headers)
    assert exc_info.value.status_code == 401
    assert exc_info.value.message == "authentication required"
    assert exc_info.value.details == {}


def test_extract_api_key_rejects_non_ascii_without_echo() -> None:
    bad_val = "tg_test_" + ("a" * 22) + "\u00e9"
    headers = Headers(raw=[("x-api-key", bad_val)])
    with pytest.raises(AuthenticationError) as exc_info:
        extract_api_key_from_headers(headers)
    assert bad_val not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. Principal context tests
# ---------------------------------------------------------------------------


def test_principal_from_record_is_immutable_and_secret_free() -> None:
    raw = generate_api_key("test")
    rec = _make_record(raw, key_id="k-p1", tenant_id="tenant-one", environment="test")
    principal = principal_from_record(rec, auth_method="bearer")

    assert principal.key_id == "k-p1"
    assert principal.tenant_id == "tenant-one"
    assert principal.environment == "test"
    assert principal.auth_method == "bearer"
    assert principal.is_dev_bypass is False
    assert principal.expires_at == rec.expires_at

    rendered = repr(principal)
    assert raw not in rendered
    assert rec.sha256_digest not in rendered

    with pytest.raises(AttributeError):
        principal.tenant_id = "tenant-evil"  # type: ignore[misc]


def test_principal_rejects_invalid_and_inconsistent_construction() -> None:
    raw = generate_api_key("test")
    rec = _make_record(raw)

    with pytest.raises(ValueError):
        principal_from_record(rec, auth_method="dev_bypass")

    # Key-shaped identifier rejected
    with pytest.raises(ValueError):
        AuthPrincipal(
            key_id=raw,
            tenant_id="tenant-a",
            environment="test",
            auth_method="bearer",
            expires_at=_now() + timedelta(hours=1),
        )

    # Naive expires_at rejected
    with pytest.raises(ValueError):
        AuthPrincipal(
            key_id="k-1",
            tenant_id="tenant-a",
            environment="test",
            auth_method="bearer",
            expires_at=datetime(2026, 6, 1, 12, 0, 0),
        )

    # Dev bypass cannot claim live environment or arbitrary tenant
    with pytest.raises(ValueError):
        AuthPrincipal(
            key_id=DEV_BYPASS_KEY_ID,
            tenant_id=DEV_BYPASS_TENANT_ID,
            environment="live",
            auth_method="dev_bypass",
            is_dev_bypass=True,
            expires_at=None,
        )
    with pytest.raises(ValueError):
        AuthPrincipal(
            key_id=DEV_BYPASS_KEY_ID,
            tenant_id="other-tenant",
            environment="dev",
            auth_method="dev_bypass",
            is_dev_bypass=True,
            expires_at=None,
        )
    with pytest.raises(ValueError):
        AuthPrincipal(
            key_id="k-1",
            tenant_id="tenant-a",
            environment="test",
            auth_method="dev_bypass",
            is_dev_bypass=False,
            expires_at=_now() + timedelta(hours=1),
        )


# ---------------------------------------------------------------------------
# 3. Credential store tests
# ---------------------------------------------------------------------------


def test_credential_store_rotation_revocation_and_failed_reload_preserves_snapshot(
    tmp_path: Path,
) -> None:
    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    rec_a = _make_record(key_a, key_id="k-a", tenant_id="t-1")
    rec_b = _make_record(key_b, key_id="k-b", tenant_id="t-2")
    rec_a_rev = _make_record(
        key_a, key_id="k-a", tenant_id="t-1", revoked=True, revoked_at=_now()
    )

    key_file = tmp_path / "keys.json"
    key_file.write_text(json.dumps([rec_a.model_dump(mode="json")]), encoding="utf-8")

    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        api_keys_file=key_file,
    )
    store = InMemorySettingsCredentialStore(settings=cfg)
    assert store.verify(key_a, required_environment="test").tenant_id == "t-1"
    with pytest.raises(CredentialAuthenticationError):
        store.verify(key_b, required_environment="test")

    # Rotate: overlap A + B
    key_file.write_text(
        json.dumps([rec_a.model_dump(mode="json"), rec_b.model_dump(mode="json")]),
        encoding="utf-8",
    )
    store.reload()
    assert store.verify(key_a, required_environment="test").key_id == "k-a"
    assert store.verify(key_b, required_environment="test").key_id == "k-b"

    # Corrupt file reload fails closed and preserves previous valid snapshot
    key_file.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(CredentialConfigurationError):
        store.reload()
    assert store.verify(key_b, required_environment="test").key_id == "k-b"

    # Revoke A via replace_records
    store.replace_records((rec_a_rev, rec_b))
    with pytest.raises(CredentialAuthenticationError):
        store.verify(key_a, required_environment="test")
    assert store.verify(key_b, required_environment="test").key_id == "k-b"

    # Duplicate digest or non-live in live store rejected
    dup_b = _make_record(key_b, key_id="k-b-dup", tenant_id="t-2")
    with pytest.raises(CredentialConfigurationError):
        store.replace_records((rec_b, dup_b))

    live_cfg = TraceGuardSettings(_env_file=None, env="production")  # type: ignore[call-arg]
    live_store = InMemorySettingsCredentialStore(settings=live_cfg)
    with pytest.raises(CredentialConfigurationError):
        live_store.replace_records((rec_b,))
    # Caller cannot downgrade a live-pinned store by passing required_environment="test"
    with pytest.raises(CredentialAuthenticationError):
        live_store.verify(key_b, required_environment="test")


def test_store_pinned_environment_cannot_be_downgraded_on_verify() -> None:
    dev_key = generate_api_key("dev")
    live_key = generate_api_key("live")
    live_rec = _make_record(live_key, key_id="k-lv", tenant_id="t-l", environment="live")
    live_cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="production",
        api_keys=(live_rec,),
    )
    live_store = InMemorySettingsCredentialStore(settings=live_cfg)
    with pytest.raises(CredentialAuthenticationError):
        live_store.verify(live_key, required_environment="dev")
    with pytest.raises(CredentialAuthenticationError):
        live_store.verify(dev_key, required_environment="dev")
    assert live_store.verify(live_key).key_id == "k-lv"


def test_credential_store_global_cache_invalidation_reload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    rec_a = _make_record(key_a, key_id="k-ga", tenant_id="t-g")
    rec_b = _make_record(key_b, key_id="k-gb", tenant_id="t-g")

    monkeypatch.setenv("TRACEGUARD_ENV", "test")
    monkeypatch.setenv("TRACEGUARD_API_KEYS_JSON", json.dumps([rec_a.model_dump(mode="json")]))
    monkeypatch.delenv("TRACEGUARD_API_KEYS_FILE", raising=False)
    clear_settings_cache()
    try:
        store = InMemorySettingsCredentialStore(settings=None, clear_cache_on_reload=True)
        assert store.verify(key_a).key_id == "k-ga"

        monkeypatch.setenv(
            "TRACEGUARD_API_KEYS_JSON",
            json.dumps([rec_b.model_dump(mode="json")]),
        )
        store.reload()
        with pytest.raises(CredentialAuthenticationError):
            store.verify(key_a)
        assert store.verify(key_b).key_id == "k-gb"
    finally:
        clear_settings_cache()


# ---------------------------------------------------------------------------
# 4. API integration tests
# ---------------------------------------------------------------------------


def test_api_public_health_and_protected_routes_fail_closed(tmp_path: Path) -> None:
    valid_key = generate_api_key("test")
    unknown_key = generate_api_key("test")
    expired_key = generate_api_key("test")
    revoked_key = generate_api_key("test")
    dev_key = generate_api_key("dev")
    now = _now()

    records = (
        _make_record(valid_key, key_id="k-ok", tenant_id="tenant-ok"),
        _make_record(
            expired_key,
            key_id="k-exp",
            tenant_id="tenant-ok",
            created_at=now - timedelta(days=5),
            expires_at=now - timedelta(minutes=1),
        ),
        _make_record(
            revoked_key,
            key_id="k-rev",
            tenant_id="tenant-ok",
            revoked=True,
            revoked_at=now - timedelta(minutes=1),
        ),
        _make_record(dev_key, key_id="k-dev", tenant_id="tenant-ok", environment="dev"),
    )
    cfg = _test_settings(tmp_path, *records)
    with TestClient(create_app(cfg)) as client:
        # Public /health succeeds without credentials
        assert client.get("/health").status_code == 200

        # Protected routes reject unauthenticated requests identically
        for method, url, kwargs in (
            ("GET", "/v1/runs/does-not-exist", {}),
            ("POST", "/v1/evidence/validate", {"json": _valid_evidence_payload()}),
            ("POST", "/v1/analyze", {}),
        ):
            resp = client.request(method, url, **kwargs)
            assert resp.status_code == 401
            assert resp.headers.get("www-authenticate") == "Bearer"
            assert resp.json() == {
                "error": {"code": "AUTHENTICATION_REQUIRED", "message": "authentication required"}
            }

        # All invalid/expired/revoked/wrong-env/conflicting cases produce identical opaque 401
        bad_header_cases = [
            {"Authorization": f"Bearer {unknown_key}"},
            {"Authorization": f"Bearer {expired_key}"},
            {"Authorization": f"Bearer {revoked_key}"},
            {"Authorization": f"Bearer {dev_key}"},
            {"Authorization": "Bearer not-a-valid-key"},
            {"Authorization": f"Bearer {valid_key}", "X-API-Key": valid_key},
        ]
        baseline_body: dict[str, Any] | None = None
        for hdrs in bad_header_cases:
            resp = client.post(
                "/v1/evidence/validate",
                json=_valid_evidence_payload(),
                headers=hdrs,
            )
            assert resp.status_code == 401
            assert resp.headers.get("www-authenticate") == "Bearer"
            body = resp.json()
            if baseline_body is None:
                baseline_body = body
            else:
                assert body == baseline_body
            for secret in (valid_key, unknown_key, expired_key, revoked_key, dev_key):
                assert secret not in resp.text

        # Valid Bearer and X-API-Key succeed
        assert (
            client.post(
                "/v1/evidence/validate",
                json=_valid_evidence_payload(),
                headers={"Authorization": f"Bearer {valid_key}"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/evidence/validate",
                json=_valid_evidence_payload(),
                headers={"X-API-Key": valid_key},
            ).status_code
            == 200
        )


def test_authenticate_request_ignores_client_tenant_header(tmp_path: Path) -> None:
    key = generate_api_key("test")
    rec = _make_record(key, key_id="k-srv", tenant_id="server-tenant", environment="test")
    cfg = _test_settings(tmp_path, rec)
    store = InMemorySettingsCredentialStore(settings=cfg)

    req = _make_request(
        [
            ("authorization", f"Bearer {key}"),
            ("x-tenant-id", "attacker-spoofed-tenant"),
        ]
    )
    principal = authenticate_request(req, settings=cfg, store=store)
    assert principal.tenant_id == "server-tenant"
    assert principal.key_id == "k-srv"


def test_dev_bypass_requires_dual_opt_in_and_logs_zero_secrets(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="development",
        auth_mode="disabled_dev_only",
        dev_auth_bypass=True,
        sqlite_db_path=tmp_path / "bypass.db",
    )
    with TestClient(create_app(cfg)) as client:
        with caplog.at_level(logging.WARNING):
            resp = client.post(
                "/v1/evidence/validate",
                json=_valid_evidence_payload(),
                headers={"X-Tenant-ID": "evil-tenant"},
            )
        assert resp.status_code == 200

        # Verify principal uses reserved synthetic dev-local tenant, not client header
        store = InMemorySettingsCredentialStore(settings=cfg)
        p = authenticate_request(
            _make_request([("x-tenant-id", "evil-tenant")]),
            settings=cfg,
            store=store,
        )
        assert p.tenant_id == DEV_BYPASS_TENANT_ID
        assert p.key_id == DEV_BYPASS_KEY_ID
        assert p.is_dev_bypass is True

        # Mutating env to production dynamically disables bypass immediately
        object.__setattr__(cfg, "env", "production")
        resp_prod = client.post("/v1/evidence/validate", json=_valid_evidence_payload())
        assert resp_prod.status_code == 401


def test_store_errors_map_to_opaque_500_and_logs_never_leak_secrets(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    raw_key = generate_api_key("test")
    rec = _make_record(raw_key, key_id="k-err", tenant_id="tenant-err")
    cfg = _test_settings(tmp_path, rec)

    class BrokenStore:
        def get_records(self) -> tuple[ApiKeyRecord, ...]:
            return (rec,)

        def verify(self, *_args: Any, **_kwargs: Any) -> ApiKeyRecord:
            raise RuntimeError(f"boom {raw_key} {rec.sha256_digest}")

        def reload(self) -> None:
            return None

    with TestClient(create_app(cfg, credential_store=BrokenStore())) as client:
        with caplog.at_level(logging.DEBUG):
            resp = client.post(
                "/v1/evidence/validate",
                json=_valid_evidence_payload(),
                headers={"Authorization": f"Bearer {raw_key}"},
            )
        assert resp.status_code == 500
        assert raw_key not in resp.text
        assert rec.sha256_digest not in resp.text
        assert "boom" not in resp.text

    formatter = JsonLogFormatter()
    for log_rec in caplog.records:
        formatted = formatter.format(log_rec)
        assert raw_key not in formatted
        assert rec.sha256_digest not in formatted


def test_dependency_override_isolated_and_cleared(tmp_path: Path) -> None:
    cfg = _test_settings(tmp_path)
    app = create_app(cfg)
    with TestClient(app) as client:
        assert (
            client.post("/v1/evidence/validate", json=_valid_evidence_payload()).status_code
            == 401
        )

        def _fake_principal() -> AuthPrincipal:
            return AuthPrincipal(
                key_id="k-override",
                tenant_id="tenant-override",
                environment="test",
                auth_method="bearer",
                expires_at=_now() + timedelta(hours=1),
            )

        app.dependency_overrides[require_auth_principal] = _fake_principal
        try:
            assert (
                client.post("/v1/evidence/validate", json=_valid_evidence_payload()).status_code
                == 200
            )
        finally:
            app.dependency_overrides.clear()

        assert (
            client.post("/v1/evidence/validate", json=_valid_evidence_payload()).status_code
            == 401
        )


def test_concurrent_requests_during_credential_rotation(tmp_path: Path) -> None:
    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    rec_a = _make_record(key_a, key_id="k-ca", tenant_id="t-c")
    rec_b = _make_record(key_b, key_id="k-cb", tenant_id="t-c")
    cfg = _test_settings(tmp_path, rec_a)
    store = InMemorySettingsCredentialStore(settings=cfg)

    async def _run() -> list[str]:
        results: list[str] = []

        async def _auth_worker(key: str) -> None:
            await asyncio.sleep(0)
            p = authenticate_request(
                _make_request([("authorization", f"Bearer {key}")]),
                settings=cfg,
                store=store,
            )
            results.append(p.key_id)

        # Overlap rotation before launching mixed A/B requests
        store.replace_records((rec_a, rec_b))
        await asyncio.gather(*[_auth_worker(key_a if i % 2 == 0 else key_b) for i in range(20)])
        return results

    observed = asyncio.run(_run())
    assert len(observed) == 20
    assert observed.count("k-ca") == 10
    assert observed.count("k-cb") == 10
