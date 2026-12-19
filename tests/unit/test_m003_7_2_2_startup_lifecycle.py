"""Adversarial startup, lifecycle, and health-sanitization tests for M003.7.2.2 WP-2C."""

from __future__ import annotations

import logging
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from apps.api.auth import (
    AuthPrincipal,
    InMemorySettingsCredentialStore,
)
from apps.api.main import OasdiffHealthProbe, create_app
from apps.api.storage import RunRepository, StorageValidationError
from fastapi.testclient import TestClient
from packages.domain.config import (
    LEGACY_UNASSIGNED_TENANT_ID,
    ApiKeyRecord,
    CredentialConfigurationError,
    TraceGuardSettings,
    generate_api_key,
    hash_api_key,
)
from packages.domain.errors import BinaryIntegrityError, SubprocessExecutionError
from pydantic import ValidationError

pytestmark = pytest.mark.security

_VALID_SPEC = b'{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{}}'


def _make_record(
    raw_key: str,
    *,
    key_id: str,
    tenant_id: str = "tenant-wp2c",
    environment: str = "live",
    expires_delta: timedelta = timedelta(days=1),
    created_delta: timedelta = timedelta(hours=-1),
    revoked: bool = False,
) -> ApiKeyRecord:
    now = datetime.now(UTC)
    created_at = now + created_delta
    revoked_at = created_at + timedelta(seconds=1) if revoked else None
    return ApiKeyRecord(
        key_id=key_id,
        tenant_id=tenant_id,
        environment=environment,  # type: ignore[arg-type]
        sha256_digest=hash_api_key(raw_key),
        created_at=created_at,
        expires_at=now + expires_delta,
        revoked=revoked,
        revoked_at=revoked_at,
    )


def _ok_probe() -> tuple[Path, str, str]:
    return Path("bin/oasdiff"), "0" * 64, "oasdiff version 1.42.0"


# ---------------------------------------------------------------------------
# 1. Production startup enforcement & legacy-unassigned rejection
# ---------------------------------------------------------------------------


def test_production_startup_succeeds_with_active_live_key(tmp_path: Path) -> None:
    live_key = generate_api_key("live")
    rec = _make_record(live_key, key_id="k-prod-ok", tenant_id="tenant-prod", environment="live")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="production",
        sqlite_db_path=tmp_path / "prod_ok.db",
        api_keys=(rec,),
    )
    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    with TestClient(app) as client:
        assert app.state.started is True
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"
        assert h.json()["oasdiff_version"] == "1.42.0"
        assert (
            client.post(
                "/v1/evidence/validate",
                json={"findings": [], "consumer_files": {}},
                headers={"Authorization": f"Bearer {live_key}"},
            ).status_code
            == 200
        )
    assert app.state.started is False


@pytest.mark.parametrize("case", ["empty", "expired", "revoked", "dev_key", "bypass", "wildcard"])
def test_production_startup_fails_closed_for_invalid_configs(tmp_path: Path, case: str) -> None:
    db_path = tmp_path / f"prod_fail_{case}.db"
    if case == "empty":
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            sqlite_db_path=db_path,
        )
    elif case == "expired":
        k = generate_api_key("live")
        rec = _make_record(
            k,
            key_id="k-exp",
            created_delta=timedelta(days=-2),
            expires_delta=timedelta(days=-1),
        )
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            sqlite_db_path=db_path,
            api_keys=(rec,),
        )
    elif case == "revoked":
        k = generate_api_key("live")
        rec = _make_record(k, key_id="k-rev", revoked=True)
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            sqlite_db_path=db_path,
            api_keys=(rec,),
        )
    elif case == "dev_key":
        k = generate_api_key("dev")
        rec = _make_record(k, key_id="k-dev", environment="dev")
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            sqlite_db_path=db_path,
            api_keys=(rec,),
        )
        object.__setattr__(cfg, "env", "production")
    elif case == "bypass":
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="development",
            auth_mode="disabled_dev_only",
            dev_auth_bypass=True,
            sqlite_db_path=db_path,
        )
        object.__setattr__(cfg, "env", "production")
    else:
        k = generate_api_key("live")
        rec = _make_record(k, key_id="k-cors", environment="live")
        cfg = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            sqlite_db_path=db_path,
            api_keys=(rec,),
        )
        object.__setattr__(cfg, "allowed_cors_origins", ("*",))

    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    with pytest.raises(CredentialConfigurationError):
        with TestClient(app):
            pass
    assert app.state.started is False
    assert app.state.run_repository is None
    assert not db_path.exists()


def test_legacy_unassigned_rejected_at_all_trusted_boundaries(tmp_path: Path) -> None:
    raw_key = generate_api_key("test")
    now = datetime.now(UTC)

    # 1. ApiKeyRecord rejects reserved tenant_id
    with pytest.raises(ValidationError, match="reserved tenant identifier"):
        ApiKeyRecord(
            key_id="k-leg",
            tenant_id=LEGACY_UNASSIGNED_TENANT_ID,
            environment="test",
            sha256_digest=hash_api_key(raw_key),
            created_at=now - timedelta(hours=1),
            expires_at=now + timedelta(days=1),
        )

    # 2. AuthPrincipal rejects reserved tenant_id
    with pytest.raises(ValueError, match="reserved tenant identifier"):
        AuthPrincipal(
            key_id="k-leg",
            tenant_id=LEGACY_UNASSIGNED_TENANT_ID,
            environment="test",
            auth_method="bearer",
            expires_at=now + timedelta(days=1),
        )

    # 3. Bypassed record injected into store / settings startup fails closed
    valid_rec = _make_record(raw_key, key_id="k-bypass", tenant_id="ok-tenant", environment="test")
    object.__setattr__(valid_rec, "tenant_id", LEGACY_UNASSIGNED_TENANT_ID)

    class _BadStore:
        def get_records(self) -> tuple[ApiKeyRecord, ...]:
            return (valid_rec,)

        def verify(self, *_args: Any, **_kwargs: Any) -> ApiKeyRecord:
            return valid_rec

        def reload(self) -> None:
            return None

    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "leg_store.db",
    )
    with pytest.raises(CredentialConfigurationError):
        InMemorySettingsCredentialStore(settings=cfg, reload_fn=lambda: (valid_rec,)).reload()

    object.__setattr__(cfg, "_resolved_api_keys", (valid_rec,))
    with pytest.raises(CredentialConfigurationError):
        cfg.validate_for_api_startup()

    cfg_clean = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "leg_app.db",
    )
    app = create_app(cfg_clean, credential_store=_BadStore(), oasdiff_probe_fn=_ok_probe)
    with pytest.raises(CredentialConfigurationError):
        with TestClient(app):
            pass
    assert app.state.started is False
    assert app.state.run_repository is None


# ---------------------------------------------------------------------------
# 2. Lifecycle, ownership, import purity, and startup rollback
# ---------------------------------------------------------------------------


def test_importing_api_main_has_zero_side_effects(tmp_path: Path) -> None:
    sentinel_db = tmp_path / "should_not_exist.db"
    code = (
        "import os; "
        f"os.environ['TRACEGUARD_SQLITE_DB_PATH'] = {sentinel_db.as_posix()!r}; "
        "import apps.api.main as m; "
        "assert '_lazy_app' in m.__dict__ and m._lazy_app is None"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert not sentinel_db.exists()


def test_unstarted_app_fails_closed_with_503(tmp_path: Path) -> None:
    raw_key = generate_api_key("test")
    rec = _make_record(raw_key, key_id="k-unstarted", environment="test")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "unstarted.db",
        api_keys=(rec,),
    )
    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    client = TestClient(app)  # Intentionally do NOT enter context manager
    h = client.get("/health")
    assert h.status_code == 503
    assert h.json()["status"] == "unavailable"
    r = client.get("/v1/runs/any", headers={"Authorization": f"Bearer {raw_key}"})
    assert r.status_code == 503
    assert not (tmp_path / "unstarted.db").exists()


def test_lifecycle_ownership_isolation_and_repeated_restarts(tmp_path: Path) -> None:
    raw_key = generate_api_key("test")
    rec = _make_record(raw_key, key_id="k-own", environment="test")
    cfg_a = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "a.db",
        api_keys=(rec,),
    )
    cfg_b = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "b.db",
        api_keys=(rec,),
    )
    app_a = create_app(cfg_a, oasdiff_probe_fn=_ok_probe)
    app_b = create_app(cfg_b, oasdiff_probe_fn=_ok_probe)

    with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
        repo_a = app_a.state.run_repository
        repo_b = app_b.state.run_repository
        assert repo_a is not repo_b
        assert client_a.get("/health").status_code == 200
        assert client_b.get("/health").status_code == 200

    # After shutdown both owned repos are disposed and references cleared
    assert app_a.state.run_repository is None
    assert app_b.state.run_repository is None
    with pytest.raises(StorageValidationError):
        repo_a.get_report("x", tenant_id="tenant-wp2c")
    with pytest.raises(StorageValidationError):
        repo_b.get_report("x", tenant_id="tenant-wp2c")

    # Repeated lifecycle start/stop works cleanly
    with TestClient(app_a) as client_a2:
        assert client_a2.get("/health").status_code == 200
        assert app_a.state.run_repository is not repo_a
    assert app_a.state.run_repository is None

    # Caller-injected repository is NOT disposed by app shutdown
    external_repo = RunRepository(tmp_path / "external.db")
    try:
        cfg_ext = TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            sqlite_db_path=tmp_path / "unused.db",
            api_keys=(rec,),
        )
        app_ext = create_app(cfg_ext, run_repository=external_repo, oasdiff_probe_fn=_ok_probe)
        with TestClient(app_ext) as client_ext:
            assert client_ext.get("/health").status_code == 200
        assert external_repo.get_report("missing", tenant_id="tenant-wp2c") is None
    finally:
        external_repo.dispose()


def test_startup_failure_after_repo_init_disposes_without_masking_error(
    tmp_path: Path,
) -> None:
    raw_key = generate_api_key("test")
    rec = _make_record(raw_key, key_id="k-rb", environment="test")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "rollback.db",
        api_keys=(rec,),
    )

    class _ExplodingProbe:
        def check(self, *, force: bool = False) -> Any:
            raise RuntimeError("primary startup failure")

        def clear(self) -> None:
            return None

    app = create_app(cfg, oasdiff_probe=_ExplodingProbe())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="primary startup failure"):
        with TestClient(app):
            pass
    assert app.state.started is False
    assert app.state.run_repository is None
    # File lock released cleanly
    reopened = RunRepository(tmp_path / "rollback.db")
    reopened.dispose()


# ---------------------------------------------------------------------------
# 3. Health endpoint sanitization & cached binary probe
# ---------------------------------------------------------------------------


def test_health_probe_caches_and_never_runs_subprocess_per_request(tmp_path: Path) -> None:
    calls = {"count": 0}

    def _counting_probe() -> tuple[Path, str, str]:
        calls["count"] += 1
        return Path("C:/secret/path/oasdiff.exe"), "a" * 64, "oasdiff version 1.42.0"

    raw_key = generate_api_key("test")
    rec = _make_record(raw_key, key_id="k-hp", environment="test")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "hp.db",
        api_keys=(rec,),
    )
    app = create_app(cfg, health_probe_ttl_seconds=60.0, oasdiff_probe_fn=_counting_probe)
    with TestClient(app) as client:
        assert calls["count"] == 1
        for _ in range(5):
            r = client.get("/health")
            assert r.status_code == 200
            body = r.json()
            assert body == {
                "status": "ok",
                "oasdiff_ready": True,
                "oasdiff_version": "1.42.0",
                "oasdiff_status": "ok",
                "inference_mode": "deterministic_only",
                "inference_available": True,
            }
            assert "secret" not in r.text
            assert raw_key not in r.text
            assert "tenant-wp2c" not in r.text
        assert calls["count"] == 1  # Strictly cached


@pytest.mark.parametrize(
    ("exc", "expected_status"),
    [
        (BinaryIntegrityError("Pinned oasdiff binary not found at C:/secret/bin"), "missing"),
        (BinaryIntegrityError("SHA-256 mismatch for C:/secret/oasdiff.exe"), "integrity_error"),
        (subprocess.TimeoutExpired(cmd=["C:/secret/oasdiff"], timeout=5), "timeout"),
        (SubprocessExecutionError("oasdiff timed out after 5s"), "timeout"),
        (SubprocessExecutionError("exit 1: stderr /etc/passwd leak"), "error"),
        (PermissionError("access denied C:/secret/path"), "error"),
        (RuntimeError("unexpected boom /var/secret"), "error"),
    ],
)
def test_health_probe_sanitizes_all_failure_modes(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    exc: Exception,
    expected_status: str,
) -> None:
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "pf.db",
    )

    def _fail() -> tuple[Path, str, str]:
        raise exc

    probe = OasdiffHealthProbe(cfg, cache_ttl_seconds=60.0, runner_fn=_fail)
    with caplog.at_level(logging.WARNING):
        res = probe.check()
    assert res.ready is False
    assert res.version == ""
    assert res.status == expected_status
    for rec in caplog.records:
        msg = rec.getMessage()
        assert "/etc/passwd" not in msg
        assert "C:/secret" not in msg
        assert "/var/secret" not in msg


def test_health_probe_rejects_malformed_version_output(tmp_path: Path) -> None:
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "mal.db",
    )
    probe = OasdiffHealthProbe(
        cfg,
        cache_ttl_seconds=60.0,
        runner_fn=lambda: (Path("bin/oasdiff"), "a" * 64, "ERROR /secret/stderr"),
    )
    res = probe.check()
    assert res.ready is False
    assert res.version == ""
    assert res.status == "error"


# ---------------------------------------------------------------------------
# 4. Auth & tenant isolation regression under managed lifespan
# ---------------------------------------------------------------------------


def test_auth_and_tenant_isolation_preserved_under_lifespan(tmp_path: Path) -> None:
    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    rec_a = _make_record(key_a, key_id="k-a", tenant_id="tenant-a", environment="test")
    rec_b = _make_record(key_b, key_id="k-b", tenant_id="tenant-b", environment="test")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "reg.db",
        api_keys=(rec_a, rec_b),
    )
    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    with TestClient(app) as client:
        assert client.get("/v1/runs/x").status_code == 401
        created = client.post(
            "/v1/analyze",
            headers={"X-API-Key": key_a},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert created.status_code == 200
        run_id = created.json()["run_id"]
        own = client.get(f"/v1/runs/{run_id}", headers={"Authorization": f"Bearer {key_a}"})
        assert own.status_code == 200
        cross = client.get(f"/v1/runs/{run_id}", headers={"Authorization": f"Bearer {key_b}"})
        missing = client.get("/v1/runs/nope-123", headers={"Authorization": f"Bearer {key_b}"})
        assert cross.status_code == 404
        assert cross.json() == missing.json()
