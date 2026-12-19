"""Adversarial security and integrity tests for M003.7.2.2 WP-2B tenant isolation."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from apps.api.main import create_app
from apps.api.storage import (
    LEGACY_UNASSIGNED_TENANT_ID,
    MIGRATION_VERSION_TENANT_ISOLATION,
    RunConflictError,
    RunRepository,
    StorageMigrationError,
    StorageValidationError,
    validate_run_id,
    validate_tenant_id,
)
from fastapi.testclient import TestClient
from packages.domain.config import (
    ApiKeyRecord,
    TraceGuardSettings,
    generate_api_key,
    hash_api_key,
)
from packages.domain.models import AnalysisReport
from sqlalchemy import text

pytestmark = pytest.mark.security

_VALID_SPEC = b'{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{}}'


def _make_report(
    run_id: str,
    *,
    consumer_repo_id: str = "repo-a",
    old_hash: str = "a" * 64,
    new_hash: str = "b" * 64,
    warnings: list[str] | None = None,
) -> AnalysisReport:
    return AnalysisReport(
        run_id=run_id,
        created_at=datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC),
        old_spec_sha256=old_hash,
        new_spec_sha256=new_hash,
        consumer_repo_id=consumer_repo_id,
        oasdiff_version="1.42.0",
        inference_mode="deterministic_only",
        findings=[],
        unsupported_files=[],
        warnings=warnings or [],
    )


def _create_legacy_db(db_path: Path, rows: list[tuple[Any, ...]]) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE analysis_runs (
                run_id VARCHAR(64) NOT NULL,
                created_at DATETIME NOT NULL,
                old_spec_sha256 VARCHAR(64) NOT NULL,
                new_spec_sha256 VARCHAR(64) NOT NULL,
                consumer_repo_id VARCHAR(255) NOT NULL,
                report_json TEXT NOT NULL,
                PRIMARY KEY (run_id)
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO analysis_runs (
                run_id, created_at, old_spec_sha256, new_spec_sha256,
                consumer_repo_id, report_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def _make_api_key_record(raw_key: str, *, key_id: str, tenant_id: str) -> ApiKeyRecord:
    now = datetime.now(UTC)
    return ApiKeyRecord(
        key_id=key_id,
        tenant_id=tenant_id,
        environment="test",
        sha256_digest=hash_api_key(raw_key),
        created_at=now - timedelta(hours=1),
        expires_at=now + timedelta(days=1),
    )


# ---------------------------------------------------------------------------
# 1. Identifier validation & tenant ownership
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_tenant",
    [
        "",
        "   ",
        LEGACY_UNASSIGNED_TENANT_ID,
        "tenant/slash",
        "tenant space",
        "tenant\nnewline",
        "t" * 129,
        "tg_test_" + ("a" * 22),
        "tenant-\u00e9",
    ],
)
def test_validate_tenant_id_rejects_invalid_and_reserved_values(bad_tenant: str) -> None:
    with pytest.raises(StorageValidationError):
        validate_tenant_id(bad_tenant)


@pytest.mark.parametrize(
    "bad_run_id",
    ["", "   ", "run with space", "run/slash", "run\n", "r" * 65, "run-\u00e9"],
)
def test_validate_run_id_rejects_invalid_values(bad_run_id: str) -> None:
    with pytest.raises(StorageValidationError):
        validate_run_id(bad_run_id)


def test_tenant_ownership_and_collision_protection(tmp_path: Path) -> None:
    repo = RunRepository(tmp_path / "iso.db")
    try:
        rpt_a = _make_report("shared-run-001", consumer_repo_id="svc-a", warnings=["owner-a"])
        rpt_b = _make_report("shared-run-001", consumer_repo_id="svc-b", warnings=["owner-b"])
        rpt_a_v2 = _make_report("shared-run-001", consumer_repo_id="svc-a-v2", warnings=["updated"])

        repo.save_report(rpt_a, tenant_id="tenant-a")
        loaded_a = repo.get_report("shared-run-001", tenant_id="tenant-a")
        assert loaded_a is not None
        assert loaded_a.warnings == ["owner-a"]

        # Tenant B cannot retrieve Tenant A's report
        assert repo.get_report("shared-run-001", tenant_id="tenant-b") is None

        # Tenant B cannot overwrite (neither insert-only nor update mode)
        with pytest.raises(RunConflictError) as exc_ins:
            repo.save_report(rpt_b, tenant_id="tenant-b")
        with pytest.raises(RunConflictError) as exc_upd:
            repo.save_report(rpt_b, tenant_id="tenant-b", allow_same_tenant_update=True)
        assert exc_ins.value.message == exc_upd.value.message == "run identifier conflict"
        assert "tenant-a" not in exc_ins.value.message
        assert "tenant-a" not in exc_upd.value.message

        # Same-tenant insert-only collision raises identical opaque conflict error
        with pytest.raises(RunConflictError) as exc_same:
            repo.save_report(rpt_a_v2, tenant_id="tenant-a", allow_same_tenant_update=False)
        assert exc_same.value.message == exc_ins.value.message

        # Original report unchanged
        still_a = repo.get_report("shared-run-001", tenant_id="tenant-a")
        assert still_a is not None and still_a.warnings == ["owner-a"]

        # Explicit same-tenant update succeeds while preserving tenant_id ownership
        repo.save_report(rpt_a_v2, tenant_id="tenant-a", allow_same_tenant_update=True)
        updated_a = repo.get_report("shared-run-001", tenant_id="tenant-a")
        assert updated_a is not None and updated_a.warnings == ["updated"]
        assert repo.get_report("shared-run-001", tenant_id="tenant-b") is None

        # Verify ownership column cannot be reassigned to tenant-b
        conn = sqlite3.connect(tmp_path / "iso.db")
        try:
            owner = conn.execute(
                "SELECT tenant_id FROM analysis_runs WHERE run_id = ?", ("shared-run-001",)
            ).fetchone()
            assert owner == ("tenant-a",)
        finally:
            conn.close()
    finally:
        repo.dispose()


def test_empty_db_migration_and_non_pk_schema_rejection(tmp_path: Path) -> None:
    empty_db = tmp_path / "empty.db"
    repo = RunRepository(empty_db)
    try:
        conn = sqlite3.connect(empty_db)
        try:
            mig = conn.execute("SELECT version FROM schema_migrations").fetchall()
            assert mig == [(MIGRATION_VERSION_TENANT_ISOLATION,)]
            cnt = conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()
            assert cnt == (0,)
        finally:
            conn.close()
    finally:
        repo.dispose()

    bad_pk_db = tmp_path / "no_pk.db"
    conn = sqlite3.connect(bad_pk_db)
    try:
        conn.execute(
            """
            CREATE TABLE analysis_runs (
                run_id VARCHAR(64) NOT NULL,
                created_at DATETIME NOT NULL,
                old_spec_sha256 VARCHAR(64) NOT NULL,
                new_spec_sha256 VARCHAR(64) NOT NULL,
                consumer_repo_id VARCHAR(255) NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(StorageMigrationError):
        RunRepository(bad_pk_db)


# ---------------------------------------------------------------------------
# 2. Legacy migration & quarantine isolation
# ---------------------------------------------------------------------------


def test_legacy_migration_quarantines_rows_and_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    r1 = _make_report("legacy-1", consumer_repo_id="old-svc-1", warnings=["hist-1"])
    r2 = _make_report("legacy-2", consumer_repo_id="old-svc-2", warnings=["hist-2"])
    _create_legacy_db(
        db_path,
        [
            (
                r1.run_id,
                r1.created_at.isoformat(),
                r1.old_spec_sha256,
                r1.new_spec_sha256,
                r1.consumer_repo_id,
                r1.model_dump_json(),
            ),
            (
                r2.run_id,
                r2.created_at.isoformat(),
                r2.old_spec_sha256,
                r2.new_spec_sha256,
                r2.consumer_repo_id,
                r2.model_dump_json(),
            ),
        ],
    )

    repo1 = RunRepository(db_path)
    repo2 = RunRepository(db_path)  # idempotent second open
    try:
        # Normal tenants cannot read or overwrite legacy-unassigned records
        assert repo1.get_report("legacy-1", tenant_id="dev-local") is None
        assert repo1.get_report("legacy-1", tenant_id="tenant-a") is None
        with pytest.raises(RunConflictError):
            repo1.save_report(
                _make_report("legacy-1", warnings=["hijack"]),
                tenant_id="tenant-a",
                allow_same_tenant_update=True,
            )

        # Internal explicit helper reads quarantined record intact
        q1 = repo2.get_legacy_unassigned_report("legacy-1")
        q2 = repo2.get_legacy_unassigned_report("legacy-2")
        assert q1 is not None and q1.warnings == ["hist-1"]
        assert q2 is not None and q2.warnings == ["hist-2"]
        assert q1.consumer_repo_id == "old-svc-1"

        # Migration marker recorded once
        conn = sqlite3.connect(db_path)
        try:
            mig = conn.execute("SELECT version FROM schema_migrations").fetchall()
            assert mig == [(MIGRATION_VERSION_TENANT_ISOLATION,)]
            owners = conn.execute(
                "SELECT run_id, tenant_id FROM analysis_runs ORDER BY run_id"
            ).fetchall()
            assert owners == [
                ("legacy-1", LEGACY_UNASSIGNED_TENANT_ID),
                ("legacy-2", LEGACY_UNASSIGNED_TENANT_ID),
            ]
        finally:
            conn.close()
    finally:
        repo1.dispose()
        repo2.dispose()


def test_failed_migration_rolls_back_and_preserves_original_data(tmp_path: Path) -> None:
    db_path = tmp_path / "bad_legacy.db"
    valid_r = _make_report("ok-legacy", warnings=["keep-me"])
    _create_legacy_db(
        db_path,
        [
            (
                valid_r.run_id,
                valid_r.created_at.isoformat(),
                valid_r.old_spec_sha256,
                valid_r.new_spec_sha256,
                valid_r.consumer_repo_id,
                valid_r.model_dump_json(),
            ),
            (
                "   ",  # invalid empty/whitespace run_id forces abort
                valid_r.created_at.isoformat(),
                valid_r.old_spec_sha256,
                valid_r.new_spec_sha256,
                "bad",
                valid_r.model_dump_json(),
            ),
        ],
    )

    with pytest.raises(StorageMigrationError):
        RunRepository(db_path)

    # Original table schema and rows preserved intact
    conn = sqlite3.connect(db_path)
    try:
        cols = [c[1] for c in conn.execute("PRAGMA table_info(analysis_runs)").fetchall()]
        assert "tenant_id" not in cols
        count = conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()
        assert count == (2,)
    finally:
        conn.close()


def test_migration_rejects_nullable_or_empty_tenant_column(tmp_path: Path) -> None:
    db_path = tmp_path / "nullable_tenant.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE analysis_runs (
                run_id VARCHAR(64) PRIMARY KEY,
                tenant_id VARCHAR(128),
                created_at DATETIME NOT NULL,
                old_spec_sha256 VARCHAR(64) NOT NULL,
                new_spec_sha256 VARCHAR(64) NOT NULL,
                consumer_repo_id VARCHAR(255) NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(StorageMigrationError):
        RunRepository(db_path)


# ---------------------------------------------------------------------------
# 3. Database constraints, SQLite pragmas & disposal lifecycle
# ---------------------------------------------------------------------------


def test_database_constraints_pragmas_and_disposal(tmp_path: Path) -> None:
    db_path = tmp_path / "pragmas.db"
    repo = RunRepository(db_path, busy_timeout_ms=3_500)
    try:
        pragmas = repo.connection_pragmas()
        assert pragmas["journal_mode"] == "wal"
        assert pragmas["busy_timeout"] == 3_500
        assert pragmas["foreign_keys"] == 1

        # Verify pragmas also apply to a second independent connection
        with repo._engine.connect() as conn:
            assert int(conn.execute(text("PRAGMA foreign_keys")).scalar_one()) == 1
            assert int(conn.execute(text("PRAGMA busy_timeout")).scalar_one()) == 3_500
            idx_rows = conn.execute(text("PRAGMA index_list('analysis_runs')")).fetchall()
            assert any(str(row[1]) == "ix_analysis_runs_tenant_id" for row in idx_rows)

        # Direct SQL cannot insert NULL or whitespace-only tenant_id or duplicate run_id
        raw = sqlite3.connect(db_path)
        try:
            for bad in (None, "", "   "):
                with pytest.raises(sqlite3.IntegrityError):
                    raw.execute(
                        """
                        INSERT INTO analysis_runs (
                            run_id, tenant_id, created_at, old_spec_sha256,
                            new_spec_sha256, consumer_repo_id, report_json
                        ) VALUES ('r-bad', ?, '2026-06-01T00:00:00+00:00', 'a', 'b', 'c', '{}')
                        """,
                        (bad,),
                    )
            raw.execute(
                """
                INSERT INTO analysis_runs (
                    run_id, tenant_id, created_at, old_spec_sha256,
                    new_spec_sha256, consumer_repo_id, report_json
                ) VALUES ('r-uniq', 'tenant-u', '2026-06-01T00:00:00+00:00', 'a', 'b', 'c', '{}')
                """
            )
            with pytest.raises(sqlite3.IntegrityError):
                raw.execute(
                    """
                    INSERT INTO analysis_runs (
                        run_id, tenant_id, created_at, old_spec_sha256,
                        new_spec_sha256, consumer_repo_id, report_json
                    ) VALUES (
                        'r-uniq', 'tenant-other', '2026-06-01T00:00:00+00:00', 'a', 'b', 'c', '{}'
                    )
                    """
                )
        finally:
            raw.close()

        # Verify PRAGMA foreign_keys actually enforces FK constraints on repo connections
        with repo._engine.begin() as fk_conn:
            fk_conn.execute(text("CREATE TABLE _fk_parent (id INTEGER PRIMARY KEY)"))
            fk_conn.execute(
                text(
                    "CREATE TABLE _fk_child ("
                    "id INTEGER PRIMARY KEY, "
                    "parent_id INTEGER NOT NULL REFERENCES _fk_parent(id)"
                    ")"
                )
            )
        with pytest.raises(Exception) as fk_exc:
            with repo._engine.begin() as fk_conn:
                fk_conn.execute(text("INSERT INTO _fk_child (id, parent_id) VALUES (1, 999)"))
        assert "foreign key" in str(fk_exc.value).lower()

        # In-memory repository works cleanly
        mem_repo = RunRepository(":memory:", busy_timeout_ms=2_000)
        try:
            mem_pragmas = mem_repo.connection_pragmas()
            assert mem_pragmas["foreign_keys"] == 1
            assert mem_pragmas["busy_timeout"] == 2_000
            mem_repo.save_report(_make_report("mem-1"), tenant_id="tenant-mem")
            assert mem_repo.get_report("mem-1", tenant_id="tenant-mem") is not None
            assert mem_repo.get_report("mem-1", tenant_id="other") is None
        finally:
            mem_repo.dispose()
    finally:
        repo.dispose()

    # Disposal is idempotent and blocks subsequent operations
    repo.dispose()
    with pytest.raises(StorageValidationError):
        repo.get_report("mem-1", tenant_id="tenant-a")
    with pytest.raises(StorageValidationError):
        repo.save_report(_make_report("after-close"), tenant_id="tenant-a")


@pytest.mark.parametrize("bad_timeout", [0, 99, 60_001, True])
def test_repository_rejects_invalid_busy_timeout(tmp_path: Path, bad_timeout: Any) -> None:
    with pytest.raises(StorageValidationError):
        RunRepository(tmp_path / "bad.db", busy_timeout_ms=bad_timeout)


# ---------------------------------------------------------------------------
# 4. Deterministic concurrency tests (Barrier, no arbitrary sleeps)
# ---------------------------------------------------------------------------


def test_concurrent_cross_tenant_collision_and_distinct_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    repo = RunRepository(db_path, busy_timeout_ms=5_000)
    try:
        # 1. Two tenants race to create/update the SAME run_id simultaneously
        barrier = threading.Barrier(2)
        outcomes: dict[str, str] = {}
        lock = threading.Lock()

        def _race(tenant: str) -> None:
            barrier.wait()
            try:
                repo.save_report(
                    _make_report("race-run-1", warnings=[tenant]),
                    tenant_id=tenant,
                    allow_same_tenant_update=True,
                )
                with lock:
                    outcomes[tenant] = "ok"
            except RunConflictError:
                with lock:
                    outcomes[tenant] = "conflict"

        t1 = threading.Thread(target=_race, args=("tenant-alpha",))
        t2 = threading.Thread(target=_race, args=("tenant-beta",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert sorted(outcomes.values()) == ["conflict", "ok"]
        winner = next(k for k, v in outcomes.items() if v == "ok")
        loser = next(k for k, v in outcomes.items() if v == "conflict")
        won_rpt = repo.get_report("race-run-1", tenant_id=winner)
        assert won_rpt is not None and won_rpt.warnings == [winner]
        assert repo.get_report("race-run-1", tenant_id=loser) is None

        # 2. Different tenants writing distinct run_ids concurrently all succeed
        distinct_barrier = threading.Barrier(4)
        distinct_errors: list[Exception] = []

        def _distinct(idx: int) -> None:
            distinct_barrier.wait()
            try:
                repo.save_report(
                    _make_report(f"dist-{idx}", warnings=[f"t-{idx}"]),
                    tenant_id=f"tenant-{idx}",
                )
            except Exception as exc:
                with lock:
                    distinct_errors.append(exc)

        threads = [threading.Thread(target=_distinct, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=10)
        assert distinct_errors == []
        for i in range(4):
            assert repo.get_report(f"dist-{i}", tenant_id=f"tenant-{i}") is not None
            assert repo.get_report(f"dist-{i}", tenant_id=f"tenant-{(i + 1) % 4}") is None

        # 3. Failed conflict transaction leaves repository clean for subsequent write
        with pytest.raises(RunConflictError):
            repo.save_report(_make_report("race-run-1"), tenant_id="tenant-intruder")
        repo.save_report(_make_report("after-conflict"), tenant_id="tenant-intruder")
        assert repo.get_report("after-conflict", tenant_id="tenant-intruder") is not None

        # 4. Same-tenant concurrent insert-only race: exactly one succeeds, one conflicts
        same_barrier = threading.Barrier(2)
        same_outcomes: list[str] = []

        def _same_race(tag: str) -> None:
            same_barrier.wait()
            try:
                repo.save_report(
                    _make_report("same-race-1", warnings=[tag]),
                    tenant_id="tenant-same",
                    allow_same_tenant_update=False,
                )
                with lock:
                    same_outcomes.append("ok")
            except RunConflictError:
                with lock:
                    same_outcomes.append("conflict")

        st1 = threading.Thread(target=_same_race, args=("w1",))
        st2 = threading.Thread(target=_same_race, args=("w2",))
        st1.start()
        st2.start()
        st1.join(timeout=10)
        st2.join(timeout=10)
        assert sorted(same_outcomes) == ["conflict", "ok"]

        # 5. Concurrent read + write on same tenant never leaks partial/corrupt rows
        rw_barrier = threading.Barrier(2)
        rw_errors: list[Exception] = []
        observed: list[list[str] | None] = []

        def _writer() -> None:
            rw_barrier.wait()
            try:
                for i in range(10):
                    repo.save_report(
                        _make_report("rw-run-1", warnings=[f"v{i}"]),
                        tenant_id="tenant-rw",
                        allow_same_tenant_update=True,
                    )
            except Exception as exc:
                with lock:
                    rw_errors.append(exc)

        def _reader() -> None:
            rw_barrier.wait()
            try:
                for _ in range(10):
                    got = repo.get_report("rw-run-1", tenant_id="tenant-rw")
                    observed.append(None if got is None else got.warnings)
                    assert repo.get_report("rw-run-1", tenant_id="tenant-other-rw") is None
            except Exception as exc:
                with lock:
                    rw_errors.append(exc)

        wt = threading.Thread(target=_writer)
        rt = threading.Thread(target=_reader)
        wt.start()
        rt.start()
        wt.join(timeout=10)
        rt.join(timeout=10)
        assert rw_errors == []
        assert all(val is None or (len(val) == 1 and val[0].startswith("v")) for val in observed)
    finally:
        repo.dispose()


def test_concurrent_repository_init_migrates_legacy_db_safely(tmp_path: Path) -> None:
    db_path = tmp_path / "race_migrate.db"
    r = _make_report("mig-race-1", warnings=["legacy-ok"])
    _create_legacy_db(
        db_path,
        [
            (
                r.run_id,
                r.created_at.isoformat(),
                r.old_spec_sha256,
                r.new_spec_sha256,
                r.consumer_repo_id,
                r.model_dump_json(),
            )
        ],
    )
    barrier = threading.Barrier(3)
    repos: list[RunRepository] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def _open() -> None:
        barrier.wait()
        try:
            opened = RunRepository(db_path, busy_timeout_ms=5_000)
            with lock:
                repos.append(opened)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_open) for _ in range(3)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)
    try:
        assert errors == []
        assert len(repos) == 3
        found = repos[0].get_legacy_unassigned_report("mig-race-1")
        assert found is not None and found.warnings == ["legacy-ok"]
    finally:
        for opened in repos:
            opened.dispose()


# ---------------------------------------------------------------------------
# 5. API-level adversarial tenant isolation tests
# ---------------------------------------------------------------------------


def test_api_cross_tenant_idor_spoofing_and_legacy_quarantine(tmp_path: Path) -> None:
    db_path = tmp_path / "api_iso.db"
    legacy_rpt = _make_report("legacy-api-run", warnings=["quarantined"])
    _create_legacy_db(
        db_path,
        [
            (
                legacy_rpt.run_id,
                legacy_rpt.created_at.isoformat(),
                legacy_rpt.old_spec_sha256,
                legacy_rpt.new_spec_sha256,
                legacy_rpt.consumer_repo_id,
                legacy_rpt.model_dump_json(),
            )
        ],
    )

    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    rec_a = _make_api_key_record(key_a, key_id="k-a", tenant_id="tenant-a")
    rec_b = _make_api_key_record(key_b, key_id="k-b", tenant_id="tenant-b")
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=db_path,
        api_keys=(rec_a, rec_b),
    )
    app = create_app(cfg)
    client = TestClient(app)
    try:
        hdr_a = {"Authorization": f"Bearer {key_a}"}
        hdr_b = {"Authorization": f"Bearer {key_b}"}

        # Tenant A analyzes while attempting to spoof X-Tenant-ID / query / repo metadata
        create_resp = client.post(
            "/v1/analyze?tenant_id=tenant-b",
            headers={**hdr_a, "X-Tenant-ID": "tenant-b"},
            data={"consumer_repo_id": "tenant-b", "tenant_id": "tenant-b"},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert create_resp.status_code == 200
        run_id = create_resp.json()["run_id"]

        # Tenant A reads its own run -> 200
        assert client.get(f"/v1/runs/{run_id}", headers=hdr_a).status_code == 200

        # Baseline missing 404 body
        missing_resp = client.get("/v1/runs/does-not-exist-xyz", headers=hdr_b)
        assert missing_resp.status_code == 404

        # Tenant B cannot read Tenant A's run (even with spoofed headers/query)
        idor_resp = client.get(
            f"/v1/runs/{run_id}?tenant_id=tenant-a",
            headers={**hdr_b, "X-Tenant-ID": "tenant-a"},
        )
        assert idor_resp.status_code == 404
        assert idor_resp.json() == missing_resp.json()
        assert "tenant-a" not in idor_resp.text
        assert run_id not in idor_resp.text

        # Neither tenant can read quarantined legacy-unassigned record
        legacy_resp_a = client.get("/v1/runs/legacy-api-run", headers=hdr_a)
        legacy_resp_b = client.get("/v1/runs/legacy-api-run", headers=hdr_b)
        assert legacy_resp_a.status_code == 404
        assert legacy_resp_b.status_code == 404
        assert legacy_resp_a.json() == missing_resp.json()

        # Malformed run_id rejected safely without echoing raw value
        bad_id = "bad!run@id"
        bad_resp = client.get(f"/v1/runs/{bad_id}", headers=hdr_a)
        assert bad_resp.status_code == 400
        assert bad_id not in bad_resp.text

        # Verify persisted tenant_id in SQLite is strictly server-derived 'tenant-a'
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute(
                "SELECT tenant_id, report_json FROM analysis_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            assert row is not None
            assert row[0] == "tenant-a"
            assert json.loads(row[1])["run_id"] == run_id
        finally:
            conn.close()
    finally:
        app.state.run_repository.dispose()


def test_api_run_id_collision_and_reserved_legacy_principal_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apps.api.main as api_main

    db_path = tmp_path / "api_collision.db"
    legacy_rpt = _make_report("legacy-reserved-run", warnings=["do-not-expose"])
    _create_legacy_db(
        db_path,
        [
            (
                legacy_rpt.run_id,
                legacy_rpt.created_at.isoformat(),
                legacy_rpt.old_spec_sha256,
                legacy_rpt.new_spec_sha256,
                legacy_rpt.consumer_repo_id,
                legacy_rpt.model_dump_json(),
            )
        ],
    )

    key_a = generate_api_key("test")
    key_b = generate_api_key("test")
    key_legacy = generate_api_key("test")
    rec_a = _make_api_key_record(key_a, key_id="k-col-a", tenant_id="tenant-a")
    rec_b = _make_api_key_record(key_b, key_id="k-col-b", tenant_id="tenant-b")
    rec_legacy = _make_api_key_record(
        key_legacy, key_id="k-col-leg", tenant_id=LEGACY_UNASSIGNED_TENANT_ID
    )
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=db_path,
        api_keys=(rec_a, rec_b, rec_legacy),
    )
    app = create_app(cfg)
    client = TestClient(app)
    try:
        hdr_a = {"Authorization": f"Bearer {key_a}"}
        hdr_b = {"Authorization": f"Bearer {key_b}"}
        hdr_leg = {"X-API-Key": key_legacy}

        class _FixedUuid:
            hex = "deadbeef1234567890abcdef"

        monkeypatch.setattr(api_main.uuid, "uuid4", lambda: _FixedUuid())

        # Tenant A creates fixed run_id
        r_a = client.post(
            "/v1/analyze",
            headers=hdr_a,
            data={"consumer_repo_id": "owner-a-repo"},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert r_a.status_code == 200
        fixed_run_id = r_a.json()["run_id"]
        assert fixed_run_id == "run-deadbeef1234"

        # Tenant B attempts to collide on the same run_id -> opaque 409 conflict
        r_b = client.post(
            "/v1/analyze",
            headers=hdr_b,
            data={"consumer_repo_id": "attacker-b-repo"},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert r_b.status_code == 409
        assert r_b.json()["error"]["code"] == "RUN_CONFLICT"
        assert "tenant-a" not in r_b.text
        assert "owner-a-repo" not in r_b.text

        # Tenant A's record remains intact; Tenant B still receives 404
        still_a = client.get(f"/v1/runs/{fixed_run_id}", headers=hdr_a)
        assert still_a.status_code == 200
        assert still_a.json()["consumer_repo_id"] == "owner-a-repo"
        assert client.get(f"/v1/runs/{fixed_run_id}", headers=hdr_b).status_code == 404

        # Independent run_id for Tenant B succeeds and stays isolated from Tenant A
        class _OtherUuid:
            hex = "cafebabe567890abcdef1234"

        monkeypatch.setattr(api_main.uuid, "uuid4", lambda: _OtherUuid())
        r_b_ok = client.post(
            "/v1/analyze",
            headers=hdr_b,
            data={"consumer_repo_id": "tenant-b-repo"},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert r_b_ok.status_code == 200
        run_b = r_b_ok.json()["run_id"]
        assert client.get(f"/v1/runs/{run_b}", headers=hdr_b).status_code == 200
        assert client.get(f"/v1/runs/{run_b}", headers=hdr_a).status_code == 404

        # Misconfigured credential carrying reserved 'legacy-unassigned' fails closed
        leg_get = client.get("/v1/runs/legacy-reserved-run", headers=hdr_leg)
        assert leg_get.status_code == 400
        assert "do-not-expose" not in leg_get.text

        leg_post = client.post(
            "/v1/analyze",
            headers=hdr_leg,
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert leg_post.status_code == 400
    finally:
        app.state.run_repository.dispose()
