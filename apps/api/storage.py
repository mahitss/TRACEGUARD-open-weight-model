"""Tenant-isolated SQLite/PostgreSQL-compatible SQLAlchemy persistence for analysis runs.

Security invariants (WP-2B):
- Every persisted ``AnalysisRunRecord`` carries a non-null, indexed ``tenant_id``
  enforced at the database level (``NOT NULL`` + ``CHECK (length(trim(tenant_id)) > 0)``).
- Normal ``save_report()`` and ``get_report()`` require an explicit keyword-only
  ``tenant_id`` sourced from a server-verified ``AuthPrincipal`` (never defaulted,
  never derived from report content or client headers).
- Pre-WP-2B rows without ``tenant_id`` are deterministically migrated inside an
  atomic ``BEGIN IMMEDIATE`` SQLite transaction to the quarantine sentinel
  ``'legacy-unassigned'``. Normal tenant APIs and repository methods reject
  ``'legacy-unassigned'`` so historical rows cannot leak or be overwritten.
- Global ``PRIMARY KEY (run_id)`` prevents cross-tenant run ID collisions; writes
  default to strict insert-only (``allow_same_tenant_update=False``) and fail
  closed with an opaque ``RunConflictError`` (HTTP 409) without disclosing owner
  identity or mutating existing rows.
- Every SQLite connection enforces ``PRAGMA foreign_keys = ON`` and bounded
  ``PRAGMA busy_timeout``; file-backed databases also enforce ``WAL`` mode.
"""

from __future__ import annotations

import re
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from packages.domain.errors import TraceGuardError
from packages.domain.models import AnalysisReport, parse_report_forward_compatible
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    Text,
    create_engine,
    event,
    select,
    text,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

LEGACY_UNASSIGNED_TENANT_ID = "legacy-unassigned"
DEFAULT_SQLITE_BUSY_TIMEOUT_MS = 5_000
MIN_SQLITE_BUSY_TIMEOUT_MS = 100
MAX_SQLITE_BUSY_TIMEOUT_MS = 60_000
MIGRATION_VERSION_TENANT_ISOLATION = 1
MIGRATION_NAME_TENANT_ISOLATION = "m003_7_2_2_wp2b_tenant_isolation"

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_API_KEY_PREFIX_RE = re.compile(r"^tg_(?:live|dev|test)_")


class StorageValidationError(TraceGuardError):
    """Raised when storage inputs or repository lifecycle state are invalid."""

    code = "INVALID_STORAGE_INPUT"
    status_code = 400


class RunConflictError(TraceGuardError):
    """Opaque conflict error preventing run ID overwrite or ownership disclosure."""

    code = "RUN_CONFLICT"
    status_code = 409

    def __init__(self) -> None:
        super().__init__(
            "run identifier conflict",
            code="RUN_CONFLICT",
            status_code=409,
            details={},
        )


class StorageMigrationError(TraceGuardError):
    """Raised when schema migration or integrity verification fails closed."""

    code = "STORAGE_MIGRATION_ERROR"
    status_code = 500


def validate_tenant_id(tenant_id: str, *, allow_legacy_sentinel: bool = False) -> str:
    """Validate a server-side tenant identifier at the storage boundary."""
    if (
        not isinstance(tenant_id, str)
        or not tenant_id
        or not tenant_id.isascii()
        or _TENANT_ID_RE.fullmatch(tenant_id) is None
    ):
        raise StorageValidationError("invalid tenant identifier")
    if _API_KEY_PREFIX_RE.match(tenant_id):
        raise StorageValidationError("invalid tenant identifier")
    if not allow_legacy_sentinel and tenant_id == LEGACY_UNASSIGNED_TENANT_ID:
        raise StorageValidationError("reserved legacy tenant identifier is forbidden")
    return tenant_id


def validate_run_id(run_id: str) -> str:
    """Validate a run identifier preserving safe legacy formats."""
    if (
        not isinstance(run_id, str)
        or not run_id
        or not run_id.isascii()
        or _RUN_ID_RE.fullmatch(run_id) is None
    ):
        raise StorageValidationError("invalid run identifier")
    return run_id


class Base(DeclarativeBase):
    """SQLAlchemy declarative base."""


class AnalysisRunRecord(Base):
    """Persisted tenant-owned analysis run report row."""

    __tablename__ = "analysis_runs"
    __table_args__ = (
        CheckConstraint("length(trim(tenant_id)) > 0", name="ck_analysis_runs_tenant_nonempty"),
        Index("ix_analysis_runs_tenant_id", "tenant_id"),
    )

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    old_spec_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    new_spec_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    consumer_repo_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_json: Mapped[str] = mapped_column(Text, nullable=False)


class RunRepository:
    """Repository managing tenant-isolated analysis runs in SQLite."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        busy_timeout_ms: int = DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    ) -> None:
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or not (MIN_SQLITE_BUSY_TIMEOUT_MS <= busy_timeout_ms <= MAX_SQLITE_BUSY_TIMEOUT_MS)
        ):
            raise StorageValidationError("busy_timeout_ms must be between 100 and 60000")

        self._busy_timeout_ms = busy_timeout_ms
        self._disposed = False
        self._is_memory = str(db_path) == ":memory:"

        if self._is_memory:
            self._engine = create_engine(
                "sqlite:///:memory:",
                future=True,
                poolclass=StaticPool,
                connect_args={
                    "timeout": busy_timeout_ms / 1000.0,
                    "check_same_thread": False,
                },
            )
        else:
            resolved_path = Path(db_path)
            resolved_path.parent.mkdir(parents=True, exist_ok=True)
            self._engine = create_engine(
                f"sqlite:///{resolved_path.as_posix()}",
                future=True,
                connect_args={"timeout": busy_timeout_ms / 1000.0},
            )

        self._register_sqlite_pragmas()
        try:
            self._apply_migrations()
        except Exception:
            self._disposed = True
            self._engine.dispose()
            raise
        self._session_factory: sessionmaker[Session] = sessionmaker(
            bind=self._engine, expire_on_commit=False
        )

    def _register_sqlite_pragmas(self) -> None:
        timeout_ms = self._busy_timeout_ms
        is_memory = self._is_memory

        @event.listens_for(self._engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys = ON")
                cursor.execute(f"PRAGMA busy_timeout = {timeout_ms}")
                if not is_memory:
                    deadline = time.monotonic() + (timeout_ms / 1000.0)
                    while True:
                        try:
                            row = cursor.execute("PRAGMA journal_mode").fetchone()
                            if row is not None and str(row[0]).lower() == "wal":
                                break
                            wal_row = cursor.execute("PRAGMA journal_mode = WAL").fetchone()
                            if wal_row is None or str(wal_row[0]).lower() != "wal":
                                raise StorageMigrationError(
                                    "failed to enable WAL journal mode on SQLite database"
                                )
                            break
                        except sqlite3.OperationalError as exc:
                            msg = str(exc).lower()
                            if (
                                ("locked" in msg or "busy" in msg)
                                and time.monotonic() < deadline
                            ):
                                time.sleep(0.02)
                                continue
                            raise
            finally:
                cursor.close()

    def _ensure_open(self) -> None:
        if self._disposed:
            raise StorageValidationError("repository is disposed")

    def _apply_migrations(self) -> None:
        """Apply atomic, idempotent schema creation or legacy tenant-column migration."""
        raw_conn = self._engine.raw_connection()
        try:
            dbapi_conn = raw_conn.driver_connection
            if not isinstance(dbapi_conn, sqlite3.Connection):
                raise StorageMigrationError("unsupported database driver for SQLite migration")
            prev_isolation = dbapi_conn.isolation_level
            # Use explicit BEGIN IMMEDIATE/COMMIT/ROLLBACK for atomic DDL migration.
            dbapi_conn.isolation_level = None
            cursor = dbapi_conn.cursor()
            in_tx = False
            try:
                cursor.execute("BEGIN IMMEDIATE")
                in_tx = True
                self._run_migration_in_tx(cursor)
                cursor.execute("COMMIT")
                in_tx = False
            except StorageMigrationError:
                if in_tx:
                    cursor.execute("ROLLBACK")
                raise
            except Exception as exc:
                if in_tx:
                    cursor.execute("ROLLBACK")
                raise StorageMigrationError("storage schema migration failed") from exc
            finally:
                cursor.close()
                dbapi_conn.isolation_level = prev_isolation
        finally:
            raw_conn.close()

    def _run_migration_in_tx(self, cursor: sqlite3.Cursor) -> None:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name VARCHAR(128) NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )

        table_row = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='analysis_runs'"
        ).fetchone()

        if table_row is None:
            self._create_analysis_runs_table(cursor, table_name="analysis_runs")
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS ix_analysis_runs_tenant_id "
                "ON analysis_runs (tenant_id)"
            )
            self._record_migration(cursor)
            return

        columns = cursor.execute("PRAGMA table_info(analysis_runs)").fetchall()
        col_map = {str(col[1]): col for col in columns}
        required_legacy_cols = {
            "run_id",
            "created_at",
            "old_spec_sha256",
            "new_spec_sha256",
            "consumer_repo_id",
            "report_json",
        }
        if not required_legacy_cols.issubset(col_map.keys()):
            raise StorageMigrationError("unexpected analysis_runs schema; cannot migrate safely")

        if int(col_map["run_id"][5]) != 1:
            raise StorageMigrationError("existing analysis_runs must have run_id as PRIMARY KEY")

        if "tenant_id" not in col_map:
            self._rebuild_legacy_analysis_runs(cursor)
            self._record_migration(cursor)
            return

        tenant_col = col_map["tenant_id"]
        if int(tenant_col[3]) != 1:
            raise StorageMigrationError("existing tenant_id column must be NOT NULL")
        bad_rows = cursor.execute(
            "SELECT COUNT(*) FROM analysis_runs "
            "WHERE tenant_id IS NULL OR length(trim(tenant_id)) = 0"
        ).fetchone()
        if bad_rows is not None and int(bad_rows[0]) > 0:
            raise StorageMigrationError("existing analysis_runs contains empty tenant_id values")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS ix_analysis_runs_tenant_id ON analysis_runs (tenant_id)"
        )
        self._record_migration(cursor)

    def _create_analysis_runs_table(self, cursor: sqlite3.Cursor, *, table_name: str) -> None:
        if table_name not in ("analysis_runs", "analysis_runs_new"):
            raise StorageMigrationError("invalid internal migration table name")
        cursor.execute(
            f"""
            CREATE TABLE {table_name} (
                run_id VARCHAR(64) NOT NULL,
                tenant_id VARCHAR(128) NOT NULL,
                created_at DATETIME NOT NULL,
                old_spec_sha256 VARCHAR(64) NOT NULL,
                new_spec_sha256 VARCHAR(64) NOT NULL,
                consumer_repo_id VARCHAR(255) NOT NULL,
                report_json TEXT NOT NULL,
                PRIMARY KEY (run_id),
                CONSTRAINT ck_analysis_runs_tenant_nonempty CHECK (length(trim(tenant_id)) > 0)
            )
            """
        )

    def _rebuild_legacy_analysis_runs(self, cursor: sqlite3.Cursor) -> None:
        null_ids = cursor.execute(
            "SELECT COUNT(*) FROM analysis_runs WHERE run_id IS NULL OR length(trim(run_id)) = 0"
        ).fetchone()
        if null_ids is not None and int(null_ids[0]) > 0:
            raise StorageMigrationError("legacy analysis_runs contains invalid run_id values")

        before_count_row = cursor.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()
        before_count = int(before_count_row[0]) if before_count_row is not None else 0

        cursor.execute("DROP TABLE IF EXISTS analysis_runs_new")
        self._create_analysis_runs_table(cursor, table_name="analysis_runs_new")
        cursor.execute(
            """
            INSERT INTO analysis_runs_new (
                run_id,
                tenant_id,
                created_at,
                old_spec_sha256,
                new_spec_sha256,
                consumer_repo_id,
                report_json
            )
            SELECT
                run_id,
                ?,
                created_at,
                old_spec_sha256,
                new_spec_sha256,
                consumer_repo_id,
                report_json
            FROM analysis_runs
            """,
            (LEGACY_UNASSIGNED_TENANT_ID,),
        )
        after_count_row = cursor.execute("SELECT COUNT(*) FROM analysis_runs_new").fetchone()
        after_count = int(after_count_row[0]) if after_count_row is not None else -1
        if after_count != before_count:
            raise StorageMigrationError("legacy migration row-count mismatch; aborting")

        cursor.execute("DROP TABLE analysis_runs")
        cursor.execute("ALTER TABLE analysis_runs_new RENAME TO analysis_runs")
        cursor.execute(
            "CREATE INDEX ix_analysis_runs_tenant_id ON analysis_runs (tenant_id)"
        )

    def _record_migration(self, cursor: sqlite3.Cursor) -> None:
        cursor.execute(
            """
            INSERT OR IGNORE INTO schema_migrations (version, name, applied_at)
            VALUES (?, ?, ?)
            """,
            (
                MIGRATION_VERSION_TENANT_ISOLATION,
                MIGRATION_NAME_TENANT_ISOLATION,
                datetime.now(UTC).isoformat(),
            ),
        )

    def connection_pragmas(self) -> dict[str, int | str]:
        """Inspect effective SQLite pragma settings on a live repository connection."""
        self._ensure_open()
        with self._engine.connect() as conn:
            journal = str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
            busy = int(conn.execute(text("PRAGMA busy_timeout")).scalar_one())
            fk = int(conn.execute(text("PRAGMA foreign_keys")).scalar_one())
        return {"journal_mode": journal, "busy_timeout": busy, "foreign_keys": fk}

    def save_report(
        self,
        report: AnalysisReport,
        *,
        tenant_id: str,
        allow_same_tenant_update: bool = False,
    ) -> None:
        """Persist an AnalysisReport bound strictly to the trusted tenant_id.

        Defaults to insert-only (``allow_same_tenant_update=False``). When
        ``allow_same_tenant_update=True``, executes an atomic SQLite
        ``ON CONFLICT(run_id) DO UPDATE ... WHERE tenant_id = :tenant_id`` so
        cross-tenant rows and ``legacy-unassigned`` rows can never be modified.
        """
        self._ensure_open()
        clean_tenant = validate_tenant_id(tenant_id)
        clean_run_id = validate_run_id(report.run_id)
        values: dict[str, Any] = {
            "run_id": clean_run_id,
            "tenant_id": clean_tenant,
            "created_at": report.created_at,
            "old_spec_sha256": report.old_spec_sha256,
            "new_spec_sha256": report.new_spec_sha256,
            "consumer_repo_id": report.consumer_repo_id,
            "report_json": report.model_dump_json(),
        }
        with self._session_factory() as session:
            try:
                if not allow_same_tenant_update:
                    session.execute(sqlite_insert(AnalysisRunRecord).values(**values))
                    session.commit()
                    return

                stmt = sqlite_insert(AnalysisRunRecord).values(**values)
                update_stmt = stmt.on_conflict_do_update(
                    index_elements=[AnalysisRunRecord.run_id],
                    set_={
                        "created_at": stmt.excluded.created_at,
                        "old_spec_sha256": stmt.excluded.old_spec_sha256,
                        "new_spec_sha256": stmt.excluded.new_spec_sha256,
                        "consumer_repo_id": stmt.excluded.consumer_repo_id,
                        "report_json": stmt.excluded.report_json,
                    },
                    where=(AnalysisRunRecord.tenant_id == clean_tenant),
                )
                result = cast(CursorResult[Any], session.execute(update_stmt))
                if int(result.rowcount or 0) != 1:
                    session.rollback()
                    raise RunConflictError()
                session.commit()
            except RunConflictError:
                raise
            except IntegrityError as exc:
                session.rollback()
                raise RunConflictError() from exc
            except Exception:
                session.rollback()
                raise

    def get_report(self, run_id: str, *, tenant_id: str) -> AnalysisReport | None:
        """Retrieve a persisted AnalysisReport scoped strictly to tenant_id."""
        self._ensure_open()
        clean_tenant = validate_tenant_id(tenant_id)
        clean_run_id = validate_run_id(run_id)
        with self._session_factory() as session:
            stmt = select(AnalysisRunRecord).where(
                AnalysisRunRecord.run_id == clean_run_id,
                AnalysisRunRecord.tenant_id == clean_tenant,
            )
            row = session.execute(stmt).scalar_one_or_none()
            if row is None:
                return None
            return parse_report_forward_compatible(row.report_json)

    def get_legacy_unassigned_report(self, run_id: str) -> AnalysisReport | None:
        """Internal/offline-only reader for quarantined ``legacy-unassigned`` rows.

        Never exposed through authenticated HTTP routes and never accepts a
        caller-supplied tenant identifier.
        """
        self._ensure_open()
        clean_run_id = validate_run_id(run_id)
        with self._session_factory() as session:
            stmt = select(AnalysisRunRecord).where(
                AnalysisRunRecord.run_id == clean_run_id,
                AnalysisRunRecord.tenant_id == LEGACY_UNASSIGNED_TENANT_ID,
            )
            row = session.execute(stmt).scalar_one_or_none()
            if row is None:
                return None
            return parse_report_forward_compatible(row.report_json)

    def dispose(self) -> None:
        """Idempotently dispose SQLAlchemy engine pools and mark repository closed."""
        if not self._disposed:
            self._disposed = True
            self._engine.dispose()
