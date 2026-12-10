"""SQLite/PostgreSQL-compatible SQLAlchemy persistence for analysis runs."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from packages.domain.models import AnalysisReport, parse_report_forward_compatible
from sqlalchemy import DateTime, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class Base(DeclarativeBase):
    """SQLAlchemy declarative base."""


class AnalysisRunRecord(Base):
    """Persisted analysis run report row."""

    __tablename__ = "analysis_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    old_spec_sha256: Mapped[str] = mapped_column(String(64))
    new_spec_sha256: Mapped[str] = mapped_column(String(64))
    consumer_repo_id: Mapped[str] = mapped_column(String(255))
    report_json: Mapped[str] = mapped_column(Text)


class RunRepository:
    """Repository managing analysis runs in SQLite (or PostgreSQL)."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._engine = create_engine(f"sqlite:///{db_path.as_posix()}", future=True)
        Base.metadata.create_all(self._engine)
        self._session_factory: sessionmaker[Session] = sessionmaker(
            bind=self._engine, expire_on_commit=False
        )

    def save_report(self, report: AnalysisReport) -> None:
        """Persist an AnalysisReport deterministically."""
        row = AnalysisRunRecord(
            run_id=report.run_id,
            created_at=report.created_at,
            old_spec_sha256=report.old_spec_sha256,
            new_spec_sha256=report.new_spec_sha256,
            consumer_repo_id=report.consumer_repo_id,
            report_json=report.model_dump_json(),
        )
        with self._session_factory() as session:
            session.merge(row)
            session.commit()

    def get_report(self, run_id: str) -> AnalysisReport | None:
        """Retrieve a persisted AnalysisReport by run_id."""
        with self._session_factory() as session:
            row = session.get(AnalysisRunRecord, run_id)
            if row is None:
                return None
            return parse_report_forward_compatible(row.report_json)
