"""SQLAlchemy models and persistence helpers (append-only history_events, unique idempotency_key)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (DDL, JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text,
                        UniqueConstraint, create_engine, event, func, select)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

BST = timezone(timedelta(hours=6))


class AppendOnlyViolation(Exception):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def to_aware_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def bst(dt: datetime | None) -> str | None:
    return None if dt is None else to_aware_utc(dt).astimezone(BST).isoformat()


class Base(DeclarativeBase):
    pass


class ScenarioRun(Base):
    __tablename__ = "scenario_runs"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    scenario: Mapped[str] = mapped_column(String)
    reading: Mapped[str] = mapped_column(String)
    window_start: Mapped[datetime] = mapped_column(DateTime)
    window_end: Mapped[datetime] = mapped_column(DateTime)
    decision_time: Mapped[datetime] = mapped_column(DateTime)
    rps: Mapped[float] = mapped_column(Float)
    context: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RequestObservation(Base):
    __tablename__ = "request_observations"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    req_id: Mapped[str] = mapped_column(String)
    offset_s: Mapped[int] = mapped_column(Integer)
    ts_utc: Mapped[datetime] = mapped_column(DateTime)
    route: Mapped[str] = mapped_column(String)
    service: Mapped[str] = mapped_column(String)
    outcome: Mapped[str] = mapped_column(String)
    attempt_number: Mapped[int] = mapped_column(Integer)
    is_canary: Mapped[bool] = mapped_column(Boolean)
    mesh_rejected: Mapped[bool] = mapped_column(Boolean)
    latency_ms: Mapped[int] = mapped_column(Integer)


class MetricSeries(Base):
    __tablename__ = "metric_series"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    ext_id: Mapped[str] = mapped_column(String)
    name: Mapped[str] = mapped_column(String)
    labels: Mapped[dict] = mapped_column(JSON)
    value: Mapped[float] = mapped_column(Float)
    __table_args__ = (UniqueConstraint("run_id", "ext_id"),)


class LogLine(Base):
    __tablename__ = "log_lines"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    ext_id: Mapped[str] = mapped_column(String)
    ts_utc: Mapped[datetime] = mapped_column(DateTime)
    service: Mapped[str] = mapped_column(String)
    level: Mapped[str] = mapped_column(String)
    message: Mapped[str] = mapped_column(Text)
    trace_id: Mapped[str | None] = mapped_column(String, nullable=True)
    extra: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint("run_id", "ext_id"),)


class TraceSpan(Base):
    __tablename__ = "trace_spans"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    ext_id: Mapped[str] = mapped_column(String)
    trace_id: Mapped[str] = mapped_column(String)
    span_id: Mapped[str] = mapped_column(String)
    parent_span_id: Mapped[str | None] = mapped_column(String, nullable=True)
    service: Mapped[str] = mapped_column(String)
    span_kind: Mapped[str] = mapped_column(String)
    status_code: Mapped[str] = mapped_column(String)
    attributes: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint("run_id", "ext_id"),)


class ConfigRevision(Base):
    __tablename__ = "config_revisions"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    ext_id: Mapped[str] = mapped_column(String)
    repository: Mapped[str] = mapped_column(String)
    path: Mapped[str] = mapped_column(String)
    object_kind: Mapped[str] = mapped_column(String)
    object_name: Mapped[str] = mapped_column(String)
    field: Mapped[str] = mapped_column(String)
    previous_value: Mapped[str] = mapped_column(String)
    current_value: Mapped[str] = mapped_column(String)
    commit_sha: Mapped[str] = mapped_column(String)
    author: Mapped[str] = mapped_column(String)
    committed_at: Mapped[datetime] = mapped_column(DateTime)
    merged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    is_emergency: Mapped[bool] = mapped_column(Boolean, default=False)


class SloSetting(Base):
    __tablename__ = "slo_settings"
    service: Mapped[str] = mapped_column(String, primary_key=True)
    objective: Mapped[float | None] = mapped_column(Float, nullable=True)
    window_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    assumption: Mapped[str | None] = mapped_column(String, nullable=True)
    exclusions: Mapped[dict] = mapped_column(JSON, default=dict)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("scenario_runs.id"), index=True)
    service: Mapped[str] = mapped_column(String)
    summary: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String, index=True)
    severity: Mapped[str] = mapped_column(String)
    severity_reason: Mapped[str] = mapped_column(Text)
    autonomy_level: Mapped[int] = mapped_column(Integer, default=1)
    indicator: Mapped[dict] = mapped_column(JSON)
    attribution: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class Plan(Base):
    __tablename__ = "plans"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    approval_state: Mapped[str] = mapped_column(String)
    outcome: Mapped[str] = mapped_column(String)
    created_by: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PlanAction(Base):
    __tablename__ = "plan_actions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("plans.id"), index=True)
    position: Mapped[int] = mapped_column(Integer)
    ladder_level: Mapped[str] = mapped_column(String)
    action: Mapped[str] = mapped_column(String)
    target: Mapped[str] = mapped_column(String)
    field: Mapped[str | None] = mapped_column(String, nullable=True)
    desired_value: Mapped[str | None] = mapped_column(String, nullable=True)
    idempotency_class: Mapped[str] = mapped_column(String)
    reversibility: Mapped[str] = mapped_column(String)
    blast_radius: Mapped[str] = mapped_column(String)
    requires_approval: Mapped[bool] = mapped_column(Boolean)
    rationale: Mapped[str] = mapped_column(Text)
    safety: Mapped[dict] = mapped_column(JSON)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("plans.id"), index=True)
    approver: Mapped[str] = mapped_column(String)
    role: Mapped[str] = mapped_column(String)
    decision: Mapped[str] = mapped_column(String)
    rationale: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Action(Base):
    __tablename__ = "actions"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    plan_id: Mapped[str] = mapped_column(String)
    action_id: Mapped[str] = mapped_column(String)
    action: Mapped[str] = mapped_column(String)
    target: Mapped[str] = mapped_column(String)
    actor: Mapped[str] = mapped_column(String)
    idempotency_key: Mapped[str] = mapped_column(String, unique=True)
    request_hash: Mapped[str] = mapped_column(String)
    outcome: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ClusterState(Base):
    __tablename__ = "cluster_state"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String, index=True)
    object_ref: Mapped[str] = mapped_column(String)
    field: Mapped[str] = mapped_column(String)
    value: Mapped[str] = mapped_column(String)
    applied_by: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    cause_removed: Mapped[bool] = mapped_column(Boolean)
    symptom_resolved: Mapped[bool] = mapped_column(Boolean)
    observed: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Closure(Base):
    __tablename__ = "closures"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    closed_by: Mapped[str] = mapped_column(String)
    role: Mapped[str] = mapped_column(String)
    note: Mapped[str] = mapped_column(Text)
    budget_consumed_pct: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class BudgetLedger(Base):
    __tablename__ = "budget_ledger"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    service: Mapped[str] = mapped_column(String, index=True)
    incident_id: Mapped[str] = mapped_column(String)
    consumed_pct: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class HistoryEvent(Base):
    __tablename__ = "history_events"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_id: Mapped[str] = mapped_column(String, index=True)
    incident_id: Mapped[str | None] = mapped_column(String, index=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String)
    actor: Mapped[str] = mapped_column(String)
    ts_utc: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    note: Mapped[str] = mapped_column(Text, default="")
    before: Mapped[Any] = mapped_column(JSON, nullable=True)
    after: Mapped[Any] = mapped_column(JSON, nullable=True)


@event.listens_for(HistoryEvent, "before_update")
def _no_update(mapper, connection, target):
    raise AppendOnlyViolation("history_events is append-only: UPDATE is not allowed")


@event.listens_for(HistoryEvent, "before_delete")
def _no_delete(mapper, connection, target):
    raise AppendOnlyViolation("history_events is append-only: DELETE is not allowed")


event.listen(HistoryEvent.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS history_no_update BEFORE UPDATE ON history_events "
    "BEGIN SELECT RAISE(ABORT, 'history_events is append-only'); END;"
).execute_if(dialect="sqlite"))
event.listen(HistoryEvent.__table__, "after_create", DDL(
    "CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history_events "
    "BEGIN SELECT RAISE(ABORT, 'history_events is append-only'); END;"
).execute_if(dialect="sqlite"))


def append_history(session: Session, *, entity_id: str, event_type: str, actor: str,
                   incident_id: str | None = None, note: str = "",
                   before: Any = None, after: Any = None) -> HistoryEvent:
    ev = HistoryEvent(entity_id=entity_id, incident_id=incident_id, event_type=event_type,
                      actor=actor, ts_utc=utcnow(), note=note, before=before, after=after)
    session.add(ev)
    session.flush()
    return ev


def history_for(session: Session, entity_id: str) -> list[HistoryEvent]:
    return list(session.scalars(
        select(HistoryEvent)
        .where((HistoryEvent.entity_id == entity_id) | (HistoryEvent.incident_id == entity_id))
        .order_by(HistoryEvent.pk)))


def new_id(session: Session, prefix: str, model: type[Base]) -> str:
    n = session.scalar(select(func.count()).select_from(model)) or 0
    return f"{prefix}-{n + 1:03d}"


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        kwargs: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if ":memory:" in url or url in ("sqlite://", "sqlite:///"):
            kwargs["poolclass"] = StaticPool
        return create_engine(url, **kwargs)
    return create_engine(url, pool_pre_ping=True)


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)


def reset_db(engine: Engine) -> None:
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)