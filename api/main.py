"""FastAPI wiring: replay -> indicator -> attribution -> plan -> safety gate -> idempotent
action -> verification -> closure.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterator, Literal
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from adapters import db
from adapters.config import AppConfig, load_config
from adapters.db import (Action, Approval, BudgetLedger, ClusterState, Closure, ConfigRevision,
                         Incident, LogLine, MetricSeries, Plan, PlanAction, RequestObservation,
                         ScenarioRun, SloSetting, TraceSpan, Verification, append_history, bst,
                         history_for, new_id, to_aware_utc)
from adapters.fixture_loader import UnknownScenario, load_scenario
from domain.indicator import ExclusionRule, compute_indicator
from domain.ladder import build_plan
from domain.lifecycle import InvalidTransition, transition
from domain.safety import (ActionInfo, ChainResult, ChangeInfo, Controller, SafetyContext,
                           is_human_principal, run_chain)
from domain.severity import assess

AGENT_PREFIXES = ("auto-agent", "agent", "bot", "system")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, detail: str = ""):
        super().__init__(message)
        self.status, self.code, self.message, self.detail = status, code, message, detail


class _Body(BaseModel):
    model_config = ConfigDict(coerce_numbers_to_str=True, extra="ignore")


class Evidence(_Body):
    metric_ids: list[str] = []
    log_ids: list[str] = []
    span_ids: list[str] = []


class AttributionIn(_Body):
    object_kind: str = Field(min_length=1)
    object_name: str = Field(min_length=1)
    field: str = Field(min_length=1)
    previous_value: str
    current_value: str
    change_event: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    ruled_out: list[str] = []
    evidence: Evidence = Evidence()


class PlanIn(_Body):
    actor: str = Field(min_length=1)


class ApprovalIn(_Body):
    plan_id: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    role: str = Field(min_length=1)
    decision: Literal["approve", "reject"]
    rationale: str = Field(min_length=1)


class ActionIn(_Body):
    plan_id: str = Field(min_length=1)
    action_id: str = Field(min_length=1)
    action: str = Field(min_length=1)
    target: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)


class VerificationIn(_Body):
    actor: str = Field(min_length=1)
    observed_total: int | None = Field(default=None, gt=0)
    observed_errors: int | None = Field(default=None, ge=0)
    hold_minutes: int = Field(default=0, ge=0)


class ClosureIn(_Body):
    closed_by: str = Field(min_length=1)
    role: str = Field(min_length=1)
    note: str = Field(min_length=1)


class PatchIn(_Body):
    actor: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    severity: Literal["SEV-1", "SEV-2", "SEV-3", "UNATTRIBUTED"] | None = None
    autonomy_level: int | None = Field(default=None, ge=0, le=3)


class ResumeIn(_Body):
    actor: str = Field(min_length=1)
    rationale: str = Field(min_length=1)


class SloIn(_Body):
    objective: float | None = Field(default=None, gt=0, lt=1)
    window_days: int | None = Field(default=None, gt=0)
    assumption: Literal["sustained", "clean_prior"] | None = None
    exclusions: dict[str, bool] | None = None
    actor: str = "operator"


def _is_agent(name: str) -> bool:
    return name.lower().startswith(AGENT_PREFIXES)


def _require_human(name: str, role: str, cfg: AppConfig, what: str) -> None:
    roles = cfg.safety.get("approver_roles", [])
    if _is_agent(name) or role not in roles:
        raise ApiError(403, "FORBIDDEN", f"{what} requires a named human in one of the roles {roles}",
                       f"got actor={name!r}, role={role!r}")


def _incident(session: Session, incident_id: str) -> Incident:
    inc = session.get(Incident, incident_id)
    if inc is None:
        raise ApiError(404, "NOT_FOUND", f"incident {incident_id} was not found",
                       "no identifier was substituted")
    return inc


def _move(inc: Incident, target: str, **kw: bool) -> str:
    old = inc.status
    try:
        inc.status = transition(old, target, **kw)
    except InvalidTransition as exc:
        raise ApiError(409, "INVALID_TRANSITION",
                       f"cannot move from {exc.current} to {exc.target}",
                       f"incident is {exc.current}; state retained") from exc
    return old


def _effective(session: Session, cfg: AppConfig, service: str) -> dict[str, Any]:
    base = cfg.services[service]
    st = session.get(SloSetting, service)
    over = (st.exclusions or {}) if st else {}
    return {
        "objective": st.objective if st and st.objective else base.objective,
        "window_days": st.window_days if st and st.window_days else base.window_days,
        "assumption": st.assumption if st and st.assumption else cfg.long_window_assumption,
        "rules": [ExclusionRule(r.id, bool(over.get(r.id, r.enabled)), r.match)
                  for r in cfg.exclusions],
    }


def _compute(session: Session, cfg: AppConfig, run: ScenarioRun, service: str) -> dict[str, Any]:
    eff = _effective(session, cfg, service)
    q = select(RequestObservation.offset_s, RequestObservation.route, RequestObservation.outcome,
               RequestObservation.attempt_number, RequestObservation.is_canary,
               RequestObservation.mesh_rejected).where(
        RequestObservation.run_id == run.id, RequestObservation.service == service)
    rows = [{"timestamp": o, "route": r, "outcome": out, "attempt_number": a,
             "is_canary": c, "mesh_rejected": m} for o, r, out, a, c, m in session.execute(q)]
    span = int((run.window_end - run.window_start).total_seconds())
    return compute_indicator(rows, objective=eff["objective"], rules=eff["rules"],
                             ladder=cfg.ladder, window_seconds=span, rps=run.rps,
                             window_days=eff["window_days"], assumption=eff["assumption"])


def _budget_remaining(session: Session, service: str) -> float:
    used = session.scalar(select(func.coalesce(func.sum(BudgetLedger.consumed_pct), 0.0))
                          .where(BudgetLedger.service == service)) or 0.0
    return max(0.0, 100.0 - used)


def _verdicts(vs) -> list[dict]:
    return [{"guard": v.guard, "reason": v.reason, "outcome": v.outcome, "details": v.details}
            for v in vs]


def _chain_result_json(res: ChainResult) -> dict:
    return {"outcome": res.outcome, "refusals": _verdicts(res.refusals),
            "satisfied_by_approval": _verdicts(res.satisfied), "passed": res.passed}


def _safety_ctx(session: Session, cfg: AppConfig, inc: Incident, run: ScenarioRun,
                planned_like: dict, *, approved: bool) -> SafetyContext:
    attr = inc.attribution or {}
    kind, name = attr["object_kind"], attr["object_name"]
    latest = session.scalar(select(ConfigRevision).where(
        ConfigRevision.run_id == run.id, ConfigRevision.object_kind == kind,
        ConfigRevision.object_name == name).order_by(ConfigRevision.committed_at.desc()))
    target = f"{kind}/{name}"
    change = None
    if latest is not None:
        change = ChangeInfo(
            object_ref=target, repository=latest.repository, author=latest.author,
            committed_at=to_aware_utc(latest.committed_at), message=latest.message,
            commit_sha=latest.commit_sha, declared_emergency=latest.is_emergency,
            is_human=is_human_principal(latest.author, run.context.get("human_principals", [])))
    controllers = [Controller(c["name"], c.get("app", ""), c["path"], bool(c.get("self_heal")),
                              c.get("revert_within_seconds"))
                   for c in run.context.get("controllers", [])]
    s = cfg.safety
    return SafetyContext(
        now=to_aware_utc(run.decision_time), target=target, change=change,
        action=ActionInfo(planned_like["action"], planned_like["idempotency_class"],
                          planned_like["reversibility"], planned_like["blast_radius"]),
        controllers=controllers, approved=approved, autonomy_level=inc.autonomy_level,
        emergency_pattern=s.get("emergency_pattern", "^EMERGENCY-"),
        human_hold_minutes=int(s.get("human_change_hold_minutes", 30)),
        l3_allowlist=tuple(s.get("l3_allowlist", ())) or ("roll_back",))


def _contention_evidence(session: Session, run: ScenarioRun) -> dict:
    metrics = [m.ext_id for m in session.scalars(select(MetricSeries).where(
        MetricSeries.run_id == run.id)) if m.name.startswith(("argocd", "flux"))]
    logs = [l.ext_id for l in session.scalars(select(LogLine).where(LogLine.run_id == run.id))
            if any(k in l.service for k in ("argocd", "flux")) or "out-of-band" in l.message]
    return {"controllers": run.context.get("controllers", []),
            "metric_ids": metrics, "log_ids": logs}


def _latest_verification(session: Session, incident_id: str) -> Verification | None:
    return session.scalar(select(Verification).where(Verification.incident_id == incident_id)
                          .order_by(Verification.created_at.desc(), Verification.id.desc()))


def _plan_view(session: Session, plan: Plan) -> dict:
    acts = session.scalars(select(PlanAction).where(PlanAction.plan_id == plan.id)
                           .order_by(PlanAction.position)).all()
    return {"id": plan.id, "approval_state": plan.approval_state, "outcome": plan.outcome,
            "created_by": plan.created_by, "created_at": bst(plan.created_at),
            "actions": [{"id": a.id, "ladder_level": a.ladder_level, "action": a.action,
                         "target": a.target, "field": a.field, "desired_value": a.desired_value,
                         "idempotency_class": a.idempotency_class,
                         "reversibility": a.reversibility, "blast_radius": a.blast_radius,
                         "requires_approval": a.requires_approval, "rationale": a.rationale,
                         "safety": a.safety} for a in acts]}


def _incident_view(session: Session, inc: Incident, *, with_history: bool = True) -> dict:
    plans = session.scalars(select(Plan).where(Plan.incident_id == inc.id)
                            .order_by(Plan.created_at, Plan.id)).all()
    execs = session.scalars(select(Action).where(Action.incident_id == inc.id)
                            .order_by(Action.created_at)).all()
    ver = _latest_verification(session, inc.id)
    clo = session.scalar(select(Closure).where(Closure.incident_id == inc.id))
    view = {
        "id": inc.id, "run_id": inc.run_id, "service": inc.service, "summary": inc.summary,
        "status": inc.status, "severity": inc.severity, "severity_reason": inc.severity_reason,
        "autonomy_level": inc.autonomy_level, "indicator": inc.indicator,
        "attributed_cause": inc.attribution,
        "blast_radius": {"affected_services": [inc.service], "routes": inc.indicator["routes"],
                         "internal": inc.indicator["internal"]},
        "error_budget_consumed_pct": inc.indicator["budget"]["consumed_pct"],
        "error_budget_remaining_pct": _budget_remaining(session, inc.service),
        "plans": [_plan_view(session, p) for p in plans],
        "executions": [{"id": a.id, "action": a.action, "target": a.target, "actor": a.actor,
                        "idempotency_key": a.idempotency_key, "outcome": a.outcome,
                        "at": bst(a.created_at)} for a in execs],
        "verification": None if ver is None else {
            "cause_removed": ver.cause_removed, "symptom_resolved": ver.symptom_resolved,
            "observed": ver.observed, "at": bst(ver.created_at)},
        "closure": None if clo is None else {
            "closed_by": clo.closed_by, "role": clo.role, "note": clo.note,
            "budget_consumed_pct": clo.budget_consumed_pct, "at": bst(clo.created_at)},
        "created_at": bst(inc.created_at), "updated_at": bst(inc.updated_at),
    }
    if with_history:
        view["history"] = _history_json(session, inc.id)
    return view


def _history_json(session: Session, entity_id: str) -> list[dict]:
    return [{"id": h.pk, "entity_id": h.entity_id, "incident_id": h.incident_id,
             "event_type": h.event_type, "actor": h.actor, "timestamp": bst(h.ts_utc),
             "note": h.note, "before": h.before, "after": h.after}
            for h in history_for(session, entity_id)]


def create_app(database_url: str | None = None, config_path: str | None = None,
               fixtures_dir: str | None = None) -> FastAPI:
    import os
    app = FastAPI(title="CHA-BAGAN OPS AI - backend", version="0.1.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.engine = db.make_engine(
        database_url or os.environ.get("DATABASE_URL", "sqlite:///./cha_bagan.db"))
    app.state.cfg = load_config(config_path)
    app.state.fixtures_dir = fixtures_dir
    db.init_db(app.state.engine)

    def get_session(request: Request) -> Iterator[Session]:
        with Session(request.app.state.engine) as s:
            yield s

    def get_cfg(request: Request) -> AppConfig:
        return request.app.state.cfg

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError):
        return JSONResponse({"error": exc.code, "message": exc.message, "detail": exc.detail},
                            status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        detail = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
        return JSONResponse({"error": "VALIDATION_ERROR", "message": "request is invalid",
                             "detail": detail}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"error": "HTTP_ERROR", "message": str(exc.detail), "detail": ""},
                            status_code=exc.status_code)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/ready")
    def ready(session: Session = Depends(get_session)):
        try:
            session.execute(text("select 1"))
        except Exception as exc:
            raise ApiError(503, "NOT_READY", "database unavailable", str(exc)) from exc
        return {"status": "ready", "database": "ok"}

    @app.get("/slo")
    def get_slo(session: Session = Depends(get_session), cfg: AppConfig = Depends(get_cfg)):
        out = {}
        for name in cfg.services:
            eff = _effective(session, cfg, name)
            out[name] = {"objective": eff["objective"], "window_days": eff["window_days"],
                         "long_window_assumption": eff["assumption"],
                         "exclusions": [{"id": r.id, "enabled": r.enabled, "match": dict(r.match)}
                                        for r in eff["rules"]]}
        return {"services": out,
                "burn_rate_ladder": [{"tier": t.tier, "long_s": t.long_s, "short_s": t.short_s,
                                      "factor": t.factor, "action": t.action} for t in cfg.ladder]}

    @app.put("/slo/{service}")
    def put_slo(service: str, body: SloIn, session: Session = Depends(get_session),
                cfg: AppConfig = Depends(get_cfg)):
        if service not in cfg.services:
            raise ApiError(404, "NOT_FOUND", f"service {service} has no SLO", "unknown service")
        known = {r.id for r in cfg.exclusions}
        for rid in (body.exclusions or {}):
            if rid not in known:
                raise ApiError(404, "NOT_FOUND", f"exclusion rule {rid} is unknown",
                               f"known rules: {sorted(known)}")
        st = session.get(SloSetting, service) or SloSetting(service=service, exclusions={})
        before = {"objective": st.objective, "window_days": st.window_days,
                  "assumption": st.assumption, "exclusions": dict(st.exclusions or {})}
        if body.objective is not None:
            st.objective = body.objective
        if body.window_days is not None:
            st.window_days = body.window_days
        if body.assumption is not None:
            st.assumption = body.assumption
        if body.exclusions:
            st.exclusions = {**(st.exclusions or {}), **body.exclusions}
        session.merge(st)
        append_history(session, entity_id=service, event_type="slo_changed", actor=body.actor,
                       note="SLO configuration changed", before=before,
                       after={"objective": st.objective, "window_days": st.window_days,
                              "assumption": st.assumption, "exclusions": st.exclusions})
        session.commit()
        return get_slo(session, cfg)

    @app.get("/services")
    def services(session: Session = Depends(get_session)):
        run = session.scalar(select(ScenarioRun).order_by(ScenarioRun.created_at.desc(),
                                                          ScenarioRun.id.desc()))
        return {"services": (run.context.get("services", []) if run else []),
                "edge_path": (run.context.get("edge_path", []) if run else [])}

    @app.get("/revisions")
    def revisions(run_id: str | None = None, path: str | None = None,
                  object_name: str | None = None, session: Session = Depends(get_session)):
        q = select(ConfigRevision).order_by(ConfigRevision.committed_at)
        if run_id:
            q = q.where(ConfigRevision.run_id == run_id)
        if path:
            q = q.where(ConfigRevision.path == path)
        if object_name:
            q = q.where(ConfigRevision.object_name == object_name)
        return [{"id": r.ext_id, "run_id": r.run_id, "repository": r.repository, "path": r.path,
                 "object_kind": r.object_kind, "object_name": r.object_name, "field": r.field,
                 "previous_value": r.previous_value, "current_value": r.current_value,
                 "commit_sha": r.commit_sha, "author": r.author,
                 "committed_at": bst(r.committed_at), "merged_at": bst(r.merged_at),
                 "synced_at": bst(r.synced_at), "message": r.message,
                 "is_emergency": r.is_emergency} for r in session.scalars(q)]

    @app.get("/history/{entity_id}")
    def history(entity_id: str, session: Session = Depends(get_session)):
        return _history_json(session, entity_id)

    @app.post("/admin/reset")
    def admin_reset(request: Request):
        db.reset_db(request.app.state.engine)
        return {"status": "reset"}

    @app.post("/scenarios/{scenario}/replay")
    def replay(scenario: str, request: Request, reading: str = "corrected",
               session: Session = Depends(get_session), cfg: AppConfig = Depends(get_cfg)):
        try:
            run = load_scenario(session, scenario, reading=reading,
                                fixtures_dir=request.app.state.fixtures_dir)
        except UnknownScenario as exc:
            raise ApiError(404, "NOT_FOUND", str(exc), "no fixture was substituted") from exc
        service = cfg.primary_service()
        ind = _compute(session, cfg, run, service)
        verdict = assess(ind)
        if verdict is None:
            append_history(session, entity_id=run.id, event_type="indicator_computed",
                           actor="platform", note="nothing user-visible is wrong; no incident",
                           after={"burn_rate": ind["burn_rate"], "raw_errors": ind["raw_errors"]})
            session.commit()
            return {"run_id": run.id, "incident": None, "indicator": ind,
                    "reason": "nothing user-visible is wrong; chain ended at Observe"}
        title = run.context.get("scenario_title") or f"scenario {run.scenario}"
        inc = Incident(
            id=new_id(session, "INC", Incident), run_id=run.id, service=service,
            summary=f"{title}: user-visible burn {ind['burn_rate']:g}x on {service}",
            status="DETECTED", severity=verdict["severity"], severity_reason=verdict["reason"],
            autonomy_level=int(cfg.safety.get("default_autonomy_level", 1)), indicator=ind)
        session.add(inc)
        session.flush()
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="incident_detected",
                       actor="platform", note=inc.summary, after={"status": "DETECTED"})
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="indicator_computed",
                       actor="platform",
                       note=(f"user-visible {ind['user_visible_errors']}/{ind['user_visible_total']}; "
                             f"assumption={ind['assumption']}"),
                       after={"burn_rate": ind["burn_rate"], "page": ind["page"],
                              "exclusions": [{"rule": e["rule"], "removed": e["removed"]}
                                             for e in ind["exclusions"]]})
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="severity_changed",
                       actor="platform", note=verdict["reason"], after={"severity": inc.severity})
        old = _move(inc, "ATTRIBUTING")
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                       actor="platform", note="awaiting attribution",
                       before={"status": old}, after={"status": inc.status})
        session.commit()
        return _incident_view(session, inc)

    @app.get("/incidents")
    def list_incidents(severity: str | None = None, status: str | None = None,
                       service: str | None = None, session: Session = Depends(get_session)):
        q = select(Incident).order_by(Incident.created_at, Incident.id)
        if severity:
            q = q.where(Incident.severity == severity)
        if status:
            q = q.where(Incident.status == status)
        if service:
            q = q.where(Incident.service == service)
        return [{"id": i.id, "summary": i.summary, "status": i.status, "severity": i.severity,
                 "service": i.service, "created_at": bst(i.created_at)}
                for i in session.scalars(q)]

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str, session: Session = Depends(get_session)):
        return _incident_view(session, _incident(session, incident_id))

    @app.post("/incidents/{incident_id}/recompute")
    def recompute(incident_id: str, session: Session = Depends(get_session),
                  cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        run = session.get(ScenarioRun, inc.run_id)
        ind = _compute(session, cfg, run, inc.service)
        inc.indicator = ind
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="indicator_computed",
                       actor="platform", note=f"recomputed with objective {ind['objective']}",
                       after={"burn_rate": ind["burn_rate"], "page": ind["page"]})
        verdict = assess(ind)
        if verdict and verdict["severity"] != inc.severity:
            before = inc.severity
            inc.severity, inc.severity_reason = verdict["severity"], verdict["reason"]
            append_history(session, entity_id=inc.id, incident_id=inc.id,
                           event_type="severity_changed", actor="platform",
                           note=verdict["reason"], before={"severity": before},
                           after={"severity": inc.severity})
        session.commit()
        return _incident_view(session, inc)

    @app.patch("/incidents/{incident_id}")
    def patch_incident(incident_id: str, body: PatchIn, session: Session = Depends(get_session),
                       cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        if _is_agent(body.actor):
            raise ApiError(403, "FORBIDDEN", "only a human can change severity or autonomy",
                           f"actor {body.actor!r} looks like an agent")
        if body.severity and body.severity != inc.severity:
            before = inc.severity
            inc.severity, inc.severity_reason = body.severity, body.reason
            append_history(session, entity_id=inc.id, incident_id=inc.id,
                           event_type="severity_changed", actor=body.actor, note=body.reason,
                           before={"severity": before}, after={"severity": inc.severity})
        if body.autonomy_level is not None and body.autonomy_level != inc.autonomy_level:
            before = inc.autonomy_level
            inc.autonomy_level = body.autonomy_level
            append_history(session, entity_id=inc.id, incident_id=inc.id,
                           event_type="autonomy_changed", actor=body.actor, note=body.reason,
                           before={"autonomy_level": before},
                           after={"autonomy_level": inc.autonomy_level})
        session.commit()
        return _incident_view(session, inc)

    @app.post("/incidents/{incident_id}/attribution")
    def attribute(incident_id: str, body: AttributionIn, session: Session = Depends(get_session)):
        inc = _incident(session, incident_id)
        run_id = inc.run_id

        def unknown(what: str) -> None:
            if inc.status == "ATTRIBUTING":
                _move(inc, "NEEDS_REVIEW")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="cause_declined",
                           actor="platform", note=f"unknown identifier: {what}",
                           after={"status": inc.status})
            session.commit()
            raise ApiError(404, "NOT_FOUND", f"{what} was not found",
                           "it was not substituted with a similar record; incident is in manual review")

        rev = session.scalar(select(ConfigRevision).where(
            ConfigRevision.run_id == run_id, ConfigRevision.commit_sha == body.change_event,
            ConfigRevision.object_kind == body.object_kind,
            ConfigRevision.object_name == body.object_name, ConfigRevision.field == body.field))
        if rev is None:
            unknown(f"revision {body.change_event} on {body.object_kind}/{body.object_name}"
                    f" field {body.field}")
        for model, ids, label in ((MetricSeries, body.evidence.metric_ids, "metric series"),
                                  (LogLine, body.evidence.log_ids, "log line"),
                                  (TraceSpan, body.evidence.span_ids, "trace span")):
            for ext in ids:
                if session.scalar(select(model.pk).where(model.run_id == run_id,
                                                         model.ext_id == ext)) is None:
                    unknown(f"{label} {ext}")

        if inc.status not in ("ATTRIBUTING", "NEEDS_REVIEW"):
            raise ApiError(409, "INVALID_TRANSITION", f"cannot attribute while {inc.status}",
                           f"incident is {inc.status}; state retained")
        if inc.status == "NEEDS_REVIEW":
            old = _move(inc, "ATTRIBUTING")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                           actor=body.actor, note="reviewer supplied input",
                           before={"status": old}, after={"status": inc.status})

        reasons = []
        if not (body.evidence.metric_ids and body.evidence.log_ids and body.evidence.span_ids):
            reasons.append("evidence must cite at least one metric series, one log line and one trace span")
        if not [r for r in body.ruled_out if r.strip()]:
            reasons.append("at least one ruled-out alternative is required")
        if (rev.previous_value, rev.current_value) != (body.previous_value, body.current_value):
            reasons.append(f"claimed values {body.previous_value}->{body.current_value} do not match "
                           f"revision {rev.commit_sha} ({rev.previous_value}->{rev.current_value})")
        if reasons:
            _move(inc, "NEEDS_REVIEW")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="cause_declined",
                           actor="platform", note="; ".join(reasons), after={"status": inc.status})
            session.commit()
            return {"outcome": "declined", "reasons": reasons, "incident": _incident_view(session, inc)}

        inc.attribution = {
            "object_kind": body.object_kind, "object_name": body.object_name, "field": body.field,
            "previous_value": body.previous_value, "current_value": body.current_value,
            "change_event": body.change_event, "revision_id": rev.ext_id, "author": rev.author,
            "committed_at": bst(rev.committed_at), "commit_message": rev.message,
            "ruled_out": body.ruled_out, "evidence": body.evidence.model_dump(),
            "attributed_by": body.actor}
        old = _move(inc, "ATTRIBUTED")
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="cause_attributed",
                       actor=body.actor,
                       note=(f"{body.object_kind}/{body.object_name} {body.field}: "
                             f"{body.previous_value} -> {body.current_value} (commit {body.change_event})"),
                       before={"status": old},
                       after={"status": inc.status, "evidence": body.evidence.model_dump(),
                              "ruled_out": body.ruled_out})
        session.commit()
        return {"outcome": "attributed", "incident": _incident_view(session, inc)}

    @app.post("/incidents/{incident_id}/plans")
    def create_plan(incident_id: str, body: PlanIn, session: Session = Depends(get_session),
                    cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        if inc.status not in ("ATTRIBUTED", "PLANNING") or not inc.attribution:
            raise ApiError(409, "INVALID_TRANSITION", f"cannot plan while {inc.status}",
                           "an attributed cause is required first; state retained")
        run = session.get(ScenarioRun, inc.run_id)
        if inc.status == "ATTRIBUTED":
            old = _move(inc, "PLANNING")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                           actor=body.actor, note="assembling plan", before={"status": old},
                           after={"status": inc.status})
        planned = build_plan(inc.attribution)
        plan = Plan(id=new_id(session, "PLAN", Plan), incident_id=inc.id, approval_state="pending",
                    outcome="allow", created_by=body.actor)
        session.add(plan)
        session.flush()
        outcome, escalation = "allow", None
        for pos, pa in enumerate(planned, start=1):
            if pa.changes_state:
                res = run_chain(_safety_ctx(session, cfg, inc, run, pa.__dict__ | {"action": pa.action},
                                            approved=False))
                safety = _chain_result_json(res)
                requires = res.outcome == "needs_approval"
                if res.outcome == "escalate":
                    outcome, escalation = "escalate", res
                elif res.outcome == "needs_approval" and outcome != "escalate":
                    outcome = "needs_approval"
            else:
                safety = {"outcome": "allow", "note": "notification only; no state change"}
                requires = False
            session.add(PlanAction(
                id=new_id(session, "ACT", PlanAction), plan_id=plan.id, position=pos,
                ladder_level=pa.ladder_level, action=pa.action, target=pa.target, field=pa.field,
                desired_value=pa.desired_value, idempotency_class=pa.idempotency_class,
                reversibility=pa.reversibility, blast_radius=pa.blast_radius,
                requires_approval=requires, rationale=pa.rationale, safety=safety))
            session.flush()
        plan.outcome = outcome
        append_history(session, entity_id=plan.id, incident_id=inc.id, event_type="plan_proposed",
                       actor=body.actor, note=f"{len(planned)} actions, ordered least to most invasive",
                       after={"outcome": outcome, "ladder": [a.ladder_level for a in planned]})
        if outcome == "escalate":
            plan.approval_state = "escalated"
            ev = _contention_evidence(session, run)
            reasons = _verdicts(escalation.refusals)
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="action_refused",
                           actor="platform", note="; ".join(r["reason"] for r in reasons),
                           after={"guards": reasons, "evidence": ev})
            old = _move(inc, "ESCALATED")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="incident_escalated",
                           actor="platform", note="a second controller owns this object",
                           before={"status": old}, after={"status": inc.status, "evidence": ev})
        elif outcome == "needs_approval":
            gated = session.scalars(select(PlanAction).where(PlanAction.plan_id == plan.id,
                                                             PlanAction.requires_approval)).all()
            refusals = [r for a in gated for r in a.safety["refusals"]]
            old = _move(inc, "AWAITING_APPROVAL")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="approval_requested",
                           actor="platform",
                           note="; ".join(f"[{r['guard']}] {r['reason']}" for r in refusals),
                           before={"status": old}, after={"status": inc.status, "guards": refusals})
        else:
            plan.approval_state = "not_required"
            old = _move(inc, "EXECUTING")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                           actor="platform", note="all guards passed; cleared for unattended execution",
                           before={"status": old}, after={"status": inc.status})
        session.commit()
        return _plan_view(session, plan) | {"incident_status": inc.status}

    @app.post("/incidents/{incident_id}/approvals")
    def approve(incident_id: str, body: ApprovalIn, session: Session = Depends(get_session),
                cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        plan = session.get(Plan, body.plan_id)
        if plan is None or plan.incident_id != inc.id:
            raise ApiError(404, "NOT_FOUND", f"plan {body.plan_id} was not found on {inc.id}", "")
        _require_human(body.approver, body.role, cfg, "approval")
        if inc.status != "AWAITING_APPROVAL":
            raise ApiError(409, "INVALID_TRANSITION", f"nothing to approve while {inc.status}",
                           f"incident is {inc.status}; state retained")
        session.add(Approval(id=new_id(session, "APR", Approval), incident_id=inc.id, plan_id=plan.id,
                             approver=body.approver, role=body.role, decision=body.decision,
                             rationale=body.rationale))
        if body.decision == "approve":
            plan.approval_state = "approved"
            old = _move(inc, "EXECUTING")
            ev = "approval_granted"
        else:
            plan.approval_state = "rejected"
            old = _move(inc, "NEEDS_REVIEW")
            ev = "approval_rejected"
        append_history(session, entity_id=plan.id, incident_id=inc.id, event_type=ev,
                       actor=f"{body.approver} ({body.role})", note=body.rationale,
                       before={"status": old}, after={"status": inc.status})
        session.commit()
        return _incident_view(session, inc)

    @app.post("/incidents/{incident_id}/actions")
    def execute(incident_id: str, body: ActionIn, session: Session = Depends(get_session),
                cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        plan = session.get(Plan, body.plan_id)
        if plan is None or plan.incident_id != inc.id:
            raise ApiError(404, "NOT_FOUND", f"plan {body.plan_id} was not found on {inc.id}", "")
        pa = session.get(PlanAction, body.action_id)
        if pa is None or pa.plan_id != plan.id:
            raise ApiError(404, "NOT_FOUND", f"action {body.action_id} is not part of {plan.id}", "")
        if (pa.action, pa.target) != (body.action, body.target):
            raise ApiError(422, "VALIDATION_ERROR", "action/target do not match the plan",
                           f"plan has {pa.action} on {pa.target}")
        req_hash = hashlib.sha256(json.dumps(
            [inc.id, plan.id, pa.id, pa.action, pa.target], sort_keys=True).encode()).hexdigest()

        def replay_response(existing: Action):
            if existing.request_hash != req_hash:
                raise ApiError(422, "IDEMPOTENCY_KEY_REUSED",
                               "this idempotency key was used for a different request",
                               f"key {existing.idempotency_key!r} belongs to {existing.id}")
            append_history(session, entity_id=existing.id, incident_id=existing.incident_id,
                           event_type="action_replayed", actor=body.actor,
                           note=f"duplicate submission of {existing.idempotency_key}; "
                                "side effect not applied again",
                           after={"original_outcome": existing.outcome})
            session.commit()
            return {"replayed": True, "execution_id": existing.id, "outcome": existing.outcome,
                    "incident_status": session.get(Incident, existing.incident_id).status}

        existing = session.scalar(select(Action).where(Action.idempotency_key == body.idempotency_key))
        if existing is not None:
            return replay_response(existing)

        if pa.action != "roll_back":
            raise ApiError(422, "UNSUPPORTED_ACTION", f"{pa.action} cannot be executed here",
                           "only roll_back is executable by the simulated cluster adapter")
        run = session.get(ScenarioRun, inc.run_id)
        approved = session.scalar(select(Approval.id).where(
            Approval.plan_id == plan.id, Approval.decision == "approve")) is not None
        res = run_chain(_safety_ctx(session, cfg, inc, run, {
            "action": pa.action, "idempotency_class": pa.idempotency_class,
            "reversibility": pa.reversibility, "blast_radius": pa.blast_radius}, approved=approved))
        if res.outcome == "escalate":
            ev = _contention_evidence(session, run)
            reasons = _verdicts(res.refusals)
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="action_refused",
                           actor="platform", note="; ".join(r["reason"] for r in reasons),
                           after={"guards": reasons, "evidence": ev, "requested_by": body.actor})
            if inc.status in ("PLANNING", "EXECUTING"):
                old = _move(inc, "ESCALATED")
                append_history(session, entity_id=inc.id, incident_id=inc.id,
                               event_type="incident_escalated", actor="platform",
                               note="a second controller owns this object",
                               before={"status": old}, after={"status": inc.status, "evidence": ev})
            session.commit()
            raise ApiError(409, "CONTROLLER_CONFLICT", reasons[0]["reason"],
                           "refused and escalated; the controller would revert this change")
        if res.outcome == "needs_approval":
            reasons = _verdicts(res.refusals)
            first = res.refusals[0].guard
            code = {"human_recency": "RECENT_HUMAN_CHANGE",
                    "emergency_pattern": "EMERGENCY_CHANGE"}.get(first, "APPROVAL_REQUIRED")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="action_refused",
                           actor="platform", note="; ".join(f"[{r['guard']}] {r['reason']}" for r in reasons),
                           after={"guards": reasons, "requested_by": body.actor,
                                  "incident_status": inc.status})
            session.commit()
            roles = cfg.safety.get("approver_roles", [])
            raise ApiError(409, code, reasons[0]["reason"],
                           f"approval is missing; an approver with role in {roles} must approve "
                           f"{plan.id}. Incident remains {inc.status}.")
        if inc.status == "AWAITING_APPROVAL":
            old = _move(inc, "EXECUTING")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                           actor="platform", note="guards pass at current autonomy level",
                           before={"status": old}, after={"status": inc.status})
        if inc.status != "EXECUTING":
            raise ApiError(409, "INVALID_TRANSITION", f"cannot execute while {inc.status}",
                           f"incident is {inc.status}; state retained")

        current = session.scalar(select(ClusterState.value).where(
            ClusterState.run_id == run.id, ClusterState.object_ref == pa.target,
            ClusterState.field == pa.field).order_by(ClusterState.pk.desc()))
        before_value = current if current is not None else inc.attribution["current_value"]
        outcome = {"applied": True, "target": pa.target, "field": pa.field,
                   "before": before_value, "after": pa.desired_value,
                   "mode": "simulated-cluster (out-of-band)", "guards_passed": res.passed,
                   "guards_satisfied_by_approval": [v.guard for v in res.satisfied],
                   "evidence": inc.attribution["evidence"], "cause_commit": inc.attribution["change_event"]}
        row = Action(id=new_id(session, "EXE", Action), incident_id=inc.id, plan_id=plan.id,
                     action_id=pa.id, action=pa.action, target=pa.target, actor=body.actor,
                     idempotency_key=body.idempotency_key, request_hash=req_hash, outcome=outcome)
        session.add(row)
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            existing = session.scalar(select(Action).where(
                Action.idempotency_key == body.idempotency_key))
            return replay_response(existing)
        session.add(ClusterState(run_id=run.id, object_ref=pa.target, field=pa.field or "",
                                 value=pa.desired_value or "", applied_by=body.actor))
        old = _move(inc, "VERIFYING")
        append_history(session, entity_id=row.id, incident_id=inc.id, event_type="action_executed",
                       actor=body.actor,
                       note=f"{pa.action} {pa.target} {pa.field}: {before_value} -> {pa.desired_value}",
                       before={"value": before_value, "status": old},
                       after={"value": pa.desired_value, "status": inc.status, "evidence": outcome["evidence"]})
        session.commit()
        return {"replayed": False, "execution_id": row.id, "outcome": outcome,
                "incident_status": inc.status}

    @app.post("/incidents/{incident_id}/verification")
    def verify(incident_id: str, body: VerificationIn, session: Session = Depends(get_session),
               cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        if inc.status != "VERIFYING":
            raise ApiError(409, "INVALID_TRANSITION", f"cannot verify while {inc.status}",
                           f"incident is {inc.status}; state retained")
        run = session.get(ScenarioRun, inc.run_id)
        cause_removed = session.scalar(select(Action.id).where(Action.incident_id == inc.id)) is not None
        eff = _effective(session, cfg, inc.service)
        span = int((run.window_end - run.window_start).total_seconds())
        total = body.observed_total or int(run.rps * span)
        errors = (body.observed_errors if body.observed_errors is not None else
                  round(float(cfg.verification.get("simulated_post_fix_error_rate", 0.0005)) * total))
        burn = round((errors / total) / (1 - eff["objective"]), 6)
        threshold = float(cfg.verification.get("recovery_burn_threshold", 1.0))
        resolved = burn <= threshold
        observed = {"total": total, "errors": errors, "burn_rate": burn,
                    "recovery_threshold": threshold, "hold_minutes": body.hold_minutes,
                    "source": "operator" if body.observed_total else "simulated-cluster"}
        ver = Verification(id=new_id(session, "VER", Verification), incident_id=inc.id,
                           cause_removed=cause_removed, symptom_resolved=resolved, observed=observed)
        session.add(ver)
        if resolved:
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="recovery_verified",
                           actor=body.actor, note="cause removed and symptom resolved; awaiting human closure",
                           after={"cause_removed": cause_removed, "symptom_resolved": True, **observed})
        else:
            old = _move(inc, "PLANNING")
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="verification_failed",
                           actor=body.actor,
                           note=(f"cause removed={cause_removed} but symptom persists "
                                 f"(burn {burn:g}x > {threshold:g}x); returned to planning"),
                           before={"status": old},
                           after={"status": inc.status, "cause_removed": cause_removed,
                                  "symptom_resolved": False, **observed})
        session.commit()
        return {"cause_removed": cause_removed, "symptom_resolved": resolved,
                "observed": observed, "incident_status": inc.status}

    @app.post("/incidents/{incident_id}/closure")
    def close(incident_id: str, body: ClosureIn, session: Session = Depends(get_session),
              cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        _require_human(body.closed_by, body.role, cfg, "closure")
        ver = _latest_verification(session, inc.id)
        if ver is None or not ver.symptom_resolved:
            append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="closure_refused",
                           actor=body.closed_by,
                           note="no recorded verification that the indicator recovered",
                           after={"status": inc.status})
            session.commit()
            raise ApiError(409, "NO_VERIFICATION", "closure refused: no verified recovery is recorded",
                           f"record a passing verification first; incident remains {inc.status}")
        consumed = inc.indicator["budget"]["consumed_pct"]
        old = _move(inc, "RESOLVED", has_verification=True, has_closure=True)
        session.add(Closure(id=new_id(session, "CLO", Closure), incident_id=inc.id,
                            closed_by=body.closed_by, role=body.role, note=body.note,
                            budget_consumed_pct=consumed))
        session.add(BudgetLedger(service=inc.service, incident_id=inc.id, consumed_pct=consumed))
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="incident_resolved",
                       actor=f"{body.closed_by} ({body.role})", note=body.note,
                       before={"status": old},
                       after={"status": inc.status, "budget_consumed_pct": consumed,
                              "cause_removed": ver.cause_removed, "symptom_resolved": ver.symptom_resolved})
        session.commit()
        return _incident_view(session, inc)

    @app.post("/incidents/{incident_id}/resume")
    def resume(incident_id: str, body: ResumeIn, session: Session = Depends(get_session),
               cfg: AppConfig = Depends(get_cfg)):
        inc = _incident(session, incident_id)
        if _is_agent(body.actor):
            raise ApiError(403, "FORBIDDEN", "only a human can resume an escalated incident", "")
        old = _move(inc, "PLANNING")
        append_history(session, entity_id=inc.id, incident_id=inc.id, event_type="status_changed",
                       actor=body.actor, note=f"human resumed ownership: {body.rationale}",
                       before={"status": old}, after={"status": inc.status})
        session.commit()
        return _incident_view(session, inc)

    return app


app = create_app()