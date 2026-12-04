"""Load a scenario fixture into the database."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import insert
from sqlalchemy.orm import Session

from adapters.db import (ConfigRevision, LogLine, MetricSeries, RequestObservation, ScenarioRun,
                         TraceSpan, new_id, to_naive_utc)

CHUNK = 5000


class UnknownScenario(Exception):
    pass


def fixture_path(scenario: str, reading: str = "corrected", fixtures_dir: str | None = None) -> Path:
    base = Path(fixtures_dir or os.environ.get("FIXTURES_DIR", "fixtures"))
    sub = base / "corrected" if reading == "corrected" else base
    return sub / f"scenario-{scenario.upper()}.compact.json"


def _dt(text: str | None) -> datetime | None:
    return None if not text else to_naive_utc(datetime.fromisoformat(text))


def load_scenario(session: Session, scenario: str, *, reading: str = "corrected",
                  fixtures_dir: str | None = None) -> ScenarioRun:
    if reading not in ("corrected", "part1"):
        raise UnknownScenario(f"unknown reading {reading!r} (use corrected or part1)")
    path = fixture_path(scenario, reading, fixtures_dir)
    if not path.exists():
        raise UnknownScenario(f"no fixture for scenario {scenario!r} at {path}")
    data = json.loads(path.read_text(encoding="utf-8"))

    start = datetime.fromisoformat(data["window"]["start"])
    end = datetime.fromisoformat(data["window"]["end"])
    context = dict(data.get("context", {}))
    context["scenario_title"] = data.get("title", "")
    decision = datetime.fromisoformat(context["decision_time"]) if context.get("decision_time") else end
    run = ScenarioRun(
        id=new_id(session, "RUN", ScenarioRun), scenario=scenario.upper(), reading=reading,
        window_start=to_naive_utc(start), window_end=to_naive_utc(end),
        decision_time=to_naive_utc(decision),
        rps=float(data["window"].get("requests_per_second", 100)), context=context)
    session.add(run)
    session.flush()

    cols = data["request_observations"]["columns"]
    batch: list[dict] = []
    for n, row in enumerate(data["request_observations"]["rows"], start=1):
        rec = dict(zip(cols, row))
        batch.append({
            "run_id": run.id, "req_id": f"REQ-{n:05d}", "offset_s": int(rec["timestamp"]),
            "ts_utc": to_naive_utc(start) + timedelta(seconds=int(rec["timestamp"])),
            "route": rec["route"], "service": rec["service"], "outcome": rec["outcome"],
            "attempt_number": int(rec["attempt_number"]), "is_canary": bool(rec["is_canary"]),
            "mesh_rejected": bool(rec["mesh_rejected"]), "latency_ms": int(rec["latency_ms"])})
        if len(batch) >= CHUNK:
            session.execute(insert(RequestObservation), batch)
            batch = []
    if batch:
        session.execute(insert(RequestObservation), batch)

    for m in data.get("metric_series", []):
        session.add(MetricSeries(run_id=run.id, ext_id=m["id"], name=m["name"],
                                 labels=m.get("labels", {}), value=float(m["value"])))
    for l in data.get("log_lines", []):
        extra = {k: v for k, v in l.items()
                 if k not in ("id", "timestamp", "service", "level", "message", "trace_id")}
        session.add(LogLine(run_id=run.id, ext_id=l["id"], ts_utc=_dt(l["timestamp"]),
                            service=l["service"], level=l["level"], message=l["message"],
                            trace_id=l.get("trace_id"), extra=extra))
    for s in data.get("trace_spans", []):
        session.add(TraceSpan(run_id=run.id, ext_id=s["id"], trace_id=s["trace_id"],
                              span_id=s["span_id"], parent_span_id=s.get("parent_span_id"),
                              service=s["service"], span_kind=s["span_kind"],
                              status_code=s["status_code"], attributes=s.get("attributes", {})))
    for c in data.get("config_revisions", []):
        session.add(ConfigRevision(
            run_id=run.id, ext_id=c["id"], repository=c["repository"], path=c["path"],
            object_kind=c["object_kind"], object_name=c["object_name"], field=c["field"],
            previous_value=str(c["previous_value"]), current_value=str(c["current_value"]),
            commit_sha=c["commit_sha"], author=c["author"], committed_at=_dt(c["committed_at"]),
            merged_at=_dt(c.get("merged_at")), synced_at=_dt(c.get("synced_at")),
            message=c["message"], is_emergency=bool(c.get("is_emergency", False))))
    session.flush()
    return run