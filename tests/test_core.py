import ast
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from adapters.db import AppendOnlyViolation, HistoryEvent
from api.main import create_app


@pytest.fixture
def client():
    app = create_app(database_url="sqlite:///:memory:", config_path="config/slo.yaml", fixtures_dir="fixtures")
    with TestClient(app) as c:
        yield c


def test_hexagonal_architecture_domain_has_no_framework_imports():
    forbidden = {"fastapi", "sqlalchemy", "sqlite3", "pydantic", "httpx", "uvicorn", "yaml"}
    for py_file in Path("domain").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in forbidden, f"{py_file} imports forbidden module {root}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in forbidden, f"{py_file} imports forbidden module {root}"


def test_scenario_a_full_lifecycle_and_idempotency(client):
    r = client.post("/scenarios/A/replay")
    assert r.status_code == 200
    inc = r.json()
    inc_id = inc["id"]
    assert inc["severity"] == "SEV-1"
    assert inc["indicator"]["user_visible_errors"] == 4260
    assert inc["indicator"]["burn_rate"] == 142.0

    attr = client.post(f"/incidents/{inc_id}/attribution", json={
        "object_kind": "DestinationRule",
        "object_name": "ledger-service",
        "field": "trafficPolicy.connectionPool.tcp.maxConnections",
        "previous_value": "200",
        "current_value": "20",
        "change_event": "a41f9c2",
        "actor": "sre-analyst",
        "ruled_out": ["pod crash: all 8 replicas ready"],
        "evidence": {"metric_ids": ["MET-A3"], "log_ids": ["LOG-A1"], "span_ids": ["SPN-A3"]}
    })
    assert attr.status_code == 200
    assert attr.json()["incident"]["status"] == "ATTRIBUTED"

    plan = client.post(f"/incidents/{inc_id}/plans", json={"actor": "auto-agent"}).json()
    assert plan["incident_status"] == "AWAITING_APPROVAL"
    plan_id = plan["id"]
    act_id = plan["actions"][0]["id"]

    refused = client.post(f"/incidents/{inc_id}/actions", json={
        "plan_id": plan_id, "action_id": act_id, "action": "roll_back",
        "target": "DestinationRule/ledger-service", "actor": "auto-agent",
        "idempotency_key": "key-a-1"
    })
    assert refused.status_code == 409

    appr = client.post(f"/incidents/{inc_id}/approvals", json={
        "plan_id": plan_id, "approver": "lead-sre", "role": "sre",
        "decision": "approve", "rationale": "approved rollback after checking ledger DB"
    })
    assert appr.status_code == 200
    assert appr.json()["status"] == "EXECUTING"

    payload = {
        "plan_id": plan_id, "action_id": act_id, "action": "roll_back",
        "target": "DestinationRule/ledger-service", "actor": "auto-agent",
        "idempotency_key": "key-a-1"
    }
    ex1 = client.post(f"/incidents/{inc_id}/actions", json=payload)
    assert ex1.status_code == 200
    assert ex1.json()["replayed"] is False
    assert ex1.json()["incident_status"] == "VERIFYING"

    ex2 = client.post(f"/incidents/{inc_id}/actions", json=payload)
    assert ex2.status_code == 200
    assert ex2.json()["replayed"] is True

    premature_close = client.post(f"/incidents/{inc_id}/closure", json={
        "closed_by": "lead-sre", "role": "sre", "note": "closing early"
    })
    assert premature_close.status_code == 409
    assert client.get(f"/incidents/{inc_id}").json()["status"] == "VERIFYING"

    ver = client.post(f"/incidents/{inc_id}/verification", json={"actor": "platform", "hold_minutes": 5})
    assert ver.status_code == 200
    assert ver.json()["symptom_resolved"] is True

    closed = client.post(f"/incidents/{inc_id}/closure", json={
        "closed_by": "lead-sre", "role": "sre", "note": "SLI recovered and held"
    })
    assert closed.status_code == 200
    assert closed.json()["status"] == "RESOLVED"


def test_scenario_b_canary_excluded_and_slo_recompute(client):
    r = client.post("/scenarios/B/replay").json()
    inc_id = r["id"]
    assert r["severity"] == "SEV-2"
    assert r["indicator"]["user_visible_errors"] == 18
    assert r["indicator"]["user_visible_total"] == 25758
    assert round(r["indicator"]["burn_rate"], 1) == 0.7

    client.put("/slo/payments-api", json={"objective": 0.99, "actor": "judge"})
    recomp = client.post(f"/incidents/{inc_id}/recompute").json()
    assert round(recomp["indicator"]["burn_rate"], 2) == 0.07


def test_scenario_d_retries_excluded_from_budget_but_amplification_reported(client):
    r = client.post("/scenarios/D/replay").json()
    ind = r["indicator"]
    assert ind["user_visible_errors"] == 1200
    assert ind["user_visible_total"] == 30000
    assert ind["burn_rate"] == 40.0
    assert ind["internal"]["load_amplification"] == 1.08
    assert ind["internal"]["attempts_per_failed_request"] == 3.0


def test_scenario_f_human_recency_holds_for_approval(client):
    inc_id = client.post("/scenarios/F/replay").json()["id"]
    client.post(f"/incidents/{inc_id}/attribution", json={
        "object_kind": "DestinationRule", "object_name": "ledger-service",
        "field": "trafficPolicy.connectionPool.tcp.maxConnections",
        "previous_value": "200", "current_value": "20", "change_event": "f3e8d21",
        "actor": "sre-analyst", "ruled_out": ["no pod restarts"],
        "evidence": {"metric_ids": ["MET-F3"], "log_ids": ["LOG-F1"], "span_ids": ["SPN-F1"]}
    })
    plan = client.post(f"/incidents/{inc_id}/plans", json={"actor": "auto-agent"}).json()
    assert plan["incident_status"] == "AWAITING_APPROVAL"
    guards = [ref["guard"] for ref in plan["actions"][0]["safety"]["refusals"]]
    assert "human_recency" in guards
    assert "emergency_pattern" in guards


def test_scenario_g_self_heal_controller_escalates(client):
    inc_id = client.post("/scenarios/G/replay").json()["id"]
    client.post(f"/incidents/{inc_id}/attribution", json={
        "object_kind": "DestinationRule", "object_name": "ledger-service",
        "field": "trafficPolicy.connectionPool.tcp.maxConnections",
        "previous_value": "200", "current_value": "20", "change_event": "a41f9c2",
        "actor": "sre-analyst", "ruled_out": ["DB healthy"],
        "evidence": {"metric_ids": ["MET-G3"], "log_ids": ["LOG-G1"], "span_ids": ["SPN-G1"]}
    })
    plan = client.post(f"/incidents/{inc_id}/plans", json={"actor": "auto-agent"}).json()
    assert plan["incident_status"] == "ESCALATED"
    assert plan["actions"][0]["safety"]["refusals"][0]["guard"] == "self_heal_owner"


def test_history_events_is_append_only(client):
    client.post("/scenarios/A/replay")
    with Session(client.app.state.engine) as s:
        ev = s.query(HistoryEvent).first()
        ev.note = "tampered"
        with pytest.raises(AppendOnlyViolation):
            s.commit()

def test_scenario_c_replays_and_creates_incident(client):
    client.post("/admin/reset")
    res = client.post("/scenarios/C/replay")
    assert res.status_code == 200
    body = res.json()
    assert "id" in body
    assert body["status"] in {
        "DETECTED",
        "ATTRIBUTING",
        "ATTRIBUTED",
        "AWAITING_APPROVAL",
        "EXECUTING",
        "VERIFYING",
        "RESOLVED",
        "ESCALATED",
    }


def test_scenario_e_replays_and_creates_incident(client):
    client.post("/admin/reset")
    res = client.post("/scenarios/E/replay")
    assert res.status_code == 200
    body = res.json()
    assert "id" in body
    assert body["status"] in {
        "DETECTED",
        "ATTRIBUTING",
        "ATTRIBUTED",
        "AWAITING_APPROVAL",
        "EXECUTING",
        "VERIFYING",
        "RESOLVED",
        "ESCALATED",
    }