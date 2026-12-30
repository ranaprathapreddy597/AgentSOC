"""Dashboard contracts: real history, intact evidence, and honest response status.

All response actions are mocked; these tests never disconnect a real host.
"""
from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from src import main
from src.agents.remediation import RemediationAgent


@pytest.fixture
def dashboard(monkeypatch):
    event = {
        "status": "success",
        "enriched_incident_object": {
            "incident_id": "test-event", "timestamp": "2026-10-27T10:00:00Z",
            "structural_context": {"target_ip": "10.0.0.5"},
            "guardrail": {"status": "blocked", "confidence": 0.91},
            "incident_hypothesis": {},
            "sse_validation": {"status": "FEASIBLE", "containment_playbook": {"action": "ISOLATE_HOST", "mode": "AUTONOMOUS"}},
        },
    }
    monkeypatch.setattr(main, "incident_db", {"test-event": event})
    monkeypatch.setattr(main.ws_manager, "broadcast", AsyncMock())
    action = AsyncMock(return_value={"status": "SIMULATED_ISOLATION", "target_ip": "10.0.0.5"})
    monkeypatch.setattr(RemediationAgent, "_isolate_entity", action)
    return TestClient(main.app), event, action


def test_history_is_sorted_bounded_and_validates_limit(dashboard):
    client, event, _ = dashboard
    newer = deepcopy(event)
    newer["enriched_incident_object"].update(incident_id="newer", timestamp="2026-10-27T11:00:00Z")
    main.incident_db["newer"] = newer
    result = client.get("/api/incidents?limit=1").json()
    assert result["total"] == 2
    assert [item["enriched_incident_object"]["incident_id"] for item in result["incidents"]] == ["newer"]
    assert client.get("/api/incidents?limit=501").status_code == 422
    assert client.get("/api/incidents?limit=0").status_code == 422


def test_report_preserves_nested_guardrail_and_stored_evidence(dashboard):
    client, event, _ = dashboard
    before = deepcopy(event)
    response = client.get("/api/report/test-event")
    assert response.status_code == 200
    assert "0.91" in response.text
    assert event == before


@pytest.mark.parametrize("payload,code", [
    ({"incident_id": "missing"}, 404),
    ({"incident_id": "test-event", "target_ip": "10.0.0.20"}, 400),
    ({"target_ip": "10.0.0.5"}, 422),
])
def test_containment_rejects_invalid_requests_without_running_action(dashboard, payload, code):
    client, _, action = dashboard
    assert client.post("/api/contain", json=payload).status_code == code
    action.assert_not_awaited()


@pytest.mark.parametrize("validation", ["INFEASIBLE", "CONDITIONALLY_FEASIBLE"])
def test_vetoed_or_conditional_response_cannot_execute(dashboard, validation):
    client, event, action = dashboard
    event["enriched_incident_object"]["sse_validation"]["status"] = validation
    assert client.post("/api/contain", json={"incident_id": "test-event"}).status_code == 409
    action.assert_not_awaited()


def test_simulation_is_explicit_and_saved_for_refresh(dashboard):
    client, event, action = dashboard
    response = client.post("/api/contain", json={"incident_id": "test-event", "target_ip": "10.0.0.5"})
    assert response.status_code == 200
    assert response.json()["status"] == "SIMULATED"
    assert event["sandbox_confirmation"]["status"] == "SIMULATED_ISOLATION"
    action.assert_awaited_once_with("10.0.0.5")


def test_real_confirmation_is_idempotent(dashboard):
    client, event, action = dashboard
    action.return_value = {"status": "ISOLATED", "target_ip": "10.0.0.5"}
    for _ in range(2):
        response = client.post("/api/contain", json={"incident_id": "test-event"})
        assert response.json()["status"] == "CONTAINMENT_ENGAGED"
    action.assert_awaited_once()
    assert event["enriched_incident_object"]["sandbox_event"]["status"] == "ISOLATED"


def test_failed_action_never_returns_success(dashboard):
    client, event, action = dashboard
    action.return_value = {"status": "FAILED"}
    response = client.post("/api/contain", json={"incident_id": "test-event"})
    assert response.status_code == 502
    assert "sandbox_confirmation" not in event


def test_static_route_records_validation_time(dashboard, monkeypatch):
    import asyncio
    import itertools

    _, event, _ = dashboard
    eio = deepcopy(event["enriched_incident_object"])
    monkeypatch.setattr(main.perception_layer, "process_event", AsyncMock(return_value={"enriched_incident_object": eio}))
    monkeypatch.setattr(main.perception_layer, "get_sliding_window_count", lambda: 0)
    monkeypatch.setattr(main.sse_layer, "evaluate_incident", AsyncMock(return_value=eio))
    monkeypatch.setattr(main.perception_layer.redactor, "rehydrate_playbook", AsyncMock(side_effect=lambda value: value))
    ticks = itertools.count()
    monkeypatch.setattr(main.time, "perf_counter", lambda: next(ticks) / 1000)
    result = asyncio.run(main._process_alert("GET /health HTTP/1.1 200 OK", "10.0.0.1", "10.0.0.5"))
    assert result["fast_path"] is True
    assert result["layer_latencies"]["sse"] > 0
    assert result["layer_latencies"]["maed"] == 0
    assert result["input_context"] == {"source_ip": "10.0.0.1", "target_ip": "10.0.0.5"}
    assert [stage["status"] for stage in result["pipeline_stages"]] == ["completed", "skipped", "skipped", "completed"]


@pytest.mark.parametrize("mode,expected", [
    ("normal", ["completed", "completed", "completed", "completed"]),
    ("injection", ["completed", "blocked", "skipped", "completed"]),
    ("offline", ["completed", "completed", "failed", "skipped"]),
    ("veto", ["completed", "completed", "completed", "vetoed"]),
])
def test_pipeline_snapshots_are_recorded_before_mutation_and_preserve_masking(dashboard, monkeypatch, mode, expected):
    import asyncio

    _, _, _ = dashboard
    eio = {
        "incident_id": "stage-test", "timestamp": "2026-10-27T10:00:00Z",
        "sanitized_payload": "<log_data>mimikatz accessed TOKEN:abcd</log_data>",
        "structural_context": {"source_ip": "192.168.1.150", "target_ip": "10.0.0.5"},
        "security_flags": ["INTRUSION_INDICATOR"], "redactor_metadata": {"matches": []},
    }
    monkeypatch.setattr(main.perception_layer, "process_event", AsyncMock(return_value={"enriched_incident_object": eio}))
    monkeypatch.setattr(main.perception_layer, "get_sliding_window_count", lambda: 0)

    async def guardrail(value):
        value["guardrail"] = {"status": "blocked" if mode == "injection" else "allowed", "injection_probability": 0.99 if mode == "injection" else 0.01, "confidence": 0.99}
        if mode == "injection":
            value["sanitized_payload"] = "[REDACTED_MALICIOUS_PROMPT_INJECTION]"
        return value

    async def analysis(value):
        value["structural_context"]["target_ip"] = "192.168.1.150"
        value["incident_hypothesis"] = {"red_agent_hypothesis": "Credential access detected", "threat_level": "HIGH", "consensus_score": 85}
        if mode == "offline":
            value["llm_offline_abort"] = True
            value["incident_hypothesis"]["llm_status"] = "offline"
        return value

    async def validation(value, **kwargs):
        value["incident_hypothesis"]["added_after_analysis"] = True
        value["sse_validation"] = {"status": "INFEASIBLE" if mode in {"offline", "veto"} else "FEASIBLE", "containment_playbook": {"risk_score": 0 if mode == "offline" else 85}}
        return value

    def rehydrate(value):
        if isinstance(value, str):
            return value.replace("TOKEN:abcd", "192.0.2.25")
        if isinstance(value, dict):
            return {key: rehydrate(item) for key, item in value.items()}
        if isinstance(value, list):
            return [rehydrate(item) for item in value]
        return value

    monkeypatch.setattr(main.guardrail_layer, "sanitize_eio", AsyncMock(side_effect=guardrail))
    agent = AsyncMock(side_effect=analysis)
    monkeypatch.setattr(main.maed_layer, "generate_hypotheses", agent)
    monkeypatch.setattr(main.sse_layer, "evaluate_incident", AsyncMock(side_effect=validation))
    monkeypatch.setattr(main.perception_layer.redactor, "rehydrate_playbook", AsyncMock(side_effect=rehydrate))
    result = asyncio.run(main._process_alert("mimikatz accessed lsass", "192.168.1.150", "10.0.0.5"))
    stages = result["pipeline_stages"]
    assert [stage["key"] for stage in stages] == ["perception", "guardrail", "analysis", "validation"]
    assert [stage["status"] for stage in stages] == expected
    assert stages[0]["output"]["structural_context"]["target_ip"] == "10.0.0.5"
    assert "TOKEN:abcd" in stages[0]["output"]["sanitized_payload"]
    assert "added_after_analysis" not in stages[2]["output"]["incident_hypothesis"]
    assert result["enriched_incident_object"]["incident_hypothesis"]["added_after_analysis"] is True
    if mode == "injection":
        agent.assert_not_awaited()
    else:
        agent.assert_awaited_once()
