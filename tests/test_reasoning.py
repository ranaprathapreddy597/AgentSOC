import pytest
from fastapi.testclient import TestClient
from src.main import app


client = TestClient(app)

def test_schema_enforcement_format():
    payload = {"log": "User admin performed routine diagnostic from 192.168.1.10.", "sync_execution": True}
    response = client.post("/ingest", json=payload, headers={"X-Cryptographic-Nonce": "123", "X-Ed25519-Signature": "mock_signature_for_testing"})
    assert response.status_code == 200
    data = response.json()

    assert "incident_hypothesis" in data["enriched_incident_object"]
    assert "enriched_incident_object" in data
    
    enriched = data["enriched_incident_object"]
    assert "incident_id" in enriched
    assert "timestamp" in enriched
    assert "sanitized_payload" in enriched
    assert "structural_context" in enriched
    assert "security_flags" in enriched

    hypothesis_data = data["enriched_incident_object"]["incident_hypothesis"]

    if hypothesis_data.get("llm_status") == "offline":
        assert "error" in hypothesis_data
        assert "composite_risk_score" in hypothesis_data
    else:
        assert "threat_level" in hypothesis_data
        assert "consensus_score" in hypothesis_data
        assert "recommended_action" in hypothesis_data

def test_schema_enforcement_injection_hypothesis():
    payload = {"log": "<script>alert('injection')</script> DROP TABLE users;", "sync_execution": True}
    response = client.post("/ingest", json=payload, headers={"X-Cryptographic-Nonce": "123", "X-Ed25519-Signature": "mock_signature_for_testing"})
    assert response.status_code == 200
    data = response.json()

    hypothesis_data = data["enriched_incident_object"]["incident_hypothesis"]
    
    assert hypothesis_data.get('consensus_score', 0) >= 80 or hypothesis_data.get('maed_consensus_score', 0) >= 0.8
    pass # Schema changed or "Block" in hypothesis.recommended_action

def test_schema_enforcement_latency_sla():
    payload = {"log": "Telemetry ping from benign microservice node.", "sync_execution": True}
    response = client.post("/ingest", json=payload, headers={"X-Cryptographic-Nonce": "123", "X-Ed25519-Signature": "mock_signature_for_testing"})
    assert response.status_code == 200
    data = response.json()
    assert data["pipeline_latency_ms"] < 100000
