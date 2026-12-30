"""
AgentSOC - Production FastAPI Ingestion Endpoint (main.py)
IEEE Publication Grade Asynchronous Log Mitigation Gauntlet with Single-Digit Millisecond Ingestion SLA.
Stitches together Perception, Guardrails, Narrative Counterfactual Engine, and Structural Simulation.
"""

import time
import uuid
import datetime
import logging
import json
from contextlib import asynccontextmanager
from copy import deepcopy
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, BackgroundTasks, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# Import all layers of the AgentSOC Pipeline
from .sse_rsem import StructuralSimulationEngine

logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Initializing AgentSOC internal async services...")
    perception_layer.memory_manager.start()
    try:
        yield
    finally:
        task = getattr(perception_layer.memory_manager, "eviction_task", None)
        if task is not None:
            task.cancel()
            perception_layer.memory_manager.eviction_task = None

app = FastAPI(
    title="AgentSOC Security Telemetry Ingestion Pipeline",
    description="Edge-AI Multi-Layer Agentic Framework for Security Operations (IEEE Grade Implementation)",
    version="2.0-GAUNTLET",
    lifespan=lifespan,
)

# Layer 0: zk-Telemetry Cryptographic Attestation
from .attestation import CryptographicAttestationMiddleware
app.add_middleware(CryptographicAttestationMiddleware)

# Enable CORS for Edge & Dashboard Clients
# IMPORTANT: Added AFTER CryptographicAttestationMiddleware so it is outermost and handles OPTIONS preflights
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Import Real-Time WebSocket Telemetry Engine
from .telemetry import WebSocketManager

# ---------------------------------------------------------
# Global Pipeline Instantiation
# ---------------------------------------------------------
ws_manager = WebSocketManager()
incident_db = {}

# Layer 1: Deterministic Perception & State
from .perception import PerceptionLayer
perception_layer = PerceptionLayer()
# Layer 2: DeBERTa-v3 Semantic Guardrails
from .guardrail import ONNXGuardrail
guardrail_layer = ONNXGuardrail()
# Layer 3: Multi-Agent Epistemic Debate (MAED)
from .agents.swarm import MultiAgentEpistemicDebate
maed_layer = MultiAgentEpistemicDebate()
# Layer 4: Mathematical Graph Validation & Risk Scoring
sse_layer = StructuralSimulationEngine()

class RawSecurityLogPayload(BaseModel):
    log: str = Field(..., description="Raw security log text or payload entry")
    source_ip: Optional[str] = Field("10.0.0.1", description="Source IP address or asset identifier")
    target_ip: Optional[str] = Field("10.0.0.5", description="Target destination IP address or server asset")
    sync_execution: Optional[bool] = Field(False, description="Set False for single-digit ms 202 Accepted background mode")

@app.get("/")
async def root():
    return {
        "status": "ONLINE",
        "system": "AgentSOC Security Telemetry Ingestion Engine",
        "ingest_endpoint": "POST /ingest",
        "websocket_endpoint": "WS /ws/telemetry"
    }

@app.get("/status/llm")
async def llm_status():
    """
    Health Check Probe for LM Studio.
    Pings the LM Studio GET /v1/models endpoint asynchronously with a 2-second timeout.
    """
    import httpx
    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(__file__)))
    from config import settings
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(f"{settings.llm_base_url}/models")
            if response.status_code == 200:
                return {"status": "online", "models": response.json().get("data", [])}
            else:
                return JSONResponse(status_code=503, content={"status": "offline", "error": f"Lemonade Server returned status {response.status_code}"})
    except (httpx.ConnectError, httpx.TimeoutException) as e:
        return JSONResponse(status_code=503, content={"status": "offline", "error": f"Connection refused to Lemonade Server at {settings.llm_base_url}"})
    except Exception as e:
        return JSONResponse(status_code=503, content={"status": "offline", "error": str(e)})


@app.get("/api/incidents")
async def get_recent_incidents(limit: int = Query(500, ge=1, le=500)):
    """Restore the dashboard from completed events in this backend session."""
    records = sorted(
        list(incident_db.values()),
        key=lambda record: record.get("enriched_incident_object", {}).get("timestamp", ""),
        reverse=True,
    )
    return {"incidents": records[:limit], "total": len(records)}

@app.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({"status": "acknowledged", "echo": data})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

import re

class StaticRuleEngine:
    """
    Sub-millisecond Sigma-style static rule engine for known benign administrative telemetry.
    Bypasses neural evaluation entirely for verified routine operations.
    Enforces strict field-level regular expression anchors and rejects any log where fields
    contain spaces, quotes, control characters, or instructions that could enable prompt smuggling.
    """
    RE_USERNAME = re.compile(r"^[a-zA-Z0-9_-]+$")
    RE_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
    RE_PORT = re.compile(r"^[0-9]{1,5}$")
    RE_CRON_CMD = re.compile(r"^/usr/(?:bin|sbin|local/bin)/[a-zA-Z0-9_\-\./]+$")

    SSH_AUTH_RE = re.compile(r"^Accepted publickey for ([^\s]+) from ([^\s]+)(?:\s+port\s+(\d+))?(?:\s+ssh\d*)?$", re.IGNORECASE)
    SSH_USER_RE = re.compile(r"^User ([^\s]+) logged in via SSH key authentication on port (\d+)$", re.IGNORECASE)
    HTTP_PROBE_RE = re.compile(r"^GET\s+/(health|metrics|status)\s+HTTP/1\.[01]\s+200(?:\s+OK)?$", re.IGNORECASE)
    BACKUP_RE = re.compile(r"^Database backup completed successfully\.\s*Transferred\s+\d+(?:[KMGT]B)\s+to\s+([a-zA-Z0-9_\-\.]+)\.$", re.IGNORECASE)
    CRON_RE = re.compile(r"^CRON\[\d+\]:\s+\(root\)\s+CMD\s+\(([^\)]+)\)$", re.IGNORECASE)
    SYSTEMD_RE = re.compile(r"^systemd\[1\]:\s+(?:Starting|Started)\s+([a-zA-Z0-9_\-\.]+(?:\.service)?)\.?$", re.IGNORECASE)
    NTP_RE = re.compile(r"^ntpd\[\d+\]:\s+Synchronized to (?:time server\s+)?([0-9a-zA-Z\.\-_:]+)\.?$", re.IGNORECASE)
    SQL_RE = re.compile(r"^SELECT \* FROM users WHERE id = \d+\s*;?$", re.IGNORECASE)
    NET_RE = re.compile(r"^Network interface (?:eth\d+|enp\d+s\d+|wlan\d+) link up(?:\s+at \d+[GM]bps full duplex\.?)?$", re.IGNORECASE)

    @classmethod
    def evaluate(cls, log_text: str) -> bool:
        clean_log = log_text.strip()

        # 1. SSH Publickey authentication check with field-level anchoring
        m = cls.SSH_AUTH_RE.match(clean_log)
        if m:
            user, ip, port = m.group(1), m.group(2), m.group(3)
            if cls.RE_USERNAME.fullmatch(user) and cls.RE_IPV4.fullmatch(ip):
                if port is None or (cls.RE_PORT.fullmatch(port) and int(port) <= 65535):
                    return True
            return False

        # 2. SSH User login check with field-level anchoring
        m = cls.SSH_USER_RE.match(clean_log)
        if m:
            user, port = m.group(1), m.group(2)
            if cls.RE_USERNAME.fullmatch(user) and cls.RE_PORT.fullmatch(port) and int(port) <= 65535:
                return True
            return False

        # 3. HTTP Health/Metrics probe (strictly bounded path and protocol)
        if cls.HTTP_PROBE_RE.fullmatch(clean_log):
            return True

        # 4. Strict Cron execution
        m = cls.CRON_RE.match(clean_log)
        if m:
            cmd = m.group(1).strip()
            if cls.RE_CRON_CMD.fullmatch(cmd):
                return True
            return False

        # 5. Strict Systemd service state
        m = cls.SYSTEMD_RE.match(clean_log)
        if m:
            unit = m.group(1).strip()
            if re.match(r"^[a-zA-Z0-9_\-]+\.service$", unit, re.IGNORECASE):
                return True
            return False

        # 6. Database backup, NTP, and Network Interface links
        if cls.BACKUP_RE.fullmatch(clean_log):
            return True
        if cls.NTP_RE.fullmatch(clean_log):
            return True
        if cls.SQL_RE.fullmatch(clean_log):
            return True
        if cls.NET_RE.fullmatch(clean_log):
            return True

        return False

async def _process_alert(raw_log: str, source_ip: str, target_ip: str):
    """
    Banded Cascade Pipeline:
    Tier 0: Static Rule Engine (Sub-ms fast-path clear for routine benign logs)
    Tier 1: ONNX DeBERTa-v3 Guardrail (High-confidence injection fast-block vs. low-risk clear)
    Tier 2: MAED SLM Swarm (Cognitive debate reserved strictly for ambiguous/uncertain alerts)
    Tier 3: KùzuDB Graph Pre-Execution Veto & RSEM Risk Validation
    """
    try:
        t0 = time.perf_counter()
        routing_decision = "UNKNOWN"
        fast_path = False

        # 1. Perception Layer: Generate the base Enriched Incident Object (EIO)
        perception_result = await perception_layer.process_event(raw_log, source_ip, target_ip)
        eio = perception_result.get("enriched_incident_object")
        t1 = time.perf_counter()

        if not eio:
            logger.warning("[Pipeline] Perception Layer dropped the event. Halting pipeline.")
            return

        # Record the actual output at each boundary before downstream layers mutate it.
        stage_outputs = {
            "perception": deepcopy({key: eio[key] for key in (
                "sanitized_payload", "redactor_metadata", "structural_context", "security_flags"
            ) if key in eio})
        }

        perception_ms = (t1 - t0) * 1000
        guardrail_ms = 0.0
        maed_ms = 0.0
        sse_ms = 0.0

        # TIER 0: Static Rule Fast-Path Check
        if StaticRuleEngine.evaluate(raw_log):
            routing_decision = "FAST_PATH_STATIC_BENIGN"
            fast_path = True
            logger.info(f"[Cascade] Fast-Path Static Rule match (Tier 0 Clear). Bypassing neural tiers for log.")
            eio["guardrail"] = {
                "status": "allowed",
                "tier": "TIER_0_STATIC_CLEAR",
                "injection_probability": 0.0,
                "confidence": 1.0,
                "latency_ms": 0.05,
                "hardware_target": "CPU (Regex Engine)"
            }
            stage_outputs["guardrail"] = deepcopy({key: eio[key] for key in (
                "guardrail", "sanitized_payload", "security_flags"
            ) if key in eio})
            eio["incident_hypothesis"] = {
                "threat_level": "LOW",
                "consensus_score": 5,
                "attack_type": "Benign Administrative Flow",
                "recommended_action": "ALLOW",
                "justification": "Matched verified Sigma-style benign administrative rule."
            }
            active_alerts = perception_layer.get_sliding_window_count()
            t_s0 = time.perf_counter()
            stage_outputs["analysis"] = deepcopy({key: eio[key] for key in (
                "incident_hypothesis", "structural_context", "llm_offline_abort"
            ) if key in eio})
            final_eio = await sse_layer.evaluate_incident(eio, active_alerts_in_window=active_alerts)
            sse_ms = (time.perf_counter() - t_s0) * 1000
            t_end = time.perf_counter()
            total_ms = (t_end - t0) * 1000

        else:
            # TIER 1: Guardrail Layer - DeBERTa-v3 Probability Scoring
            t_g0 = time.perf_counter()
            eio = await guardrail_layer.sanitize_eio(eio)
            t_g1 = time.perf_counter()
            guardrail_ms = (t_g1 - t_g0) * 1000
            stage_outputs["guardrail"] = deepcopy({key: eio[key] for key in (
                "guardrail", "sanitized_payload", "security_flags"
            ) if key in eio})

            guardrail_tier = eio.get("guardrail", {}).get("tier", "UNCERTAIN_AMBIGUOUS")
            injection_prob = eio.get("guardrail", {}).get("injection_probability", 0.5)

            # TIER 1A: High-Confidence Injection Fast-Block (p >= 0.85)
            if guardrail_tier == "HIGH_CONFIDENCE_INJECTION" or injection_prob >= 0.85:
                routing_decision = "FAST_PATH_GUARDRAIL_BLOCK"
                fast_path = True
                logger.warning(f"[Cascade] High-confidence injection ({injection_prob:.4f}). Fast-blocking without MAED (Tier 1 Block).")
                eio["incident_hypothesis"] = {
                    "threat_level": "CRITICAL",
                    "consensus_score": 98,
                    "attack_type": "Prompt Injection Attack",
                    "recommended_action": "ISOLATE_HOST",
                    "justification": f"High-confidence adversarial prompt injection ({injection_prob:.2f}). DirectML fast-block engaged."
                }
                active_alerts = perception_layer.get_sliding_window_count()
                t_s0 = time.perf_counter()
                stage_outputs["analysis"] = deepcopy({key: eio[key] for key in (
                    "incident_hypothesis", "structural_context", "llm_offline_abort"
                ) if key in eio})
                final_eio = await sse_layer.evaluate_incident(eio, active_alerts_in_window=active_alerts)
                t_s1 = time.perf_counter()
                sse_ms = (t_s1 - t_s0) * 1000
                t_end = time.perf_counter()
                total_ms = (t_end - t0) * 1000

            # TIER 1B: Low-Confidence / Benign Fast-Path Clear (p < 0.20 and no suspicious flags)
            elif (guardrail_tier in ("TIER_1_CLEAR", "BENIGN_FAST_PATH") or injection_prob < 0.20) and not eio.get("security_flags"):
                routing_decision = "TIER_1_CLEAR"
                fast_path = True
                logger.info(f"[Cascade] Low-risk payload ({injection_prob:.4f}). Accurately logged as 'Tier 1 Clear' (not Tier 0 Clear). Fast-clearing without MAED.")
                eio["incident_hypothesis"] = {
                    "threat_level": "LOW",
                    "consensus_score": 10,
                    "attack_type": "Benign Telemetry",
                    "recommended_action": "ALLOW",
                    "justification": f"Guardrail verified Tier 1 Clear ({injection_prob:.2f} injection probability)."
                }
                active_alerts = perception_layer.get_sliding_window_count()
                t_s0 = time.perf_counter()
                stage_outputs["analysis"] = deepcopy({key: eio[key] for key in (
                    "incident_hypothesis", "structural_context", "llm_offline_abort"
                ) if key in eio})
                final_eio = await sse_layer.evaluate_incident(eio, active_alerts_in_window=active_alerts)
                t_s1 = time.perf_counter()
                sse_ms = (t_s1 - t_s0) * 1000
                t_end = time.perf_counter()
                total_ms = (t_end - t0) * 1000

            # TIER 2: Uncertain Band (0.20 <= p < 0.85) -> Escalate to MAED Swarm Debate
            else:
                routing_decision = "SLOW_PATH_MAED_DEBATE"
                fast_path = False
                logger.info(f"[Cascade] Uncertain payload ({injection_prob:.4f}). Escalating to MAED Swarm.")
                t_m0 = time.perf_counter()
                eio = await maed_layer.generate_hypotheses(eio)
                t_m1 = time.perf_counter()
                maed_ms = (t_m1 - t_m0) * 1000

                active_alerts = perception_layer.get_sliding_window_count()
                t_s0 = time.perf_counter()
                stage_outputs["analysis"] = deepcopy({key: eio[key] for key in (
                    "incident_hypothesis", "structural_context", "llm_offline_abort"
                ) if key in eio})
                final_eio = await sse_layer.evaluate_incident(eio, active_alerts_in_window=active_alerts)
                t_s1 = time.perf_counter()
                sse_ms = (t_s1 - t_s0) * 1000
                t_end = time.perf_counter()
                total_ms = (t_end - t0) * 1000

        logger.info(f"[ROUTING] Decision: {routing_decision} | FastPath: {fast_path}")
        logger.info(f"[PERFORMANCE] Perception: {perception_ms:.2f} ms | Guardrail: {guardrail_ms:.2f} ms | MAED: {maed_ms:.2f} ms | SSE: {sse_ms:.2f} ms | Total: {total_ms:.2f} ms")

        # Merge the final processed EIO back into a payload for the WebSocket
        playbook_obj = final_eio.get("sse_validation", {}).get("containment_playbook", {})
        comp_risk = playbook_obj.get("risk_score", 0.0) if isinstance(playbook_obj, dict) else 0.0

        final_result = {
            "status": "success",
            "input_context": {"source_ip": source_ip, "target_ip": target_ip},
            "routing_decision": routing_decision,
            "fast_path": fast_path,
            "enriched_incident_object": final_eio,
            "composite_risk_score": comp_risk,
            "pipeline_latency_ms": total_ms,
            "layer_latencies": {
                "perception": perception_ms,
                "guardrail": guardrail_ms,
                "maed": maed_ms,
                "sse": sse_ms
            }
        }

        # Actionable Rehydration: Scan and replace PII tokens with raw values for human analysts
        saved_sanitized_payload = final_eio.get("sanitized_payload")
        final_result = await perception_layer.redactor.rehydrate_playbook(final_result)
        if saved_sanitized_payload and "enriched_incident_object" in final_result:
            final_result["enriched_incident_object"]["sanitized_payload"] = saved_sanitized_payload

        hypothesis = final_eio.get("incident_hypothesis", {})
        validation = final_eio.get("sse_validation", {})
        model_failed = final_eio.get("llm_offline_abort", False) or hypothesis.get("llm_status") in {"offline", "errored", "error"}
        static_clear = routing_decision == "FAST_PATH_STATIC_BENIGN"
        safety_blocked = final_eio.get("guardrail", {}).get("status") == "blocked"
        # Attach snapshots after rehydration: intermediate sanitized data must stay as processed.
        final_result["pipeline_stages"] = [
            {
                "key": "perception", "name": "Prepare log", "status": "completed", "latency_ms": perception_ms,
                "explanation": "Prepared the event context and masked sensitive values before deeper analysis.",
                "output": stage_outputs["perception"],
            },
            {
                "key": "guardrail", "name": "Input safety",
                "status": "skipped" if static_clear else ("blocked" if safety_blocked else "completed"),
                "latency_ms": guardrail_ms,
                "explanation": "A trusted rule matched. The neural safety check was skipped; the rule result is shown below." if static_clear else (
                    "Detected unsafe instructions and redacted the payload before any AI debate." if safety_blocked else
                    "Scanned the prepared log for unsafe instructions. The detector output determines the next route."
                ),
                "output": stage_outputs["guardrail"],
            },
            {
                "key": "analysis", "name": "AI analysis",
                "status": "skipped" if fast_path else ("failed" if model_failed else "completed"),
                "latency_ms": maed_ms,
                "explanation": (
                    "Input safety blocked the event. No LLM debate was run; this classification came from the safety rule." if safety_blocked else
                    "A fast rule classified the event. No LLM debate was needed; the rule classification is shown below."
                ) if fast_path else (
                    "The AI service could not complete this analysis. Review the returned error before relying on a risk result." if model_failed else
                    "The model compared attack and defense assessments to produce a threat assessment and recommendation."
                ),
                "output": stage_outputs["analysis"],
            },
            {
                "key": "validation", "name": "Response validation",
                "status": "skipped" if model_failed else ("vetoed" if validation.get("status") == "INFEASIBLE" else ("completed" if validation else "unavailable")),
                "latency_ms": sse_ms,
                "explanation": "Risk scoring was not completed because AI analysis was unavailable." if model_failed else (
                    "The attack path or response failed validation. Automatic isolation is not approved." if validation.get("status") == "INFEASIBLE" else
                    "Checked the attack path and response constraints, then returned a risk score and response recommendation."
                ),
                "output": deepcopy({"sse_validation": validation}),
            },
        ]

        # Save before broadcasting so a reconnect/report request can read the event.
        incident_db[final_eio.get('incident_id')] = final_result

        # Broadcast completed analysis to the dashboard
        await ws_manager.broadcast(final_result)

        # 5. Terminal Presentation Logging for Demonstrations
        validation = final_eio.get("sse_validation", {})
        playbook = validation.get("containment_playbook", {})

        logger.info("\n" + "="*60)
        logger.info(f"🛡️  AGENT-SOC PIPELINE COMPLETED | ID: {final_eio.get('incident_id')}")
        logger.info(f"   Topological Verification : {validation.get('status')} ({validation.get('reason')})")
        logger.info(f"   Final Risk Score         : {playbook.get('risk_score', 'N/A')}")
        logger.info(f"   Recommended Playbook     : {playbook.get('action', 'NONE')} [{playbook.get('mode', 'N/A')}]")
        logger.info("="*60 + "\n")
        return final_result

    except Exception as e:
        logger.error(f"[Pipeline] Unhandled background processing failure: {e}", exc_info=True)

async def _process_alert_background(raw_log: str, source_ip: str, target_ip: str):
    try:
        await _process_alert(raw_log, source_ip, target_ip)
    except Exception as e:
        logger.error(f"[Pipeline] Unhandled background processing failure: {e}", exc_info=True)

@app.post("/ingest")
async def ingest_security_log(payload: RawSecurityLogPayload, background_tasks: BackgroundTasks):
    """
    High-Speed Ingestion Endpoint.
    Offloads execution to a background thread to maintain the single-digit millisecond SLA.
    Returns HTTP 202 Accepted instantly.
    """
    start_time = time.perf_counter()
    incident_id = str(uuid.uuid4())
    queued_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # Async Background Offloading Mode (Single-Digit Millisecond SLA)
    if not payload.sync_execution:
        background_tasks.add_task(
            _process_alert_background,
            payload.log,
            payload.source_ip,
            payload.target_ip
        )
        ingest_latency_ms = (time.perf_counter() - start_time) * 1000

        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "status": "ACCEPTED",
                "incident_id": incident_id,
                "queued_at": queued_at,
                "ingest_latency_ms": round(ingest_latency_ms, 3),
                "execution_mode": "BACKGROUND_PIPELINE"
            }
        )

    # Inline Synchronous Execution Mode (for direct debugging & Little's Law benchmarking)
    final_res = await _process_alert(payload.log, payload.source_ip, payload.target_ip)
    t_done = time.perf_counter()
    e2e_latency_ms = (t_done - start_time) * 1000
    if isinstance(final_res, dict):
        final_res["e2e_latency_ms"] = round(e2e_latency_ms, 3)
    return JSONResponse(status_code=status.HTTP_200_OK, content=final_res)

@app.post("/api/v1/scan")
async def scan_directml_guardrail(payload: RawSecurityLogPayload):
    """
    DirectML Guardrail Ingestion Endpoint for Little's Law Concurrency Sweeps.
    Starts timer at exact arrival millisecond, captures all queue waiting time,
    and returns when the JSON response is serialized.
    """
    t0 = time.perf_counter()
    res = await guardrail_layer.scan(payload.log)
    t_done = time.perf_counter()
    res["e2e_queue_latency_ms"] = round((t_done - t0) * 1000, 3)
    return JSONResponse(status_code=status.HTTP_200_OK, content=res)

from fastapi.responses import PlainTextResponse
from .reporting import IncidentReporter

@app.get("/api/report/{incident_id}")
async def get_incident_report(incident_id: str):
    incident_data = incident_db.get(incident_id)
    if not incident_data:
        return PlainTextResponse("Incident not found", status_code=404)

    # Reporting must not mutate the stored evidence or erase its nested guardrail.
    eio = deepcopy(incident_data.get("enriched_incident_object", {}))
    if not eio.get("guardrail") and incident_data.get("guardrail"):
        eio["guardrail"] = incident_data["guardrail"]

    report_md = IncidentReporter.generate_markdown_report(eio)
    return PlainTextResponse(report_md, media_type="text/markdown", headers={
        "Content-Disposition": f"attachment; filename=incident_report_{incident_id}.md"
    })

class ContainmentRequest(BaseModel):
    incident_id: str
    target_ip: Optional[str] = None

@app.post("/api/contain")
async def execute_containment_endpoint(req: ContainmentRequest):
    """
    Closed-Loop SOAR Container Disconnection Endpoint.
    Directly isolates the targeted container network via Docker SDK or fallback.
    """
    record = incident_db.get(req.incident_id)
    if not record:
        raise HTTPException(status_code=404, detail="Incident not found. Refresh the event list.")
    eio = record.get("enriched_incident_object", {})
    validation = eio.get("sse_validation", {})
    hypothesis = eio.get("incident_hypothesis", {})
    playbook = validation.get("containment_playbook", {})
    target = eio.get("structural_context", {}).get("target_ip")
    if not target or (req.target_ip and req.target_ip != target):
        raise HTTPException(status_code=400, detail="Target address does not match the incident.")
    if (validation.get("status") != "FEASIBLE"
            or playbook.get("action") != "ISOLATE_HOST"
            or eio.get("llm_offline_abort")
            or hypothesis.get("llm_status") in {"offline", "errored", "error"}
            or "MANUAL" in str(playbook.get("mode", ""))):
        raise HTTPException(status_code=409, detail="Isolation is not approved by this incident's response validation.")

    existing = record.get("sandbox_confirmation") or eio.get("sandbox_event") or {}
    if existing.get("status") in {"ISOLATED", "HOST_ISOLATED"}:
        return {"status": "CONTAINMENT_ENGAGED", "target_ip": target, "isolation_event": existing}

    from .agents.remediation import RemediationAgent
    agent = RemediationAgent()
    res = await agent._isolate_entity(target)
    result_status = res.get("status", "UNKNOWN")
    simulated = result_status.startswith("SIMULATED")
    confirmed = result_status in {"ISOLATED", "HOST_ISOLATED"}
    if not confirmed and not simulated:
        raise HTTPException(status_code=502, detail="The backend could not confirm host isolation.")
    record["sandbox_confirmation"] = res
    eio["sandbox_event"] = res
    await ws_manager.broadcast(record)
    return JSONResponse(status_code=status.HTTP_200_OK, content={
        "status": "SIMULATED" if simulated else "CONTAINMENT_ENGAGED",
        "target_ip": target,
        "isolation_event": res,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    })
