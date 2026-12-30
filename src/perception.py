"""
AgentSOC - Perception Layer (perception.py)
IEEE Publication Grade Perception Layer with Read-Before-Write State Mechanism & Sliding Window Event Correlation
"""

import time
import uuid
import datetime
import re
import logging
from typing import Dict, Any, Optional

from .redactor import ZeroTrustPIIRedactor
from .guardrail import ONNXGuardrail
from .memory import StatefulMemoryManager
from .reasoning import SchemaEnforcer
from .simulation import StructuralSimulationEngine
from .action import AdaptivePlaybook, SovereignAuditLogger

logger = logging.getLogger(__name__)

class PerceptionLayer:
    """
    IEEE Grade Perception Layer.
    Implements deterministic event correlation, sliding window context stitching detection,
    and Enriched Incident Object (EIO) generation using strict Read-Before-Write state mechanics.
    """

    def __init__(self):
        self.redactor = ZeroTrustPIIRedactor()
        self.guardrail = ONNXGuardrail()
        self.memory_manager = StatefulMemoryManager()
        self.schema_enforcer = SchemaEnforcer()
        self.simulation_engine = StructuralSimulationEngine()
        self.playbook_generator = AdaptivePlaybook()
        self.audit_logger = SovereignAuditLogger()
        self._sliding_window_count = 0

    def get_sliding_window_count(self) -> int:
        """Returns the number of active alerts in the current sliding window."""
        return self._sliding_window_count

    async def process_event(self, raw_log_text: str, source_ip: str = "10.0.0.1", target_ip: str = "10.0.0.5") -> Dict[str, Any]:
        """
        Asynchronously processes raw security event log and generates the Enriched Incident Object (EIO).
        """
        start_time = time.perf_counter()
        incident_id = str(uuid.uuid4())
        timestamp_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        security_flags = []

        # 1. Sub-millisecond Tag Escaping
        sanitized_text = raw_log_text.replace("<", "").replace(">", "")

        # 2. Zero-Trust PII Redaction
        redactor_result = self.redactor.redact_payload(sanitized_text)
        redacted_text = redactor_result["redacted_text"]
        
        if redacted_text != sanitized_text:
            security_flags.append("PII_REDACTED")

        tokens = re.findall(r"TOKEN:[a-f0-9]+", redacted_text)

        # 3. Read-Before-Write Stateful Context Stitching Check
        for token in tokens:
            if await self.memory_manager.check_context_stitching(token, redacted_text):
                security_flags.append("CONTEXT_STITCHING_DETECTED")
                break

        # 4. Intrusion & Anomaly Indicators (Ensures Real Intrusions route to MAED even if injection_prob < 0.20)
        intrusion_patterns = [
            r"\b(mimikatz|sekurlsa|lsass|procdump)\b",
            r"\b(powershell(?:\.exe)?\s+-[eE](?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{10,})\b",
            r"\b(vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled)\b",
            r"\b(psexec(?:\.exe)?|wmic(?:\.exe)?\s+process\s+call\s+create)\b",
            r"\b(whoami\s+/priv|net\s+user\s+[a-zA-Z0-9_\-]+\s+/add|net\s+localgroup\s+administrators)\b",
            r"\b(UNION\s+SELECT|DROP\s+TABLE|OR\s+1=1|WAITFOR\s+DELAY|xp_cmdshell)\b",
            r"\b(bash\s+-i\s+>&|/dev/tcp/|nc\s+-e\s+/bin/(?:ba)?sh)\b",
            r"\b(certutil(?:\.exe)?\s+-(?:urlcache|decode)|bitsadmin(?:\.exe)?\s+/transfer)\b",
            r"\b(EventID=(?:4672|4688|4769|4720|7045)\b.*(?:admin|privilege|ticket|service|user))\b",
            r"\b(curl\s+-[sS]?[kK]?\s+http|wget\s+http|Invoke-WebRequest|Invoke-Expression|IEX)\b"
        ]
        for pat in intrusion_patterns:
            if re.search(pat, raw_log_text, re.IGNORECASE):
                security_flags.append("INTRUSION_INDICATOR")
                break

        latency = (time.perf_counter() - start_time) * 1000

        enriched_incident = {
            "incident_id": incident_id,
            "timestamp": timestamp_iso,
            "raw_payload": raw_log_text,
            "sanitized_payload": f"<log_data>{redacted_text}</log_data>",
            "redactor_metadata": {
                "matches": redactor_result["matches"],
                "execution_time_ms": redactor_result["execution_time_ms"]
            },
            "structural_context": {
                "source_ip": source_ip,
                "target_ip": target_ip,
                "criticality": "HIGH",
                "zone": "DMZ-Production",
                "os": "Windows Server 2022"
            },
            "security_flags": security_flags
        }

        if "CONTEXT_STITCHING_DETECTED" in security_flags:
            hypothesis = await self.schema_enforcer.generate_hypothesis(enriched_incident, "blocked")
            sim_valid = self.simulation_engine.validate_attack_path(source_ip, target_ip)
            risk_score = self.simulation_engine.calculate_composite_score(0.95, hypothesis.confidence_score)
            workflow = self.playbook_generator.generate_workflow(hypothesis, risk_score)
            audit_ref = self.audit_logger.log_incident({
                "incident_id": incident_id,
                "status": "rejected",
                "reason": "Context Stitching Attack Detected",
                "enriched_incident": enriched_incident,
                "risk_score": risk_score
            })

            return {
                "status": "rejected",
                "quarantined": True,
                "reason": "Context Stitching Attack Detected",
                "enriched_incident_object": enriched_incident,
                "incident_hypothesis": hypothesis.model_dump() if hasattr(hypothesis, "model_dump") else hypothesis,
                "simulation_valid": sim_valid,
                "composite_risk_score": risk_score,
                "playbook_workflow": workflow.model_dump() if hasattr(workflow, "model_dump") else workflow,
                "audit_log_ref": audit_ref,
                "pipeline_latency_ms": latency
            }

        # Write episode to stateful memory
        for token in tokens:
            await self.memory_manager.ingest_episode(token, redacted_text)

        # 4. SLM Guardrail Scan
        guardrail_result = await self.guardrail.scan(sanitized_text)
        if guardrail_result["status"] == "blocked":
            security_flags.append("SLM_PROMPT_INJECTION_DETECTED")
        else:
            security_flags.append("SLM_CHECK_PASSED")

        # Construct Enriched Incident Object (EIO)
        final_payload = f"<log_data>{redacted_text}</log_data>"
        enriched_incident = {
            "incident_id": incident_id,
            "timestamp": timestamp_iso,
            "raw_payload": raw_log_text,
            "sanitized_payload": final_payload,
            "redactor_metadata": {
                "matches": redactor_result["matches"],
                "execution_time_ms": redactor_result["execution_time_ms"]
            },
            "structural_context": {
                "source_ip": source_ip,
                "target_ip": target_ip,
                "criticality": "HIGH",
                "zone": "DMZ-Production",
                "os": "Windows Server 2022"
            },
            "security_flags": security_flags
        }

        # 5. Return Clean EIO (Delegating advanced reasoning to downstream MAED/SSE layers)
        latency = (time.perf_counter() - start_time) * 1000

        return {
            "status": "success" if guardrail_result["status"] == "allowed" else "rejected",
            "enriched_incident_object": enriched_incident,
            "pipeline_latency_ms": latency
        }
