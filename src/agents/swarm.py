import logging
import asyncio
import json
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

try:
    from openai import AsyncOpenAI
    import openai
    HAS_OPENAI = True
except ImportError as e:
    print("IMPORT ERROR IN SWARM:", e)
    HAS_OPENAI = False
except Exception as e:
    print("OTHER ERROR IN SWARM:", e)
    HAS_OPENAI = False

class RedAgent:
    """Analyzes the EIO and proposes the most likely attacker progression."""
    def __init__(self, client=None, model="local-model"):
        self.client = client
        self.model = model

    async def analyze(self, eio: Dict[str, Any]) -> Dict[str, Any]:
        logger.debug("[MAED] Red Agent generating attacker progression hypothesis.")
        if not self.client:
            raise RuntimeError("OpenAI client not initialized")
            
        system_prompt = """
You are a Red Team Expert analyzing telemetry.
Respond ONLY with a valid JSON object matching this schema. Be extremely concise (under 15 words per string).
{
  "hypothesis": "<Short 10-word string of attacker progression>",
  "tactics": ["TA0008"],
  "techniques": ["T1021.002"],
  "severity": "CRITICAL, HIGH, MEDIUM, or LOW"
}
"""
        # Context Minification to bypass FastFlowLM stateless prefill bottleneck
        minified_ctx = {
            "log": eio.get("sanitized_payload", ""),
            "src": eio.get("structural_context", {}).get("source_ip", ""),
            "dst": eio.get("structural_context", {}).get("target_ip", ""),
            "zone": eio.get("structural_context", {}).get("zone", ""),
            "flags": eio.get("security_flags", [])
        }

        response = await self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt.strip()},
                {"role": "user", "content": json.dumps(minified_ctx, separators=(',', ':'))}
            ],
            temperature=0.2,
            max_tokens=100,
            extra_body={"keep_alive": "1h"}
        )
        
        raw_output = response.choices[0].message.content.strip()
        if raw_output.startswith("```json"): raw_output = raw_output[7:]
        if raw_output.startswith("```"): raw_output = raw_output[3:]
        if raw_output.endswith("```"): raw_output = raw_output[:-3]
        return json.loads(raw_output.strip())

class BlueAgent:
    """Argues the structural defenses and proposes MITRE mitigations."""
    def __init__(self, client=None, model="local-model"):
        self.client = client
        self.model = model

    async def analyze(self, eio: Dict[str, Any]) -> Dict[str, Any]:
        logger.debug("[MAED] Blue Agent generating defense and mitigation hypothesis.")
        if not self.client:
            raise RuntimeError("OpenAI client not initialized")
            
        system_prompt = """
You are a Blue Team Expert analyzing telemetry.
Respond ONLY with a valid JSON object matching this schema. Be extremely concise (under 15 words per string, max 2 items per list).
{
  "hypothesis": "<Short 10-word string of defensive assessment>",
  "mitigations": ["Isolate host"],
  "tactics": ["TA0008"],
  "techniques": ["T1021.002"]
}
"""
        # Context Minification to bypass FastFlowLM stateless prefill bottleneck
        minified_ctx = {
            "log": eio.get("sanitized_payload", ""),
            "src": eio.get("structural_context", {}).get("source_ip", ""),
            "dst": eio.get("structural_context", {}).get("target_ip", ""),
            "zone": eio.get("structural_context", {}).get("zone", ""),
            "flags": eio.get("security_flags", [])
        }

        response = await self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt.strip()},
                {"role": "user", "content": json.dumps(minified_ctx, separators=(',', ':'))}
            ],
            temperature=0.2,
            max_tokens=100,
            extra_body={"keep_alive": "1h"}
        )
        
        raw_output = response.choices[0].message.content.strip()
        if raw_output.startswith("```json"): raw_output = raw_output[7:]
        if raw_output.startswith("```"): raw_output = raw_output[3:]
        if raw_output.endswith("```"): raw_output = raw_output[:-3]
        return json.loads(raw_output.strip())

class JudgeAgent:
    """Acts as the synthesizer, taking Red/Blue debate and querying DualRAGConnectionManager."""
    def __init__(self, dual_rag_manager: Any = None, client=None, model="local-model"):
        self.dual_rag_manager = dual_rag_manager
        self.client = client
        self.model = model

    async def synthesize(self, red_output: Dict[str, Any], blue_output: Dict[str, Any]) -> Dict[str, Any]:
        logger.debug("[MAED] Judge Agent synthesizing Red and Blue assessments.")
        if not self.client:
            raise RuntimeError("OpenAI client not initialized")
            
        system_prompt = """You are the AgentSOC Executive Judge. You must output ONLY a valid JSON object. Be extremely concise (under 15 words).
Required schema:
{
  "threat_level": "CRITICAL|HIGH|MEDIUM|LOW",
  "consensus_score": <int 0-100>,
  "recommended_action": "<Short 10-word action>",
  "justification": "<Short 10-word justification>"
}"""
        payload = {"red_team": red_output, "blue_team": blue_output}
        
        response = await self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt.strip()},
                {"role": "user", "content": json.dumps(payload, separators=(',', ':'))}
            ],
            temperature=0.2,
            max_tokens=100,
            extra_body={"keep_alive": "1h"}
        )
        
        raw_output = response.choices[0].message.content.strip()
        if raw_output.startswith("```json"): raw_output = raw_output[7:]
        if raw_output.startswith("```"): raw_output = raw_output[3:]
        if raw_output.endswith("```"): raw_output = raw_output[:-3]
        return json.loads(raw_output.strip())

class MultiAgentEpistemicDebate:
    """
    Multi-Agent Epistemic Debate (MAED) Engine.
    Replaces the single-shot NCE with a lightweight state machine to mathematically 
    reduce LLM hallucination variance.
    """
    def __init__(self, dual_rag_manager: Any = None,
                 base_url: str = "http://localhost:13305/api/v1",
                 api_key: str = "lemonade",
                 model_name: str = "qwen3.5-2b-FLM",
                 timeout_seconds: float = 120.0):
        
        self.client = None
        self.model_name = model_name
        print("MAED Init: HAS_OPENAI is", HAS_OPENAI)
        if HAS_OPENAI:
            print("MAED Init: Initializing AsyncOpenAI")
            self.client = AsyncOpenAI(
                base_url=base_url,
                api_key=api_key,
                timeout=timeout_seconds
            )
            
        self.red_agent = RedAgent(client=self.client, model=model_name)
        self.blue_agent = BlueAgent(client=self.client, model=model_name)
        self.judge_agent = JudgeAgent(dual_rag_manager=dual_rag_manager, client=self.client, model=model_name)

    def _calculate_similarity(self, dict1: Dict[str, Any], dict2: Dict[str, Any]) -> float:
        """
        Calculates a mathematical similarity score between Red and Blue outputs.
        """
        # Simplified similarity calculation based on matching keys/values
        matches = 0
        total = 0
        for key in ["hypothesis", "tactics", "techniques"]:
            val1 = str(dict1.get(key, ""))
            val2 = str(dict2.get(key, ""))
            if val1 and val2:
                total += 1
                if val1 == val2:
                    matches += 1
        return (matches / total) if total > 0 else 0.0

    async def generate_hypotheses(self, sanitized_eio: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes the MAED state machine.
        """
        logger.info("[MAED] Initiating Multi-Agent Epistemic Debate.")
        import httpx
        
        try:
            # Explicit Endpoint Routing: Ping Lemonade
            async with httpx.AsyncClient(timeout=2.0) as client:
                # We attempt a minimal payload to see if the LLM is responding
                await client.get("http://localhost:13305/api/v1/models")
                
                # Force Hardware Model Pinning via FastFlowLM REST API
                # This overrides the auto_evict engine and locks the 5.6GB weights into VRAM indefinitely
                try:
                    await client.post("http://localhost:13305/api/v1/load", json={
                        "model": self.model_name,
                        "pinned": True
                    })
                    logger.debug(f"[MAED] Successfully requested hardware pinning for {self.model_name}.")
                except Exception as e:
                    logger.debug(f"[MAED] Pinning endpoint not available or timed out: {e}")
        except (httpx.ConnectError, httpx.TimeoutException):
            logger.error("[MAED] Connection refused to Lemonade Server on port 13305. Eliminating silent fallback.")
            sanitized_eio["incident_hypothesis"] = {
                "llm_status": "offline",
                "error": "Connection refused to Lemonade Server on port 13305",
                "composite_risk_score": 0.0
            }
            sanitized_eio["llm_offline_abort"] = True
            return sanitized_eio
        
        try:
            # Sequential execution of Red and Blue personas to prevent KV-cache thrashing
            # Local LLMs suffer massive VRAM swapping penalties when processing concurrent batches.
            # Executing sequentially allows the NPU to maintain 13+ TPS without context-switching.
            red_output = await self.red_agent.analyze(sanitized_eio)
            blue_output = await self.blue_agent.analyze(sanitized_eio)
            
            # Early-stopping constraint: bypass Judge if similarity > 90%
            similarity = self._calculate_similarity(red_output, blue_output)
            logger.debug(f"[MAED] Red/Blue assessment similarity: {similarity * 100:.2f}%")
            
            if similarity > 0.90:
                logger.info("[MAED] Early-stopping engaged: Red and Blue achieved >90% consensus. Bypassing Judge.")
                threat_level = red_output.get("severity", "HIGH").upper()
                
                # BUGFIX: Similarity means "agreement", not "danger". 
                # If they 100% agree the log is safe, the attack confidence must be low.
                if threat_level in ["LOW", "MEDIUM"]:
                    attack_confidence = 10
                else:
                    attack_confidence = int(similarity * 100)
                
                hypothesis = {
                    "threat_level": threat_level,
                    "technique_id": red_output.get("techniques", ["T0000"])[0],
                    "recommended_action": blue_output.get("mitigations", ["Monitor"])[0] if isinstance(blue_output.get("mitigations"), list) else "Monitor",
                    "consensus_score": attack_confidence,
                    "maed_consensus_score": similarity
                }
            else:
                logger.info("[MAED] Consensus below 90%. Invoking Judge Agent for synthesis.")
                hypothesis = await self.judge_agent.synthesize(red_output, blue_output)
                hypothesis["maed_consensus_score"] = similarity

            sanitized_eio["incident_hypothesis"] = hypothesis
            return sanitized_eio
            
        except Exception as e:
            logger.error(f"LLM Generation Failed: {str(e)}")
            sanitized_eio["incident_hypothesis"] = {
                "llm_status": "offline",
                "error": f"LLM Generation Failed: {str(e)}",
                "composite_risk_score": 0.0,
                "suspected_tactic": "LLM_ERROR",
                "technique_id": "LLM_ERROR"
            }
            sanitized_eio["llm_offline_abort"] = True
            return sanitized_eio

# Keep legacy orchestrator if needed by other components, though MAED is the primary focus.
from .triage import TriageAgent
from .forensics import GraphForensicsAgent
from .remediation import RemediationAgent

class SOCSwarmOrchestrator:
    """
    Autonomous Asynchronous Multi-Agent SOC Swarm Orchestrator.
    Coordinates TriageAgent, GraphForensicsAgent, and RemediationAgent
    to evaluate telemetry incidents in sub-500ms SLA.
    """

    def __init__(self):
        self.triage_agent = TriageAgent()
        self.forensics_agent = GraphForensicsAgent()
        self.remediation_agent = RemediationAgent()

    async def process_incident(self, enriched_incident: Dict[str, Any], guardrail_status: str) -> Dict[str, Any]:
        """
        Executes the multi-agent swarm workflow asynchronously.
        """
        triage_report = await self.triage_agent.analyze(enriched_incident, guardrail_status)
        forensics_report = await self.forensics_agent.investigate(enriched_incident, triage_report)
        remediation_result = await self.remediation_agent.execute_playbook(
            enriched_incident,
            forensics_report,
            triage_report
        )

        return {
            "incident_hypothesis": remediation_result["hypothesis"],
            "simulation_valid": forensics_report["simulation_valid"],
            "composite_risk_score": remediation_result["composite_risk_score"],
            "playbook_workflow": remediation_result["playbook_workflow"],
            "audit_log_ref": remediation_result["audit_log_ref"],
            "triage_report": triage_report,
            "forensics_report": forensics_report
        }
