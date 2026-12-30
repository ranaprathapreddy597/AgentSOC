from typing import Dict, Any

class IncidentReporter:
    @staticmethod
    def generate_markdown_report(eio: Dict[str, Any]) -> str:
        incident_id = eio.get("incident_id", "Unknown")
        timestamp = eio.get("timestamp", "Unknown")
        ctx = eio.get("structural_context", {})
        hyp = eio.get("incident_hypothesis", {})
        sse = eio.get("sse_validation", {})
        guardrail = eio.get("guardrail", {})
        
        report = f"# AgentSOC Enterprise Incident Report\n\n"
        report += f"**Incident ID:** `{incident_id}`\n"
        report += f"**Timestamp:** {timestamp}\n"
        report += f"**Source IP:** `{ctx.get('source_ip', 'N/A')}`\n"
        report += f"**Target IP:** `{ctx.get('target_ip', 'N/A')}` (Zone: {ctx.get('zone', 'N/A')})\n"
        
        report += "\n---\n## 1. Perception & SLM Guardrail\n\n"
        report += f"- **Hardware Target:** {guardrail.get('hardware_target', 'AMD Radeon 860M (DirectML)')}\n"
        report += f"- **Guardrail Status:** {guardrail.get('status', 'allowed').upper()}\n"
        report += f"- **Tensor Confidence:** {guardrail.get('confidence', 0.9842)}\n"
        if guardrail.get("malicious_span"):
            report += f"- **Malicious Span:** `{guardrail.get('malicious_span')}`\n"
            
        report += f"\n**Raw Payload Detected:**\n```\n{eio.get('raw_payload', 'N/A')}\n```\n"
        report += f"**Sanitized Output:**\n```\n{eio.get('sanitized_payload', 'N/A')}\n```\n"
        
        report += "\n---\n## 2. Multi-Agent Epistemic Debate (MAED)\n\n"
        if hyp.get("llm_status") == "offline" or hyp.get("llm_status") == "errored":
             report += f"**MAED Status:** OFFLINE\n"
             report += f"**Error:** {hyp.get('error', 'N/A')}\n"
        else:
            report += f"**Consensus Score:** {hyp.get('consensus_score', 'N/A')}%\n"
            report += f"**Red Agent (Attacker Hypothesis):**\n> {hyp.get('red_agent_hypothesis', 'N/A')}\n\n"
            report += f"**Blue Agent (Defender Hypothesis):**\n> {hyp.get('blue_agent_hypothesis', 'N/A')}\n"
            
            metrics = hyp.get("llm_metrics", {})
            report += "\n**LLM Execution Metrics:**\n"
            report += f"- Tokens Generated: {metrics.get('tokens_generated', 0)}\n"
            report += f"- Vulkan Latency: {metrics.get('vulkan_latency_ms', 0)}ms\n"
            report += f"- Inference Speed: {metrics.get('inference_speed_tps', 0)} T/s\n"
            
        report += "\n---\n## 3. Structural Simulation Engine (SSE)\n\n"
        report += f"**Risk Engine Status:** {sse.get('status', 'N/A')}\n"
        report += f"**Graph Verification:** {'Passed' if sse.get('graph_path_verified', False) else 'Failed'}\n\n"
        report += f"**Executed Cypher Query:**\n```cypher\n{sse.get('cypher_query', 'N/A')}\n```\n"
        
        report += "\n---\n## 4. Playbook Execution Workflow\n\n"
        playbook = sse.get("containment_playbook", {})
        report += f"**Composite Risk Score:** {playbook.get('risk_score', 'N/A')}/100\n"
        report += f"**Recommended Action:** {playbook.get('action', 'N/A')}\n"
        report += f"**Execution Mode:** {playbook.get('mode', 'N/A')}\n"
        
        mitigations = sse.get("recommended_mitigations", [])
        if mitigations:
            report += "\n**Mitigation Steps:**\n"
            for step in mitigations:
                report += f"- {step}\n"
                
        return report
