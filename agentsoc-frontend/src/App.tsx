import { useState, useEffect } from 'react';
import { Header } from './components/Header';
import { IngestionForm } from './components/IngestionForm';
import { TelemetryStream } from './components/TelemetryStream';
import { ReasoningPanel } from './components/ReasoningPanel';
import { PlaybookConsole } from './components/PlaybookConsole';
import { HistorySidebar } from './components/HistorySidebar';
import { PipelineTrace } from './components/PipelineTrace';
import { MetricsBar } from './components/MetricsBar';
import { LayerForensics } from './components/LayerForensics';
import type { IngestResponse } from './types/soc';
import { AlertTriangle, X } from 'lucide-react';

export function App() {
  const [history, setHistory]           = useState<IngestResponse[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [isLoading, setIsLoading]       = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // WebSocket telemetry listener
  useEffect(() => {
    let ws: WebSocket;
    let reconnectTimer: ReturnType<typeof setTimeout>;

    const connect = () => {
      ws = new WebSocket('ws://127.0.0.1:8000/ws/telemetry');

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.status === 'success' && msg.enriched_incident_object) {
            const eio = msg.enriched_incident_object;

            // Build rich hypothesis with all available MAED fields
            const hyp = eio.incident_hypothesis || {};
            const sseV = eio.sse_validation || {};

            const mappedResponse: IngestResponse = {
              status: 'success',
              quarantined: eio.security_flags?.some((f: string) =>
                f.includes('INJECTION') || f.includes('QUARANTINE')
              ),
              guardrail: {
                status: eio.security_flags?.some((f: string) => f.includes('INJECTION')) ? 'blocked' : 'allowed',
                confidence: hyp.guardrail_confidence ?? 0.98,
                latency_ms: hyp.guardrail_latency_ms ?? 12.0,
              },
              enriched_incident_object: {
                incident_id: eio.incident_id || 'unknown',
                timestamp:   eio.timestamp   || new Date().toISOString(),
                sanitized_payload: eio.sanitized_payload || '',
                structural_context: eio.structural_context || {
                  source_ip: '', target_ip: '', criticality: 'HIGH', zone: ''
                },
                security_flags: eio.security_flags || [],
              },
              incident_hypothesis: {
                attack_type: hyp.threat_level || hyp.suspected_tactic || hyp.arbitration_verdict || 'Unknown',
                confidence_score: hyp.consensus_score != null
                  ? (hyp.consensus_score / 100)
                  : (hyp.maed_consensus_score ?? hyp.confidence ?? 0.80),
                mitre_tactics: [
                  ...(hyp.tactics || []),
                  ...(hyp.red_tactics || []),
                ].filter((v, i, a) => v && a.indexOf(v) === i),
                recommended_action:
                  hyp.recommended_action ||
                  hyp.counterfactual_hypotheses?.[0] ||
                  'Continue monitoring',
                llm_status: hyp.llm_status || 'online',
                // Extended MAED debate fields
                red_agent_hypothesis: hyp.red_agent_hypothesis || hyp.red_hypothesis,
                blue_agent_hypothesis: hyp.blue_agent_hypothesis || hyp.blue_hypothesis,
                red_tactics:      hyp.red_tactics   || [],
                blue_tactics:     hyp.blue_tactics  || [],
                red_techniques:   hyp.red_techniques  || (hyp.techniques || []),
                blue_techniques:  hyp.blue_techniques || [],
                blue_mitigations: hyp.blue_mitigations || hyp.mitigations || [],
                arbitration_verdict: hyp.arbitration_verdict,
                technique_id: hyp.technique_id,
              },
              simulation_valid:
                sseV.status === 'VERIFIED' ||
                sseV.status === 'FEASIBLE' ||
                sseV.status === 'CONDITIONALLY_FEASIBLE',
              composite_risk_score: sseV.containment_playbook?.risk_score ?? 50,
              playbook_workflow: {
                primary_action: sseV.containment_playbook?.action || 'MONITOR',
                severity:
                  (sseV.containment_playbook?.risk_score ?? 0) >= 80 ? 'CRITICAL' :
                  (sseV.containment_playbook?.risk_score ?? 0) >= 60 ? 'HIGH' :
                  (sseV.containment_playbook?.risk_score ?? 0) >= 35 ? 'MEDIUM' : 'LOW',
                risk_score_evaluated: sseV.containment_playbook?.risk_score ?? 50,
                mitre_tactics: [
                  ...(hyp.tactics || []),
                  ...(hyp.red_tactics || []),
                ].filter((v, i, a) => v && a.indexOf(v) === i).slice(0, 4),
                execution_steps: sseV.recommended_mitigations || [
                  'Isolate affected host from network segment',
                  'Capture memory dump for forensic analysis',
                  'Rotate credentials for exposed services',
                  'Apply emergency ACL ruleset',
                  'Notify SOC team and escalate',
                ],
                mode: sseV.containment_playbook?.mode || 'STANDARD',
              },
              audit_log_ref: 'WORM-S3-' + (eio.incident_id?.substring(0, 8) || '00000000'),
              processed_payload: eio.sanitized_payload,
              pipeline_latency_ms: msg.pipeline_latency_ms || 1.5,
              sandbox_confirmation: eio.sandbox_event || null,
              // Pass raw SSE validation for TelemetryStream
              sse_validation: sseV.status ? {
                status:  sseV.status,
                reason:  sseV.reason,
                feasibility: sseV.feasibility,
                graph_path_verified: sseV.graph_path_verified,
                active_alerts_weight: sseV.active_alerts_weight,
                recommended_mitigations: sseV.recommended_mitigations,
                containment_playbook: sseV.containment_playbook,
              } : undefined,
            };

            setHistory((prev) => [mappedResponse, ...prev]);
            setSelectedIndex(0);
            setIsLoading(false);
          }
        } catch (e) {
          console.error('Failed to parse websocket message', e);
        }
      };

      ws.onerror = () => {
        // silent — reconnect
      };

      ws.onclose = () => {
        reconnectTimer = setTimeout(connect, 3000);
      };
    };

    connect();
    return () => {
      ws?.close();
      clearTimeout(reconnectTimer);
    };
  }, []);

  const activeResponse: IngestResponse | null =
    selectedIndex !== null && history[selectedIndex]
      ? history[selectedIndex]
      : history[0] || null;

  const latestLatencyMs = activeResponse?.pipeline_latency_ms ?? null;
  const threatCount = history.filter(h => h.quarantined || h.status === 'rejected').length;

  const handleIngest = async (logText: string, sourceIp: string, targetIp: string) => {
    setIsLoading(true);
    setErrorMessage(null);

    try {
      const response = await fetch('http://127.0.0.1:8000/ingest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Cryptographic-Nonce': crypto.randomUUID(),
          'X-Ed25519-Signature': 'mock_frontend_signature_001122334455',
        },
        body: JSON.stringify({
          log: logText,
          source_ip: sourceIp,
          target_ip: targetIp,
          sync_execution: false,
        }),
      });

      if (!response.ok) {
        throw new Error(`Server returned HTTP ${response.status}`);
      }
      // Result comes via WebSocket broadcast — keep isLoading=true until WS fires
    } catch (err: any) {
      setErrorMessage(
        err?.message || 'Failed to reach AgentSOC backend at http://127.0.0.1:8000/ingest'
      );
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col">
      <Header
        latestLatencyMs={latestLatencyMs}
        totalEvents={history.length}
        threatCount={threatCount}
      />

      <main className="flex-1 max-w-[1600px] w-full mx-auto p-4 md:p-5 lg:p-6 space-y-5">

        {/* ── Global Error Banner ────────────────────── */}
        {errorMessage && (
          <div className="animate-fade-in-up bg-red-950/30 border border-red-900/50 rounded-xl px-4 py-3 flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              <div>
                <span className="text-[12px] font-semibold text-red-300">Connection Error</span>
                <p className="text-[11px] text-red-400/80 font-mono mt-0.5">{errorMessage}</p>
              </div>
            </div>
            <button
              onClick={() => setErrorMessage(null)}
              className="text-red-500 hover:text-red-300 transition-colors flex-shrink-0 p-1"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* ── KPI Metrics Bar ────────────────────────── */}
        <MetricsBar history={history} latestResponse={activeResponse} />

        {/* ── Pipeline Execution Trace ───────────────── */}
        <PipelineTrace response={activeResponse} />

        {/* ── Main 3-Column Dashboard ───────────────── */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">

          {/* Left: Ingestion + History */}
          <div className="xl:col-span-3 flex flex-col gap-5">
            <IngestionForm onIngest={handleIngest} isLoading={isLoading} />
            <HistorySidebar
              history={history}
              selectedIndex={selectedIndex}
              onSelect={(idx) => setSelectedIndex(idx)}
            />
          </div>

          {/* Center: Enriched Telemetry */}
          <div className="xl:col-span-5 flex flex-col gap-5">
            <TelemetryStream currentResponse={activeResponse} />
          </div>

          {/* Right: AI Reasoning + Containment */}
          <div className="xl:col-span-4 flex flex-col gap-5">
            <PlaybookConsole
              workflow={activeResponse?.playbook_workflow || null}
              riskScore={activeResponse?.composite_risk_score ?? null}
              auditRef={activeResponse?.audit_log_ref || null}
            />
            <ReasoningPanel
              hypothesis={activeResponse?.incident_hypothesis || null}
              simulationValid={activeResponse?.simulation_valid ?? null}
            />
          </div>
        </div>

        {/* ── Layer Forensics (Full-Width) ───────────── */}
        <div className="mt-1">
          <LayerForensics response={activeResponse} />
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between py-2 text-[9px] font-mono text-zinc-700 border-t border-white/[0.03]">
          <span>AgentSOC v2.0-GAUNTLET · IEEE-Grade Multi-Agent Security Pipeline</span>
          <span>Edge-AI SOC · Real-Time RSEM Risk Engine</span>
        </div>
      </main>
    </div>
  );
}

export default App;
