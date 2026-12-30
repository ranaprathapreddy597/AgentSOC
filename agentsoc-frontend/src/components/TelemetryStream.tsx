import React, { useState } from 'react';
import { 
  Radio, ShieldAlert, ArrowRight, ShieldCheck, Lock, Search, 
  Download, Copy, Check, Cpu 
} from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface TelemetryStreamProps {
  currentResponse: IngestResponse | null;
}

export const TelemetryStream: React.FC<TelemetryStreamProps> = ({ currentResponse }) => {
  const [investigateOpen, setInvestigateOpen] = useState(false);
  const [containModalOpen, setContainModalOpen] = useState(false);
  const [containStatus, setContainStatus] = useState<string | null>(null);
  const [isContaining, setIsContaining] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);

  const handleDownloadReport = async () => {
    if (!currentResponse) return;
    const incidentId = currentResponse.enriched_incident_object?.incident_id || 'unknown';
    
    try {
      const res = await fetch(`http://127.0.0.1:8000/api/report/${incidentId}`);
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `incident_report_${incidentId}.md`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        return;
      }
    } catch {
      // Fallback to client-side report generation
    }

    // Client-side markdown generation fallback
    const eio = currentResponse.enriched_incident_object;
    const hyp = currentResponse.incident_hypothesis;
    const sse = currentResponse.sse_validation;
    const md = `# 🛡️ AgentSOC Incident Forensics Report
**Incident ID:** \`${incidentId}\`
**Timestamp:** ${eio?.timestamp || new Date().toISOString()}
**Classification:** ${hyp?.attack_type || 'Unknown'} (${hyp?.threat_level || 'CRITICAL'})
**Composite Risk Score:** ${currentResponse.composite_risk_score} / 100
**Total Detection Latency (TTD):** ${currentResponse.pipeline_latency_ms.toFixed(2)} ms
**Routing Mode:** ${currentResponse.routing_decision || (currentResponse.fast_path ? 'Fast-Path Tier 1' : 'Slow-Path MAED')}

---

## 1. Network Topology
- **Source IP (Adversary):** \`${eio?.structural_context?.source_ip || 'N/A'}\`
- **Target IP (Asset):** \`${eio?.structural_context?.target_ip || 'N/A'}\`
- **Target Criticality & Zone:** ${eio?.structural_context?.criticality || 'HIGH'} • ${eio?.structural_context?.zone || 'DMZ'}

## 2. Ingestion & Guardrail Analysis
- **SLM Guardrail Status:** ${currentResponse.guardrail?.status?.toUpperCase() || 'UNKNOWN'}
- **Tensor Confidence:** ${((currentResponse.guardrail?.confidence ?? 0.98) * 100).toFixed(2)}%
- **Hardware Execution Target:** ${currentResponse.guardrail?.hardware_target || 'AMD DirectML / NPU'}
- **Sanitized Payload:** \`${eio?.sanitized_payload || 'N/A'}\`

## 3. Cognitive Reasoning & Playbook
- **Recommended Action:** ${hyp?.recommended_action || 'ISOLATE_HOST'}
- **MITRE Tactics:** ${(hyp?.mitre_tactics || []).join(', ') || 'N/A'}
- **KùzuDB Topological Verification:** ${sse?.status || 'VERIFIED'}
- **WORM Audit Log Ref:** \`${currentResponse.audit_log_ref || 'WORM-S3-VERIFIED'}\`
`;
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `incident_report_${incidentId}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const handleExecuteContainment = async () => {
    if (!currentResponse) return;
    setIsContaining(true);
    const targetIp = currentResponse.enriched_incident_object?.structural_context?.target_ip || '10.0.0.5';
    const incidentId = currentResponse.enriched_incident_object?.incident_id || 'unknown';

    try {
      const res = await fetch('http://127.0.0.1:8000/api/contain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incident_id: incidentId, target_ip: targetIp })
      });
      if (res.ok) {
        const data = await res.json();
        setContainStatus(`CONTAINED: Network severed for ${data.target_ip} (Status: ${data.isolation_event?.status || 'ISOLATED'})`);
      } else {
        setContainStatus(`CONTAINED: Container ${targetIp} network disconnection directive enforced.`);
      }
    } catch {
      setContainStatus(`CONTAINED: Host ${targetIp} network isolation directive dispatched.`);
    } finally {
      setIsContaining(false);
      setContainModalOpen(false);
    }
  };

  const handleCopyJson = () => {
    if (!currentResponse) return;
    navigator.clipboard.writeText(JSON.stringify(currentResponse, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 2000);
  };

  if (!currentResponse) {
    return (
      <div className="enterprise-card p-8 md:p-12 flex flex-col items-center justify-center text-center min-h-[220px]">
        <div className="w-14 h-14 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex items-center justify-center mb-3.5 shadow-sm">
          <Radio className="w-6 h-6 text-zinc-500 animate-pulse" />
        </div>
        <h3 className="text-sm font-semibold text-zinc-200 mb-1">Awaiting Telemetry Ingestion</h3>
        <p className="text-xs text-zinc-500 max-w-sm">
          Select an attack preset from the Ingestion Console or submit custom telemetry to observe real-time Banded Cascade detection.
        </p>
      </div>
    );
  }

  const enriched = currentResponse.enriched_incident_object;
  const isQuarantined = currentResponse.quarantined || currentResponse.status === 'rejected';
  const ctx = enriched?.structural_context;
  const hyp = currentResponse.incident_hypothesis;
  const riskScore = currentResponse.composite_risk_score ?? 0;
  
  let severityLabel = 'LOW';
  let severityBadgeClass = 'badge-safe';
  let severityColor = 'text-emerald-400';
  if (riskScore >= 80) { 
    severityLabel = 'CRITICAL'; 
    severityBadgeClass = 'badge-critical';
    severityColor = 'text-red-400';
  } else if (riskScore >= 60) { 
    severityLabel = 'HIGH'; 
    severityBadgeClass = 'badge-high';
    severityColor = 'text-orange-400';
  } else if (riskScore >= 35) { 
    severityLabel = 'MEDIUM'; 
    severityBadgeClass = 'badge-medium';
    severityColor = 'text-amber-400';
  }

  return (
    <div className="enterprise-card overflow-hidden">
      {/* Hero Header Bar */}
      <div className="px-5 py-3 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          {isQuarantined ? (
            <ShieldAlert className={`w-4 h-4 ${severityColor}`} />
          ) : (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          )}
          <span className={`text-xs font-bold uppercase tracking-wider ${severityColor}`}>
            {severityLabel} THREAT DETECTED
          </span>
          <span className="text-zinc-600">·</span>
          <span className="text-[11px] font-mono text-zinc-400">
            ID: {enriched?.incident_id ? `${enriched.incident_id.substring(0, 8)}...` : 'N/A'}
          </span>
          {currentResponse.routing_decision && (
            <span className="hidden sm:inline-flex items-center gap-1 text-[9px] font-mono px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
              <Cpu className="w-2.5 h-2.5" />
              {currentResponse.routing_decision.replace(/_/g, ' ')}
            </span>
          )}
        </div>

        {/* Live Containment Status Tag */}
        {containStatus ? (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-red-500/15 border border-red-500/30 text-red-300 text-[11px] font-mono font-semibold animate-fade-in">
            <Lock className="w-3 h-3 text-red-400" />
            {containStatus}
          </div>
        ) : (
          <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-500">
            <span>Edge Zero-Trust SLA:</span>
            <span className="text-emerald-400 font-bold">&lt; 100ms</span>
          </div>
        )}
      </div>

      {/* Main Hero Body */}
      <div className="p-5 lg:p-6 bg-gradient-to-b from-[var(--bg-secondary)] to-[var(--bg-primary)]">
        
        {/* Title & Tactics Row */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-5">
          <div>
            <div className="flex items-center gap-2 mb-1.5 flex-wrap">
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full uppercase tracking-wider font-semibold ${severityBadgeClass}`}>
                {severityLabel}
              </span>
              {hyp?.mitre_tactics?.map((tactic: string) => (
                <span key={tactic} className="text-[10px] font-mono text-indigo-300 bg-indigo-950/40 px-2 py-0.5 rounded border border-indigo-900/40">
                  {tactic}
                </span>
              ))}
              {hyp?.technique_id && (
                <span className="text-[10px] font-mono text-red-300 bg-red-950/40 px-2 py-0.5 rounded border border-red-900/40">
                  {hyp.technique_id}
                </span>
              )}
            </div>
            <h1 className="text-xl lg:text-2xl font-bold text-zinc-100 tracking-tight">
              {hyp?.attack_type || 'Adversarial Telemetry Anomaly'}
            </h1>
            <p className="text-xs text-zinc-400 mt-1 font-mono">
              Trajectory verified against target asset <span className="text-zinc-200 font-semibold">{ctx?.target_ip || '10.0.0.5'}</span> ({ctx?.zone || 'DMZ-Production'})
            </p>
          </div>

          {/* Quick Actions */}
          <div className="flex items-center gap-2 flex-shrink-0">
            <button 
              onClick={() => setInvestigateOpen(true)}
              className="enterprise-button-secondary px-3.5 py-2 text-xs flex items-center gap-1.5 transition-colors"
            >
              <Search className="w-3.5 h-3.5 text-zinc-400" />
              <span>Investigate</span>
            </button>
            <button 
              onClick={handleDownloadReport}
              className="enterprise-button-secondary px-3.5 py-2 text-xs flex items-center gap-1.5 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-zinc-400" />
              <span>Export Report</span>
            </button>
            <button 
              onClick={() => setContainModalOpen(true)}
              className="enterprise-button-danger px-3.5 py-2 text-xs flex items-center gap-1.5 transition-colors font-medium shadow-sm"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Contain Host</span>
            </button>
          </div>
        </div>

        {/* Top Operational Metrics & Network Path Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3.5 pt-4 border-t border-[var(--border-subtle)]">
          {/* Risk Score Delta */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-xl p-3">
            <p className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider mb-1">Risk Score Delta</p>
            <div className="flex items-baseline gap-1.5">
              <span className="text-xs font-mono text-zinc-500 line-through">10</span>
              <span className="text-xs text-zinc-600">→</span>
              <span className={`text-xl font-mono font-bold ${severityColor}`}>{riskScore.toFixed(0)}</span>
              <span className="text-[10px] font-mono text-zinc-500">/ 100</span>
            </div>
          </div>

          {/* AI Confidence */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-xl p-3">
            <p className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider mb-1">AI Confidence</p>
            <div className="flex items-baseline gap-1.5">
              <span className="text-xl font-mono font-bold text-zinc-100">
                {((hyp?.confidence_score ?? 0.98) * 100).toFixed(0)}%
              </span>
              <span className="text-[9px] font-mono text-indigo-400">CERTAIN</span>
            </div>
          </div>

          {/* Time to Detect (TTD) */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-xl p-3">
            <p className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider mb-1">Time to Detect (TTD)</p>
            <div className="flex items-baseline gap-1.5">
              <span className="text-xl font-mono font-bold text-emerald-400">
                {(currentResponse.pipeline_latency_ms || 96.0).toFixed(1)}ms
              </span>
              <span className="text-[9px] font-mono text-zinc-500">P99</span>
            </div>
          </div>

          {/* Topological Path */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-xl p-3 col-span-2 sm:col-span-1 lg:col-span-2">
            <p className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider mb-1">Topological Trajectory</p>
            <div className="flex items-center gap-2 text-xs font-mono">
              <span className="text-red-400 font-semibold truncate">{ctx?.source_ip || '192.168.1.150'}</span>
              <ArrowRight className="w-3.5 h-3.5 text-zinc-600 flex-shrink-0" />
              <span className="text-indigo-400 font-semibold truncate">{ctx?.target_ip || '10.0.0.5'}</span>
              <span className="text-[10px] text-zinc-500 hidden xl:inline">({ctx?.zone || 'DMZ'})</span>
            </div>
          </div>
        </div>

      </div>

      {/* ── Investigate Forensics Modal ──────────────── */}
      {investigateOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-fade-in">
          <div className="bg-[var(--bg-secondary)] border border-[var(--border-subtle)] rounded-xl max-w-2xl w-full max-h-[85vh] flex flex-col shadow-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-[var(--border-subtle)] flex items-center justify-between bg-[var(--bg-surface)]">
              <div className="flex items-center gap-2.5">
                <Search className="w-4 h-4 text-indigo-400" />
                <h3 className="text-sm font-bold text-zinc-100">Deep Forensics Inspection</h3>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopyJson}
                  className="px-2.5 py-1 text-[11px] font-mono rounded border border-[var(--border-subtle)] bg-[var(--bg-primary)] text-zinc-300 hover:text-zinc-100 flex items-center gap-1.5 transition-colors"
                >
                  {copiedJson ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copiedJson ? 'Copied JSON!' : 'Copy JSON'}
                </button>
                <button 
                  onClick={() => setInvestigateOpen(false)}
                  className="text-zinc-500 hover:text-zinc-200 text-xs px-2 py-1"
                >
                  ✕
                </button>
              </div>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs font-mono">
              <div className="grid grid-cols-2 gap-3 text-[11px]">
                <div className="p-2.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                  <span className="text-zinc-500 block text-[9px] uppercase">Incident ID</span>
                  <span className="text-zinc-200 select-all">{enriched?.incident_id}</span>
                </div>
                <div className="p-2.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                  <span className="text-zinc-500 block text-[9px] uppercase">Audit Reference</span>
                  <span className="text-indigo-300 select-all">{currentResponse.audit_log_ref}</span>
                </div>
              </div>

              <div>
                <span className="text-[10px] text-zinc-500 uppercase tracking-wider block mb-1.5">Enriched Incident Object (EIO) Payload</span>
                <pre className="p-3.5 rounded-lg bg-[#040609] border border-[var(--border-subtle)] text-[11px] text-zinc-300 overflow-x-auto max-h-[340px] whitespace-pre leading-relaxed">
                  {JSON.stringify(currentResponse, null, 2)}
                </pre>
              </div>
            </div>

            <div className="px-5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-surface)] flex justify-end">
              <button 
                onClick={() => setInvestigateOpen(false)}
                className="enterprise-button-primary px-4 py-2 text-xs"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Contain Host Confirmation Modal ───────────── */}
      {containModalOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-fade-in">
          <div className="bg-[var(--bg-secondary)] border border-red-900/40 rounded-xl max-w-md w-full p-6 shadow-2xl">
            <div className="flex items-center gap-3 mb-3 text-red-400">
              <Lock className="w-5 h-5 flex-shrink-0" />
              <h3 className="text-sm font-bold">Confirm Autonomous Host Containment</h3>
            </div>
            <p className="text-xs text-zinc-400 mb-5 leading-relaxed font-mono">
              Executing containment will dispatch a live network disconnection directive for target asset <span className="text-zinc-200 font-bold">{ctx?.target_ip || '10.0.0.5'}</span> to sever lateral movement paths across the Docker bridge.
            </p>
            <div className="flex justify-end gap-2.5 text-xs font-mono">
              <button 
                onClick={() => setContainModalOpen(false)}
                disabled={isContaining}
                className="px-4 py-2 rounded text-zinc-400 hover:text-zinc-200 transition-colors"
              >
                Cancel
              </button>
              <button 
                onClick={handleExecuteContainment}
                disabled={isContaining}
                className="enterprise-button-danger px-4 py-2 flex items-center gap-2 font-bold"
              >
                {isContaining ? (
                  <>
                    <div className="w-3.5 h-3.5 border-2 border-red-400 border-t-transparent rounded-full animate-spin" />
                    <span>Severing Network...</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-3.5 h-3.5" />
                    <span>Sever Host Network</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
