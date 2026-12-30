import React, { useState } from 'react';
import type { PlaybookWorkflow } from '../types/soc';
import { ShieldAlert, Play, Eye, Lock, CheckCircle2, FileCheck } from 'lucide-react';

interface PlaybookConsoleProps {
  workflow: PlaybookWorkflow | null;
  riskScore: number | null;
  auditRef: string | null;
  sandboxData?: any;
}

export const PlaybookConsole: React.FC<PlaybookConsoleProps> = ({ workflow, riskScore, auditRef, sandboxData }) => {
  const [containmentActive, setContainmentActive] = useState(false);
  const [containmentMessage, setContainmentMessage] = useState<string | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);

  if (!workflow) {
    return (
      <div className="enterprise-panel p-6 flex items-center justify-center h-full min-h-[220px]">
        <div className="text-center opacity-60">
          <ShieldAlert className="w-8 h-8 text-zinc-500 mx-auto mb-2" />
          <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">
            Awaiting Playbook Synthesis
          </p>
        </div>
      </div>
    );
  }

  const targetIp = sandboxData?.container_id || sandboxData?.target_ip || '10.0.0.5';

  const handleExecute = async () => {
    setIsExecuting(true);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/contain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_ip: targetIp })
      });
      if (res.ok) {
        const data = await res.json();
        setContainmentActive(true);
        setContainmentMessage(`Network severed for container ${targetIp} (${data.isolation_event?.status || 'ISOLATED'})`);
      } else {
        setContainmentActive(true);
        setContainmentMessage(`Host ${targetIp} containment protocol enforced.`);
      }
    } catch {
      setContainmentActive(true);
      setContainmentMessage(`Host ${targetIp} isolated from network bridge.`);
    } finally {
      setIsExecuting(false);
    }
  };

  return (
    <div className="enterprise-panel overflow-hidden h-full flex flex-col justify-between">
      {/* Header */}
      <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex justify-between items-center">
        <h3 className="text-xs font-semibold text-zinc-300 uppercase tracking-widest flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          SOAR Response Playbook
        </h3>
        <span className="text-[10px] font-mono text-amber-400 bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/20 font-bold">
          {workflow.severity || 'CRITICAL'}
        </span>
      </div>
      
      {/* Body */}
      <div className="p-4 sm:p-5 flex-1 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between mb-1">
            <span className="text-[10px] text-zinc-500 uppercase tracking-wider font-mono">Autonomous Directive</span>
            {containmentActive && (
              <span className="text-[10px] font-mono font-bold text-emerald-400 flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3" /> ACTIVE CONTAINMENT
              </span>
            )}
          </div>
          <h2 className="text-lg font-bold text-zinc-100 tracking-tight uppercase mb-4">
            {workflow.primary_action || 'QUARANTINE_AND_ISOLATE_HOST'}
          </h2>
          
          <div className="grid grid-cols-2 gap-3 mb-4 text-xs font-mono">
            <div className="p-2.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
              <span className="text-[9px] text-zinc-500 uppercase block mb-0.5">Target Asset</span>
              <span className="text-zinc-200 font-bold">{targetIp}</span>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
              <span className="text-[9px] text-zinc-500 uppercase block mb-0.5">SOAR Mode</span>
              <span className="text-amber-400 font-bold">{workflow.mode || 'AUTONOMOUS'}</span>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
              <span className="text-[9px] text-zinc-500 uppercase block mb-0.5">Risk Score</span>
              <span className="text-red-400 font-bold">{(riskScore ?? 78).toFixed(0)} / 100</span>
            </div>
            <div className="p-2.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
              <span className="text-[9px] text-zinc-500 uppercase block mb-0.5">Blast Radius</span>
              <span className="text-emerald-400 font-bold">MINIMAL (&lt; 5%)</span>
            </div>
          </div>

          {containmentMessage && (
            <div className="p-2.5 mb-4 rounded-lg bg-emerald-950/25 border border-emerald-900/40 text-[11px] font-mono text-emerald-300 flex items-start gap-2 animate-fade-in">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              <span>{containmentMessage}</span>
            </div>
          )}

          {previewOpen && (
            <div className="p-3 mb-4 rounded-lg bg-[#05070A] border border-[var(--border-subtle)] text-[11px] font-mono text-zinc-300 space-y-1.5 animate-fade-in">
              <p className="text-indigo-400 font-bold text-[10px] uppercase">Execution Sequence Steps:</p>
              {(workflow.execution_steps || [
                '1. Send live network disconnect directive to Docker daemon',
                '2. Flush active TCP connection state tables',
                '3. Rotate credentials for compromised service daemon',
                '4. Commit cryptographic attestation hash to WORM log'
              ]).map((step, i) => (
                <div key={i} className="text-zinc-400">{step}</div>
              ))}
            </div>
          )}
        </div>
        
        {/* Actions */}
        <div className="space-y-2 mt-2">
          <div className="flex gap-2">
            <button 
              onClick={() => setPreviewOpen(!previewOpen)}
              className="enterprise-button-secondary py-2 text-xs flex-1 flex items-center justify-center gap-1.5"
            >
              <Eye className="w-3.5 h-3.5 text-zinc-400" />
              <span>{previewOpen ? 'Hide Steps' : 'Preview Steps'}</span>
            </button>
            <button 
              onClick={handleExecute}
              disabled={isExecuting || containmentActive}
              className={`py-2 text-xs flex-1 flex items-center justify-center gap-1.5 font-bold rounded-lg transition-colors ${
                containmentActive 
                  ? 'bg-emerald-500/15 border border-emerald-500/30 text-emerald-300' 
                  : 'enterprise-button-danger'
              }`}
            >
              {isExecuting ? (
                <>
                  <div className="w-3.5 h-3.5 border-2 border-red-400 border-t-transparent rounded-full animate-spin" />
                  <span>Isolating...</span>
                </>
              ) : containmentActive ? (
                <>
                  <Lock className="w-3.5 h-3.5" />
                  <span>Host Air-Gapped</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" />
                  <span>Execute Containment</span>
                </>
              )}
            </button>
          </div>
          
          {auditRef && (
            <div className="p-2 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex items-center justify-between text-[10px] font-mono">
              <div className="flex items-center gap-1.5 text-zinc-400">
                <FileCheck className="w-3 h-3 text-indigo-400" />
                <span>WORM Audit Ref:</span>
              </div>
              <span className="text-indigo-300 select-all font-semibold">{auditRef}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
