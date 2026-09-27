import React, { useState } from 'react';
import {
  ShieldCheck, ShieldAlert, Copy, Check, Code, Tag, Radio,
  Network, Globe, AlertTriangle, Info, Eye, EyeOff
} from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface TelemetryStreamProps {
  currentResponse: IngestResponse | null;
}

const FLAG_META: Record<string, { label: string; cls: string; icon: React.ReactNode }> = {
  SLM_PROMPT_INJECTION_DETECTED: {
    label: 'Prompt Injection',
    cls: 'bg-red-500/10 text-red-400 border-red-500/30',
    icon: <AlertTriangle className="w-3 h-3" />,
  },
  PROMPT_INJECTION_DETECTED: {
    label: 'Prompt Injection',
    cls: 'bg-red-500/10 text-red-400 border-red-500/30',
    icon: <AlertTriangle className="w-3 h-3" />,
  },
  CONTEXT_STITCHING_DETECTED: {
    label: 'Context Stitching',
    cls: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
    icon: <AlertTriangle className="w-3 h-3" />,
  },
  SLM_CHECK_PASSED: {
    label: 'Guardrail Passed',
    cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    icon: <ShieldCheck className="w-3 h-3" />,
  },
  PII_REDACTED: {
    label: 'PII Redacted',
    cls: 'bg-indigo-500/10 text-indigo-400 border-indigo-500/30',
    icon: <Eye className="w-3 h-3" />,
  },
};

const getCriticalityStyle = (crit: string) => {
  switch (crit?.toUpperCase()) {
    case 'CRITICAL': return 'text-red-400 bg-red-500/10 border border-red-500/25';
    case 'HIGH':     return 'text-orange-400 bg-orange-500/10 border border-orange-500/25';
    case 'MEDIUM':   return 'text-amber-400 bg-amber-500/10 border border-amber-500/25';
    case 'LOW':      return 'text-blue-400 bg-blue-500/10 border border-blue-500/25';
    default:         return 'text-zinc-400 bg-zinc-800/50 border border-zinc-700/50';
  }
};

export const TelemetryStream: React.FC<TelemetryStreamProps> = ({ currentResponse }) => {
  const [copied, setCopied] = useState<boolean>(false);
  const [showFullPayload, setShowFullPayload] = useState<boolean>(false);

  if (!currentResponse) {
    return (
      <div className="enterprise-card rounded-2xl p-10 flex flex-col items-center justify-center text-center min-h-[420px]">
        <div className="w-20 h-20 rounded-full bg-indigo-500/5 border border-indigo-500/10 flex items-center justify-center mb-6">
          <Radio className="w-7 h-7 text-indigo-500/40 animate-pulse-gentle" />
        </div>
        <h3 className="text-sm font-semibold text-zinc-300 mb-2">Awaiting Telemetry</h3>
        <p className="text-[12px] text-zinc-500 max-w-[260px] leading-relaxed">
          Submit a security log to observe the full AI mitigation pipeline in real-time.
        </p>
        <div className="mt-6 flex gap-3 text-[10px] text-zinc-600 font-mono">
          <span className="px-2 py-1 rounded bg-white/[0.03] border border-white/[0.05]">Perception</span>
          <span className="text-zinc-700">→</span>
          <span className="px-2 py-1 rounded bg-white/[0.03] border border-white/[0.05]">Guardrails</span>
          <span className="text-zinc-700">→</span>
          <span className="px-2 py-1 rounded bg-white/[0.03] border border-white/[0.05]">MAED</span>
          <span className="text-zinc-700">→</span>
          <span className="px-2 py-1 rounded bg-white/[0.03] border border-white/[0.05]">SSE</span>
        </div>
      </div>
    );
  }

  const enriched = currentResponse.enriched_incident_object;
  const isQuarantined = currentResponse.quarantined || currentResponse.status === 'rejected';
  const ctx = enriched?.structural_context;

  const handleCopyId = () => {
    if (enriched?.incident_id) {
      navigator.clipboard.writeText(enriched.incident_id);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const payload = currentResponse.processed_payload || enriched?.sanitized_payload || '';
  const displayPayload = showFullPayload ? payload : payload.slice(0, 300);

  return (
    <div className={`enterprise-card rounded-2xl overflow-hidden animate-fade-in-up transition-all duration-500 ${
      isQuarantined ? 'border-red-900/40' : 'border-white/[0.06]'
    }`}>
      {/* Threat glow strip */}
      {isQuarantined && (
        <div className="h-0.5 w-full bg-gradient-to-r from-transparent via-red-500/60 to-transparent" />
      )}

      {/* ── Card Header ───────────────────────────── */}
      <div className="px-6 py-4 border-b border-white/[0.05] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-3.5">
          <div className={`w-9 h-9 rounded-xl border flex items-center justify-center flex-shrink-0 ${
            isQuarantined
              ? 'bg-red-500/10 border-red-500/25 text-red-400'
              : 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400'
          }`}>
            {isQuarantined ? <ShieldAlert className="w-4.5 h-4.5" /> : <ShieldCheck className="w-4.5 h-4.5" />}
          </div>
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h2 className="text-[13px] font-semibold text-zinc-100">Enriched Incident Object</h2>
              <span className={`text-[9px] px-2 py-0.5 rounded-full font-mono font-bold tracking-widest border ${
                isQuarantined
                  ? 'bg-red-500/12 text-red-400 border-red-500/30'
                  : 'bg-emerald-500/12 text-emerald-400 border-emerald-500/30'
              }`}>
                {isQuarantined ? '⚠ QUARANTINED' : '✓ VERIFIED'}
              </span>
            </div>
            {enriched && (
              <div className="flex items-center gap-2 mt-1">
                <span className="text-[10px] font-mono text-zinc-500">
                  {enriched.incident_id.slice(0, 8)}...{enriched.incident_id.slice(-4)}
                </span>
                <button
                  type="button"
                  onClick={handleCopyId}
                  title="Copy full Incident ID"
                  className="text-zinc-600 hover:text-zinc-300 transition-colors"
                >
                  {copied
                    ? <Check className="w-3 h-3 text-emerald-500" />
                    : <Copy className="w-3 h-3" />}
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="text-right font-mono">
          <div className="text-[11px] text-zinc-400">
            {enriched?.timestamp ? new Date(enriched.timestamp).toLocaleTimeString('en-US', { hour12: false }) : ''}
          </div>
          <div className="text-[9px] text-zinc-600 mt-0.5">
            {enriched?.timestamp ? new Date(enriched.timestamp).toLocaleDateString('en-US', { month: 'short', day: '2-digit' }) : ''}
          </div>
          <div className="text-[10px] text-indigo-400/70 mt-1 font-semibold">
            ⚡ {currentResponse.pipeline_latency_ms.toFixed(2)}ms pipeline
          </div>
        </div>
      </div>

      <div className="p-6 space-y-6">

        {/* ── Network Context Grid ──────────────────── */}
        {ctx && (
          <div>
            <div className="flex items-center gap-1.5 mb-3">
              <Network className="w-3.5 h-3.5 text-zinc-500" />
              <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">Network Context</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-px overflow-hidden rounded-xl border border-white/[0.05] bg-white/[0.02]">
              <ContextCell label="Source IP" value={ctx.source_ip} icon={<Globe className="w-3 h-3" />} />
              <ContextCell label="Target IP" value={ctx.target_ip} icon={<Globe className="w-3 h-3" />} />
              <ContextCell
                label="Criticality"
                value={ctx.criticality}
                valueClass={getCriticalityStyle(ctx.criticality)}
              />
              <ContextCell label="Zone" value={ctx.zone || '—'} />
            </div>
          </div>
        )}

        {/* ── Guardrail Result ──────────────────────── */}
        {currentResponse.guardrail && (
          <div className={`rounded-xl border p-4 ${
            currentResponse.guardrail.status === 'blocked'
              ? 'bg-red-950/20 border-red-900/40'
              : 'bg-emerald-950/15 border-emerald-900/30'
          }`}>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {currentResponse.guardrail.status === 'blocked'
                  ? <ShieldAlert className="w-4 h-4 text-red-400" />
                  : <ShieldCheck className="w-4 h-4 text-emerald-400" />
                }
                <span className="text-[11px] font-semibold font-mono uppercase tracking-wider text-zinc-200">
                  SLM Guardrail
                </span>
                <span className={`text-[9px] px-2 py-0.5 rounded-full border font-bold font-mono tracking-widest ${
                  currentResponse.guardrail.status === 'blocked'
                    ? 'bg-red-500/10 text-red-400 border-red-500/25'
                    : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                }`}>
                  {currentResponse.guardrail.status.toUpperCase()}
                </span>
              </div>
              <div className="text-right font-mono text-[10px]">
                <div className="text-zinc-400">
                  Conf: <span className="text-zinc-200 font-bold">{(currentResponse.guardrail.confidence * 100).toFixed(0)}%</span>
                </div>
                <div className="text-zinc-600">
                  {currentResponse.guardrail.latency_ms.toFixed(1)}ms
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ── Security Flags ────────────────────────── */}
        {enriched?.security_flags && enriched.security_flags.length > 0 && (
          <div>
            <div className="flex items-center gap-1.5 mb-3">
              <Tag className="w-3.5 h-3.5 text-zinc-500" />
              <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                Security Flags
              </span>
              <span className="ml-auto text-[9px] font-mono text-zinc-600 bg-zinc-800/60 border border-zinc-700/40 px-1.5 py-0.5 rounded-full">
                {enriched.security_flags.length}
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {enriched.security_flags.map((flag, idx) => {
                const meta = FLAG_META[flag];
                return (
                  <span
                    key={idx}
                    className={`inline-flex items-center gap-1.5 text-[10px] font-mono px-2.5 py-1.5 rounded-lg border font-medium ${
                      meta ? meta.cls : 'bg-zinc-800/60 text-zinc-300 border-zinc-700/50'
                    }`}
                  >
                    {meta?.icon}
                    {meta?.label || flag}
                  </span>
                );
              })}
            </div>
          </div>
        )}

        {/* ── Sanitized Payload ─────────────────────── */}
        <div>
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-1.5">
              <Code className="w-3.5 h-3.5 text-zinc-500" />
              <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">Sanitized Payload</span>
            </div>
            {payload.length > 300 && (
              <button
                type="button"
                onClick={() => setShowFullPayload(!showFullPayload)}
                className="flex items-center gap-1 text-[9px] font-mono text-indigo-400 hover:text-indigo-300 transition-colors"
              >
                {showFullPayload ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                {showFullPayload ? 'Collapse' : `Expand (${payload.length} chars)`}
              </button>
            )}
          </div>
          <div className="enterprise-input rounded-xl p-4">
            <pre className="font-mono text-[11px] text-zinc-300 whitespace-pre-wrap break-all leading-relaxed">
              {displayPayload}{!showFullPayload && payload.length > 300 ? '...' : ''}
            </pre>
          </div>
        </div>

        {/* ── Sandbox / Container Isolation ────────── */}
        {currentResponse.sandbox_confirmation && (
          <div className="rounded-xl border border-red-500/25 bg-red-950/15 overflow-hidden">
            <div className="h-px w-full bg-gradient-to-r from-transparent via-red-500/50 to-transparent" />
            <div className="p-5">
              <div className="flex items-center gap-2 mb-4">
                <ShieldAlert className="w-4 h-4 text-red-400" />
                <span className="text-[11px] font-mono font-bold text-red-400 uppercase tracking-wider">
                  Autonomous Container Isolation
                </span>
                <span className="ml-auto">
                  <span className="status-dot-error block" />
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 font-mono text-[11px]">
                <div>
                  <span className="text-[9px] text-zinc-600 block mb-1.5 uppercase tracking-wider">Container ID</span>
                  <code className="text-zinc-300 bg-black/40 px-2.5 py-1.5 rounded-lg border border-white/[0.05] block truncate">
                    {currentResponse.sandbox_confirmation.container_id}
                  </code>
                </div>
                <div>
                  <span className="text-[9px] text-zinc-600 block mb-1.5 uppercase tracking-wider">Severed Target</span>
                  <code className="text-red-400 bg-red-950/30 px-2.5 py-1.5 rounded-lg border border-red-900/50 block">
                    ✂ {currentResponse.sandbox_confirmation.target_ip}
                  </code>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ── SSE Validation Summary (if available) ── */}
        {currentResponse.sse_validation && (
          <div className={`rounded-xl border p-4 ${
            currentResponse.simulation_valid
              ? 'bg-emerald-950/10 border-emerald-900/30'
              : 'bg-amber-950/10 border-amber-900/30'
          }`}>
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <Info className="w-3.5 h-3.5 text-zinc-500" />
                <span className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider font-semibold">
                  SSE Graph Validation
                </span>
              </div>
              <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded-full border ${
                currentResponse.simulation_valid
                  ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25'
                  : 'text-amber-400 bg-amber-500/10 border-amber-500/25'
              }`}>
                {currentResponse.sse_validation.status}
              </span>
            </div>
            {currentResponse.sse_validation.reason && (
              <p className="text-[11px] text-zinc-400 font-mono leading-relaxed">
                {currentResponse.sse_validation.reason}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

const ContextCell: React.FC<{
  label: string;
  value: string;
  icon?: React.ReactNode;
  valueClass?: string;
}> = ({ label, value, icon, valueClass }) => (
  <div className="bg-black/20 backdrop-blur-sm p-3.5">
    <div className="flex items-center gap-1.5 mb-1.5">
      {icon && <span className="text-zinc-600">{icon}</span>}
      <span className="text-[9px] font-mono text-zinc-600 uppercase tracking-widest">{label}</span>
    </div>
    <span className={`text-[12px] font-mono font-medium block ${
      valueClass || 'text-zinc-200'
    } ${valueClass ? 'px-2 py-0.5 rounded-md inline-block' : ''}`}>
      {value}
    </span>
  </div>
);
