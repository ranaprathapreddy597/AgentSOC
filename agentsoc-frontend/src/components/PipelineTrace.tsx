import React from 'react';
import {
  Eye, ShieldCheck, Brain, BarChart2, CheckCircle2, XCircle,
  AlertTriangle, Loader, Clock, Cpu
} from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface PipelineTraceProps {
  response: IngestResponse | null;
}

interface StageInfo {
  id: string;
  label: string;
  sublabel: string;
  icon: React.ReactNode;
  status: 'complete' | 'warning' | 'error' | 'idle';
  detail?: string;
  badge?: string;
  badgeClass?: string;
}

export const PipelineTrace: React.FC<PipelineTraceProps> = ({ response }) => {
  if (!response) {
    return (
      <div className="enterprise-card rounded-2xl p-5">
        <div className="flex items-center gap-2.5 mb-5">
          <div className="w-6 h-6 rounded-md bg-zinc-800/80 border border-zinc-700/50 flex items-center justify-center">
            <Cpu className="w-3 h-3 text-zinc-400" />
          </div>
          <h2 className="text-[12px] font-semibold text-zinc-200">Pipeline Execution Trace</h2>
        </div>
        <div className="flex items-center gap-3">
          {IDLE_STAGES.map((stage, idx) => (
            <React.Fragment key={stage.id}>
              <div className="flex flex-col items-center gap-1.5 flex-1">
                <div className="w-9 h-9 rounded-xl bg-white/[0.02] border border-white/[0.04] flex items-center justify-center">
                  <span className="text-zinc-700">{stage.icon}</span>
                </div>
                <span className="text-[9px] font-mono text-zinc-700 text-center leading-tight">{stage.label}</span>
              </div>
              {idx < IDLE_STAGES.length - 1 && (
                <div className="h-px flex-shrink-0 w-6 bg-zinc-800/80" />
              )}
            </React.Fragment>
          ))}
        </div>
      </div>
    );
  }

  const stages = buildStages(response);

  return (
    <div className="enterprise-card rounded-2xl p-5">
      <div className="flex items-center justify-between mb-5">
        <div className="flex items-center gap-2.5">
          <div className="w-6 h-6 rounded-md bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center">
            <Cpu className="w-3 h-3 text-indigo-400" />
          </div>
          <h2 className="text-[12px] font-semibold text-zinc-200">Pipeline Execution Trace</h2>
        </div>
        <div className="flex items-center gap-2 text-[10px] font-mono">
          <Clock className="w-3 h-3 text-zinc-500" />
          <span className="text-zinc-500">Total:</span>
          <span className="text-indigo-400 font-bold">{response.pipeline_latency_ms.toFixed(2)}ms</span>
        </div>
      </div>

      {/* Stage Flow — full-width grid, 4 equal columns */}
      <div className="relative">
        {/* Background connector rail */}
        <div className="absolute top-5 left-[12.5%] right-[12.5%] h-px bg-zinc-800/80 z-0" />

        <div className="grid grid-cols-4 gap-4 relative z-10">
          {stages.map((stage) => {
            const bubbleClass =
              stage.status === 'complete' ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.15)]' :
              stage.status === 'warning'  ? 'bg-amber-500/10 border-amber-500/30 text-amber-400 shadow-[0_0_20px_rgba(245,158,11,0.15)]' :
              stage.status === 'error'    ? 'bg-red-500/10 border-red-500/30 text-red-400 shadow-[0_0_20px_rgba(239,68,68,0.15)]' :
              'bg-zinc-800/60 border-zinc-700/40 text-zinc-500';

            return (
              <div key={stage.id} className="flex flex-col items-center gap-3">
                {/* Icon bubble */}
                <div className={`w-10 h-10 rounded-xl border flex items-center justify-center flex-shrink-0 ${bubbleClass}`}>
                  {stage.icon}
                </div>

                {/* Status indicator */}
                <div className={`flex items-center gap-1 ${
                  stage.status === 'complete' ? 'text-emerald-400' :
                  stage.status === 'warning'  ? 'text-amber-400' :
                  stage.status === 'error'    ? 'text-red-400' :
                  'text-zinc-700'
                }`}>
                  {stage.status === 'complete' ? <CheckCircle2 className="w-3.5 h-3.5" /> :
                   stage.status === 'warning'  ? <AlertTriangle className="w-3.5 h-3.5" /> :
                   stage.status === 'error'    ? <XCircle className="w-3.5 h-3.5" /> :
                   <Loader className="w-3.5 h-3.5" />}
                </div>

                {/* Labels */}
                <div className="text-center w-full space-y-0.5">
                  <div className="text-[11px] font-mono font-bold text-zinc-200 leading-tight">{stage.label}</div>
                  <div className="text-[9px] text-zinc-600 font-mono leading-tight">{stage.sublabel}</div>
                </div>

                {/* Status badge */}
                {stage.badge && (
                  <span className={`text-[9px] font-mono font-bold px-3 py-1 rounded-full border w-full text-center truncate ${
                    stage.badgeClass || 'bg-zinc-800/60 text-zinc-400 border-zinc-700/40'
                  }`}>
                    {stage.badge}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Detail row — 4 equal columns matching the stage grid */}
      <div className="mt-5 grid grid-cols-4 gap-4">
        {stages.map((stage) => (
          <div key={`d-${stage.id}`} className={`rounded-xl px-3 py-3 border transition-colors ${
            stage.detail
              ? 'bg-black/25 border-white/[0.05]'
              : 'bg-transparent border-transparent'
          }`}>
            {stage.detail && (
              <>
                <div className="text-[9px] font-mono text-zinc-600 uppercase tracking-wider mb-1.5">{stage.label}</div>
                <div className="text-[10px] font-mono text-zinc-300 leading-snug">{stage.detail}</div>
              </>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};

const IDLE_STAGES = [
  { id: 'perception', label: 'Perception', icon: <Eye className="w-4 h-4" /> },
  { id: 'guardrail',  label: 'Guardrail',  icon: <ShieldCheck className="w-4 h-4" /> },
  { id: 'maed',       label: 'MAED',       icon: <Brain className="w-4 h-4" /> },
  { id: 'sse',        label: 'SSE/RSEM',   icon: <BarChart2 className="w-4 h-4" /> },
];

function buildStages(r: IngestResponse): StageInfo[] {
  const enriched = r.enriched_incident_object;
  const guardrail = r.guardrail;
  const hypothesis = r.incident_hypothesis;
  const sse = r.sse_validation;

  const isBlocked = r.quarantined || r.status === 'rejected';
  const hasInjection = enriched?.security_flags?.some(f =>
    f.includes('INJECTION') || f.includes('STITCHING')
  );

  return [
    {
      id: 'perception',
      label: 'Perception',
      sublabel: 'Layer 1',
      icon: <Eye className="w-4 h-4" />,
      status: enriched ? 'complete' : 'idle',
      detail: enriched ? `${enriched.security_flags?.length || 0} flags` : undefined,
      badge: enriched ? 'EIO BUILT' : undefined,
      badgeClass: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
    },
    {
      id: 'guardrail',
      label: 'Guardrail',
      sublabel: 'DeBERTa-v3',
      icon: <ShieldCheck className="w-4 h-4" />,
      status: guardrail
        ? (guardrail.status === 'blocked' ? 'error' : (hasInjection ? 'warning' : 'complete'))
        : (enriched ? 'complete' : 'idle'),
      detail: guardrail ? `${(guardrail.confidence * 100).toFixed(0)}% conf · ${guardrail.latency_ms.toFixed(0)}ms` : undefined,
      badge: guardrail ? guardrail.status.toUpperCase() : (isBlocked ? 'BLOCKED' : 'PASSED'),
      badgeClass: (guardrail?.status === 'blocked' || isBlocked)
        ? 'bg-red-500/10 text-red-400 border-red-500/20'
        : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
    },
    {
      id: 'maed',
      label: 'MAED',
      sublabel: 'Red/Blue Debate',
      icon: <Brain className="w-4 h-4" />,
      status: hypothesis
        ? (hypothesis.llm_status === 'offline' ? 'warning' : 'complete')
        : 'idle',
      detail: hypothesis
        ? `${Math.round((hypothesis.confidence_score ?? 0) * 100)}% consensus`
        : undefined,
      badge: hypothesis?.llm_status === 'offline' ? 'OFFLINE' : (hypothesis ? 'CONSENSUS' : undefined),
      badgeClass: hypothesis?.llm_status === 'offline'
        ? 'bg-zinc-800/60 text-zinc-500 border-zinc-700/40'
        : 'bg-indigo-500/10 text-indigo-400 border-indigo-500/20',
    },
    {
      id: 'sse',
      label: 'SSE/RSEM',
      sublabel: 'Graph Validation',
      icon: <BarChart2 className="w-4 h-4" />,
      status: r.composite_risk_score !== undefined
        ? (r.simulation_valid ? 'complete' : 'warning')
        : 'idle',
      detail: r.composite_risk_score !== undefined
        ? `Risk: ${r.composite_risk_score.toFixed(1)} · ${sse?.status || (r.simulation_valid ? 'VERIFIED' : 'CHECK')}`
        : undefined,
      badge: sse?.status || (r.simulation_valid ? 'VERIFIED' : 'CHECK'),
      badgeClass: r.simulation_valid
        ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
        : 'bg-amber-500/10 text-amber-400 border-amber-500/20',
    },
  ];
}
