import React, { useState } from 'react';
import {
  Gauge, Lock, CheckCircle2, Copy, Check,
  AlertOctagon, ShieldCheck,
  Network, ArrowRight, ChevronDown, ChevronUp, ListOrdered
} from 'lucide-react';
import type { PlaybookWorkflow } from '../types/soc';

interface PlaybookConsoleProps {
  workflow: PlaybookWorkflow | null;
  riskScore: number | null;
  auditRef: string | null;
}

const getRiskMeta = (score: number) => {
  if (score >= 80) return {
    label: 'CRITICAL', color: 'text-red-400', barColor: 'bg-gradient-to-r from-red-700 via-red-500 to-red-400',
    glow: 'bg-red-500', borderCard: 'border-red-900/40', badge: 'bg-red-500/10 text-red-400 border-red-500/25 glow-rose',
  };
  if (score >= 60) return {
    label: 'HIGH', color: 'text-orange-400', barColor: 'bg-gradient-to-r from-orange-700 via-orange-500 to-orange-400',
    glow: 'bg-orange-500', borderCard: 'border-orange-900/30', badge: 'bg-orange-500/10 text-orange-400 border-orange-500/25',
  };
  if (score >= 35) return {
    label: 'MEDIUM', color: 'text-amber-400', barColor: 'bg-gradient-to-r from-amber-700 via-amber-500 to-amber-400',
    glow: 'bg-amber-500', borderCard: 'border-amber-900/30', badge: 'bg-amber-500/10 text-amber-400 border-amber-500/25',
  };
  return {
    label: 'LOW', color: 'text-emerald-400', barColor: 'bg-gradient-to-r from-emerald-700 via-emerald-500 to-emerald-400',
    glow: 'bg-emerald-500', borderCard: 'border-emerald-900/25', badge: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25',
  };
};

const getActionStyle = (action: string) => {
  const a = action?.toUpperCase() || '';
  if (a.includes('ISOLAT') || a.includes('BLOCK') || a.includes('QUARANTIN')) {
    return 'bg-red-500/12 text-red-400 border-red-500/25';
  }
  if (a.includes('THROTTL') || a.includes('MONITOR') || a.includes('ALERT')) {
    return 'bg-amber-500/12 text-amber-400 border-amber-500/25';
  }
  return 'bg-emerald-500/12 text-emerald-400 border-emerald-500/25';
};

export const PlaybookConsole: React.FC<PlaybookConsoleProps> = ({ workflow, riskScore, auditRef }) => {
  const [copiedAudit, setCopiedAudit] = useState<boolean>(false);
  const [showAllSteps, setShowAllSteps] = useState<boolean>(false);

  if (!workflow) {
    return (
      <div className="enterprise-card rounded-2xl p-8 flex flex-col items-center justify-center text-center min-h-[240px]">
        <div className="w-14 h-14 rounded-full bg-white/[0.02] border border-white/[0.05] flex items-center justify-center mb-4">
          <Gauge className="w-6 h-6 text-zinc-600 animate-pulse-gentle" />
        </div>
        <h3 className="text-[13px] font-semibold text-zinc-400">Playbook Engine Idle</h3>
        <p className="text-[11px] text-zinc-600 mt-1.5 leading-relaxed">
          Awaiting telemetry for automated remediation.
        </p>
      </div>
    );
  }

  if (workflow.mode === 'OFFLINE') {
    return (
      <div className="enterprise-card rounded-2xl p-8 flex flex-col items-center justify-center text-center min-h-[240px]">
        <div className="w-14 h-14 rounded-full bg-white/[0.02] border border-white/[0.05] flex items-center justify-center mb-4">
          <Gauge className="w-6 h-6 text-zinc-600" />
        </div>
        <h3 className="text-sm font-semibold text-zinc-400">Playbook Offline</h3>
        <p className="text-[11px] text-zinc-500 mt-1.5">Awaiting LLM cluster for risk computation.</p>
      </div>
    );
  }

  const handleCopyAudit = () => {
    if (auditRef) {
      navigator.clipboard.writeText(auditRef);
      setCopiedAudit(true);
      setTimeout(() => setCopiedAudit(false), 2000);
    }
  };

  const score = riskScore ?? 0;
  const meta = getRiskMeta(score);
  const clampedScore = Math.min(Math.max(score, 0), 100);
  const displaySteps = showAllSteps
    ? workflow.execution_steps
    : workflow.execution_steps.slice(0, 4);

  // SVG gauge arc
  const R = 44;
  const CIRCUM = Math.PI * R; // half-circle
  const progress = (clampedScore / 100) * CIRCUM;

  return (
    <div className={`enterprise-card rounded-2xl overflow-hidden animate-fade-in-up`}>
      {/* Header */}
      <div className="px-5 py-4 border-b border-white/[0.05] flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-7 h-7 rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center">
            <Gauge className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div>
            <h2 className="text-[13px] font-semibold text-zinc-100">Containment Playbook</h2>
            <p className="text-[9px] text-zinc-500 font-mono uppercase tracking-wider">
              RSEM · Adaptive Risk Engine
            </p>
          </div>
        </div>
        <span className={`text-[9px] font-mono font-bold px-2 py-1 rounded-md border ${meta.badge}`}>
          {meta.label}
        </span>
      </div>

      <div className="p-5 space-y-5">

        {/* ── Risk Score Visual ────────────────────── */}
        <div className="enterprise-input rounded-xl p-5 relative overflow-hidden">
          {/* Ambient glow */}
          <div className={`absolute -top-8 -right-8 w-28 h-28 rounded-full blur-3xl opacity-15 pointer-events-none ${meta.glow}`} />

          <div className="flex items-center justify-between relative z-10">
            {/* Semicircle gauge */}
            <div className="flex-shrink-0">
              <svg width="100" height="56" viewBox="0 0 100 56" className="overflow-visible">
                {/* Track */}
                <path
                  d="M 8 50 A 42 42 0 0 1 92 50"
                  fill="none"
                  stroke="rgba(255,255,255,0.06)"
                  strokeWidth="7"
                  strokeLinecap="round"
                />
                {/* Filled arc */}
                <path
                  d="M 8 50 A 42 42 0 0 1 92 50"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="7"
                  strokeLinecap="round"
                  className={`${meta.color} transition-all duration-1200 ease-out`}
                  strokeDasharray={`${CIRCUM}`}
                  strokeDashoffset={`${CIRCUM - progress}`}
                  style={{ filter: `drop-shadow(0 0 6px currentColor)` }}
                />
                <text
                  x="50" y="48"
                  textAnchor="middle"
                  className={`font-mono font-bold ${meta.color}`}
                  style={{ fontSize: '18px', fill: 'currentColor' }}
                >
                  {score.toFixed(0)}
                </text>
                <text
                  x="50" y="56"
                  textAnchor="middle"
                  fill="rgba(161,161,170,0.5)"
                  style={{ fontSize: '7px', fontFamily: 'monospace', letterSpacing: '0.08em' }}
                >
                  / 100
                </text>
              </svg>
            </div>

            {/* Right side info */}
            <div className="flex-1 pl-5 space-y-3">
              <div>
                <span className="text-[9px] font-mono text-zinc-500 uppercase tracking-widest block mb-1">
                  Primary Action
                </span>
                <span className={`text-[12px] font-mono font-bold px-2.5 py-1 rounded-lg border block text-center ${getActionStyle(workflow.primary_action)}`}>
                  {workflow.primary_action}
                </span>
              </div>
              <div>
                <span className="text-[9px] font-mono text-zinc-500 uppercase tracking-widest block mb-1">
                  Execution Mode
                </span>
                <span className="text-[11px] font-mono text-zinc-300 px-2.5 py-1 rounded-lg border border-zinc-700/40 bg-zinc-800/40 block text-center">
                  {workflow.mode || 'STANDARD'}
                </span>
              </div>
            </div>
          </div>

          {/* Bar */}
          <div className="mt-4 relative">
            <div className="h-1.5 w-full bg-black/50 rounded-full overflow-hidden border border-white/[0.03]">
              <div
                className={`h-full rounded-full transition-all duration-1200 ease-out ${meta.barColor}`}
                style={{ width: `${clampedScore}%` }}
              />
            </div>
            <div className="flex justify-between mt-1 text-[8px] font-mono text-zinc-700">
              <span>0 LOW</span>
              <span>35</span>
              <span>60</span>
              <span>80 CRIT</span>
            </div>
          </div>
        </div>

        {/* ── Execution Steps ──────────────────────── */}
        {workflow.execution_steps && workflow.execution_steps.length > 0 && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <ListOrdered className="w-3.5 h-3.5 text-zinc-500" />
                <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                  Remediation Steps
                </span>
              </div>
              <span className="text-[9px] font-mono text-zinc-600 bg-zinc-800/50 border border-zinc-700/30 px-1.5 py-0.5 rounded-full">
                {workflow.execution_steps.length} steps
              </span>
            </div>
            <div className="space-y-1.5">
              {displaySteps.map((step, idx) => (
                <div
                  key={idx}
                  className="pipeline-step flex items-start gap-3 group"
                >
                  <div className="flex-shrink-0 w-6 h-6 rounded-full bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center mt-0.5">
                    <span className="text-[9px] font-mono font-bold text-indigo-400">{idx + 1}</span>
                  </div>
                  <div className="flex-1 bg-white/[0.02] border border-white/[0.04] rounded-lg p-2.5 group-hover:border-white/[0.08] transition-colors">
                    <div className="flex items-start gap-2">
                      <CheckCircle2 className="w-3 h-3 text-indigo-400/60 flex-shrink-0 mt-0.5" />
                      <span className="text-[11px] font-mono text-zinc-300 leading-relaxed">{step}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
            {workflow.execution_steps.length > 4 && (
              <button
                type="button"
                onClick={() => setShowAllSteps(!showAllSteps)}
                className="w-full flex items-center justify-center gap-1.5 text-[10px] font-mono text-indigo-400 hover:text-indigo-300 transition-colors py-1.5 rounded-lg border border-indigo-500/15 hover:border-indigo-500/25"
              >
                {showAllSteps ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                {showAllSteps ? 'Show Less' : `Show ${workflow.execution_steps.length - 4} More`}
              </button>
            )}
          </div>
        )}

        {/* ── MITRE Tactics ────────────────────────── */}
        {workflow.mitre_tactics && workflow.mitre_tactics.filter(Boolean).length > 0 && (
          <div>
            <div className="flex items-center gap-1.5 mb-2">
              <Network className="w-3.5 h-3.5 text-zinc-500" />
              <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                Associated Tactics
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {workflow.mitre_tactics.filter(Boolean).map((tactic, idx) => (
                <span
                  key={idx}
                  className="text-[9px] font-mono px-2 py-1 rounded-md border bg-purple-500/8 text-purple-400 border-purple-500/20 font-semibold"
                >
                  {tactic}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* ── Severity Band ────────────────────────── */}
        <div className="flex items-center gap-2">
          <AlertOctagon className="w-3.5 h-3.5 text-zinc-500" />
          <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">Severity</span>
          <ArrowRight className="w-3 h-3 text-zinc-700" />
          <span className={`text-[10px] font-mono font-bold px-2.5 py-0.5 rounded-full border ${meta.badge}`}>
            {workflow.severity}
          </span>
          <ShieldCheck className="w-3.5 h-3.5 text-zinc-600 ml-auto" />
        </div>

        {/* ── Sovereign Audit Log ──────────────────── */}
        {auditRef && (
          <div className="enterprise-input rounded-xl p-4 bg-indigo-950/8 relative overflow-hidden">
            <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-indigo-500/30 to-transparent" />
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-indigo-400" />
                <span className="text-[9px] font-mono text-indigo-400 uppercase tracking-widest font-semibold">
                  Sovereign Audit Log
                </span>
              </div>
              <button
                type="button"
                onClick={handleCopyAudit}
                className="flex items-center gap-1 text-[9px] font-mono text-indigo-400/60 hover:text-indigo-300 transition-colors px-2 py-1 rounded border border-indigo-500/15 hover:border-indigo-500/30"
              >
                {copiedAudit ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copiedAudit ? 'COPIED' : 'COPY'}</span>
              </button>
            </div>
            <code className="text-[11px] font-mono text-indigo-200/50 break-all leading-relaxed block">
              {auditRef}
            </code>
          </div>
        )}
      </div>
    </div>
  );
};
