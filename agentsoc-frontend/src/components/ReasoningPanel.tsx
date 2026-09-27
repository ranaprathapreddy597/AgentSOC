import React, { useState } from 'react';
import {
  Cpu, Target, Shield, AlertTriangle, Brain,
  ChevronDown, ChevronUp, Swords, ShieldCheck,
  Crosshair, ArrowRight, CheckCircle2
} from 'lucide-react';
import type { IncidentHypothesis } from '../types/soc';

interface ReasoningPanelProps {
  hypothesis: IncidentHypothesis | null;
  simulationValid: boolean | null;
}

export const ReasoningPanel: React.FC<ReasoningPanelProps> = ({ hypothesis, simulationValid }) => {
  const [showDebateDetails, setShowDebateDetails] = useState<boolean>(false);

  if (!hypothesis) {
    return (
      <div className="enterprise-card rounded-2xl p-8 flex flex-col items-center justify-center text-center min-h-[260px]">
        <div className="w-14 h-14 rounded-full bg-indigo-500/5 border border-indigo-500/10 flex items-center justify-center mb-4">
          <Brain className="w-6 h-6 text-indigo-500/30 animate-pulse-gentle" />
        </div>
        <h3 className="text-[13px] font-semibold text-zinc-400">MAED Engine Idle</h3>
        <p className="text-[11px] text-zinc-600 mt-1.5 leading-relaxed max-w-[200px]">
          Awaiting Red/Blue Team Epistemic Debate initiation.
        </p>
      </div>
    );
  }

  const isOffline = hypothesis.llm_status === 'offline';
  const confidencePercent = Math.round(hypothesis.confidence_score * 100);

  const getConfidenceColor = (score: number) => {
    if (score >= 0.9) return { bar: 'bg-emerald-500', text: 'text-emerald-400', glow: 'glow-emerald' };
    if (score >= 0.7) return { bar: 'bg-amber-500', text: 'text-amber-400', glow: 'glow-amber' };
    return { bar: 'bg-red-500', text: 'text-red-400', glow: 'glow-rose' };
  };

  const confColor = getConfidenceColor(hypothesis.confidence_score);

  const getTacticBadge = (tactic: string) => {
    const t = tactic.toUpperCase();
    if (t.startsWith('TA')) return 'bg-purple-500/10 text-purple-400 border-purple-500/25';
    if (t.startsWith('T')) return 'bg-blue-500/10 text-blue-400 border-blue-500/25';
    return 'bg-zinc-800/60 text-zinc-400 border-zinc-700/40';
  };

  return (
    <div className="enterprise-card rounded-2xl overflow-hidden animate-fade-in-up">
      {/* Header */}
      <div className="px-5 py-4 border-b border-white/[0.05] flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-7 h-7 rounded-lg bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center">
            <Brain className="w-3.5 h-3.5 text-indigo-400" />
          </div>
          <div>
            <h2 className="text-[13px] font-semibold text-zinc-100">MAED Consensus Engine</h2>
            <p className="text-[9px] text-zinc-500 font-mono uppercase tracking-wider">
              Multi-Agent Epistemic Debate
            </p>
          </div>
        </div>
        <span className={`text-[9px] font-mono font-bold px-2 py-1 rounded-md border ${
          isOffline
            ? 'bg-zinc-800/60 border-zinc-700/40 text-zinc-500'
            : 'bg-indigo-500/10 border-indigo-500/25 text-indigo-400'
        }`}>
          {isOffline ? 'OFFLINE' : 'CONSENSUS'}
        </span>
      </div>

      <div className="p-5 space-y-5">
        {isOffline ? (
          <div className="flex flex-col items-center justify-center text-center py-8 space-y-3">
            <AlertTriangle className="w-8 h-8 text-zinc-600" />
            <div>
              <h3 className="text-[13px] font-semibold text-zinc-400">LLM Engine Offline</h3>
              <p className="text-[11px] font-mono text-zinc-600 mt-1">
                Awaiting local Lemonade Server connection on :13305
              </p>
            </div>
          </div>
        ) : (
          <>
            {/* ── Attack Type ─────────────────────────── */}
            <div className="enterprise-input rounded-xl p-4 relative overflow-hidden">
              <div className="absolute top-0 right-0 w-24 h-24 rounded-full blur-3xl opacity-10 pointer-events-none bg-indigo-500" />
              <div className="flex items-start justify-between mb-2 relative z-10">
                <div className="flex items-center gap-1.5">
                  <Crosshair className="w-3.5 h-3.5 text-indigo-400" />
                  <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                    Identified Attack Type
                  </span>
                </div>
                {simulationValid !== null && (
                  <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded-md border ${
                    simulationValid
                      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                      : 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                  }`}>
                    {simulationValid ? '✓ VALID PATH' : '⚠ UNVERIFIED'}
                  </span>
                )}
              </div>
              <p className="text-[13px] font-semibold font-mono text-zinc-100 leading-snug relative z-10">
                {hypothesis.attack_type}
              </p>
            </div>

            {/* ── Confidence Score ─────────────────────── */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                  Consensus Score
                </span>
                <span className={`text-[15px] font-bold font-mono ${confColor.text}`}>
                  {confidencePercent}%
                </span>
              </div>
              <div className="relative h-2 w-full bg-black/40 rounded-full overflow-hidden border border-white/[0.04]">
                <div
                  className={`absolute top-0 left-0 h-full rounded-full transition-all duration-1000 ease-out ${confColor.bar}`}
                  style={{ width: `${confidencePercent}%` }}
                />
                <div
                  className={`absolute top-0 left-0 h-full rounded-full opacity-40 blur-sm ${confColor.bar}`}
                  style={{ width: `${confidencePercent}%` }}
                />
              </div>
              <div className="flex justify-between text-[9px] font-mono text-zinc-700">
                <span>0%</span><span>25%</span><span>50%</span><span>75%</span><span>100%</span>
              </div>
            </div>

            {/* ── MITRE Tactics ────────────────────────── */}
            {hypothesis.mitre_tactics && hypothesis.mitre_tactics.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-1.5">
                  <Target className="w-3.5 h-3.5 text-zinc-500" />
                  <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                    MITRE ATT&CK Mapping
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {hypothesis.mitre_tactics.map((tactic, idx) => (
                    <span
                      key={idx}
                      className={`text-[10px] font-mono px-2.5 py-1 rounded-md border font-semibold ${getTacticBadge(tactic)}`}
                    >
                      {tactic}
                    </span>
                  ))}
                  {hypothesis.red_techniques && hypothesis.red_techniques.map((t, idx) => (
                    <span
                      key={`rt-${idx}`}
                      className="text-[10px] font-mono px-2.5 py-1 rounded-md border bg-red-500/8 text-red-400 border-red-500/20 font-semibold"
                    >
                      {t}
                    </span>
                  ))}
                  {hypothesis.blue_techniques && hypothesis.blue_techniques
                    .filter(t => !(hypothesis.red_techniques || []).includes(t))
                    .map((t, idx) => (
                      <span
                        key={`bt-${idx}`}
                        className="text-[10px] font-mono px-2.5 py-1 rounded-md border bg-blue-500/8 text-blue-400 border-blue-500/20 font-semibold"
                      >
                        {t}
                      </span>
                    ))}
                </div>
              </div>
            )}

            {/* ── Red vs Blue Debate ───────────────────── */}
            {(hypothesis.red_agent_hypothesis || hypothesis.blue_agent_hypothesis) && (
              <div>
                <button
                  type="button"
                  onClick={() => setShowDebateDetails(!showDebateDetails)}
                  className="w-full flex items-center justify-between text-[10px] font-mono text-zinc-400 hover:text-zinc-200 transition-colors py-1"
                >
                  <div className="flex items-center gap-1.5">
                    <Swords className="w-3.5 h-3.5 text-amber-400/70" />
                    <span className="uppercase tracking-widest">Agent Debate Details</span>
                  </div>
                  {showDebateDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </button>

                {showDebateDetails && (
                  <div className="mt-3 space-y-3">
                    {hypothesis.red_agent_hypothesis && (
                      <div className="rounded-xl border border-red-500/20 bg-red-950/12 p-4">
                        <div className="flex items-center gap-2 mb-2">
                          <Swords className="w-3.5 h-3.5 text-red-400" />
                          <span className="text-[10px] font-mono font-bold text-red-400 uppercase tracking-wider">
                            Red Team Hypothesis
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-300 font-mono leading-relaxed">
                          {hypothesis.red_agent_hypothesis}
                        </p>
                        {hypothesis.red_tactics && hypothesis.red_tactics.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-2.5">
                            {hypothesis.red_tactics.map((t, i) => (
                              <span key={i} className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/20">
                                {t}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {hypothesis.blue_agent_hypothesis && (
                      <div className="rounded-xl border border-blue-500/20 bg-blue-950/12 p-4">
                        <div className="flex items-center gap-2 mb-2">
                          <ShieldCheck className="w-3.5 h-3.5 text-blue-400" />
                          <span className="text-[10px] font-mono font-bold text-blue-400 uppercase tracking-wider">
                            Blue Team Hypothesis
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-300 font-mono leading-relaxed">
                          {hypothesis.blue_agent_hypothesis}
                        </p>
                        {hypothesis.blue_mitigations && hypothesis.blue_mitigations.length > 0 && (
                          <div className="mt-2.5 space-y-1">
                            {hypothesis.blue_mitigations.slice(0, 3).map((m, i) => (
                              <div key={i} className="flex items-start gap-2 text-[10px] font-mono text-blue-300/70">
                                <CheckCircle2 className="w-3 h-3 text-blue-400/60 flex-shrink-0 mt-0.5" />
                                <span>{m}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {hypothesis.arbitration_verdict && (
                      <div className="rounded-xl border border-indigo-500/25 bg-indigo-950/15 p-4">
                        <div className="flex items-center gap-2 mb-2">
                          <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                          <span className="text-[10px] font-mono font-bold text-indigo-400 uppercase tracking-wider">
                            Arbitration Verdict
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-200 font-mono leading-relaxed">
                          {hypothesis.arbitration_verdict}
                        </p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* ── Recommended Directive ───────────────── */}
            <div className="rounded-xl border border-indigo-500/20 bg-indigo-950/15 p-4">
              <div className="flex items-center gap-1.5 mb-2.5">
                <Shield className="w-3.5 h-3.5 text-indigo-400" />
                <span className="text-[10px] font-mono text-indigo-400/80 uppercase tracking-widest font-semibold">
                  AI Recommended Directive
                </span>
              </div>
              <div className="flex items-start gap-2 text-indigo-200 font-mono text-[11px] leading-relaxed">
                <ArrowRight className="w-3.5 h-3.5 text-indigo-400/60 flex-shrink-0 mt-0.5" />
                <span>{hypothesis.recommended_action}</span>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
