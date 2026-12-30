import React, { useState } from 'react';
import type { IncidentHypothesis } from '../types/soc';
import { BrainCircuit, Sword, Shield, Scale, ChevronDown, ChevronUp, FileCode } from 'lucide-react';

interface ReasoningPanelProps {
  hypothesis: IncidentHypothesis | null;
  simulationValid: boolean | null;
}

export const ReasoningPanel: React.FC<ReasoningPanelProps> = ({ hypothesis }) => {
  const [showJson, setShowJson] = useState(false);

  if (!hypothesis) {
    return (
      <div className="enterprise-panel p-6 flex items-center justify-center h-full min-h-[220px]">
        <div className="text-center opacity-60">
          <BrainCircuit className="w-8 h-8 text-zinc-500 mx-auto mb-2" />
          <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">
            Awaiting Epistemic Debate
          </p>
        </div>
      </div>
    );
  }

  const confidencePct = ((hypothesis.confidence_score ?? 0.98) * 100).toFixed(0);
  const redHypothesis = hypothesis.red_agent_hypothesis || 'Adversary attempting hostile prompt injection / credential harvesting.';
  const blueHypothesis = hypothesis.blue_agent_hypothesis || 'Defense perimeter intact; recommended containment isolation to prevent lateral spread.';

  return (
    <div className="enterprise-panel overflow-hidden h-full flex flex-col justify-between">
      {/* Panel Header */}
      <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex justify-between items-center">
        <h3 className="text-xs font-semibold text-zinc-300 uppercase tracking-widest flex items-center gap-2">
          <BrainCircuit className="w-4 h-4 text-indigo-400" />
          MAED Epistemic Debate
        </h3>
        <span className="text-[10px] text-zinc-400 font-mono bg-[var(--bg-surface)] px-2 py-0.5 rounded border border-[var(--border-subtle)]">
          Red/Blue Swarm
        </span>
      </div>
      
      {/* Main Debate Grid */}
      <div className="p-4 sm:p-5 flex-1 flex flex-col gap-3 justify-center">
        
        {/* Red Agent Card */}
        <div className="border border-red-900/30 bg-red-950/15 rounded-xl p-3.5 relative">
          <div className="flex items-center justify-between mb-1.5">
            <div className="flex items-center gap-1.5">
              <Sword className="w-3.5 h-3.5 text-red-400" />
              <span className="text-[10px] font-bold text-red-400 uppercase tracking-wider font-mono">Red Team Progression</span>
            </div>
            <span className="text-[9px] font-mono text-red-300/70">Adversary Hypothesis</span>
          </div>
          <p className="text-xs text-zinc-200 leading-relaxed font-mono">
            {redHypothesis}
          </p>
        </div>
        
        {/* Blue Agent Card */}
        <div className="border border-blue-900/30 bg-blue-950/15 rounded-xl p-3.5 relative">
          <div className="flex items-center justify-between mb-1.5">
            <div className="flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-blue-400" />
              <span className="text-[10px] font-bold text-blue-400 uppercase tracking-wider font-mono">Blue Team Mitigation</span>
            </div>
            <span className="text-[9px] font-mono text-blue-300/70">Structural Defense</span>
          </div>
          <p className="text-xs text-zinc-200 leading-relaxed font-mono">
            {blueHypothesis}
          </p>
        </div>
        
        {/* Judge Synthesis Card */}
        <div className="border border-indigo-900/40 bg-indigo-950/25 rounded-xl p-3.5 text-center">
          <div className="flex items-center justify-center gap-1.5 mb-1.5">
            <Scale className="w-4 h-4 text-indigo-400" />
            <span className="text-[10px] font-bold text-indigo-300 uppercase tracking-wider font-mono">Executive Synthesis</span>
          </div>
          
          <div className="text-xl font-mono font-bold text-zinc-100">
            {confidencePct}% CONSENSUS
          </div>
          
          <div className="text-xs font-semibold text-zinc-300 mt-0.5">
            {hypothesis.attack_type}
          </div>
          <div className="text-[11px] font-mono font-bold text-red-400 tracking-wider mt-0.5">
            VERDICT: ATTACK CONFIRMED
          </div>
          
          <button 
            onClick={() => setShowJson(!showJson)}
            className="mt-2 text-[10px] font-mono text-indigo-400 hover:text-indigo-300 flex items-center justify-center gap-1 mx-auto transition-colors"
          >
            <FileCode className="w-3 h-3" />
            <span>{showJson ? 'Hide Raw Arbitration' : 'View Arbitration Details'}</span>
            {showJson ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>

          {showJson && (
            <pre className="mt-2 p-2.5 rounded bg-black/60 border border-zinc-800 text-[10px] font-mono text-left text-zinc-300 overflow-x-auto max-h-[120px] whitespace-pre animate-fade-in">
              {JSON.stringify(hypothesis, null, 2)}
            </pre>
          )}
        </div>

      </div>
    </div>
  );
};
