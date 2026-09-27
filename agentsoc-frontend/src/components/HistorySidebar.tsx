import React from 'react';
import { History, ShieldAlert, ShieldCheck, Clock, TrendingUp, AlertTriangle } from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface HistorySidebarProps {
  history: IngestResponse[];
  selectedIndex: number | null;
  onSelect: (index: number) => void;
}

const getRiskBadgeClass = (score: number) => {
  if (score >= 80) return 'text-red-400 bg-red-500/10 border-red-500/25';
  if (score >= 60) return 'text-orange-400 bg-orange-500/10 border-orange-500/25';
  if (score >= 35) return 'text-amber-400 bg-amber-500/10 border-amber-500/25';
  return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25';
};

const getRiskLabel = (score: number) => {
  if (score >= 80) return 'CRIT';
  if (score >= 60) return 'HIGH';
  if (score >= 35) return 'MED';
  return 'LOW';
};

export const HistorySidebar: React.FC<HistorySidebarProps> = ({ history, selectedIndex, onSelect }) => {
  const threatCount = history.filter(h => h.quarantined || h.status === 'rejected').length;

  return (
    <div className="enterprise-card rounded-2xl overflow-hidden flex flex-col h-full">
      {/* Header */}
      <div className="px-4 py-3.5 border-b border-white/[0.05] flex items-center justify-between flex-shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="w-6 h-6 rounded-md bg-zinc-800/80 border border-zinc-700/50 flex items-center justify-center">
            <History className="w-3 h-3 text-zinc-400" />
          </div>
          <div>
            <h3 className="text-[12px] font-semibold text-zinc-200">Incident Stream</h3>
            <p className="text-[9px] font-mono text-zinc-600 uppercase tracking-wider">Session History</p>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {threatCount > 0 && (
            <span className="text-[9px] font-mono font-bold px-1.5 py-0.5 rounded-full bg-red-500/10 border border-red-500/25 text-red-400 flex items-center gap-0.5">
              <AlertTriangle className="w-2.5 h-2.5" />
              {threatCount}
            </span>
          )}
          <span className="text-[9px] font-mono px-1.5 py-0.5 rounded-full bg-zinc-800/60 border border-zinc-700/40 text-zinc-400">
            {history.length}
          </span>
        </div>
      </div>

      {/* List */}
      <div className="flex-1 overflow-y-auto min-h-0">
        {history.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center p-6">
            <div className="w-12 h-12 rounded-full bg-white/[0.02] border border-white/[0.04] flex items-center justify-center mb-3">
              <Clock className="w-5 h-5 text-zinc-700" />
            </div>
            <p className="text-[11px] text-zinc-600 font-mono leading-relaxed max-w-[160px]">
              No incidents recorded in this session yet.
            </p>
          </div>
        ) : (
          <div className="p-3 space-y-1.5">
            {history.map((item, idx) => {
              const isQuarantined = item.quarantined || item.status === 'rejected';
              const isSelected = selectedIndex === idx;
              const enriched = item.enriched_incident_object;
              const score = item.composite_risk_score ?? 0;

              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => onSelect(idx)}
                  className={`w-full text-left p-3 rounded-xl border transition-all duration-200 group relative overflow-hidden ${
                    isSelected
                      ? isQuarantined
                        ? 'bg-red-950/30 border-red-500/50 shadow-lg'
                        : 'bg-indigo-950/30 border-indigo-500/40 shadow-lg'
                      : isQuarantined
                      ? 'bg-red-950/10 border-red-900/30 hover:border-red-700/40 hover:bg-red-950/20'
                      : 'bg-white/[0.02] border-white/[0.05] hover:border-white/[0.1] hover:bg-white/[0.04]'
                  }`}
                >
                  {/* Selection glow */}
                  {isSelected && (
                    <div className={`absolute inset-0 opacity-5 ${isQuarantined ? 'bg-red-500' : 'bg-indigo-500'}`} />
                  )}

                  {/* Row 1: Icon + IP + Latency */}
                  <div className="flex items-center justify-between mb-2 relative">
                    <div className="flex items-center gap-2">
                      {isQuarantined
                        ? <ShieldAlert className="w-3.5 h-3.5 text-red-400 flex-shrink-0" />
                        : <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                      }
                      <span className="text-[11px] font-mono font-semibold text-zinc-200 truncate max-w-[100px]">
                        {enriched?.structural_context?.source_ip || 'IP_UNK'}
                      </span>
                      <span className="text-zinc-700 text-[10px]">→</span>
                      <span className="text-[10px] font-mono text-zinc-500 truncate max-w-[70px]">
                        {enriched?.structural_context?.target_ip || '—'}
                      </span>
                    </div>
                    <span className="text-[9px] font-mono text-zinc-600 flex-shrink-0">
                      {item.pipeline_latency_ms.toFixed(0)}ms
                    </span>
                  </div>

                  {/* Row 2: Attack type */}
                  <p className="text-[10px] text-zinc-400 font-mono truncate mb-2 pl-5">
                    {item.incident_hypothesis?.attack_type || 'Unknown Attack'}
                  </p>

                  {/* Row 3: Risk score + timestamp */}
                  <div className="flex items-center justify-between pl-5">
                    <div className="flex items-center gap-1.5">
                      <TrendingUp className="w-2.5 h-2.5 text-zinc-600" />
                      <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border ${getRiskBadgeClass(score)}`}>
                        {getRiskLabel(score)} {score.toFixed(0)}
                      </span>
                    </div>
                    <span className="text-[9px] font-mono text-zinc-600">
                      {enriched?.timestamp
                        ? new Date(enriched.timestamp).toLocaleTimeString('en-US', {
                            hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
                          })
                        : ''}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Footer summary */}
      {history.length > 0 && (
        <div className="px-4 py-3 border-t border-white/[0.04] flex items-center justify-between flex-shrink-0 bg-black/10">
          <div className="flex items-center gap-1.5">
            <ShieldAlert className="w-3 h-3 text-red-400" />
            <span className="text-[9px] font-mono text-zinc-500">
              <span className="text-red-400 font-bold">{threatCount}</span> threats ·{' '}
              <span className="text-emerald-400 font-bold">{history.length - threatCount}</span> clean
            </span>
          </div>
          {history.length > 0 && (
            <span className="text-[9px] font-mono text-zinc-600">
              Avg: {(history.reduce((s, h) => s + h.composite_risk_score, 0) / history.length).toFixed(1)} risk
            </span>
          )}
        </div>
      )}
    </div>
  );
};
