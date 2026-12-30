import React, { useState } from 'react';
import type { IngestResponse } from '../types/soc';
import { Layers, Activity, Search, ShieldAlert, ShieldCheck } from 'lucide-react';

interface HistorySidebarProps {
  history: IngestResponse[];
  selectedIndex: number | null;
  onSelect: (index: number) => void;
}

export const HistorySidebar: React.FC<HistorySidebarProps> = ({ history, selectedIndex, onSelect }) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [sources, setSources] = useState([
    { label: 'Network telemetry', active: true },
    { label: 'Authentication', active: true },
    { label: 'Application logs', active: true },
    { label: 'Endpoint EDR', active: false },
  ]);

  const toggleSource = (idx: number) => {
    setSources(prev => prev.map((s, i) => i === idx ? { ...s, active: !s.active } : s));
  };

  const filteredHistory = history.filter(item => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    const attack = (item.incident_hypothesis?.attack_type || '').toLowerCase();
    const target = (item.enriched_incident_object?.structural_context?.target_ip || '').toLowerCase();
    const src = (item.enriched_incident_object?.structural_context?.source_ip || '').toLowerCase();
    const payload = (item.enriched_incident_object?.sanitized_payload || '').toLowerCase();
    return attack.includes(q) || target.includes(q) || src.includes(q) || payload.includes(q);
  });

  return (
    <div className="flex flex-col gap-4">
      {/* Event Sources Panel */}
      <div className="enterprise-panel overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex justify-between items-center">
          <h3 className="text-[10px] font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-1.5 font-mono">
            <Layers className="w-3.5 h-3.5 text-indigo-400" />
            Ingestion Sources
          </h3>
          <span className="text-[9px] font-mono text-zinc-500">Live Intake</span>
        </div>
        <div className="p-3 grid grid-cols-2 gap-2">
          {sources.map((source, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => toggleSource(idx)}
              className={`flex items-center gap-2 text-[11px] font-mono p-1.5 rounded-lg border transition-all text-left ${
                source.active 
                  ? 'bg-indigo-950/30 border-indigo-500/30 text-indigo-200' 
                  : 'bg-[var(--bg-surface)] border-[var(--border-subtle)] text-zinc-500 hover:text-zinc-300'
              }`}
            >
              <div className={`w-2 h-2 rounded-full ${source.active ? 'bg-indigo-400 animate-pulse' : 'bg-zinc-700'}`} />
              <span className="truncate">{source.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Detected Signals Panel */}
      <div className="enterprise-panel overflow-hidden flex flex-col">
        <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex justify-between items-center">
          <h3 className="text-[10px] font-bold text-zinc-400 uppercase tracking-widest flex items-center gap-1.5 font-mono">
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            Signal Feed
          </h3>
          <span className="text-[10px] font-mono font-bold text-zinc-300 bg-[var(--bg-primary)] px-2 py-0.5 rounded border border-[var(--border-subtle)]">
            {history.length} Events
          </span>
        </div>
        
        {/* Working Search Filter */}
        <div className="p-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-primary)]">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input 
              type="text" 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by attack, IP, or payload..." 
              className="w-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-lg py-1.5 pl-8 pr-3 text-[11px] font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-indigo-500 transition-colors"
            />
          </div>
        </div>

        {/* Signals List */}
        <div className="max-h-[320px] overflow-y-auto divide-y divide-[var(--border-subtle)]">
          {filteredHistory.length === 0 ? (
            <div className="p-6 text-center text-[11px] text-zinc-500 font-mono">
              {history.length === 0 ? 'Awaiting incoming signals...' : 'No signals match query'}
            </div>
          ) : (
            filteredHistory.map((item, idx) => {
              const originalIdx = history.indexOf(item);
              const isSelected = selectedIndex === originalIdx;
              const score = item.composite_risk_score ?? 0;
              const isBlocked = item.guardrail?.status === 'blocked';
              
              let badgeColor = "text-emerald-400 bg-emerald-500/10 border-emerald-500/20";
              let label = "LOW";
              if (score >= 80) { 
                badgeColor = "text-red-400 bg-red-500/10 border-red-500/20"; 
                label = "CRIT"; 
              } else if (score >= 60) { 
                badgeColor = "text-orange-400 bg-orange-500/10 border-orange-500/20"; 
                label = "HIGH"; 
              } else if (score >= 35) { 
                badgeColor = "text-amber-400 bg-amber-500/10 border-amber-500/20"; 
                label = "MED"; 
              }

              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => onSelect(originalIdx)}
                  className={`w-full text-left px-3.5 py-2.5 transition-all flex items-center justify-between gap-2.5 text-xs font-mono
                    ${isSelected 
                      ? 'bg-indigo-500/15 border-l-2 border-l-indigo-400 text-zinc-100' 
                      : 'hover:bg-[var(--bg-secondary)] text-zinc-400 border-l-2 border-l-transparent'}`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {isBlocked ? (
                      <ShieldAlert className="w-3.5 h-3.5 text-red-400 flex-shrink-0" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                    )}
                    <div className="truncate">
                      <div className="font-semibold text-zinc-200 truncate text-[11px]">
                        {item.incident_hypothesis?.attack_type || 'Anomaly'}
                      </div>
                      <div className="text-[9px] text-zinc-500 truncate">
                        {item.enriched_incident_object?.structural_context?.source_ip} → {item.enriched_incident_object?.structural_context?.target_ip}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col items-end flex-shrink-0">
                    <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${badgeColor}`}>
                      {label}
                    </span>
                    <span className="text-[9px] text-zinc-500 mt-0.5">
                      {item.pipeline_latency_ms.toFixed(0)}ms
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
