import React from 'react';
import { TrendingUp, ShieldAlert, Zap, Target, BarChart2, Activity } from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface MetricsBarProps {
  history: IngestResponse[];
  latestResponse: IngestResponse | null;
}

export const MetricsBar: React.FC<MetricsBarProps> = ({ history, latestResponse }) => {
  const totalEvents = history.length;
  const threatCount  = history.filter(h => h.quarantined || h.status === 'rejected').length;
  const cleanCount   = totalEvents - threatCount;
  const avgRisk      = totalEvents > 0
    ? history.reduce((s, h) => s + (h.composite_risk_score ?? 0), 0) / totalEvents
    : 0;
  const avgLatency   = totalEvents > 0
    ? history.reduce((s, h) => s + h.pipeline_latency_ms, 0) / totalEvents
    : 0;
  const threatRate   = totalEvents > 0 ? (threatCount / totalEvents) * 100 : 0;

  const latestScore = latestResponse?.composite_risk_score ?? null;

  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
      <MetricCard
        icon={<Activity className="w-4 h-4" />}
        label="Total Events"
        value={totalEvents.toString()}
        sub="This session"
        iconBg="bg-zinc-800/80 text-zinc-300"
      />
      <MetricCard
        icon={<ShieldAlert className="w-4 h-4" />}
        label="Threats Detected"
        value={threatCount.toString()}
        sub={`${cleanCount} clean`}
        iconBg={threatCount > 0 ? 'bg-red-500/10 text-red-400' : 'bg-emerald-500/10 text-emerald-400'}
        valueClass={threatCount > 0 ? 'text-red-400' : 'text-emerald-400'}
      />
      <MetricCard
        icon={<TrendingUp className="w-4 h-4" />}
        label="Threat Rate"
        value={`${threatRate.toFixed(0)}%`}
        sub={`of ${totalEvents} events`}
        iconBg={threatRate > 50 ? 'bg-red-500/10 text-red-400' : 'bg-amber-500/10 text-amber-400'}
        valueClass={threatRate > 50 ? 'text-red-400' : 'text-amber-400'}
      />
      <MetricCard
        icon={<BarChart2 className="w-4 h-4" />}
        label="Avg Risk Score"
        value={avgRisk > 0 ? avgRisk.toFixed(1) : '—'}
        sub="composite RSEM"
        iconBg="bg-indigo-500/10 text-indigo-400"
        valueClass={avgRisk >= 60 ? 'text-red-400' : avgRisk >= 35 ? 'text-amber-400' : 'text-emerald-400'}
      />
      <MetricCard
        icon={<Zap className="w-4 h-4" />}
        label="Avg Latency"
        value={avgLatency > 0 ? `${avgLatency.toFixed(1)}ms` : '—'}
        sub="pipeline P50"
        iconBg={avgLatency < 200 ? 'bg-emerald-500/10 text-emerald-400' : 'bg-amber-500/10 text-amber-400'}
        valueClass={avgLatency < 200 ? 'text-emerald-400' : 'text-amber-400'}
      />
      <MetricCard
        icon={<Target className="w-4 h-4" />}
        label="Latest Risk"
        value={latestScore !== null ? latestScore.toFixed(1) : '—'}
        sub={latestScore !== null ? (
          latestScore >= 80 ? 'CRITICAL' :
          latestScore >= 60 ? 'HIGH' :
          latestScore >= 35 ? 'MEDIUM' : 'LOW'
        ) : 'No data'}
        iconBg={
          latestScore === null ? 'bg-zinc-800/60 text-zinc-500' :
          latestScore >= 80 ? 'bg-red-500/10 text-red-400' :
          latestScore >= 60 ? 'bg-orange-500/10 text-orange-400' :
          latestScore >= 35 ? 'bg-amber-500/10 text-amber-400' :
          'bg-emerald-500/10 text-emerald-400'
        }
        valueClass={
          latestScore === null ? 'text-zinc-500' :
          latestScore >= 80 ? 'text-red-400' :
          latestScore >= 60 ? 'text-orange-400' :
          latestScore >= 35 ? 'text-amber-400' :
          'text-emerald-400'
        }
      />
    </div>
  );
};

interface MetricCardProps {
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
  iconBg: string;
  valueClass?: string;
}

const MetricCard: React.FC<MetricCardProps> = ({ icon, label, value, sub, iconBg, valueClass = 'text-zinc-100' }) => (
  <div className="enterprise-card rounded-xl p-4 flex items-center gap-3">
    <div className={`w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0 border border-white/[0.06] ${iconBg}`}>
      {icon}
    </div>
    <div className="min-w-0">
      <div className="text-[9px] font-mono text-zinc-500 uppercase tracking-widest truncate">{label}</div>
      <div className={`text-[18px] font-bold font-mono leading-tight mt-0.5 ${valueClass}`}>{value}</div>
      <div className="text-[9px] text-zinc-600 font-mono truncate">{sub}</div>
    </div>
  </div>
);
