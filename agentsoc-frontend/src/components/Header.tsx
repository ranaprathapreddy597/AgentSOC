import React, { useEffect, useState } from 'react';
import {
  Shield, Zap, Activity, CheckCircle2, AlertCircle,
  Wifi, WifiOff, Clock, TrendingUp, Server
} from 'lucide-react';

interface HeaderProps {
  latestLatencyMs: number | null;
  totalEvents: number;
  threatCount: number;
}

export const Header: React.FC<HeaderProps> = ({ latestLatencyMs, totalEvents, threatCount }) => {
  const [isConnected, setIsConnected] = useState<boolean>(false);
  const [llmOnline, setLlmOnline] = useState<boolean>(false);
  const [currentTime, setCurrentTime] = useState<string>('');
  const [currentDate, setCurrentDate] = useState<string>('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(now.toLocaleTimeString('en-US', { hour12: false }));
      setCurrentDate(now.toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const checkConnection = async () => {
      try {
        const res = await fetch('http://127.0.0.1:8000/', { signal: AbortSignal.timeout(2500) });
        setIsConnected(res.ok);
      } catch {
        setIsConnected(false);
      }
      try {
        const llmRes = await fetch('http://127.0.0.1:8000/status/llm', { signal: AbortSignal.timeout(2500) });
        if (llmRes.ok) {
          const data = await llmRes.json();
          setLlmOnline(data.status === 'online');
        } else {
          setLlmOnline(false);
        }
      } catch {
        setLlmOnline(false);
      }
    };
    checkConnection();
    const connInterval = setInterval(checkConnection, 5000);
    return () => clearInterval(connInterval);
  }, []);

  const getLatencyColor = (latency: number | null) => {
    if (latency === null) return 'text-zinc-500';
    if (latency < 200) return 'text-emerald-400';
    if (latency <= 500) return 'text-amber-400';
    return 'text-red-400';
  };

  const getLatencyBg = (latency: number | null) => {
    if (latency === null) return '';
    if (latency < 200) return 'bg-emerald-500/10 border-emerald-500/20';
    if (latency <= 500) return 'bg-amber-500/10 border-amber-500/20';
    return 'bg-red-500/10 border-red-500/20';
  };

  return (
    <header className="sticky top-0 z-50 px-4 md:px-6 bg-[#07090D]/95 backdrop-blur-md border-b border-[var(--border-subtle)]">
      {/* Top accent line */}
      <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-indigo-500/50 to-transparent" />

      <div className="max-w-[1600px] mx-auto flex items-center justify-between gap-4 h-14">
        {/* ── Brand ─────────────────────────────────── */}
        <div className="flex items-center space-x-3 flex-shrink-0">
          <div className="relative">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center">
              <Shield className="w-4 h-4 text-indigo-400" />
            </div>
            <div className="absolute -top-0.5 -right-0.5">
              {isConnected
                ? <span className="status-dot-live block" />
                : <span className="status-dot-error block" />}
            </div>
          </div>
          <div>
            <div className="flex items-baseline gap-2">
              <span className="text-sm font-bold text-zinc-100 tracking-tight">AgentSOC</span>
              <span className="hidden sm:inline text-[9px] uppercase font-mono tracking-widest text-indigo-400/70 bg-indigo-500/10 border border-indigo-500/20 px-1.5 py-0.5 rounded">
                v2.0 GAUNTLET
              </span>
            </div>
            <div className="text-[9px] font-mono text-zinc-600 tracking-wider uppercase hidden md:block">
              Edge-AI Security Operations Center
            </div>
          </div>
        </div>

        {/* ── Center Stats ───────────────────────────── */}
        <div className="hidden lg:flex items-center gap-1">
          <StatPill
            icon={<Server className="w-3 h-3" />}
            label="Events"
            value={totalEvents.toString()}
            color="text-zinc-300"
          />
          <StatPill
            icon={<TrendingUp className="w-3 h-3" />}
            label="Threats"
            value={threatCount.toString()}
            color={threatCount > 0 ? "text-red-400" : "text-emerald-400"}
          />
        </div>

        {/* ── Status Row ─────────────────────────────── */}
        <div className="flex items-center gap-2 md:gap-3 font-mono text-xs">

          {/* API Status */}
          <div className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border transition-colors ${
            isConnected
              ? 'bg-emerald-500/8 border-emerald-500/20 text-emerald-400'
              : 'bg-red-500/8 border-red-500/20 text-red-400'
          }`}>
            {isConnected
              ? <CheckCircle2 className="w-3 h-3 flex-shrink-0" />
              : <AlertCircle className="w-3 h-3 flex-shrink-0" />}
            <span className="hidden sm:inline text-[10px] font-semibold tracking-wide">
              {isConnected ? 'API ONLINE' : 'API OFFLINE'}
            </span>
          </div>

          {/* LLM Status */}
          <div className={`hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-md border transition-colors ${
            llmOnline
              ? 'bg-indigo-500/8 border-indigo-500/20 text-indigo-400'
              : 'bg-zinc-800/60 border-zinc-700/40 text-zinc-500'
          }`}>
            {llmOnline ? <Wifi className="w-3 h-3 flex-shrink-0" /> : <WifiOff className="w-3 h-3 flex-shrink-0" />}
            <span className="text-[10px] font-semibold tracking-wide">
              {llmOnline ? 'LLM CLUSTER' : 'LLM OFFLINE'}
            </span>
          </div>

          {/* Latency Badge */}
          {latestLatencyMs !== null && (
            <div className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border ${getLatencyBg(latestLatencyMs)}`}>
              <Zap className={`w-3 h-3 flex-shrink-0 ${getLatencyColor(latestLatencyMs)}`} />
              <span className={`text-[11px] font-bold ${getLatencyColor(latestLatencyMs)}`}>
                {latestLatencyMs.toFixed(1)}ms
              </span>
              <span className="text-zinc-600 text-[9px]">P99</span>
            </div>
          )}

          {/* Clock */}
          <div className="hidden sm:flex items-center gap-1.5 text-zinc-500 pl-1 border-l border-zinc-800/80">
            <Clock className="w-3 h-3" />
            <div className="text-[10px] leading-tight">
              <div className="text-zinc-400 font-semibold">{currentTime}</div>
              <div className="text-zinc-600 text-[8px]">{currentDate}</div>
            </div>
          </div>

          {/* Live indicator */}
          <div className="hidden xl:flex items-center gap-1.5 pl-1 border-l border-zinc-800/80">
            <Activity className="w-3 h-3 text-zinc-500 animate-pulse-gentle" />
            <span className="text-[9px] text-zinc-600 uppercase tracking-widest">Live</span>
          </div>
        </div>
      </div>
    </header>
  );
};

const StatPill: React.FC<{ icon: React.ReactNode; label: string; value: string; color: string }> = ({
  icon, label, value, color
}) => (
  <div className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-white/[0.03] border border-white/[0.06]">
    <span className="text-zinc-500">{icon}</span>
    <span className="text-[9px] text-zinc-500 uppercase tracking-wider">{label}</span>
    <span className={`text-[11px] font-bold font-mono ${color}`}>{value}</span>
  </div>
);
