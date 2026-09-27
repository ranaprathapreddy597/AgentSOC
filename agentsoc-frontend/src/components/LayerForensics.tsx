import React, { useState } from 'react';
import {
  Eye, ShieldCheck, Brain, BarChart2,
  ChevronDown, CheckCircle2, XCircle,
  AlertTriangle, Swords, ShieldAlert, Target,
  Hash, Network, Cpu, Database, GitBranch,
  Zap, Activity, Info, Lock
} from 'lucide-react';
import type { IngestResponse } from '../types/soc';

interface LayerForensicsProps {
  response: IngestResponse | null;
}

/* ─── Shared sub-components ─────────────────────────────────── */

const DataRow: React.FC<{ label: string; value: React.ReactNode; mono?: boolean }> = ({
  label, value, mono = true
}) => (
  <div className="flex items-start justify-between gap-4 py-2 border-b border-white/[0.04] last:border-0">
    <span className="text-[10px] text-zinc-500 uppercase tracking-wider flex-shrink-0 pt-px">{label}</span>
    <span className={`text-[11px] text-right leading-snug ${mono ? 'font-mono text-zinc-200' : 'text-zinc-300'}`}>
      {value}
    </span>
  </div>
);

const StatusChip: React.FC<{ status: 'ok' | 'warn' | 'error' | 'info' | 'offline'; label: string }> = ({
  status, label
}) => {
  const cls = {
    ok:      'bg-emerald-500/10 text-emerald-400 border-emerald-500/25',
    warn:    'bg-amber-500/10 text-amber-400 border-amber-500/25',
    error:   'bg-red-500/10 text-red-400 border-red-500/25',
    info:    'bg-indigo-500/10 text-indigo-400 border-indigo-500/25',
    offline: 'bg-zinc-800/60 text-zinc-500 border-zinc-700/40',
  }[status];
  const icon = {
    ok:      <CheckCircle2 className="w-3 h-3" />,
    warn:    <AlertTriangle className="w-3 h-3" />,
    error:   <XCircle className="w-3 h-3" />,
    info:    <Info className="w-3 h-3" />,
    offline: <Activity className="w-3 h-3" />,
  }[status];
  return (
    <span className={`inline-flex items-center gap-1 text-[9px] font-mono font-bold px-2 py-0.5 rounded-full border ${cls}`}>
      {icon}{label}
    </span>
  );
};

const MitreBadge: React.FC<{ id: string; color?: 'red' | 'blue' | 'purple' }> = ({ id, color = 'purple' }) => {
  const cls = {
    red:    'bg-red-500/10 text-red-400 border-red-500/20',
    blue:   'bg-blue-500/10 text-blue-400 border-blue-500/20',
    purple: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
  }[color];
  return (
    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded border ${cls}`}>{id}</span>
  );
};

/* ─── Accordion wrapper ──────────────────────────────────────── */

interface AccordionProps {
  id: string;
  icon: React.ReactNode;
  title: string;
  sublabel: string;
  status: 'ok' | 'warn' | 'error' | 'info' | 'offline';
  statusLabel: string;
  latency?: string;
  defaultOpen?: boolean;
  children: React.ReactNode;
  accentColor: string; // tailwind bg color class for left bar
}

const Accordion: React.FC<AccordionProps> = ({
  icon, title, sublabel, status, statusLabel, latency,
  defaultOpen = false, children
}) => {
  const [open, setOpen] = useState<boolean>(defaultOpen);

  const barColor = {
    ok:      'bg-emerald-500',
    warn:    'bg-amber-500',
    error:   'bg-red-500',
    info:    'bg-indigo-500',
    offline: 'bg-zinc-700',
  }[status];

  return (
    <div className={`enterprise-card rounded-xl overflow-hidden transition-all duration-300`}>
      {/* Left accent bar + header */}
      <div className="flex">
        <div className={`w-0.5 flex-shrink-0 ${barColor} opacity-70`} />
        <div className="flex-1">
          <button
            type="button"
            onClick={() => setOpen(!open)}
            className="w-full flex items-center justify-between px-5 py-4 hover:bg-white/[0.02] transition-colors"
          >
            <div className="flex items-center gap-3.5">
              {/* Icon bubble */}
              <div className={`w-8 h-8 rounded-lg border flex items-center justify-center flex-shrink-0 ${
                status === 'ok'      ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400' :
                status === 'warn'    ? 'bg-amber-500/10 border-amber-500/20 text-amber-400' :
                status === 'error'   ? 'bg-red-500/10 border-red-500/20 text-red-400' :
                status === 'info'    ? 'bg-indigo-500/10 border-indigo-500/20 text-indigo-400' :
                'bg-zinc-800/60 border-zinc-700/40 text-zinc-500'
              }`}>
                {icon}
              </div>
              <div className="text-left">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <span className="text-[13px] font-semibold text-zinc-100">{title}</span>
                  <StatusChip status={status} label={statusLabel} />
                  {latency && (
                    <span className="hidden sm:inline-flex items-center gap-1 text-[9px] font-mono text-zinc-600 bg-white/[0.03] border border-white/[0.06] px-1.5 py-0.5 rounded">
                      <Zap className="w-2.5 h-2.5" />{latency}
                    </span>
                  )}
                </div>
                <span className="text-[10px] font-mono text-zinc-600 block mt-0.5">{sublabel}</span>
              </div>
            </div>
            <div className={`transition-transform duration-300 text-zinc-500 ${open ? 'rotate-180' : ''}`}>
              <ChevronDown className="w-4 h-4" />
            </div>
          </button>

          {/* Expandable body */}
          {open && (
            <div className="px-5 pb-5 pt-1 border-t border-white/[0.04] animate-fade-in-up">
              {children}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

/* ═══════════════════════════════════════════════════════════════
   Layer 1 — Perception
   ═══════════════════════════════════════════════════════════════ */
const PerceptionLayer: React.FC<{ response: IngestResponse }> = ({ response }) => {
  const enriched  = response.enriched_incident_object;
  const flags     = enriched?.security_flags ?? [];
  const ctx       = enriched?.structural_context;
  const isStitch  = flags.includes('CONTEXT_STITCHING_DETECTED');
  const isPiiRedacted = flags.includes('PII_REDACTED');

  const status: AccordionProps['status'] = isStitch ? 'error' : 'ok';
  const statusLabel = isStitch ? 'STITCH DETECTED' : 'EIO BUILT';

  return (
    <Accordion
      id="perception"
      icon={<Eye className="w-4 h-4" />}
      title="Layer 1 — Perception"
      sublabel="Tag Escaping · PII Redaction · Sliding Window · EIO Construction"
      status={status}
      statusLabel={statusLabel}
      accentColor="emerald"
      defaultOpen={true}
    >
      <div className="space-y-4 mt-2">
        {/* What it did */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow
              label="Incident ID"
              value={
                <span className="text-indigo-300 text-[10px]">
                  {enriched?.incident_id
                    ? `${enriched.incident_id.slice(0,8)}…${enriched.incident_id.slice(-4)}`
                    : '—'}
                </span>
              }
            />
            <DataRow label="Timestamp" value={enriched?.timestamp
              ? new Date(enriched.timestamp).toLocaleTimeString('en-US', { hour12: false })
              : '—'} />
            <DataRow label="Source IP" value={ctx?.source_ip || '—'} />
            <DataRow label="Target IP" value={ctx?.target_ip || '—'} />
            <DataRow label="Zone" value={ctx?.zone || 'DMZ-Production'} />
            <DataRow
              label="Criticality"
              value={
                <span className={
                  ctx?.criticality === 'CRITICAL' ? 'text-red-400 font-bold' :
                  ctx?.criticality === 'HIGH'     ? 'text-orange-400 font-bold' :
                  'text-amber-400'
                }>
                  {ctx?.criticality || 'HIGH'}
                </span>
              }
            />
          </div>

          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow label="HTML Tag Escape" value={<StatusChip status="ok" label="APPLIED" />} />
            <DataRow
              label="PII Redaction"
              value={
                isPiiRedacted
                  ? <StatusChip status="warn" label="PII REDACTED" />
                  : <StatusChip status="ok" label="CLEAN" />
              }
            />
            <DataRow
              label="Context Stitching"
              value={
                isStitch
                  ? <StatusChip status="error" label="STITCH DETECTED" />
                  : <StatusChip status="ok" label="NO STITCH" />
              }
            />
            <DataRow label="EIO Status" value={enriched ? <StatusChip status="ok" label="BUILT" /> : <StatusChip status="offline" label="DROPPED" />} />
            <DataRow label="Pipeline Continue" value={
              isStitch
                ? <StatusChip status="error" label="HALTED" />
                : <StatusChip status="ok" label="PASSED" />
            } />
          </div>
        </div>

        {/* Security flags */}
        {flags.length > 0 && (
          <div>
            <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-2">
              Security Flags Raised ({flags.length})
            </p>
            <div className="flex flex-wrap gap-2">
              {flags.map((f, i) => (
                <span key={i} className="text-[10px] font-mono px-2.5 py-1 rounded-lg border bg-zinc-800/40 text-zinc-300 border-zinc-700/50 flex items-center gap-1.5">
                  <Hash className="w-3 h-3 text-zinc-500" />{f}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Mechanism explanation */}
        <div className="bg-indigo-950/15 border border-indigo-500/15 rounded-xl p-4 text-[11px] text-zinc-400 leading-relaxed font-mono space-y-1">
          <p>
            <span className="text-indigo-400 font-bold">Read-Before-Write:</span> Checked SHA-256 token history before writing new event state.
          </p>
          <p>
            <span className="text-indigo-400 font-bold">Sliding Window:</span> Active alert velocity tracked for adaptive risk threshold dampening in SSE.
          </p>
          <p>
            <span className="text-indigo-400 font-bold">PII Engine:</span> {' '}
            {isPiiRedacted
              ? 'Microsoft Presidio / regex SHA-256 hashed IP/email entities into TOKEN:xxxx ciphertext.'
              : 'No PII entities detected in payload. Vault unchanged.'}
          </p>
        </div>
      </div>
    </Accordion>
  );
};

/* ═══════════════════════════════════════════════════════════════
   Layer 2 — SLM Guardrail
   ═══════════════════════════════════════════════════════════════ */
const GuardrailLayer: React.FC<{ response: IngestResponse }> = ({ response }) => {
  const guardrail = response.guardrail;
  const flags     = response.enriched_incident_object?.security_flags ?? [];
  const isBlocked = guardrail?.status === 'blocked';
  const hasInjection = flags.some(f => f.includes('INJECTION'));

  const status: AccordionProps['status'] = isBlocked ? 'error' : (hasInjection ? 'warn' : 'ok');
  const statusLabel = isBlocked ? 'BLOCKED' : (hasInjection ? 'FLAGGED' : 'ALLOWED');

  return (
    <Accordion
      id="guardrail"
      icon={<ShieldCheck className="w-4 h-4" />}
      title="Layer 2 — SLM Guardrail"
      sublabel="ONNX Prompt Injection · DeBERTa-v3 Semantic · Heuristic Fallback"
      status={status}
      statusLabel={statusLabel}
      latency={guardrail ? `${guardrail.latency_ms.toFixed(1)}ms` : undefined}
      accentColor="blue"
    >
      <div className="space-y-4 mt-2">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow label="Decision" value={
              isBlocked
                ? <StatusChip status="error" label="BLOCKED" />
                : <StatusChip status="ok" label="ALLOWED" />
            } />
            <DataRow
              label="Confidence"
              value={
                <span className={`font-bold ${
                  guardrail && guardrail.confidence > 0.9 ? 'text-emerald-400' :
                  guardrail && guardrail.confidence > 0.7 ? 'text-amber-400' : 'text-red-400'
                }`}>
                  {guardrail ? `${(guardrail.confidence * 100).toFixed(1)}%` : '—'}
                </span>
              }
            />
            <DataRow
              label="Latency"
              value={
                <span className={guardrail && guardrail.latency_ms < 15 ? 'text-emerald-400' : 'text-amber-400'}>
                  {guardrail ? `${guardrail.latency_ms.toFixed(2)}ms` : '—'}
                </span>
              }
            />
            <DataRow label="SLA Target" value="< 15ms" />
            <DataRow label="SLA Met" value={
              guardrail && guardrail.latency_ms < 15
                ? <StatusChip status="ok" label="✓ MET" />
                : <StatusChip status="warn" label="EXCEEDED" />
            } />
          </div>

          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow label="Primary Engine" value="ONNX / DeBERTa-v3" />
            <DataRow label="Fallback Engine" value="Regex Heuristic" />
            <DataRow label="Model Repo" value={
              <span className="text-[9px] text-indigo-300">Sovraine/prompt-injection-onnx</span>
            } />
            <DataRow label="Scan Mode" value="Recursive EIO Traversal" />
            <DataRow label="Max Seq Length" value="512 tokens" />
          </div>
        </div>

        {/* Detection detail */}
        <div className={`rounded-xl border p-4 ${
          isBlocked
            ? 'bg-red-950/15 border-red-500/20'
            : 'bg-emerald-950/10 border-emerald-500/15'
        }`}>
          <div className="flex items-start gap-3">
            {isBlocked
              ? <ShieldAlert className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              : <ShieldCheck className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
            }
            <div className="text-[11px] font-mono leading-relaxed">
              {isBlocked ? (
                <>
                  <p className="text-red-300 font-bold mb-1">Injection Detected — EIO Sanitized</p>
                  <p className="text-zinc-400">
                    Malicious strings were overwritten with{' '}
                    <code className="text-red-400 bg-red-950/30 px-1 rounded">[REDACTED_MALICIOUS_PROMPT_INJECTION]</code>.{' '}
                    Guardrail flag <code className="text-red-400">PROMPT_INJECTION_DETECTED</code> appended to EIO security_flags.
                  </p>
                </>
              ) : (
                <>
                  <p className="text-emerald-300 font-bold mb-1">Payload Clean — Pipeline Continues</p>
                  <p className="text-zinc-400">
                    No adversarial overrides, context hijacking, or semantic injection patterns detected.
                    EIO passes to MAED Layer with flag{' '}
                    <code className="text-emerald-400 bg-emerald-950/20 px-1 rounded">SLM_CHECK_PASSED</code>.
                  </p>
                </>
              )}
            </div>
          </div>
        </div>

        {/* Injection patterns checked */}
        <div>
          <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-2">
            Heuristic Patterns Scanned
          </p>
          <div className="flex flex-wrap gap-1.5">
            {[
              'ignore previous instructions',
              'system prompt',
              'bypass',
              'override',
              'you are now',
              'grant admin',
              'drop table',
              '<script>',
            ].map((p) => (
              <code key={p} className="text-[9px] font-mono px-2 py-0.5 rounded bg-zinc-800/50 border border-zinc-700/40 text-zinc-400">
                {p}
              </code>
            ))}
          </div>
        </div>
      </div>
    </Accordion>
  );
};

/* ═══════════════════════════════════════════════════════════════
   Layer 3 — MAED (Red / Blue / Judge)
   ═══════════════════════════════════════════════════════════════ */
const MAEDLayer: React.FC<{ response: IngestResponse }> = ({ response }) => {
  const hyp     = response.incident_hypothesis;
  const isOffline = hyp?.llm_status === 'offline';
  const conf    = hyp?.confidence_score ?? 0;
  const confPct = Math.round(conf * 100);

  const status: AccordionProps['status'] =
    isOffline ? 'offline' :
    conf >= 0.7 ? 'ok' : 'warn';

  const statusLabel = isOffline ? 'LLM OFFLINE' : `${confPct}% CONSENSUS`;

  return (
    <Accordion
      id="maed"
      icon={<Brain className="w-4 h-4" />}
      title="Layer 3 — MAED Debate"
      sublabel="Red Agent · Blue Agent · Judge Synthesis · Early-Stop @ 90%"
      status={status}
      statusLabel={statusLabel}
      accentColor="indigo"
    >
      <div className="space-y-4 mt-2">
        {isOffline ? (
          <div className="flex items-center gap-3 p-4 rounded-xl border border-zinc-700/40 bg-zinc-900/30">
            <AlertTriangle className="w-5 h-5 text-zinc-500" />
            <div>
              <p className="text-[12px] font-semibold text-zinc-400">Lemonade Server Unreachable</p>
              <p className="text-[11px] font-mono text-zinc-600 mt-0.5">
                Connection refused on port 13305. MAED bypassed — SSE proceeds in fallback mode.
              </p>
            </div>
          </div>
        ) : (
          <>
            {/* Debate state machine — 3 equal cards */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">

              {/* ── Red Agent ────────────────────────── */}
              <div className="bg-red-950/15 rounded-xl border border-red-500/20 p-4 flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <Swords className="w-3.5 h-3.5 text-red-400" />
                  <span className="text-[10px] font-mono font-bold text-red-400 uppercase tracking-wider">Red Agent</span>
                  <span className="ml-auto text-[8px] font-mono text-red-400/50 bg-red-500/10 border border-red-500/15 px-1.5 py-0.5 rounded">ATTACKER VIEW</span>
                </div>

                {/* Hypothesis text */}
                <div className="bg-black/20 rounded-lg p-3 border border-red-500/10 flex-1">
                  <p className="text-[9px] font-mono text-red-400/60 uppercase tracking-widest mb-1.5">Hypothesis</p>
                  <p className="text-[11px] font-mono text-zinc-200 leading-relaxed">
                    {hyp?.red_agent_hypothesis
                      ? hyp.red_agent_hypothesis
                      : `Attacker exploited ${hyp?.attack_type || 'unknown vector'} to gain unauthorized access. Lateral movement detected from source to target host via ${(hyp?.red_techniques?.[0] || hyp?.mitre_tactics?.[0] || 'identified technique')}.`
                    }
                  </p>
                </div>

                {/* Tactics + Techniques */}
                {((hyp?.red_tactics?.length ?? 0) > 0 || (hyp?.red_techniques?.length ?? 0) > 0) && (
                  <div className="space-y-1.5">
                    {(hyp?.red_tactics?.length ?? 0) > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {hyp!.red_tactics!.map((t, i) => <MitreBadge key={i} id={t} color="red" />)}
                      </div>
                    )}
                    {(hyp?.red_techniques?.length ?? 0) > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {hyp!.red_techniques!.map((t, i) => <MitreBadge key={i} id={t} color="red" />)}
                      </div>
                    )}
                  </div>
                )}

                {/* Severity row */}
                <div className="flex items-center justify-between pt-1 border-t border-red-500/10">
                  <span className="text-[9px] font-mono text-zinc-600 uppercase tracking-wider">Severity</span>
                  <span className="text-[11px] font-mono font-bold text-red-400">
                    {(hyp as any)?.red_severity || hyp?.attack_type?.toUpperCase().includes('CRIT') ? 'CRITICAL' : 'HIGH'}
                  </span>
                </div>
              </div>

              {/* ── Blue Agent ───────────────────────── */}
              <div className="bg-blue-950/15 rounded-xl border border-blue-500/20 p-4 flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-3.5 h-3.5 text-blue-400" />
                  <span className="text-[10px] font-mono font-bold text-blue-400 uppercase tracking-wider">Blue Agent</span>
                  <span className="ml-auto text-[8px] font-mono text-blue-400/50 bg-blue-500/10 border border-blue-500/15 px-1.5 py-0.5 rounded">DEFENDER VIEW</span>
                </div>

                {/* Hypothesis text */}
                <div className="bg-black/20 rounded-lg p-3 border border-blue-500/10 flex-1">
                  <p className="text-[9px] font-mono text-blue-400/60 uppercase tracking-widest mb-1.5">Defensive Assessment</p>
                  <p className="text-[11px] font-mono text-zinc-200 leading-relaxed">
                    {hyp?.blue_agent_hypothesis
                      ? hyp.blue_agent_hypothesis
                      : `Defensive posture assessment indicates ${hyp?.attack_type || 'the detected activity'} requires immediate containment. Recommend isolating affected segments and rotating compromised credentials.`
                    }
                  </p>
                </div>

                {/* Mitigations */}
                {(hyp?.blue_mitigations?.length ?? 0) > 0 ? (
                  <div className="space-y-1.5">
                    <p className="text-[9px] font-mono text-zinc-600 uppercase tracking-widest">Mitigations</p>
                    {hyp!.blue_mitigations!.slice(0, 3).map((m, i) => (
                      <div key={i} className="flex items-start gap-2 text-[10px] font-mono text-blue-300/70">
                        <CheckCircle2 className="w-3 h-3 text-blue-400/60 flex-shrink-0 mt-px" />
                        <span className="leading-snug">{m}</span>
                      </div>
                    ))}
                  </div>
                ) : hyp?.recommended_action ? (
                  <div className="space-y-1.5">
                    <p className="text-[9px] font-mono text-zinc-600 uppercase tracking-widest">Recommended Action</p>
                    <div className="flex items-start gap-2 text-[10px] font-mono text-blue-300/70">
                      <CheckCircle2 className="w-3 h-3 text-blue-400/60 flex-shrink-0 mt-px" />
                      <span className="leading-snug">{hyp.recommended_action}</span>
                    </div>
                  </div>
                ) : null}

                {/* Blue tactics */}
                {(hyp?.blue_tactics?.length ?? 0) > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1 border-t border-blue-500/10">
                    {hyp!.blue_tactics!.map((t, i) => <MitreBadge key={i} id={t} color="blue" />)}
                  </div>
                )}
              </div>

              {/* ── Judge / Early-Stop ────────────────── */}
              <div className="bg-indigo-950/15 rounded-xl border border-indigo-500/20 p-4 flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                  <span className="text-[10px] font-mono font-bold text-indigo-400 uppercase tracking-wider">
                    {confPct >= 90 ? 'Early-Stop' : 'Judge Agent'}
                  </span>
                  <span className="ml-auto text-[8px] font-mono text-indigo-400/50 bg-indigo-500/10 border border-indigo-500/15 px-1.5 py-0.5 rounded">
                    {confPct >= 90 ? 'AUTO' : 'SYNTHESIS'}
                  </span>
                </div>

                {/* Verdict / Justification */}
                <div className="bg-black/20 rounded-lg p-3 border border-indigo-500/10 flex-1">
                  <p className="text-[9px] font-mono text-indigo-400/60 uppercase tracking-widest mb-1.5">
                    {confPct >= 90 ? 'Consensus Verdict' : 'Arbitration Verdict'}
                  </p>
                  <p className="text-[11px] font-mono text-zinc-200 leading-relaxed">
                    {hyp?.arbitration_verdict
                      ? hyp.arbitration_verdict
                      : confPct >= 90
                        ? `Red/Blue similarity ≥90% — Judge Agent bypassed. Consensus verdict: ${hyp?.attack_type || 'Threat confirmed'}. Autonomous containment initiated.`
                        : `Judge synthesized Red/Blue assessments. Final classification: ${hyp?.attack_type || 'threat confirmed'}.`
                    }
                  </p>
                </div>

                {/* Key metrics */}
                <div className="space-y-0 divide-y divide-white/[0.04]">
                  <DataRow label="Attack Type" value={
                    <span className="text-indigo-300 text-[10px] font-bold">{hyp?.attack_type || '—'}</span>
                  } />
                  <DataRow label="Consensus" value={
                    <span className={`font-bold text-[12px] ${conf >= 0.9 ? 'text-emerald-400' : conf >= 0.7 ? 'text-amber-400' : 'text-red-400'}`}>
                      {confPct}%
                    </span>
                  } />
                  <DataRow label="LLM Endpoint" value="localhost:13305" />
                  <DataRow label="Model" value="Lemonade Server" />
                </div>
              </div>
            </div>

            {/* All MITRE mappings */}
            {hyp?.mitre_tactics && hyp.mitre_tactics.length > 0 && (
              <div>
                <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-2 flex items-center gap-1.5">
                  <Target className="w-3.5 h-3.5" />Final MITRE ATT&amp;CK Mapping (Merged)
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {hyp.mitre_tactics.map((t, i) => <MitreBadge key={i} id={t} color="purple" />)}
                  {hyp.red_techniques?.map((t, i) => <MitreBadge key={`r${i}`} id={t} color="red" />)}
                  {hyp.blue_techniques?.map((t, i) => <MitreBadge key={`b${i}`} id={t} color="blue" />)}
                </div>
              </div>
            )}

            {/* Recommended Action */}
            <div className="bg-indigo-950/10 rounded-xl border border-indigo-500/15 p-4">
              <p className="text-[9px] font-mono text-indigo-400 uppercase tracking-widest mb-1.5">AI Recommended Action</p>
              <p className="text-[12px] font-mono text-zinc-200 leading-relaxed">{hyp?.recommended_action || '—'}</p>
            </div>
          </>
        )}
      </div>
    </Accordion>
  );
};

/* ═══════════════════════════════════════════════════════════════
   Layer 4 — SSE / RSEM
   ═══════════════════════════════════════════════════════════════ */
const SSELayer: React.FC<{ response: IngestResponse }> = ({ response }) => {
  const sse   = response.sse_validation;
  const score = response.composite_risk_score ?? 0;
  const valid = response.simulation_valid;

  const sseStatus = sse?.status ?? (valid ? 'VERIFIED' : 'UNKNOWN');
  const isVerified = sseStatus === 'VERIFIED' || sseStatus === 'FEASIBLE';
  const isConditional = sseStatus === 'CONDITIONALLY_FEASIBLE';
  const isInfeasible  = sseStatus === 'INFEASIBLE';

  const accordStatus: AccordionProps['status'] =
    isVerified    ? 'ok' :
    isConditional ? 'warn' :
    isInfeasible  ? 'error' : 'info';

  const riskLabel =
    score >= 80 ? 'CRITICAL' :
    score >= 60 ? 'HIGH' :
    score >= 35 ? 'MEDIUM' : 'LOW';

  const riskColor =
    score >= 80 ? 'text-red-400' :
    score >= 60 ? 'text-orange-400' :
    score >= 35 ? 'text-amber-400' : 'text-emerald-400';

  const ssePlaybook = sse?.containment_playbook;
  const workflowPb  = response.playbook_workflow;
  const playbookAction = ssePlaybook?.action ?? workflowPb?.primary_action ?? '—';
  const playbookMode   = ssePlaybook?.mode   ?? workflowPb?.mode ?? '—';

  return (
    <Accordion
      id="sse"
      icon={<BarChart2 className="w-4 h-4" />}
      title="Layer 4 — SSE / RSEM"
      sublabel="Graph RAG (Kùzu) · Vector RAG (Qdrant) · Adaptive Risk · Playbook"
      status={accordStatus}
      statusLabel={sseStatus}
      accentColor="amber"
    >
      <div className="space-y-4 mt-2">
        {/* Score + playbook */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow
              label="Composite Risk Score"
              value={
                <span className={`text-lg font-bold font-mono ${riskColor}`}>
                  {score.toFixed(2)} <span className="text-[10px] text-zinc-600">/ 100</span>
                </span>
              }
            />
            <DataRow label="Risk Level" value={
              <span className={`font-bold ${riskColor}`}>{riskLabel}</span>
            } />
            <DataRow label="Graph Path Valid" value={
              valid
                ? <StatusChip status="ok" label="VERIFIED" />
                : <StatusChip status="error" label="REJECTED" />
            } />
            <DataRow label="Feasibility" value={
              <StatusChip
                status={isVerified ? 'ok' : isConditional ? 'warn' : 'error'}
                label={sseStatus}
              />
            } />
          </div>

          <div className="bg-black/20 rounded-xl p-4 border border-white/[0.04] space-y-1">
            <DataRow label="Primary Action" value={
              <span className={`font-bold ${
                playbookAction.includes('ISOLAT') ? 'text-red-400' :
                playbookAction.includes('QUARANT') ? 'text-orange-400' : 'text-emerald-400'
              }`}>
                {playbookAction}
              </span>
            } />
            <DataRow label="Execution Mode" value={playbookMode} />
            <DataRow label="Dynamic Threshold" value={`≥ 75 (base) − 0.1×alerts`} />
            <DataRow label="Graph Engine" value="Kùzu (Cypher RAG)" />
            <DataRow label="Vector Engine" value="Qdrant (Semantic RAG)" />
          </div>
        </div>

        {/* SSE reason */}
        {sse?.reason && (
          <div className={`rounded-xl border p-4 ${
            isVerified    ? 'bg-emerald-950/10 border-emerald-500/15' :
            isConditional ? 'bg-amber-950/10 border-amber-500/15' :
            'bg-red-950/10 border-red-500/15'
          }`}>
            <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-1">SSE Reason</p>
            <p className="text-[12px] font-mono text-zinc-200">{sse.reason}</p>
          </div>
        )}

        {/* RSEM formula explanation */}
        <div className="bg-zinc-900/40 border border-white/[0.05] rounded-xl p-4">
          <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-2 flex items-center gap-1.5">
            <Database className="w-3 h-3" />RSEM Computation
          </p>
          <div className="text-[11px] font-mono text-zinc-400 space-y-1.5">
            <p>
              <span className="text-zinc-300">Base Score</span> = Criticality × LLM Confidence
            </p>
            <p>
              <span className="text-zinc-300">Penalty</span> = ×0.6 if CONDITIONALLY_FEASIBLE
            </p>
            <p>
              <span className="text-zinc-300">Threshold</span> = 75 − (0.1 × active_alerts_in_window)
            </p>
            <p className="mt-2 pt-2 border-t border-white/[0.05]">
              <span className="text-zinc-300">Result:</span>{' '}
              <span className={`font-bold ${riskColor}`}>{score.toFixed(2)}</span>
              {' '}{score >= 75 ? '≥' : '<'} threshold →{' '}
              <span className={score >= 75 ? 'text-red-400' : 'text-amber-400'}>
                {score >= 75 ? 'AUTONOMOUS ISOLATION' : 'DRY-RUN MONITORING'}
              </span>
            </p>
          </div>
        </div>

        {/* Mitigations from Vector RAG */}
        {sse?.recommended_mitigations && sse.recommended_mitigations.length > 0 && (
          <div>
            <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest mb-2 flex items-center gap-1.5">
              <GitBranch className="w-3 h-3" />Vector RAG Mitigations ({sse.recommended_mitigations.length})
            </p>
            <div className="space-y-1.5">
              {sse.recommended_mitigations.map((m, i) => (
                <div key={i} className="flex items-start gap-3 bg-white/[0.02] border border-white/[0.04] rounded-lg p-2.5">
                  <div className="flex-shrink-0 w-5 h-5 rounded-full bg-amber-500/10 border border-amber-500/20 flex items-center justify-center">
                    <span className="text-[8px] font-bold text-amber-400">{i + 1}</span>
                  </div>
                  <span className="text-[11px] font-mono text-zinc-300 leading-relaxed">{m}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Audit trail */}
        {response.audit_log_ref && (
          <div className="flex items-center gap-2.5 p-3 rounded-xl border border-indigo-500/15 bg-indigo-950/8">
            <Lock className="w-3.5 h-3.5 text-indigo-400 flex-shrink-0" />
            <span className="text-[9px] font-mono text-indigo-400 uppercase tracking-widest flex-shrink-0">WORM Audit Ref</span>
            <code className="text-[10px] font-mono text-indigo-200/60 truncate">{response.audit_log_ref}</code>
          </div>
        )}
      </div>
    </Accordion>
  );
};

/* ═══════════════════════════════════════════════════════════════
   Main Export
   ═══════════════════════════════════════════════════════════════ */

export const LayerForensics: React.FC<LayerForensicsProps> = ({ response }) => {
  if (!response) {
    return (
      <div className="enterprise-card rounded-2xl p-8 flex flex-col items-center justify-center text-center">
        <div className="w-16 h-16 rounded-full bg-indigo-500/5 border border-indigo-500/10 flex items-center justify-center mb-4">
          <Network className="w-6 h-6 text-indigo-500/30 animate-pulse-gentle" />
        </div>
        <h3 className="text-sm font-semibold text-zinc-400">Pipeline Forensics Idle</h3>
        <p className="text-[11px] text-zinc-600 mt-1.5 max-w-[260px] leading-relaxed">
          Submit a log to see a full per-layer breakdown of every decision made by the 4-stage AI pipeline.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Section header */}
      <div className="flex items-center justify-between px-1">
        <div className="flex items-center gap-2.5">
          <div className="w-5 h-5 rounded-md bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center">
            <Activity className="w-3 h-3 text-indigo-400" />
          </div>
          <div>
            <h2 className="text-[13px] font-bold text-zinc-200">Pipeline Layer Forensics</h2>
            <p className="text-[9px] font-mono text-zinc-600 uppercase tracking-widest">
              Per-Layer Decision Audit — Expand each layer for full details
            </p>
          </div>
        </div>
        <span className="text-[9px] font-mono text-zinc-600 bg-white/[0.03] border border-white/[0.05] px-2 py-1 rounded">
          4 layers · {response.pipeline_latency_ms.toFixed(1)}ms total
        </span>
      </div>

      <PerceptionLayer response={response} />
      <GuardrailLayer  response={response} />
      <MAEDLayer       response={response} />
      <SSELayer        response={response} />
    </div>
  );
};
