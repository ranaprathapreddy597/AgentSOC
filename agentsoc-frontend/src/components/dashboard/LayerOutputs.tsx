import { useState } from 'react';
import { ChevronDown, CircleCheck, Clock3, Layers, ShieldAlert, SkipForward, TriangleAlert } from 'lucide-react';
import { duration, evidenceSpan, humanize, object } from '../../lib/incidents';
import type { Incident, JsonObject, PipelineStage } from '../../lib/incidents';
import { JsonOutput } from './JsonOutput';

const statusLabels = { completed: 'Completed', skipped: 'Skipped', blocked: 'Blocked', failed: 'Needs review', vetoed: 'Vetoed', unavailable: 'Not recorded' };
export function LayerOutputs({ incident }: { incident: Incident }) {
  const [expanded, setExpanded] = useState<string[]>(() => {
    const first = incident.stages.find(stage => stage.status === 'failed' || stage.status === 'vetoed')?.key ?? incident.stages[0]?.key;
    return first ? [first] : [];
  });
  if (!incident.stages.length) return <div className="notice neutral"><Layers size={18} /><div><strong>No layer snapshots recorded</strong><p>This event was processed before layer outputs were available. Its complete final record is in the EIO tab. Analyze a new log to capture each layer.</p></div></div>;
  const calledModel = incident.stages.some(stage => stage.key === 'analysis' && stage.status !== 'skipped');
  return <div className="layer-outputs"><div className="layer-intro"><span className="eyebrow">FOLLOW THE ANALYSIS</span><h3>One event, layer by layer.</h3><p>Each panel shows the recorded output at that point in the pipeline.</p><div className="layer-intro-tools"><div className="layer-view-controls"><button type="button" className="text-button" onClick={() => setExpanded(expanded.length === incident.stages.length ? [] : incident.stages.map(stage => stage.key))}><Layers size={13} />{expanded.length === incident.stages.length ? 'Collapse all' : 'Expand all'}</button></div><div className="layer-route"><Clock3 size={13} /><span>{duration(incident.latency)} total</span><i /><span>{calledModel ? 'AI route' : 'Fast route'}</span></div></div></div>
    {incident.stages.map((stage, index) => <section className={`layer-card layer-${stage.status}`} key={stage.key}><button type="button" id={`layer-heading-${stage.key}`} className="layer-toggle" aria-expanded={expanded.includes(stage.key)} aria-controls={`layer-body-${stage.key}`} onClick={() => setExpanded(current => current.includes(stage.key) ? current.filter(key => key !== stage.key) : [...current, stage.key])}><span className="layer-number">{String(index + 1).padStart(2, '0')}</span><span className="layer-title"><strong>{stage.name}</strong><small>{duration(stage.latency)}</small></span><span className={`layer-status layer-status-${stage.status}`}>{stage.status === 'skipped' ? <SkipForward size={12} /> : stage.status === 'blocked' ? <ShieldAlert size={12} /> : stage.status === 'failed' || stage.status === 'vetoed' ? <TriangleAlert size={12} /> : stage.status === 'completed' ? <CircleCheck size={12} /> : null}{statusLabels[stage.status]}</span><ChevronDown size={14} className={expanded.includes(stage.key) ? 'chevron-open' : ''} /></button>
      {expanded.includes(stage.key) && <div className="layer-body" id={`layer-body-${stage.key}`} role="region" aria-labelledby={`layer-heading-${stage.key}`}><p className="layer-explanation">{stage.explanation}</p><StageSummary stage={stage} /><details className="layer-json-details"><summary>View layer JSON</summary><JsonOutput value={stage.output} filename={`agentsoc-${incident.id}-${stage.key}.json`} label={`${stage.name} output`} /></details></div>}
    </section>)}<p className="form-hint layer-integrity-note">Earlier outputs remain as processed, including masked values. The EIO tab contains the complete final record.</p>
  </div>;
}

function StageSummary({ stage }: { stage: PipelineStage }) {
  const data = stage.output;
  if (stage.key === 'perception') {
    const metadata = object(data.redactor_metadata);
    const context = object(data.structural_context);
    return <><dl className="context-grid layer-facts"><Fact label="Source" value={context.source_ip} /><Fact label="Log destination" value={context.target_ip} /><Fact label="Sensitive matches masked" value={Array.isArray(metadata.matches) ? metadata.matches.length : null} /><Fact label="Network zone" value={context.zone} /></dl><h4 className="layer-subtitle">Prepared log</h4><pre className="code-block">{typeof data.sanitized_payload === 'string' ? data.sanitized_payload : 'No prepared payload was returned.'}</pre>{Array.isArray(data.security_flags) && <div className="tag-list">{data.security_flags.filter((flag): flag is string => typeof flag === 'string').map(flag => <span key={flag} className="tag">{humanize(flag)}</span>)}</div>}</>;
  }
  if (stage.key === 'guardrail') {
    const guardrail = object(data.guardrail);
    const span = evidenceSpan(guardrail.malicious_span);
    return <><dl className="context-grid layer-facts"><Fact label="Detector result" value={typeof guardrail.status === 'string' ? humanize(guardrail.status) : null} /><Fact label="Detector confidence" value={percentage(guardrail.confidence)} /><Fact label="Injection probability" value={percentage(guardrail.injection_probability)} /><Fact label="Processor" value={guardrail.hardware_target} /></dl>{span && <div><h4 className="layer-subtitle">Flagged text</h4><pre className="code-block flagged">{span}</pre></div>}<h4 className="layer-subtitle">Payload after this layer</h4><pre className="code-block">{typeof data.sanitized_payload === 'string' ? data.sanitized_payload : 'No payload was returned.'}</pre></>;
  }
  if (stage.key === 'analysis') {
    const hypothesis = object(data.incident_hypothesis);
    const metrics = object(hypothesis.llm_metrics);
    return <>{typeof hypothesis.error === 'string' && <div className="notice warning"><TriangleAlert size={15} /><p>{hypothesis.error}</p></div>}{[['Attack assessment', hypothesis.red_agent_hypothesis], ['Defense assessment', hypothesis.blue_agent_hypothesis], ['Final assessment', hypothesis.arbitration_verdict ?? hypothesis.justification]].map(([label, value]) => typeof value === 'string' && <div className="analysis-note" key={String(label)}><span>{String(label)}</span><p>{value}</p></div>)}<dl className="context-grid layer-facts"><Fact label="Threat level" value={hypothesis.threat_level} /><Fact label="Threat confidence" value={typeof hypothesis.consensus_score === 'number' ? `${hypothesis.consensus_score}%` : percentage(hypothesis.confidence_score)} /><Fact label="Recommendation" value={hypothesis.recommended_action} /><Fact label="Response target" value={object(data.structural_context).target_ip} />{stage.status !== 'skipped' && <><Fact label="Agent agreement" value={percentage(hypothesis.maed_consensus_score)} /><Fact label="Reported tokens" value={metrics.tokens_generated} /></>}</dl></>;
  }
  if (stage.key === 'validation') {
    const validation = object(data.sse_validation);
    const playbook = object(validation.containment_playbook);
    return <><dl className="context-grid layer-facts"><Fact label="Validation result" value={typeof validation.status === 'string' ? humanize(validation.status) : null} /><Fact label="Attack path" value={typeof validation.graph_path_verified === 'boolean' ? validation.graph_path_verified ? 'Verified' : 'Not verified' : null} /><Fact label="Evaluated risk" value={stage.status === 'completed' && typeof playbook.risk_score === 'number' ? `${playbook.risk_score} / 100` : 'Not scored'} /><Fact label="Response mode" value={typeof playbook.mode === 'string' ? humanize(playbook.mode) : null} /></dl>{[validation.details, playbook.justification].filter((item): item is string => typeof item === 'string').map((text, index) => <p key={index} className="body-copy layer-validation-copy">{text}</p>)}{typeof validation.cypher_query === 'string' && <details className="query-details"><summary>View graph query</summary><pre className="code-block">{validation.cypher_query}</pre></details>}</>;
  }
  return <p className="body-copy">Expand the layer JSON to inspect all returned fields.</p>;
}
function percentage(value: unknown) { return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1 ? `${(value * 100).toFixed(1)}%` : null; }
function Fact({ label, value }: { label: string; value: JsonObject[string] }) { return <div><dt>{label}</dt><dd>{typeof value === 'string' || typeof value === 'number' ? String(value) : 'Not available'}</dd></div>; }
