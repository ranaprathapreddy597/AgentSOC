import { useState } from 'react';
import { ArrowRight, CircleCheck, Clock3, Download, FileCode2, LoaderCircle, LockKeyhole, ShieldAlert, TriangleAlert } from 'lucide-react';
import { apiRequest, downloadFile } from '../../lib/api';
import { canIsolate, dateLabel, duration, humanize, incidentReport, normalizeIncident, normalizeIsolation, object } from '../../lib/incidents';
import type { Incident } from '../../lib/incidents';
import { Modal, SeverityBadge, StatusBadge } from './Primitives';
import { LayerOutputs } from './LayerOutputs';
import { JsonOutput } from './JsonOutput';

const DETAIL_TABS = ['Overview', 'Layers', 'Evidence', 'Analysis', 'Response', 'EIO'];

export function IncidentDetails({ incident, demo, connected, onClose, onUpdate }: { incident: Incident; demo: boolean; connected: boolean; onClose: () => void; onUpdate: (incident: Incident) => void }) {
  const [tab, setTab] = useState('Layers');
  const [raw, setRaw] = useState(false);
  const [eioScope, setEioScope] = useState<'eio' | 'event'>('eio');
  const [confirm, setConfirm] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [message, setMessage] = useState<{ text: string; success: boolean } | null>(null);
  const execute = async () => {
    if (demo || !connected || !canIsolate(incident) || executing) return;
    setExecuting(true); setMessage(null);
    try {
      const data = object(await apiRequest('/api/contain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ incident_id: incident.id, target_ip: incident.responseTarget }), signal: AbortSignal.timeout(30000) }));
      const result = normalizeIsolation(data.isolation_event);
      if (!result) throw new Error('The backend did not confirm an isolation result.');
      const simulated = result.status.startsWith('SIMULATED');
      const succeeded = ['ISOLATED', 'HOST_ISOLATED'].includes(result.status);
      if (!succeeded && !simulated) throw new Error(`Isolation was not confirmed: ${humanize(result.status)}.`);
      const updated = normalizeIncident({ ...incident.raw, sandbox_confirmation: data.isolation_event });
      if (updated) onUpdate(updated);
      setMessage({ text: simulated ? 'Simulation only. The backend did not isolate a real host.' : `Isolation confirmed for ${result.target ?? incident.responseTarget}.`, success: succeeded });
      setConfirm(false);
    } catch (error) { setMessage({ text: error instanceof Error ? error.message : 'Isolation failed. The host is not confirmed isolated.', success: false }); }
    finally { setExecuting(false); }
  };
  return <Modal title="Event details" description={dateLabel(incident.timestamp, true)} drawer onClose={onClose}><div className="incident-summary"><div className="incident-labels"><SeverityBadge severity={incident.severity} /><StatusBadge incident={incident} />{demo && <span className="demo-label">Demo data</span>}</div><h3>{incident.title}</h3><span className="incident-id mono">{incident.id}</span><div className="detail-actions"><button className="button secondary" onClick={() => downloadFile(incidentReport(incident, demo), `agentsoc-${incident.id}.md`)}><Download size={14} />Export report</button></div></div>
    <div className="detail-tabs" role="tablist" aria-label="Event detail sections" onKeyDown={event => {
      const options = DETAIL_TABS;
      const current = options.indexOf(tab);
      const next = event.key === 'ArrowRight' ? (current + 1) % options.length : event.key === 'ArrowLeft' ? (current + options.length - 1) % options.length : event.key === 'Home' ? 0 : event.key === 'End' ? options.length - 1 : null;
      if (next !== null) { event.preventDefault(); setTab(options[next]); (event.currentTarget.querySelectorAll('button')[next] as HTMLButtonElement).focus(); }
    }}>{DETAIL_TABS.map(value => <button id={`tab-${value}`} key={value} role="tab" tabIndex={tab === value ? 0 : -1} aria-selected={tab === value} aria-controls="detail-content" onClick={() => setTab(value)}>{value}</button>)}</div>
    <div id="detail-content" role="tabpanel" aria-labelledby={`tab-${tab}`} className="detail-body" tabIndex={0}>
      {message && <div className={`notice ${message.success ? 'success' : 'warning'}`} role="status">{message.success ? <CircleCheck size={17} /> : <TriangleAlert size={17} />}<p>{message.text}</p></div>}
      {tab === 'Layers' && <LayerOutputs incident={incident} />}
      {tab === 'EIO' && <div className="eio-view"><div className="eio-heading"><div><span className="eyebrow">COMPLETE ANALYSIS DATA</span><h3>{eioScope === 'eio' ? 'Enriched incident object' : 'Full event record'}</h3></div><div className="segmented" aria-label="JSON output scope"><button aria-pressed={eioScope === 'eio'} onClick={() => setEioScope('eio')}>EIO</button><button aria-pressed={eioScope === 'event'} onClick={() => setEioScope('event')}>Full event</button></div></div><p className="body-copy">{eioScope === 'eio' ? 'Every field in the final EIO returned by the backend, including payloads, context, findings, and response validation.' : 'The complete backend response, including the EIO, submitted addresses, routing, timings, and recorded layer outputs.'}</p><JsonOutput key={eioScope} value={eioScope === 'eio' ? object(incident.raw.enriched_incident_object) : incident.raw} filename={`agentsoc-${incident.id}-${eioScope}.json`} label={eioScope === 'eio' ? 'Complete EIO' : 'Full event record'} searchable /></div>}
      {tab === 'Overview' && <><div className="detail-scores"><div><span>Risk score</span><strong className={incident.threat ? 'coral-text' : 'mint-text'}>{incident.risk ?? '—'}<small> / 100</small></strong></div><div><span>Threat confidence</span><strong>{incident.confidence === null ? '—' : `${(incident.confidence * 100).toFixed(0)}%`}</strong></div><div><span>Processing time</span><strong>{duration(incident.latency)}</strong></div></div>
        {(incident.needsReview || incident.validation.status === 'INFEASIBLE') && <div className="notice warning"><TriangleAlert size={17} /><div><strong>Review required</strong><p>{incident.modelError ?? incident.validation.details ?? humanize(incident.validation.reason)}</p></div></div>}
        <div className="detail-section"><h4>Event context</h4><dl className="context-grid"><Field label="Source address" value={incident.source} mono /><Field label="Log destination" value={incident.target} mono /><Field label="Response target" value={incident.responseTarget} mono /><Field label="Network zone" value={incident.zone} /><Field label="Recommended action" value={humanize(incident.action)} /></dl></div>
        {incident.explanation && <div className="detail-section"><h4>What this means</h4><p className="body-copy">{incident.explanation}</p></div>}
        <div className="detail-section"><h4>Processing steps <Clock3 size={14} /></h4><div className="processing-list">{[['Prepare log', incident.latencies.perception], ['Input safety', incident.latencies.guardrail], ['AI analysis', incident.latencies.maed], ['Response validation', incident.latencies.sse]].map(([label, value], index) => {
          const latency = value as number | null;
          const skipped = incident.fastPath && latency === 0 && (index === 1 || index === 2);
          return <div key={label}><span className={`step-number ${skipped ? 'skipped' : ''}`}>{index + 1}</span><span>{label}</span><small>{skipped ? 'Skipped · fast route' : duration(latency)}</small></div>;
        })}</div>{incident.route && <p className="form-hint">Route: {humanize(incident.route)}</p>}</div>
      </>}
      {tab === 'Evidence' && <><div className="detail-section"><div className="section-line"><h4><FileCode2 size={15} />Log payload</h4><div className="segmented"><button aria-pressed={!raw} onClick={() => setRaw(false)}>Sanitized</button><button aria-pressed={raw} onClick={() => setRaw(true)}>Original</button></div></div><pre className="code-block">{(raw ? incident.rawPayload : incident.payload) ?? 'No payload returned by the backend.'}</pre><p className="form-hint">{incident.redactions === null ? 'Redaction details were not returned.' : `${incident.redactions} sensitive match${incident.redactions === 1 ? '' : 'es'} masked by the backend.`}</p></div>
        <div className="detail-section"><h4>Input safety check</h4><dl className="context-grid"><Field label="Result" value={humanize(incident.guardrail.status)} /><Field label="Detector confidence" value={incident.guardrail.confidence === null ? null : `${(incident.guardrail.confidence * 100).toFixed(1)}%`} /><Field label="Processing time" value={duration(incident.guardrail.latency)} /><Field label="Processor" value={incident.guardrail.hardware} /></dl>{incident.guardrail.span && <pre className="code-block flagged">{incident.guardrail.span}</pre>}</div>
        <div className="detail-section"><h4>Security flags</h4><div className="tag-list">{incident.flags.length ? incident.flags.map(flag => <span className="tag" key={flag}>{humanize(flag)}</span>) : <p className="muted">No flags returned.</p>}</div></div>
      </>}
      {tab === 'Analysis' && <><div className="detail-section"><h4>AI analysis</h4>{incident.fastPath && <div className="notice neutral"><ArrowRight size={17} /><p>This event took the fast route. AI debate was skipped.</p></div>}{incident.modelStatus && <p className="form-hint">Model status: {humanize(incident.modelStatus)}</p>}{incident.attacker && <div className="analysis-note"><span>Attack assessment</span><p>{incident.attacker}</p></div>}{incident.defender && <div className="analysis-note"><span>Defense assessment</span><p>{incident.defender}</p></div>}{incident.verdict && <div className="analysis-note"><span>Final assessment</span><p>{incident.verdict}</p></div>}{!incident.attacker && !incident.defender && !incident.verdict && <p className="body-copy">No agent reasoning was returned for this event.</p>}</div>
        <div className="detail-section"><h4>Attack mapping</h4><div className="tag-list">{[...incident.tactics, ...incident.techniques].length ? [...new Set([...incident.tactics, ...incident.techniques])].map(tag => <span className="tag mono" key={tag}>{tag}</span>) : <p className="muted">No tactics or techniques returned.</p>}</div></div>
        <div className="detail-section"><h4>Response validation</h4><dl className="context-grid"><Field label="Result" value={humanize(incident.validation.status)} /><Field label="Attack path" value={incident.validation.pathVerified === null ? null : incident.validation.pathVerified ? 'Verified by backend' : 'Not verified'} /></dl><p className="body-copy">{incident.validation.details ?? humanize(incident.validation.reason)}</p>{incident.validation.query && <details className="query-details"><summary>View graph query</summary><pre className="code-block">{incident.validation.query}</pre></details>}</div>
      </>}
      {tab === 'Response' && <><div className="response-intro"><div className="empty-icon"><ShieldAlert size={24} /></div><h3>{humanize(incident.action)}</h3><p>{incident.explanation ?? 'Review the analysis and target before taking action.'}</p><span className="tag">{humanize(incident.mode)}</span></div><div className="detail-section"><h4>Recommended steps</h4>{incident.steps.length ? <ol className="response-steps">{incident.steps.map((step, index) => <li key={`${index}-${step}`}><span>{index + 1}</span><p>{step.replace(/^\d+[.)]\s*/, '')}</p></li>)}</ol> : <p className="body-copy">No response steps returned.</p>}</div>
        {incident.isolation && <div className={`notice ${['ISOLATED', 'HOST_ISOLATED'].includes(incident.isolation.status) ? 'success' : 'warning'}`}><LockKeyhole size={17} /><div><strong>{humanize(incident.isolation.status)}</strong><p>{incident.isolation.status.startsWith('SIMULATED') ? 'This result is simulated. No real host isolation is confirmed.' : `Target: ${incident.isolation.target ?? 'Not returned'}`}</p></div></div>}
        {demo ? <div className="notice neutral"><LockKeyhole size={17} /><p>Response actions are disabled for demo data.</p></div> : canIsolate(incident) ? <div className="containment-box"><h4>Isolate target</h4><p>Disconnect <strong className="mono">{incident.responseTarget}</strong> from its container networks.</p>{confirm ? <><div className="notice warning"><TriangleAlert size={17} /><p>This can interrupt services on the target. Confirm the address before continuing.</p></div><div className="confirm-actions"><button className="button secondary" disabled={executing} onClick={() => setConfirm(false)}>Cancel</button><button className="button danger" disabled={executing || !connected} onClick={execute}>{executing ? <LoaderCircle className="spin" size={14} /> : <LockKeyhole size={14} />}{executing ? 'Isolating…' : 'Confirm isolation'}</button></div></> : <button className="button danger" disabled={!connected} onClick={() => setConfirm(true)}><LockKeyhole size={14} />Review isolation</button>}{!connected && <p className="form-hint">The backend must be connected to run this action.</p>}</div> : <div className="notice neutral"><ShieldAlert size={17} /><p>{incident.action === 'ISOLATE_HOST' ? 'Isolation is unavailable until the backend confirms a feasible response without a review requirement.' : 'No host isolation is recommended for this event.'}</p></div>}
        <div className="audit-reference"><LockKeyhole size={13} />Audit reference: <span className="mono">{incident.audit ?? 'Not returned by backend'}</span></div>
      </>}
    </div></Modal>;
}
function Field({ label, value, mono = false }: { label: string; value: string | null; mono?: boolean }) { return <div><dt>{label}</dt><dd className={mono ? 'mono' : ''}>{value ?? 'Not available'}</dd></div>; }
