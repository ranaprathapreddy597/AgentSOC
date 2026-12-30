import { useState } from 'react';
import { ArrowRight, Check, FileText, Fingerprint, LoaderCircle, LockKeyhole, ScanLine, ShieldCheck, Sparkles } from 'lucide-react';
import type { Connection } from '../../hooks/useSocData';
import type { Incident } from '../../lib/incidents';
import { duration } from '../../lib/incidents';
import { LOG_EXAMPLES } from '../../lib/logExamples';
import { SeverityBadge } from './Primitives';

export function AnalyzeForm({ loading, connection, onAnalyze, lastResult, onViewResult }: { loading: boolean; connection: Connection; onAnalyze: (log: string, source: string, target: string) => Promise<Incident | null>; lastResult?: Incident | null; onViewResult?: () => void }) {
  const [log, setLog] = useState('');
  const [source, setSource] = useState('10.0.0.1');
  const [target, setTarget] = useState('10.0.0.5');
  const [preset, setPreset] = useState<string | null>(null);
  const [validation, setValidation] = useState<string | null>(null);
  const activeExample = LOG_EXAMPLES.find(example => example.name === preset);
  const validateAddress = (value: string) => value.length > 0 && value.length <= 253 && /^[a-zA-Z0-9][a-zA-Z0-9.:_-]*$/.test(value);
  return <div className="analyze-grid"><section className="panel log-form-panel"><div className="panel-heading"><div><h2><FileText size={17} />Security log</h2><p>Turn a raw log into a clear, actionable result</p></div><span className="badge severity-low"><LockKeyhole size={11} />Local processing</span></div>
    <form className="log-form" onSubmit={async event => {
      event.preventDefault();
      if (!validateAddress(source.trim()) || !validateAddress(target.trim())) { setValidation('Enter a valid IP address or asset name for both fields.'); return; }
      setValidation(null);
      await onAnalyze(log.trim(), source.trim(), target.trim());
    }}>
      <div><span className="field-label">Start with an example <span>Optional</span></span><div className="example-grid">{LOG_EXAMPLES.map(example => <button key={example.name} type="button" disabled={loading} aria-pressed={preset === example.name} className={`example-card ${preset === example.name ? 'active' : ''} ${example.path === 'Critical scenario' ? 'critical-example' : ''}`} onClick={() => { setLog(example.log); setSource(example.source); setTarget(example.target); setPreset(example.name); setValidation(null); }}><span>{preset === example.name ? <Check size={14} /> : <Sparkles size={14} />}{example.name}</span><small>{example.path}</small></button>)}</div><p className="example-explanation" aria-live="polite">{activeExample?.description ?? 'Choose a fast check, an AI investigation, or a critical attack scenario. Actual routing and severity come from the backend.'}</p></div>
      <div className="address-fields"><label className="field-label" htmlFor="source-ip">Source address<input id="source-ip" value={source} disabled={loading} maxLength={253} required autoComplete="off" spellCheck={false} onChange={event => { setSource(event.target.value); setPreset(null); }} placeholder="10.0.0.1" /></label><label className="field-label" htmlFor="target-ip">Target address<input id="target-ip" value={target} disabled={loading} maxLength={253} required autoComplete="off" spellCheck={false} onChange={event => { setTarget(event.target.value); setPreset(null); }} placeholder="10.0.0.5" /></label></div>
      <label className="field-label" htmlFor="security-log"><span className="label-line">Log content <small>{log.length.toLocaleString()} / 50,000</small></span><textarea id="security-log" rows={10} value={log} disabled={loading} required maxLength={50000} spellCheck={false} placeholder={'Paste a security log here…\n\nFor example, an authentication event, network request, or application log.'} onChange={event => { setLog(event.target.value); setPreset(null); }} /></label>
      {validation && <p className="form-error" role="alert">{validation}</p>}
      <div className="form-bottom"><p><LockKeyhole size={13} />Sent to your configured AgentSOC backend</p><button className="button primary" type="submit" disabled={loading || !log.trim() || connection !== 'online'}>{loading ? <LoaderCircle className="spin" size={16} /> : <ScanLine size={16} />}{loading ? 'Analyzing log…' : 'Analyze log'}{!loading && <ArrowRight size={15} />}</button></div>
      {loading && <p className="form-hint" role="status">Analysis is running. Model-based checks may take up to two minutes.</p>}
      {connection !== 'online' && <p className="form-hint">Connect your local backend to start an analysis.</p>}
    </form>{lastResult && <div className="last-analysis"><div><span className="eyebrow">LAST ANALYSIS</span><h3>{lastResult.title}</h3><p>{duration(lastResult.latency)} · {lastResult.stages.length} recorded layers</p></div><SeverityBadge severity={lastResult.severity} /><button type="button" className="button secondary" onClick={onViewResult}>Open result <ArrowRight size={14} /></button></div>}</section>
    <aside className="analysis-guide"><div className="guide-icon"><ScanLine size={25} /></div><span className="eyebrow">FROM SIGNAL TO CLARITY</span><h2>One log.<br />The whole picture.</h2><p>Your log moves through four checks. Open the result to see what each one found.</p><ol>{[
      { icon: <Fingerprint size={17} />, title: 'Prepare the log', text: 'Extract context and mask sensitive details.' },
      { icon: <ShieldCheck size={17} />, title: 'Check for unsafe input', text: 'Detect instructions hidden in the payload.' },
      { icon: <Sparkles size={17} />, title: 'Analyze the activity', text: 'Use deeper analysis when the event needs it.' },
      { icon: <ScanLine size={17} />, title: 'Validate the response', text: 'Check the attack path and suggest next steps.' },
    ].map(item => <li key={item.title}><span>{item.icon}</span><div><h3>{item.title}</h3><p>{item.text}</p></div></li>)}</ol><div className="guide-note"><LockKeyhole size={16} /><p>Analysis recommends a response. Review the result before taking an action.</p></div></aside>
  </div>;
}
