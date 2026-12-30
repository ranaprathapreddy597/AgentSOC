import { Activity, ArrowUpRight, ShieldCheck } from 'lucide-react';
import type { Incident, Severity } from '../../lib/incidents';

const severities: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
const colors = ['#f47e8e', '#f0ad72', '#e6cc79', '#77d7b1', '#8d9bae'];

export function ActivityChart({ incidents, start, end }: { incidents: Incident[]; start: number; end: number }) {
  const buckets = Array.from({ length: 12 }, (_, index) => {
    const from = start + (end - start) * index / 12;
    const until = start + (end - start) * (index + 1) / 12;
    const events = incidents.filter(item => { const time = Date.parse(item.timestamp ?? ''); return time >= from && (index === 11 ? time <= until : time < until); });
    return { time: from, total: events.length, threats: events.filter(item => item.threat).length };
  });
  const peak = Math.max(4, ...buckets.map(bucket => bucket.total));
  const top = Math.ceil(peak / 4) * 4;
  const points = (key: 'total' | 'threats') => buckets.map((bucket, index) => `${48 + index * 59},${178 - bucket[key] / top * 144}`).join(' ');
  const format = (value: number) => new Date(value).toLocaleString(undefined, end - start > 86400000 ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit', hour12: false });
  return <section className="panel activity-panel"><div className="panel-heading"><div><h2>Event activity <span className="subtle-icon"><Activity size={15} /></span></h2><p>Incoming events and signals that need attention</p></div><span className="tiny-label">{incidents.length} events</span></div>
    <div className="chart-legend"><span><i className="dot mint" />All events</span><span><i className="dot coral" />Threats</span></div>
    <div className="activity-plot"><svg viewBox="0 0 730 216" role="img" aria-label={`Event activity: ${incidents.length} events, ${incidents.filter(item => item.threat).length} threats across 12 time intervals`}>
      <defs><linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#77d7b1" stopOpacity="0.2" /><stop offset="100%" stopColor="#77d7b1" stopOpacity="0" /></linearGradient></defs>
      {[0, 1, 2, 3, 4].map(index => <g key={index}><line x1="48" y1={178 - index * 36} x2="706" y2={178 - index * 36} className="chart-grid" /><text x="28" y={182 - index * 36} textAnchor="end" className="chart-label">{top * index / 4}</text></g>)}
      {incidents.length > 0 && <><polygon points={`48,178 ${points('total')} 697,178`} fill="url(#activity-fill)" /><polyline points={points('total')} fill="none" stroke="#77d7b1" strokeWidth="2.5" strokeLinejoin="round" /><polyline points={points('threats')} fill="none" stroke="#f47e8e" strokeWidth="2" strokeLinejoin="round" /></>}
      {buckets.map((bucket, index) => <g key={index}><rect x={32 + index * 59} y="26" width="45" height="157" fill="transparent"><title>{format(bucket.time)}: {bucket.total} events, {bucket.threats} threats</title></rect>{index % 2 === 0 && <text x={48 + index * 59} y="207" textAnchor="middle" className="chart-label">{format(bucket.time)}</text>}</g>)}
    </svg>{incidents.length === 0 && <div className="chart-empty"><Activity size={19} /><span>Activity will appear as events arrive</span></div>}</div>
    <div className="chart-footer"><span><i className="dot mint" />Based on recorded event timestamps</span><span>Hover to explore <ArrowUpRight size={12} /></span></div>
  </section>;
}

export function SeverityChart({ incidents }: { incidents: Incident[] }) {
  const counts = severities.map(severity => incidents.filter(item => item.severity === severity).length);
  return <section className="panel breakdown-panel"><div className="panel-heading"><div><h2>Event breakdown</h2><p>Severity across the selected period</p></div><ShieldCheck size={17} className="muted" /></div>
    <div className="donut-area"><svg viewBox="0 0 168 168" role="img" aria-label={severities.map((severity, index) => `${severity}: ${counts[index]}`).join(', ')}><circle cx="84" cy="84" r="66" fill="none" className="donut-track" strokeWidth="11" />{counts.map((count, index) => {
      const length = incidents.length ? count / incidents.length * 414.69 : 0;
      const start = incidents.length ? counts.slice(0, index).reduce((sum, value) => sum + value, 0) / incidents.length * 414.69 : 0;
      return count > 0 && <circle key={index} cx="84" cy="84" r="66" fill="none" stroke={colors[index]} strokeWidth="11" strokeDasharray={`${Math.max(0, length - 4)} ${414.69 - Math.max(0, length - 4)}`} strokeDashoffset={-start} transform="rotate(-90 84 84)" />;
    })}</svg><div className="donut-center"><strong>{incidents.length}</strong><span>Total events</span></div></div>
    <div className="severity-legend">{severities.map((severity, index) => <div key={severity}><span><i style={{ background: colors[index] }} />{severity}</span><strong>{counts[index]}</strong><small>{incidents.length ? Math.round(counts[index] / incidents.length * 100) : 0}%</small></div>)}</div>
  </section>;
}
