import { useState } from 'react';
import { ArrowRight, ChevronLeft, ChevronRight, ListFilter, Radio, Search } from 'lucide-react';
import { dateLabel, duration, filterIncidents } from '../../lib/incidents';
import type { Incident } from '../../lib/incidents';
import { EmptyState, SeverityBadge, StatusBadge } from './Primitives';

interface Props { incidents: Incident[]; onSelect: (id: string) => void; onAnalyze: () => void; compact?: boolean; onViewAll?: () => void; query?: string; onQueryChange?: (query: string) => void; severity?: string; onSeverityChange?: (severity: string) => void }
export function EventTable({ incidents, onSelect, onAnalyze, compact = false, onViewAll, query, onQueryChange, severity: controlledSeverity, onSeverityChange }: Props) {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('All');
  const [page, setPage] = useState(0);
  const activeSeverity = controlledSeverity ?? severity;
  const filtered = filterIncidents(incidents, query ?? search, activeSeverity);
  const size = compact ? 6 : 10;
  const last = Math.max(0, Math.ceil(filtered.length / size) - 1);
  const currentPage = Math.min(page, last);
  const visible = filtered.slice(currentPage * size, (currentPage + 1) * size);
  return <section className="panel events-panel"><div className="panel-heading"><div><h2>{compact ? 'Recent events' : 'All events'} <span className="count-pill">{filtered.length}</span></h2><p>{compact ? 'The latest activity in your workspace' : 'Search, filter, and investigate every recorded event'}</p></div>{compact && <button className="text-button" onClick={onViewAll}>View all events <ArrowRight size={14} /></button>}</div>
    {!compact && <div className="table-toolbar"><label className="field-search"><Search size={16} /><input aria-label="Search events" placeholder="Search by event, IP address, or ID…" value={query ?? search} onChange={event => { if (onQueryChange) onQueryChange(event.target.value); else setSearch(event.target.value); setPage(0); }} /></label><label className="select-wrap"><ListFilter size={14} /><select aria-label="Filter by severity" value={activeSeverity} onChange={event => { if (onSeverityChange) onSeverityChange(event.target.value); else setSeverity(event.target.value); setPage(0); }}>{['All', 'Critical', 'High', 'Medium', 'Low', 'Unknown'].map(value => <option key={value} value={value}>{value === 'All' ? 'All severities' : value}</option>)}</select></label></div>}
    {visible.length ? <div className="table-scroll"><table><thead><tr><th>Event</th><th>Severity</th><th>Source / Target</th><th>Status</th><th>Processing</th><th>Time</th><th><span className="sr-only">Details</span></th></tr></thead><tbody>{visible.map(incident => <tr key={incident.id}>
      <td><button className="event-link" onClick={() => onSelect(incident.id)}><span className={`event-icon ${incident.threat ? 'alert-icon' : ''}`}><Radio size={15} /></span><span><strong>{incident.title}</strong><small>{incident.id}</small></span></button></td>
      <td><SeverityBadge severity={incident.severity} /></td><td><div className="ip-pair"><span>{incident.source ?? 'Unavailable'}</span><span><ArrowRight size={11} />{incident.target ?? 'Unavailable'}</span></div></td><td><StatusBadge incident={incident} /></td><td className="mono muted">{duration(incident.latency)}</td><td className="time-cell" title={dateLabel(incident.timestamp, true)}>{dateLabel(incident.timestamp)}</td><td><button className="icon-button row-open" aria-label={`View ${incident.title}`} onClick={() => onSelect(incident.id)}><ArrowUpRightIcon /></button></td>
    </tr>)}</tbody></table></div> : <EmptyState icon={incidents.length ? <Search size={25} /> : <Radio size={25} />} title={incidents.length ? 'No matching events' : 'Your next event starts here'} action={incidents.length ? <button className="button secondary" onClick={() => { setSearch(''); setSeverity('All'); onQueryChange?.(''); onSeverityChange?.('All'); }}>Reset filters</button> : <button className="button secondary" onClick={onAnalyze}>Analyze your first log <ArrowRight size={14} /></button>}>{incidents.length ? 'Try another search or a different severity.' : 'Analyze a security log to see its risk, context, and recommended next steps.'}</EmptyState>}
    <div className="table-footer"><span>{filtered.length ? `Showing ${currentPage * size + 1}–${Math.min((currentPage + 1) * size, filtered.length)} of ${filtered.length} events` : 'No events to display'}</span>{compact ? <span>Click an event to investigate <ArrowRight size={12} /></span> : <div className="pagination"><button className="icon-button" aria-label="Previous page" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}><ChevronLeft size={16} /></button><span>Page {currentPage + 1} of {last + 1}</span><button className="icon-button" aria-label="Next page" disabled={currentPage >= last} onClick={() => setPage(currentPage + 1)}><ChevronRight size={16} /></button></div>}</div>
  </section>;
}
function ArrowUpRightIcon() { return <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="M7 17 17 7M7 7h10v10" /></svg>; }
