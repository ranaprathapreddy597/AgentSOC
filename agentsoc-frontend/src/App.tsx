import { useEffect, useMemo, useState } from 'react';
import { ArrowDownToLine, ArrowRight, BookOpen, CalendarDays, Check, ChevronRight, CircleHelp, FlaskConical, LayoutDashboard, List, LoaderCircle, LockKeyhole, Menu, Moon, Plus, Radio, RefreshCw, ScanLine, Search, Shield, ShieldAlert, ShieldCheck, Sun, TriangleAlert, X, Zap } from 'lucide-react';
import { useSocData } from './hooks/useSocData';
import type { Connection } from './hooks/useSocData';
import { createDemoIncidents } from './lib/demo';
import { duration, filterIncidents } from './lib/incidents';
import type { Incident } from './lib/incidents';
import { downloadFile } from './lib/api';
import { ActivityChart, SeverityChart } from './components/dashboard/Charts';
import { EventTable } from './components/dashboard/EventTable';
import { AnalyzeForm } from './components/dashboard/AnalyzeForm';
import { IncidentDetails } from './components/dashboard/IncidentDetails';
import { Modal } from './components/dashboard/Primitives';

type View = 'overview' | 'events' | 'analyze';
const views = { overview: 'Overview', events: 'Events', analyze: 'Analyze log' };
function initialTheme() { try { return localStorage.getItem('agentsoc-theme') === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } }
function initialView(): View { const hash = window.location.hash.slice(1); return Object.hasOwn(views, hash) ? hash as View : 'overview'; }

export function App() {
  const soc = useSocData();
  const [view, setView] = useState<View>(initialView);
  const [theme, setTheme] = useState(initialTheme);
  const [range, setRange] = useState('24h');
  const [query, setQuery] = useState('');
  const [eventSeverity, setEventSeverity] = useState('All');
  const [selected, setSelected] = useState<string | null>(null);
  const [demo, setDemo] = useState<Incident[] | null>(null);
  const [help, setHelp] = useState(false);
  const [lastAnalyzedId, setLastAnalyzedId] = useState<string | null>(null);
  const [mobileNav, setMobileNav] = useState(false);
  const [now, setNow] = useState(Date.now);

  useEffect(() => { document.documentElement.dataset.theme = theme; try { localStorage.setItem('agentsoc-theme', theme); } catch { /* Storage is optional. */ } }, [theme]);
  useEffect(() => { const tick = setInterval(() => setNow(Date.now()), 60000); const onHash = () => setView(initialView()); window.addEventListener('hashchange', onHash); return () => { clearInterval(tick); window.removeEventListener('hashchange', onHash); }; }, []);
  const navigate = (next: View) => { setView(next); window.location.hash = next; setMobileNav(false); setQuery(''); window.scrollTo({ top: 0, behavior: 'instant' }); };
  useEffect(() => { window.scrollTo({ top: 0, behavior: 'instant' }); }, [view]);
  useEffect(() => {
    if (!mobileNav) return;
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') setMobileNav(false); };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [mobileNav]);
  const all = demo ?? soc.incidents;
  const cutoff = range === '24h' ? now - 86400000 : range === '7d' ? now - 7 * 86400000 : 0;
  const period = useMemo(() => filterIncidents(all, '', 'All', cutoff), [all, cutoff]);
  const filtered = useMemo(() => filterIncidents(period, query, eventSeverity), [period, query, eventSeverity]);
  const active = all.find(item => item.id === selected) ?? null;
  const threats = period.filter(item => item.threat).length;
  const blocked = period.filter(item => item.blocked).length;
  const timings = period.flatMap(item => item.latency === null ? [] : [item.latency]);
  const average = timings.length ? timings.reduce((sum, value) => sum + value, 0) / timings.length : null;
  const chartStart = cutoff || Math.min(now - 3600000, ...period.map(item => Date.parse(item.timestamp ?? '')).filter(Number.isFinite));
  const exportEvents = () => downloadFile(JSON.stringify({ exported_at: new Date().toISOString(), demo: Boolean(demo), period: range, events: filtered.map(item => item.raw) }, null, 2), `agentsoc-${demo ? 'demo-' : ''}events.json`, 'application/json');
  const onAnalyze = async (log: string, source: string, target: string) => { const result = await soc.analyze(log, source, target); if (result) { setDemo(null); setSelected(result.id); setLastAnalyzedId(result.id); setNow(Date.now()); } return result; };

  return <div className="app-shell"><a className="skip-link" href="#main-content" onClick={event => { event.preventDefault(); document.getElementById('main-content')?.focus(); }}>Skip to content</a>
    {mobileNav && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    <aside className={`sidebar ${mobileNav ? 'nav-open' : ''}`}><a className="brand" href="#overview" onClick={() => navigate('overview')}><span className="brand-symbol"><Shield size={22} strokeWidth={1.7} /><i /></span><span>Agent<span className="brand-light">SOC</span><small>SECURITY WORKSPACE</small></span></a><div className="workspace-switch"><span className="workspace-monogram">A</span><div>Local workspace<small>Your security, in focus</small></div><LockKeyhole size={13} /></div>
      <span className="nav-label">WORKSPACE</span><nav aria-label="Main navigation">{([
        { id: 'overview', icon: <LayoutDashboard size={18} />, label: 'Overview' }, { id: 'events', icon: <List size={18} />, label: 'Events' }, { id: 'analyze', icon: <ScanLine size={18} />, label: 'Analyze log' },
      ] as const).map(item => <a key={item.id} href={`#${item.id}`} onClick={() => navigate(item.id)} className={`nav-item ${view === item.id ? 'active' : ''}`} aria-current={view === item.id ? 'page' : undefined}>{item.icon}<span>{item.label}</span>{item.id === 'events' && <span className="nav-count">{all.length}</span>}{view === item.id && item.id !== 'events' && <span className="nav-active-dot" />}</a>)}</nav>
      <div className="sidebar-bottom"><div className="services-heading"><span>CONNECTIONS</span><button className="icon-button" title="Refresh connections" aria-label="Refresh connections" onClick={soc.refresh}><RefreshCw size={12} className={soc.refreshing ? 'spin' : ''} /></button></div><Service label="Backend" state={soc.connection} /><Service label="Event stream" state={soc.stream} /><Service label="AI model" state={soc.model} /><div className="sidebar-bottom-links"><button onClick={() => setHelp(true)}><CircleHelp size={16} />Quick guide</button><span>v2.0</span></div><div className="workspace-profile"><div>A</div><span>Local workspace<small>AgentSOC security operations</small></span><ShieldCheck size={16} /></div></div>
    </aside>
    <div className="main-shell"><header className="topbar"><div className="breadcrumbs"><button className="icon-button menu-toggle" aria-label="Open navigation" aria-expanded={mobileNav} onClick={() => setMobileNav(!mobileNav)}><Menu size={20} /></button><span>Workspace</span><ChevronRight size={13} /><strong>{views[view]}</strong></div><div className="topbar-actions"><label className="global-search"><Search size={15} /><input type="search" aria-label="Search workspace events" placeholder="Search events…" value={query} onChange={event => { setQuery(event.target.value); setView('events'); window.location.hash = 'events'; }} /><span className="search-hint">Search</span></label><span className="topbar-divider" /><button className="icon-button" aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`} onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button><span className="avatar-button workspace-avatar" aria-label="Local workspace" title="Local workspace">A</span></div></header>
    <main id="main-content" tabIndex={-1} className="main-content"><div className="page-heading"><div><div className="page-eyebrow"><span className={`dot ${demo ? 'amber' : soc.stream === 'online' ? 'mint live-dot' : 'slate'}`} />{demo ? 'DEMO WORKSPACE' : soc.stream === 'online' ? 'LIVE WORKSPACE' : 'YOUR SECURITY WORKSPACE'}</div><h1>{view === 'overview' ? 'Security overview' : view === 'events' ? 'Every event. A clearer picture.' : 'Understand your next signal.'}</h1><p>{view === 'overview' ? 'Everything you need to see. Clarity to take the next step.' : view === 'events' ? 'Follow the activity. Find what matters. Open an event to investigate.' : 'Paste a log. Get the context, risk, and a clear path forward.'}</p></div><div className="page-actions">{view !== 'analyze' && <><label className="select-wrap range-select"><CalendarDays size={15} /><select aria-label="Event time range" value={range} onChange={event => { setRange(event.target.value); setNow(Date.now()); }}><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All recorded</option></select></label><button className="button primary" onClick={() => navigate('analyze')}><Plus size={17} />Analyze log</button></>}</div></div>
      {demo ? <div className="notice demo-notice"><FlaskConical size={17} /><p><strong>You’re exploring demo data.</strong> These sample events are separate from your live workspace.</p><button className="text-button" onClick={() => { setDemo(null); setSelected(null); }}>Return to live <ArrowRight size={13} /></button></div> : soc.connection === 'offline' ? <div className="notice warning connection-notice"><TriangleAlert size={17} /><p><strong>Backend is offline.</strong> Start your local AgentSOC service to receive events and analyze logs.</p><button className="text-button" onClick={soc.refresh}>{soc.refreshing ? <LoaderCircle className="spin" size={13} /> : <RefreshCw size={13} />}Retry connection</button></div> : soc.connection === 'online' && soc.model === 'offline' && <div className="notice warning"><TriangleAlert size={17} /><p><strong>AI model is unavailable.</strong> Fast checks can still run. Events that need AI analysis will require review.</p></div>}
      {soc.error && !demo && soc.connection !== 'offline' && <div className="notice error" role="alert"><TriangleAlert size={17} /><p>{soc.error}</p><button className="icon-button" aria-label="Dismiss error" onClick={() => soc.setError(null)}><X size={16} /></button></div>}
      {view === 'overview' && <div className="view-content"><div className="metrics-grid">{[
        { label: 'Total events', value: String(period.length), icon: <Radio size={19} />, className: 'mint', sub: 'Events in the selected period', data: period },
        { label: 'Threats detected', value: String(threats), icon: <ShieldAlert size={19} />, className: 'coral', sub: 'Flagged or high-severity events', data: period.filter(item => item.threat) },
        { label: 'Unsafe inputs blocked', value: String(blocked), icon: <ShieldCheck size={19} />, className: 'blue', sub: 'Blocked or quarantined payloads', data: period.filter(item => item.blocked) },
        { label: 'Avg. processing time', value: duration(average), icon: <Zap size={19} />, className: 'lavender', sub: `${timings.length} measured event${timings.length === 1 ? '' : 's'}`, data: period },
      ].map(metric => <section className="metric-card" key={metric.label}><div className="metric-top"><h2>{metric.label}</h2><span className={`metric-icon ${metric.className}`}>{metric.icon}</span></div><div className="metric-middle"><strong>{metric.value}</strong><MiniBars incidents={metric.data} start={chartStart} end={now} color={metric.className} measureLatency={metric.label === 'Avg. processing time'} /></div><p>{metric.sub}</p></section>)}</div>
        <div className="charts-grid"><ActivityChart incidents={period} start={chartStart} end={now} /><SeverityChart incidents={period} /></div><EventTable key={`overview-${range}`} incidents={period} compact onSelect={setSelected} onAnalyze={() => navigate('analyze')} onViewAll={() => navigate('events')} />
      </div>}
      {view === 'events' && <div className="view-content"><div className="events-summary"><span><i className="dot mint" />{filtered.length} {filtered.length === 1 ? 'event' : 'events'} in this view{query && <button className="clear-search" onClick={() => setQuery('')}>Clear search <X size={12} /></button>}</span><button className="button secondary" disabled={!filtered.length} onClick={exportEvents}><ArrowDownToLine size={14} />Export events</button></div><EventTable key={`events-${range}`} incidents={period} onSelect={setSelected} onAnalyze={() => navigate('analyze')} query={query} onQueryChange={setQuery} severity={eventSeverity} onSeverityChange={setEventSeverity} /></div>}
      {view === 'analyze' && <div className="view-content"><AnalyzeForm loading={soc.loading} connection={soc.connection} onAnalyze={onAnalyze} lastResult={soc.incidents.find(item => item.id === lastAnalyzedId) ?? null} onViewResult={() => setSelected(lastAnalyzedId)} /></div>}
      <footer className="page-footer"><span><Shield size={13} />AgentSOC <i />Security with clarity.</span><div><button onClick={() => { setDemo(demo ? null : createDemoIncidents()); setSelected(null); setNow(Date.now()); navigate('overview'); }}><FlaskConical size={13} />{demo ? 'Exit demo' : 'Preview demo'}</button><button className={soc.refreshing ? 'refresh-active' : ''} onClick={soc.refresh}><RefreshCw size={12} className={soc.refreshing ? 'spin' : ''} />Refresh</button></div></footer>
    </main></div>
    {active && <IncidentDetails key={`${demo ? 'demo' : 'live'}-${active.id}`} incident={active} demo={Boolean(demo)} connected={soc.connection === 'online'} onClose={() => setSelected(null)} onUpdate={incident => soc.addIncidents([incident])} />}
    {help && <Modal title="A clearer security workspace" description="A few things to help you get started." onClose={() => setHelp(false)}><div className="help-content">{[{ icon: <LayoutDashboard size={19} />, title: 'Start with the overview', text: 'See recorded events, threats, blocked inputs, and average processing time. Change the date range to focus the view.' }, { icon: <Search size={19} />, title: 'Find the event that matters', text: 'Search by event name, address, or incident ID. Filter severity and open any event for evidence, analysis, and response details.' }, { icon: <ScanLine size={19} />, title: 'Analyze a log', text: 'Paste a log or choose an example. Your connected backend processes it, then opens the completed result.' }, { icon: <Check size={19} />, title: 'Trust the details', text: 'Missing results are shown as unavailable. Simulations are labeled, and isolation requires a confirmed response and your review.' }].map(item => <div className="help-item" key={item.title}><span>{item.icon}</span><div><h3>{item.title}</h3><p>{item.text}</p></div></div>)}<div className="notice neutral"><BookOpen size={17} /><p>History includes up to 500 events held by the running backend. Restarting the backend clears its in-memory history. Demo data is optional and never triggers response actions.</p></div><p className="form-hint">All times use your device’s local timezone. Reports include only the data returned for the selected event.</p><button className="button primary" onClick={() => setHelp(false)}>Got it <ArrowRight size={14} /></button></div></Modal>}
  </div>;
}
function Service({ label, state }: { label: string; state: Connection }) { return <div className="service-row"><span>{label}</span><span><i className={`dot ${state === 'online' ? 'mint' : state === 'connecting' ? 'amber' : 'slate'}`} />{state === 'online' ? 'Connected' : state === 'connecting' ? 'Connecting' : 'Offline'}</span></div>; }
function MiniBars({ incidents, start, end, color, measureLatency = false }: { incidents: Incident[]; start: number; end: number; color: string; measureLatency?: boolean }) {
  const values = Array.from({ length: 12 }, (_, index) => { const bucket = incidents.filter(item => { const time = Date.parse(item.timestamp ?? ''); return time >= start + (end - start) * index / 12 && time < start + (end - start) * (index + 1) / 12; }); const timings = bucket.flatMap(item => item.latency === null ? [] : [item.latency]); return measureLatency ? timings.reduce((sum, value) => sum + value, 0) / Math.max(1, timings.length) : bucket.length; });
  const max = Math.max(1, ...values);
  return <div className={`mini-bars ${color}`} aria-hidden="true">{values.map((value, index) => <i key={index} style={{ height: `${Math.max(3, value / max * 32)}px`, opacity: value ? 0.35 + value / max * 0.5 : 0.12 }} />)}</div>;
}
export default App;
