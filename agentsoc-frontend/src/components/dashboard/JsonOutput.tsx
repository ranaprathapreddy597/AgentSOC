import { useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDown, Check, Copy, Download, Search } from 'lucide-react';
import { downloadFile } from '../../lib/api';

export function JsonOutput({ value, filename, label, searchable = false }: { value: unknown; filename: string; label: string; searchable?: boolean }) {
  const [query, setQuery] = useState('');
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const code = useRef<HTMLPreElement>(null);
  const matchIndex = useRef(0);
  const inputId = useId();
  const json = JSON.stringify(value, null, 2) ?? 'null';
  const needle = query.trim().toLowerCase();
  const parts: ReactNode[] = [];
  let position = 0;
  let matches = 0;
  if (needle.length >= 2) {
    const lower = json.toLowerCase();
    let found = lower.indexOf(needle);
    while (found !== -1 && matches < 1000) {
      parts.push(json.slice(position, found));
      parts.push(<mark key={found}>{json.slice(found, found + needle.length)}</mark>);
      position = found + needle.length;
      matches++;
      found = lower.indexOf(needle, position);
    }
  }
  parts.push(json.slice(position));
  const nextMatch = () => {
    const marks = code.current?.querySelectorAll('mark');
    if (!marks?.length) return;
    marks[matchIndex.current % marks.length].scrollIntoView({ block: 'nearest', inline: 'nearest' });
    matchIndex.current++;
  };
  return <div className="json-output"><div className="json-output-toolbar"><span>{label}</span><div><button type="button" className="text-button" aria-label={`Copy ${label}`} onClick={async () => {
    try { await navigator.clipboard.writeText(json); setCopied(true); setError(null); }
    catch { setError('Clipboard access is unavailable. Download this JSON instead.'); }
  }}>{copied ? <Check size={13} /> : <Copy size={13} />}{copied ? 'Copied' : 'Copy'}</button><button type="button" className="text-button" aria-label={`Download ${label}`} onClick={() => downloadFile(json, filename, 'application/json')}><Download size={13} />Download</button></div></div>
    {searchable && <div className="json-search-row"><label className="field-search" htmlFor={inputId}><Search size={14} /><input id={inputId} aria-label={`Search ${label}`} placeholder="Find a field or value…" value={query} maxLength={100} onChange={event => { setQuery(event.target.value); matchIndex.current = 0; }} onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); nextMatch(); } }} /></label><span aria-live="polite">{needle.length >= 2 ? `${matches === 1000 ? '1,000+' : matches} matches` : '2+ characters'}</span><button className="icon-button" aria-label="Next JSON match" disabled={!matches} onClick={nextMatch}><ArrowDown size={15} /></button></div>}
    {error && <p className="form-error json-error" role="alert">{error}</p>}
    <pre ref={code} className="code-block json-code" tabIndex={0} aria-label={label}>{parts}</pre><div className="json-footer">Complete output · {new TextEncoder().encode(json).length.toLocaleString()} bytes</div>
  </div>;
}
