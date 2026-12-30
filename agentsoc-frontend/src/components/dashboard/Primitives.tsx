import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { X } from 'lucide-react';
import { eventStatus } from '../../lib/incidents';
import type { Incident, Severity } from '../../lib/incidents';

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge severity-${severity.toLowerCase()}`}><i />{severity}</span>;
}
export function StatusBadge({ incident }: { incident: Incident }) {
  const label = eventStatus(incident);
  return <span className={`event-status status-${label.toLowerCase().replace(/ /g, '-')}`}><i />{label}</span>;
}
export function EmptyState({ icon, title, children, action }: { icon: ReactNode; title: string; children: ReactNode; action?: ReactNode }) {
  return <div className="empty-state"><div className="empty-icon">{icon}</div><h3>{title}</h3><p>{children}</p>{action}</div>;
}
export function Modal({ title, children, onClose, drawer = false, description }: { title: string; children: ReactNode; onClose: () => void; drawer?: boolean; description?: string }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    const previousFocus = document.activeElement as HTMLElement | null;
    dialog?.showModal();
    const before = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => { dialog?.close(); document.body.style.overflow = before; previousFocus?.focus(); };
  }, []);
  return <dialog ref={ref} className={drawer ? 'modal drawer' : 'modal'} aria-labelledby="dialog-title" onCancel={event => { event.preventDefault(); onClose(); }} onClick={event => { if (event.target === event.currentTarget) onClose(); }}>
    <div className="modal-inner"><div className="modal-header"><div><span className="eyebrow">AGENTSOC WORKSPACE</span><h2 id="dialog-title">{title}</h2>{description && <p>{description}</p>}</div><button className="icon-button" aria-label="Close dialog" onClick={onClose}><X size={19} /></button></div>{children}</div>
  </dialog>;
}
