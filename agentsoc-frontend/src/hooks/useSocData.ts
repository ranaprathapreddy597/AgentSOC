import { useCallback, useEffect, useRef, useState } from 'react';
import { apiRequest, SOCKET_URL } from '../lib/api';
import { mergeIncidents, normalizeIncident, object, reconcileHistory } from '../lib/incidents';
import type { Incident } from '../lib/incidents';

export type Connection = 'connecting' | 'online' | 'offline';

export function useSocData() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [connection, setConnection] = useState<Connection>('connecting');
  const [model, setModel] = useState<Connection>('connecting');
  const [stream, setStream] = useState<Connection>('connecting');
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const inFlight = useRef(false);
  const submitController = useRef<AbortController | null>(null);
  const latestIncidents = useRef<Incident[]>([]);
  useEffect(() => { latestIncidents.current = incidents; }, [incidents]);

  const addIncidents = useCallback((incoming: Incident[]) => {
    setIncidents(previous => mergeIncidents(previous, incoming));
  }, []);

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let attempt = 0;
    const controller = new AbortController();
    async function history() {
      const beforeRequest = latestIncidents.current;
      try {
        const data = object(await apiRequest('/api/incidents?limit=500', { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]) }));
        const items = Array.isArray(data.incidents) ? data.incidents : [];
        if (!disposed) {
          const loaded = items.map(normalizeIncident).filter((item): item is Incident => item !== null);
          setIncidents(current => reconcileHistory(current, loaded, beforeRequest));
          setError(previous => previous?.startsWith('Recent events could not be loaded.') ? null : previous);
        }
      } catch (error) {
        if (!disposed && !(error instanceof DOMException && error.name === 'AbortError')) {
          setError('Recent events could not be loaded. Check that the backend is running and try Refresh.');
        }
      }
    }
    async function health() {
      const results = await Promise.allSettled([apiRequest('/', { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(4000)]) }), apiRequest('/status/llm', { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(4000)]) })]);
      if (disposed) return;
      setConnection(results[0].status === 'fulfilled' && object(results[0].value).status === 'ONLINE' ? 'online' : 'offline');
      setModel(results[1].status === 'fulfilled' && object(results[1].value).status === 'online' ? 'online' : 'offline');
    }
    function connect() {
      if (disposed) return;
      setStream('connecting');
      socket = new WebSocket(SOCKET_URL);
      socket.onopen = () => { if (!disposed) { setStream('online'); attempt = 0; void history(); } };
      socket.onmessage = event => {
        if (disposed) return;
        try {
          const incident = normalizeIncident(JSON.parse(event.data));
          if (incident) addIncidents([incident]);
        } catch { /* Ignore malformed messages; the next valid event remains usable. */ }
      };
      socket.onclose = () => {
        if (disposed) return;
        setStream('offline');
        retry = setTimeout(connect, Math.min(30000, 2500 * 2 ** Math.min(attempt++, 4)));
      };
      socket.onerror = () => socket?.close();
    }
    void Promise.allSettled([health(), history()]).then(() => { if (!disposed) setRefreshing(false); });
    connect();
    const poll = setInterval(health, 15000);
    return () => { disposed = true; controller.abort(); clearInterval(poll); clearTimeout(retry); socket?.close(); };
  }, [revision, addIncidents]);

  useEffect(() => () => submitController.current?.abort(), []);

  const refresh = useCallback(() => {
    setRefreshing(true);
    setError(null);
    setRevision(value => value + 1);
  }, []);

  const analyze = async (log: string, source: string, target: string): Promise<Incident | null> => {
    if (inFlight.current) return null;
    inFlight.current = true;
    setLoading(true);
    setError(null);
    const controller = new AbortController();
    submitController.current = controller;
    try {
      const data = await apiRequest('/ingest', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Cryptographic-Nonce': crypto.randomUUID(), 'X-Ed25519-Signature': 'mock_frontend_signature_001122334455' },
        body: JSON.stringify({ log, source_ip: source, target_ip: target, sync_execution: true }),
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(120000)]),
      });
      const incident = normalizeIncident(data);
      if (!incident) throw new Error('The backend returned no completed analysis. Check the backend logs and try again.');
      addIncidents([incident]);
      return incident;
    } catch (error) {
      if (!controller.signal.aborted) setError(error instanceof Error && error.name === 'TimeoutError' ? 'Analysis timed out. Check the model service before trying again.' : error instanceof Error ? error.message : 'Could not analyze this log. Please try again.');
      return null;
    } finally { inFlight.current = false; setLoading(false); submitController.current = null; }
  };
  return { incidents, connection, model, stream, loading, refreshing, error, setError, refresh, analyze, addIncidents };
}
