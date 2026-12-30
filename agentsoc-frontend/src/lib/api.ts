import { object } from './incidents';

const configured = import.meta.env.VITE_API_URL as string | undefined;
export const API_URL = (configured || `${window.location.protocol}//${window.location.hostname}:8000`).replace(/\/+$/, '');
export const SOCKET_URL = `${API_URL.replace(/^http/, 'ws')}/ws/telemetry`;

export async function apiRequest(path: string, init: RequestInit = {}): Promise<unknown> {
  const response = await fetch(`${API_URL}${path}`, { ...init, signal: init.signal ?? AbortSignal.timeout(15000) });
  const data: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = object(data).detail;
    throw new Error(typeof detail === 'string' ? detail : `Request failed (${response.status}). Please try again.`);
  }
  return data;
}
export function downloadFile(content: string, filename: string, type = 'text/markdown') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
