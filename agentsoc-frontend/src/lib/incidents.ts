export type JsonObject = Record<string, unknown>;
export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Unknown';
export interface PipelineStage {
  key: string;
  name: string;
  status: 'completed' | 'blocked' | 'skipped' | 'failed' | 'vetoed' | 'unavailable';
  latency: number | null;
  explanation: string;
  output: JsonObject;
}
export interface Isolation {
  status: string;
  target: string | null;
  container: string | null;
  timestamp: string | null;
}
export interface Incident {
  id: string;
  timestamp: string | null;
  title: string;
  source: string | null;
  target: string | null;
  responseTarget: string | null;
  zone: string | null;
  severity: Severity;
  risk: number | null;
  confidence: number | null;
  threat: boolean;
  blocked: boolean;
  needsReview: boolean;
  latency: number | null;
  rawPayload: string | null;
  payload: string | null;
  flags: string[];
  tactics: string[];
  techniques: string[];
  guardrail: { status: string | null; confidence: number | null; latency: number | null; hardware: string | null; span: string | null };
  validation: { status: string | null; reason: string | null; details: string | null; pathVerified: boolean | null; query: string | null };
  action: string | null;
  mode: string | null;
  steps: string[];
  explanation: string | null;
  attacker: string | null;
  defender: string | null;
  verdict: string | null;
  modelStatus: string | null;
  modelError: string | null;
  audit: string | null;
  fastPath: boolean;
  route: string | null;
  latencies: { perception: number | null; guardrail: number | null; maed: number | null; sse: number | null };
  redactions: number | null;
  isolation: Isolation | null;
  stages: PipelineStage[];
  raw: JsonObject;
}

export function object(value: unknown): JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : {};
}
function string(value: unknown): string | null { return typeof value === 'string' && value.trim() ? value : null; }
function number(value: unknown): number | null { return typeof value === 'number' && Number.isFinite(value) ? value : null; }
function strings(value: unknown): string[] { return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []; }
export function evidenceSpan(value: unknown): string | null {
  const text = string(value);
  return text && !['none', 'null', 'n/a'].includes(text.trim().toLowerCase()) ? text : null;
}
function score(value: unknown, max: number): number | null {
  const result = number(value);
  return result !== null && result >= 0 && result <= max ? result : null;
}
export function normalizeIsolation(value: unknown): Isolation | null {
  const data = object(value);
  const status = string(data.status);
  return status ? { status, target: string(data.target_ip), container: string(data.container_id), timestamp: string(data.timestamp) } : null;
}
export function normalizeIncident(value: unknown): Incident | null {
  const data = object(value);
  const eio = object(data.enriched_incident_object);
  const id = string(eio.incident_id);
  if (!id || !['success', 'rejected'].includes(String(data.status))) return null;
  const hypothesis = object(eio.incident_hypothesis ?? data.incident_hypothesis);
  const validation = object(eio.sse_validation ?? data.sse_validation);
  const playbook = object(validation.containment_playbook);
  const workflow = object(data.playbook_workflow);
  const guardrail = object(eio.guardrail ?? data.guardrail);
  const context = object(eio.structural_context);
  const inputContext = object(data.input_context);
  const latencies = object(data.layer_latencies);
  const redactor = object(eio.redactor_metadata);
  const flags = [...new Set(strings(eio.security_flags))];
  const analysisUnavailable = ['offline', 'errored', 'error'].includes(String(hypothesis.llm_status)) || eio.llm_offline_abort === true;
  // The engine returns a sentinel zero when scoring was aborted. That is not a low-risk result.
  const risk = analysisUnavailable || validation.status === 'INFEASIBLE' ? null : score(data.composite_risk_score ?? playbook.risk_score ?? workflow.risk_score_evaluated, 100);
  const consensus = score(hypothesis.consensus_score, 100);
  const confidence = consensus !== null ? consensus / 100 : score(hypothesis.confidence_score ?? hypothesis.maed_consensus_score ?? hypothesis.confidence, 1);
  const blocked = guardrail.status === 'blocked' || data.quarantined === true || data.status === 'rejected';
  const declared = String(hypothesis.threat_level ?? workflow.severity ?? '').toUpperCase();
  const severity: Severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(declared)
    ? (declared[0] + declared.slice(1).toLowerCase()) as Severity
    : risk === null ? 'Unknown' : risk >= 80 ? 'Critical' : risk >= 60 ? 'High' : risk >= 35 ? 'Medium' : 'Low';
  const needsReview = analysisUnavailable || String(playbook.mode).includes('MANUAL');
  const threat = blocked || severity === 'Critical' || severity === 'High' || flags.some(flag => /INJECTION|INTRUSION|STITCHING/.test(flag));
  const stages: PipelineStage[] = [];
  for (const value of Array.isArray(data.pipeline_stages) ? data.pipeline_stages : []) {
    const stage = object(value);
    const key = string(stage.key);
    if (!key || stages.some(item => item.key === key)) continue;
    const status = String(stage.status);
    stages.push({ key, name: string(stage.name) ?? humanize(key), status: ['completed', 'blocked', 'skipped', 'failed', 'vetoed', 'unavailable'].includes(status) ? status as PipelineStage['status'] : 'unavailable', latency: score(stage.latency_ms, Number.MAX_VALUE), explanation: string(stage.explanation) ?? 'No explanation was returned for this layer.', output: object(stage.output) });
  }
  return {
    id, timestamp: string(eio.timestamp), title: string(hypothesis.attack_type) ?? (needsReview ? 'Analysis needs review' : severity !== 'Unknown' ? `${severity} security event` : 'Unclassified event'),
    source: string(inputContext.source_ip ?? context.source_ip), target: string(inputContext.target_ip ?? context.target_ip), responseTarget: string(context.target_ip), zone: string(context.zone),
    severity, risk, confidence, threat, blocked, needsReview,
    latency: score(data.pipeline_latency_ms, Number.MAX_VALUE), rawPayload: string(eio.raw_payload), payload: string(eio.sanitized_payload),
    flags, tactics: [...new Set([...strings(hypothesis.tactics), ...strings(hypothesis.red_tactics), ...strings(hypothesis.mitre_tactics)])],
    techniques: [...new Set([...strings(hypothesis.red_techniques), ...strings(hypothesis.techniques), ...strings(hypothesis.blue_techniques), ...strings(hypothesis.technique_id ? [hypothesis.technique_id] : [])])],
    guardrail: { status: string(guardrail.status), confidence: score(guardrail.confidence, 1), latency: score(guardrail.latency_ms, Number.MAX_VALUE), hardware: string(guardrail.hardware_target), span: evidenceSpan(guardrail.malicious_span) },
    validation: { status: string(validation.status), reason: string(validation.reason), details: string(validation.details), pathVerified: typeof validation.graph_path_verified === 'boolean' ? validation.graph_path_verified : null, query: string(validation.cypher_query) },
    action: string(playbook.action ?? workflow.primary_action ?? hypothesis.recommended_action), mode: string(playbook.mode ?? workflow.mode),
    steps: strings(validation.recommended_mitigations ?? workflow.execution_steps),
    explanation: string(playbook.justification ?? hypothesis.justification), attacker: string(hypothesis.red_agent_hypothesis), defender: string(hypothesis.blue_agent_hypothesis),
    verdict: string(hypothesis.arbitration_verdict), modelStatus: string(hypothesis.llm_status), modelError: string(hypothesis.error),
    audit: string(data.audit_log_ref ?? eio.audit_log_ref), fastPath: data.fast_path === true, route: string(data.routing_decision),
    latencies: { perception: score(latencies.perception, Number.MAX_VALUE), guardrail: score(latencies.guardrail, Number.MAX_VALUE), maed: score(latencies.maed, Number.MAX_VALUE), sse: score(latencies.sse, Number.MAX_VALUE) },
    redactions: Array.isArray(redactor.matches) ? redactor.matches.length : null,
    isolation: normalizeIsolation(data.sandbox_confirmation ?? eio.sandbox_event), stages, raw: data,
  };
}
export function mergeIncidents(current: Incident[], incoming: Incident[]): Incident[] {
  const merged = new Map(current.map(item => [item.id, item]));
  incoming.forEach(item => merged.set(item.id, item));
  return [...merged.values()].sort((a, b) => (Date.parse(b.timestamp ?? '') || 0) - (Date.parse(a.timestamp ?? '') || 0)).slice(0, 500);
}
export function reconcileHistory(current: Incident[], loaded: Incident[], beforeRequest: Incident[]): Incident[] {
  const snapshot = new Map(beforeRequest.map(item => [item.id, item]));
  // Replace stale session history while retaining live events/updates received during the request.
  return mergeIncidents(loaded, current.filter(item => snapshot.get(item.id) !== item));
}
export function eventStatus(incident: Incident): string {
  if (incident.isolation && ['ISOLATED', 'HOST_ISOLATED'].includes(incident.isolation.status)) return 'Isolated';
  if (incident.isolation?.status.startsWith('SIMULATED')) return 'Simulated';
  if (incident.needsReview) return 'Needs review';
  if (incident.blocked) return 'Blocked';
  if (incident.threat) return 'Alert';
  return incident.severity === 'Unknown' ? 'Unclassified' : 'Reviewed';
}
export function canIsolate(incident: Incident): boolean {
  return Boolean(incident.responseTarget && incident.action === 'ISOLATE_HOST' && incident.validation.status === 'FEASIBLE' && !incident.needsReview && !['ISOLATED', 'HOST_ISOLATED'].includes(incident.isolation?.status ?? ''));
}
export function humanize(value: string | null | undefined): string {
  if (!value) return 'Not available';
  const text = value.replace(/_/g, ' ').toLowerCase();
  return text.charAt(0).toUpperCase() + text.slice(1);
}
export function duration(value: number | null): string {
  if (value === null) return '—';
  return value >= 1000 ? `${(value / 1000).toFixed(2)} s` : `${value.toFixed(1)} ms`;
}
export function dateLabel(value: string | null, full = false): string {
  if (!value || !Number.isFinite(Date.parse(value))) return 'Time unavailable';
  return new Date(value).toLocaleString(undefined, full ? { dateStyle: 'medium', timeStyle: 'short' } : { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}
export function filterIncidents(incidents: Incident[], query: string, severity = 'All', cutoff = 0): Incident[] {
  const search = query.trim().toLowerCase();
  return incidents.filter(item => (severity === 'All' || item.severity === severity)
    && (!cutoff || (Date.parse(item.timestamp ?? '') || 0) >= cutoff)
    && (!search || [item.id, item.title, item.source, item.target, item.responseTarget, item.payload, item.severity, ...item.tactics, ...item.flags].some(value => value?.toLowerCase().includes(search))));
}
export function incidentReport(incident: Incident, demo = false): string {
  return `# AgentSOC incident report${demo ? ' — DEMO DATA' : ''}\n\n` + [
    ['Incident', incident.id], ['Time', incident.timestamp], ['Classification', incident.title], ['Severity', incident.severity],
    ['Status', eventStatus(incident)], ['Source', incident.source], ['Log destination', incident.target], ['Response target', incident.responseTarget], ['Risk (0–100)', incident.risk],
    ['Threat confidence', incident.confidence === null ? null : `${(incident.confidence * 100).toFixed(1)}%`], ['Processing time', duration(incident.latency)],
    ['Validation', incident.validation.status], ['Validation reason', incident.validation.reason], ['Action', incident.action], ['Mode', incident.mode],
    ['Isolation result', incident.isolation?.status], ['Audit reference', incident.audit],
  ].map(([label, value]) => `- **${label}:** ${value ?? 'Not available'}`).join('\n') + `\n\n## Analysis\n\n${incident.explanation ?? 'No explanation returned.'}` + (incident.stages.length ? `\n\n## Layer results\n\n${incident.stages.map(stage => `### ${stage.name}\n\n- Status: ${humanize(stage.status)}\n- Time: ${duration(stage.latency)}\n\n${stage.explanation}`).join('\n\n')}` : '') + `\n\n## Recommended steps\n\n${incident.steps.map(step => `- ${step}`).join('\n') || 'No steps returned.'}\n\n## Sanitized log\n\n${incident.payload ?? 'No sanitized log returned.'}\n`;
}
