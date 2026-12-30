import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canIsolate, eventStatus, filterIncidents, incidentReport, mergeIncidents, normalizeIncident, reconcileHistory } from '../src/lib/incidents.ts';
import { LOG_EXAMPLES } from '../src/lib/logExamples.ts';

const record = (id = 'incident-1', extras: Record<string, unknown> = {}) => ({
  status: 'success', composite_risk_score: 0, pipeline_latency_ms: 0,
  enriched_incident_object: { incident_id: id, timestamp: '2026-10-27T10:00:00Z', structural_context: { source_ip: '10.0.0.1', target_ip: '10.0.0.5' }, ...extras },
});

test('missing fields stay unknown instead of inventing threats, measurements, or actions', () => {
  const item = normalizeIncident({ status: 'success', enriched_incident_object: { incident_id: 'minimal' } })!;
  assert.equal(item.risk, null); assert.equal(item.confidence, null); assert.equal(item.latency, null);
  assert.equal(item.target, null); assert.equal(item.action, null); assert.equal(item.guardrail.confidence, null);
  assert.equal(item.validation.pathVerified, null); assert.equal(item.timestamp, null);
  assert.equal(item.threat, false); assert.equal(item.severity, 'Unknown');
  assert.deepEqual(item.tactics, []); assert.deepEqual(item.steps, []);
});
test('preserves zero measurements and converts only declared percentage confidence', () => {
  const item = normalizeIncident(record('zero', { incident_hypothesis: { consensus_score: 5 } }))!;
  assert.equal(item.risk, 0); assert.equal(item.latency, 0); assert.equal(item.confidence, 0.05);
  assert.equal(item.threat, false); assert.equal(eventStatus(item), 'Reviewed');
});
test('a benign fast route never becomes a fabricated prompt injection', () => {
  const item = normalizeIncident({ ...record('benign', { guardrail: { status: 'allowed', confidence: 1 }, incident_hypothesis: { attack_type: 'Benign Administrative Flow', threat_level: 'LOW', consensus_score: 5, recommended_action: 'ALLOW' } }), fast_path: true })!;
  assert.equal(item.title, 'Benign Administrative Flow'); assert.equal(item.blocked, false);
  assert.equal(item.threat, false); assert.equal(item.attacker, null); assert.deepEqual(item.techniques, []);
});
test('keeps failed validation and offline analysis visible and prevents isolation', () => {
  const item = normalizeIncident(record('offline', { llm_offline_abort: true, incident_hypothesis: { llm_status: 'offline' }, sse_validation: { status: 'INFEASIBLE', graph_path_verified: false, containment_playbook: { action: 'NONE', mode: 'OFFLINE' } } }))!;
  assert.equal(item.validation.status, 'INFEASIBLE'); assert.equal(item.validation.pathVerified, false);
  assert.equal(item.risk, null); assert.equal(item.severity, 'Unknown');
  assert.equal(eventStatus(item), 'Needs review'); assert.equal(canIsolate(item), false);
});
test('accepts only valid completed incident messages', () => {
  for (const value of [null, '', [], { status: 'acknowledged' }, { status: 'ACCEPTED', incident_id: 'queued' }, { status: 'success', enriched_incident_object: {} }]) assert.equal(normalizeIncident(value), null);
});
test('does not misreport a simulation as real isolation', () => {
  const item = normalizeIncident(record('sim', { sandbox_event: { status: 'SIMULATED_ISOLATION', target_ip: '10.0.0.5' } }))!;
  assert.equal(eventStatus(item), 'Simulated');
  assert.match(incidentReport(item), /SIMULATED_ISOLATION/);
});
test('isolation requires the exact validated action, a known target, and no review requirement', () => {
  const item = normalizeIncident(record('approved', { sse_validation: { status: 'FEASIBLE', containment_playbook: { action: 'ISOLATE_HOST', mode: 'AUTONOMOUS' } } }))!;
  assert.equal(canIsolate(item), true);
  assert.equal(canIsolate({ ...item, responseTarget: null }), false);
  assert.equal(canIsolate({ ...item, needsReview: true }), false);
  assert.equal(canIsolate({ ...item, isolation: { status: 'ISOLATED', target: item.target, container: 'abc', timestamp: null } }), false);
});
test('deduplicates HTTP and websocket delivery, updates by ID, and orders by timestamp', () => {
  const original = normalizeIncident(record())!;
  const newer = normalizeIncident(record('newer', { timestamp: '2026-10-27T11:00:00Z' }))!;
  const updated = { ...original, title: 'Updated details' };
  const merged = mergeIncidents([original, newer], [updated]);
  assert.equal(merged.length, 2); assert.equal(merged[0].id, 'newer'); assert.equal(merged[1].title, 'Updated details');
});
test('filters by source, ID, flags, severity, and selected time period', () => {
  const item = normalizeIncident(record('event-abc', { security_flags: ['INJECTION_DETECTED'], incident_hypothesis: { threat_level: 'HIGH' } }))!;
  assert.equal(filterIncidents([item], 'EVENT-ABC', 'High').length, 1);
  assert.equal(filterIncidents([item], '10.0.0.1').length, 1);
  assert.equal(filterIncidents([item], 'injection').length, 1);
  assert.equal(filterIncidents([item], '', 'Low').length, 0);
  assert.equal(filterIncidents([item], '', 'All', Date.parse('2026-10-28')).length, 0);
});
test('reports contain the shown data and mark demo exports', () => {
  const item = normalizeIncident({ status: 'success', enriched_incident_object: { incident_id: 'report' } })!;
  const report = incidentReport(item, true);
  assert.match(report, /DEMO DATA/); assert.match(report, /Not available/);
  assert.doesNotMatch(report, /WORM-S3|98\.42|ISOLATE_HOST/);
});

test('refresh removes history from a restarted backend without losing concurrent live events', () => {
  const stale = normalizeIncident(record('old-session'))!;
  const live = normalizeIncident(record('new-live-event'))!;
  assert.deepEqual(reconcileHistory([stale], [], [stale]), []);
  assert.deepEqual(reconcileHistory([live, stale], [], [stale]).map(item => item.id), ['new-live-event']);
});

test('refresh preserves a newer live update to an existing incident', () => {
  const original = normalizeIncident(record('updated-event'))!;
  const updated = { ...original, title: 'Newer live evidence' };
  assert.equal(reconcileHistory([updated], [original], [original])[0].title, 'Newer live evidence');
});

test('keeps the submitted log destination separate from the validated response target', () => {
  const item = normalizeIncident({ ...record('different-target', { structural_context: { source_ip: '192.0.2.1', target_ip: '192.0.2.1' } }), input_context: { source_ip: '192.0.2.1', target_ip: '10.0.0.5' } })!;
  assert.equal(item.target, '10.0.0.5'); assert.equal(item.responseTarget, '192.0.2.1');
  assert.match(incidentReport(item), /Log destination:\*\* 10\.0\.0\.5/);
  assert.match(incidentReport(item), /Response target:\*\* 192\.0\.2\.1/);
});

test('preserves real layer outputs and normalizes missing or unknown stage fields', () => {
  const output = { guardrail: { confidence: 0, status: 'allowed' }, extra_backend_field: { preserved: true } };
  const item = normalizeIncident({ ...record(), pipeline_stages: [
    { key: 'guardrail', name: 'Input safety', status: 'completed', latency_ms: 0, explanation: 'Actual detector output.', output },
    { key: 'guardrail', status: 'failed' }, { key: 'analysis', status: 'unexpected', latency_ms: -2 }, {}, null,
  ] })!;
  assert.equal(item.stages.length, 2); assert.equal(item.stages[0].latency, 0);
  assert.deepEqual(item.stages[0].output, output); assert.equal(item.stages[1].status, 'unavailable');
  assert.equal(item.stages[1].latency, null);
  const report = incidentReport(item);
  assert.match(report, /## Layer results/); assert.match(report, /Actual detector output\./);
});

test('older events do not get invented layer snapshots', () => {
  assert.deepEqual(normalizeIncident(record())!.stages, []);
});

test('the example library includes two new AI investigations and a critical attack scenario', () => {
  const credential = LOG_EXAMPLES.find(item => item.name === 'Credential theft')!;
  const lateral = LOG_EXAMPLES.find(item => item.name === 'Lateral movement')!;
  const critical = LOG_EXAMPLES.find(item => item.path === 'Critical scenario')!;
  assert.equal(credential.path, 'AI analysis'); assert.equal(lateral.path, 'AI analysis');
  assert.match(credential.log, /mimikatz|lsass/); assert.match(lateral.log, /psexec|wmic/);
  assert.match(critical.log, /vssadmin delete shadows/); assert.match(critical.log, /ransomware/i);
  assert.equal(new Set(LOG_EXAMPLES.map(item => item.name)).size, LOG_EXAMPLES.length);
});

test('a missing attack name uses the known severity and does not flag a literal None span', () => {
  const item = normalizeIncident(record('critical', { incident_hypothesis: { threat_level: 'CRITICAL' }, guardrail: { status: 'allowed', malicious_span: 'None' } }))!;
  assert.equal(item.title, 'Critical security event'); assert.equal(item.guardrail.span, null);
  assert.equal(item.raw.enriched_incident_object && (item.raw.enriched_incident_object as Record<string, unknown>).guardrail && ((item.raw.enriched_incident_object as Record<string, unknown>).guardrail as Record<string, unknown>).malicious_span, 'None');
});
