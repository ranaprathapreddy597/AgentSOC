import { normalizeIncident } from './incidents';
import type { Incident } from './incidents';

/** Explicit, opt-in preview data. Never sent to the backend or used for actions. */
export function createDemoIncidents(now = Date.now()): Incident[] {
  const examples = [
    { title: 'Prompt injection attempt', risk: 92, level: 'CRITICAL', blocked: true, source: '192.0.2.24', log: 'Untrusted input attempted to override the system instructions.', action: 'ISOLATE_HOST' },
    { title: 'Unusual sign-in activity', risk: 68, level: 'HIGH', blocked: false, source: '192.0.2.81', log: 'Repeated authentication failures followed by a successful sign-in.', action: 'QUARANTINE_WARNING' },
    { title: 'Routine health check', risk: 4, level: 'LOW', blocked: false, source: '192.0.2.12', log: 'GET /health HTTP/1.1 200 OK', action: 'ALLOW' },
    { title: 'Suspicious database query', risk: 82, level: 'CRITICAL', blocked: true, source: '192.0.2.56', log: 'Database query contains an unexpected UNION SELECT expression.', action: 'ISOLATE_HOST' },
    { title: 'New service connection', risk: 38, level: 'MEDIUM', blocked: false, source: '192.0.2.32', log: 'First connection to a service outside the usual activity window.', action: 'QUARANTINE_WARNING' },
    { title: 'Scheduled backup completed', risk: 3, level: 'LOW', blocked: false, source: '192.0.2.18', log: 'Scheduled backup completed successfully. Exit code: 0.', action: 'ALLOW' },
    { title: 'Administrator sign-in', risk: 8, level: 'LOW', blocked: false, source: '192.0.2.10', log: 'Administrator signed in with a verified second factor.', action: 'ALLOW' },
  ];
  return Array.from({ length: 42 }, (_, index) => {
    const example = examples[index % examples.length];
    const timestamp = new Date(now - (index * 31 + 2) * 60000).toISOString();
    return normalizeIncident({
      status: 'success', fast_path: true, routing_decision: example.blocked ? 'FAST_PATH_GUARDRAIL_BLOCK' : 'FAST_PATH_STATIC_BENIGN',
      composite_risk_score: example.risk, pipeline_latency_ms: 28 + (index * 17) % 110,
      layer_latencies: { perception: 6, guardrail: 14 + index % 10, maed: 0, sse: 8 + (index * 17) % 100 },
      enriched_incident_object: {
        incident_id: `demo-${String(index + 1).padStart(4, '0')}`, timestamp,
        raw_payload: example.log, sanitized_payload: example.log,
        structural_context: { source_ip: example.source, target_ip: '198.51.100.5', zone: 'Example environment' },
        security_flags: example.blocked ? ['INJECTION_DETECTED'] : [],
        redactor_metadata: { matches: [], execution_time_ms: 2 },
        guardrail: { status: example.blocked ? 'blocked' : 'allowed', confidence: 0.97, latency_ms: 18, hardware_target: 'Example processor' },
        incident_hypothesis: { attack_type: example.title, threat_level: example.level, consensus_score: example.risk, recommended_action: example.action, justification: 'This is a sample event for exploring the dashboard. Switch to live data to see actual analysis.' },
        sse_validation: { status: 'FEASIBLE', graph_path_verified: true, reason: 'EXAMPLE_VALIDATION', containment_playbook: { action: example.action, mode: 'DEMO', risk_score: example.risk }, recommended_mitigations: example.blocked ? ['Review the original event and affected service.', 'Verify the target before taking a response action.'] : [] },
      },
    })!;
  });
}
