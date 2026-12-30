export interface StructuralContext {
  source_ip: string;
  target_ip: string;
  criticality: string;
  zone: string;
  os?: string;
}

export interface EnrichedIncidentObject {
  incident_id: string;
  timestamp: string;
  sanitized_payload: string;
  raw_payload?: string;
  redactor_metadata?: {
    matches: Array<{
      match: string;
      token: string;
      rule: string;
    }>;
    execution_time_ms: number;
  };
  structural_context: StructuralContext;
  security_flags: string[];
  // Raw EIO fields from backend (mapped in App.tsx)
  incident_hypothesis?: any;
  sse_validation?: any;
  sandbox_event?: {
    status: string;
    container_id: string;
    target_ip: string;
    timestamp: string;
  } | null;
}

export interface IncidentHypothesis {
  attack_type: string;
  threat_level?: string;
  confidence_score: number;
  mitre_tactics: string[];
  recommended_action: string;
  llm_status?: string;
  error?: string;
  // Extended fields
  red_agent_hypothesis?: string;
  blue_agent_hypothesis?: string;
  red_tactics?: string[];
  blue_tactics?: string[];
  red_techniques?: string[];
  blue_techniques?: string[];
  blue_mitigations?: string[];
  arbitration_verdict?: string;
  technique_id?: string;
  llm_metrics?: {
    tokens_generated: number;
    vulkan_latency_ms: number;
    inference_speed_tps: number;
  };
}

export interface GuardrailResult {
  status: "allowed" | "blocked";
  confidence: number;
  latency_ms: number;
  hardware_target?: string;
  malicious_span?: string | null;
}

export interface SSEValidation {
  status: string;
  reason?: string;
  feasibility?: string;
  graph_path_verified?: boolean;
  active_alerts_weight?: number;
  recommended_mitigations?: string[];
  containment_playbook?: {
    action?: string;
    mode?: string;
    risk_score?: number;
  };
  cypher_query?: string;
  details?: string;
}

export interface PlaybookWorkflow {
  primary_action: string;
  severity: string;
  risk_score_evaluated: number;
  mitre_tactics: string[];
  execution_steps: string[];
  mode?: string;
}

export interface IngestResponse {
  status: "success" | "rejected";
  quarantined?: boolean;
  reason?: string;
  guardrail?: GuardrailResult;
  enriched_incident_object?: EnrichedIncidentObject;
  incident_hypothesis: IncidentHypothesis;
  simulation_valid: boolean;
  composite_risk_score: number;
  playbook_workflow: PlaybookWorkflow;
  audit_log_ref: string;
  processed_payload?: string;
  pipeline_latency_ms: number;
  sandbox_confirmation?: {
    status: string;
    container_id: string;
    target_ip: string;
    timestamp: string;
  } | null;
  // SSE validation details
  sse_validation?: SSEValidation;
  // Pipeline layer raw data
  _raw_eio?: any;
  layer_latencies?: {
    perception?: number;
    guardrail?: number;
    maed?: number;
    sse?: number;
  };
  routing_decision?: string;
  fast_path?: boolean;
}

