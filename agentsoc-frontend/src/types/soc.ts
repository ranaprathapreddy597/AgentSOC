export interface StructuralContext {
  source_ip: string;
  target_ip: string;
  criticality: string;
  zone: string;
}

export interface EnrichedIncidentObject {
  incident_id: string;
  timestamp: string;
  sanitized_payload: string;
  structural_context: {
    source_ip: string;
    target_ip: string;
    criticality: string;
    zone: string;
  };
  security_flags: string[];
  // Raw EIO fields from backend (mapped in App.tsx)
  incident_hypothesis?: {
    threat_level?: string;
    suspected_tactic?: string;
    consensus_score?: number;
    maed_consensus_score?: number;
    confidence?: number;
    technique_id?: string;
    recommended_action?: string;
    counterfactual_hypotheses?: string[];
    llm_status?: string;
    red_agent_hypothesis?: string;
    blue_agent_hypothesis?: string;
    red_tactics?: string[];
    blue_tactics?: string[];
    red_techniques?: string[];
    blue_techniques?: string[];
    blue_mitigations?: string[];
    arbitration_verdict?: string;
  };
  sse_validation?: {
    status?: string;
    reason?: string;
    feasibility?: string;
    recommended_mitigations?: string[];
    containment_playbook?: {
      action?: string;
      mode?: string;
      risk_score?: number;
    };
    graph_path_verified?: boolean;
    active_alerts_weight?: number;
  };
  sandbox_event?: {
    status: string;
    container_id: string;
    target_ip: string;
    timestamp: string;
  } | null;
}

export interface IncidentHypothesis {
  attack_type: string;
  confidence_score: number;
  mitre_tactics: string[];
  recommended_action: string;
  llm_status?: string;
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
}

export interface GuardrailResult {
  status: "allowed" | "blocked";
  confidence: number;
  latency_ms: number;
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
}
