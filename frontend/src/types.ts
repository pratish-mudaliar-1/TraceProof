export type Role = "analyst" | "reviewer" | "auditor";

export interface UserInfo {
  id: string;
  username: string;
  role: Role;
  expires_at: number;
}

export interface RunSummary {
  id: string;
  scenario: string;
  seed: number;
  state: "ready" | "playing" | "paused" | "finished" | "archived";
  cursor: number;
  virtual_ms: number;
  speed: number;
  created_at: number;
  auto_pause_at_review?: number;
  include_background?: number;
  step_mode?: number;
  packet_count?: number;
  incident_count?: number;
  pending_approvals?: number;
}

export interface ScenarioDef {
  id: string;
  name: string;
  short: string;
  description: string;
  default_step_mode: boolean;
}

export interface ThreatDef {
  id: string;
  scenario_id: string;
  category: string;
  name: string;
  summary: string;
  crypto_verdict: string;
  detector_behavior: string;
  correlation_behavior: string;
  expected_risk: string;
  human_action: string;
}

export interface PacketRow {
  id: number;
  run_id: string;
  channel: string;
  key_hint: string | null;
  received_at: number;
  verdict:
    | "accepted"
    | "bad_signature"
    | "duplicate"
    | "conflict"
    | "unknown_key"
    | "malformed"
    | "wrong_context"
    | "retired_key";
  reason: string;
  raw_bytes: number;
  sig_bytes: number;
}

export interface EventRow {
  id: number;
  run_id: string;
  packet_id: number;
  source_id: string;
  key_id: string;
  event_uid: string;
  seq: number;
  event_ms: number;
  actor: string;
  session_ref: string;
  host: string;
  action: string;
  asset: string;
  details: Record<string, unknown>;
  sha3: string;
}

export interface FindingRow {
  id: number;
  run_id: string;
  event_id: number;
  detector: string;
  version: string;
  score: number | null;
  reason: Record<string, unknown>;
}

export interface RiskFactorItem {
  value: number;
  weight: number;
  contribution: number;
  reason: string;
}

export interface IncidentFactors {
  formula: string;
  disclaimer: string;
  inputs: Record<"A" | "C" | "I" | "S", RiskFactorItem>;
  risk: number;
  severity: "low" | "medium" | "high" | "critical";
  matched_stages: string[];
  missing_stages: string[];
  chain_event_ids: number[];
  chain_packet_ids: number[];
  span_ms: number;
  window_ms: number;
  expired_window_detected: boolean;
  evidence_state: string;
  quarantined_warning_count: number;
  open_gap_count: number;
}

export interface IncidentRow {
  id: string;
  run_id: string;
  case_key: string;
  status: "open" | "review" | "contained" | "monitoring" | "resolved" | "dismissed";
  evidence_state: string;
  risk: number;
  factors: IncidentFactors;
  version: number;
  created_at: number;
  updated_at: number;
}

export interface ResourceRow {
  run_id: string;
  target: string;
  state: string;
  version: number;
}

export interface ApprovalStep {
  action_id: string;
  label: string;
  target: string;
  target_version: number;
  previous_state: string;
  expected_state: string;
  disruption: string;
  rollback_limit: string;
}

export interface ApprovalPlan {
  request_id: string;
  kind: "containment" | "recovery" | "dismissal";
  run_id: string;
  incident_id: string;
  incident_version: number;
  previous_incident_status: string;
  action_ids: string[];
  steps: ApprovalStep[];
  requester_id: string;
  requester_username: string;
  rationale: string;
  evidence_snapshot_digest: string;
  requested_at: number;
  expires_at: number;
}

export interface ApprovalEffect {
  ordinal: number;
  target: string;
  before: { target: string; state: string; version: number };
  after: { target: string; state: string; version: number };
  applied_at: number;
}

export interface ApprovalRow {
  id: string;
  run_id: string;
  incident_id: string;
  case_version: number;
  proposer: string;
  proposer_name?: string;
  reviewer: string | null;
  reviewer_name?: string | null;
  digest: string;
  state: "pending" | "approved" | "rejected" | "expired" | "cancelled" | "stale";
  requested_at: number;
  expires_at: number;
  decided_at: number | null;
  reason: string | null;
  plan: ApprovalPlan;
  effects?: ApprovalEffect[];
}

export interface AlertRow {
  id: string;
  run_id: string;
  incident_id: string | null;
  packet_id: number | null;
  severity: string;
  category: string;
  title: string;
  message: string;
  created_at: number;
}

export interface SourceGapRow {
  id: number;
  run_id: string;
  source_id: string;
  seq_start: number;
  seq_end: number;
  status: "missing" | "filled" | "proven_deleted";
  detected_at: number;
  resolved_at: number | null;
}

export interface RunSnapshot {
  run: RunSummary;
  scheduler: {
    run_id: string;
    auto_pause_at_review: number;
    include_background: number;
    step_mode: number;
    clean_interval_started_at: number | null;
    clean_interval_ms: number;
    pending_followup_count: number;
    health_check_passed: number;
    health_check_at: number | null;
    renewed_alert_triggered: number;
  } | null;
  outbox_cursor: number;
  metrics: {
    attempts: number;
    accepted: number;
    quarantined: number;
    duplicates: number;
    active_cases: number;
    pending_decisions: number;
  };
  packets: PacketRow[];
  events: EventRow[];
  findings: FindingRow[];
  incidents: IncidentRow[];
  resources: ResourceRow[];
  approvals: ApprovalRow[];
  alerts: AlertRow[];
  source_gaps: SourceGapRow[];
  streams: Array<{
    run_id: string;
    source_id: string;
    next_expected_seq: number;
    last_seq: number;
    last_event_ms: number | null;
  }>;
  archive_copies: Array<{
    id: string;
    source_id: string;
    seq: number;
    key_id: string;
    retrieved: number;
  }>;
  model_metadata: {
    id: string;
    version: string;
    seed: number;
    training_rows: number;
    contamination: number;
    feature_names: string[];
    feature_ranges: Record<string, { min: number; max: number; distribution: string }>;
  } | null;
  detector_settings: {
    bulk_read_mb_threshold: number;
    window_ms: number;
    approval_ttl_ms: number;
    monitoring_clean_ms: number;
  } | null;
}

export interface GraphNodeData {
  id: string;
  kind: "actor" | "session" | "host" | "asset" | "event" | "gap";
  label: string;
  verified: boolean;
  event_id?: number;
  packet_id?: number;
  source_id?: string;
  seq?: number;
  action?: string;
  stage?: string | null;
  in_chain?: boolean;
  event_ms?: number;
}

export interface GraphEdgeData {
  source: string;
  target: string;
  kind: string;
  label: string;
  verified: boolean;
  elapsed_ms?: number;
  explanation?: string;
}

export type GraphSelection =
  | { kind: "node"; node: GraphNodeData }
  | { kind: "edge"; edge: GraphEdgeData };

export interface IncidentDetail {
  incident: IncidentRow;
  graph: {
    nodes: GraphNodeData[];
    edges: GraphEdgeData[];
  };
  timeline: Array<EventRow & { findings: FindingRow[] }>;
  evidence: Array<{
    relation: "support" | "context" | "warning";
    packet_id: number;
    channel: string;
    key_hint: string | null;
    verdict: string;
    packet_reason: string;
    received_at: number;
    sig_bytes: number;
    event_id: number | null;
    seq: number | null;
    event_ms: number | null;
    action: string | null;
    asset: string | null;
    sha3: string | null;
  }>;
  versions: Array<{
    version: number;
    evidence_state: string;
    risk: number;
    summary: string;
    created_at: number;
  }>;
  notes: Array<{
    id: string;
    kind: string;
    body: string;
    created_at: number;
    author_name: string;
    author_role: string;
  }>;
  approvals: ApprovalRow[];
  reports: Array<{
    id: string;
    incident_id: string;
    version: number;
    key_id: string;
    created_at: number;
  }>;
}
