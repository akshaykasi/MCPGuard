export type RoleName = "administrator" | "security_analyst" | "developer" | "viewer";
export type Severity = "low" | "medium" | "high" | "critical";
export type RiskLevel = "low" | "medium" | "high" | "critical";
export type Decision = "allow" | "block" | "require_approval";
export type PolicyAction = "allow" | "block" | "require_approval" | "monitor";
export type DataOrigin = "live" | "security_lab" | "demo" | "evaluation" | "benchmark";

export interface Pagination {
  total: number;
  page: number;
  page_size: number;
  pages: number;
  has_next: boolean;
  has_previous: boolean;
}

export interface Paginated<T> {
  items: T[];
  pagination: Pagination;
}

export interface Role {
  id: string;
  name: RoleName;
  description: string;
  permissions: string[];
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: RoleName;
  role_description: string;
  permissions: string[];
  is_active: boolean;
  created_at: string | null;
  last_login_at: string | null;
}

export interface Client {
  id: string;
  name: string;
  client_id: string;
  api_key_prefix: string;
  description: string;
  role: RoleName;
  is_active: boolean;
  created_at: string | null;
  last_seen_at: string | null;
}

export interface ClientCreated {
  client: Client;
  api_key: string;
  warning: string;
}

export interface ToolBaseline {
  fingerprint: string;
  approved_at: string | null;
  is_active: boolean;
}

export interface ArgumentRestrictions {
  forbidden_patterns?: Array<{ label: string; regex: string }>;
  deny_argument_names?: string[];
  maximum_string_length?: number;
  path_argument_names?: string[];
  allowed_path_prefixes?: string[];
}

export interface Tool {
  id: string;
  server_id: string;
  server_name: string | null;
  server_slug: string | null;
  name: string;
  qualified_name: string;
  description: string;
  input_schema: Record<string, unknown>;
  annotations: Record<string, unknown>;
  metadata_fingerprint: string;
  enabled: boolean;
  is_approved: boolean;
  allowed_roles: RoleName[];
  allowed_clients: string[];
  argument_restrictions: ArgumentRestrictions;
  rate_limit_per_minute: number | null;
  requires_approval: boolean;
  sensitive_data_policy: "allow" | "redact" | "block";
  created_at: string | null;
  updated_at: string | null;
  baseline: ToolBaseline | null;
  metadata_changed: boolean;
  metadata_differences: Array<{ field: string; baseline: unknown; current: unknown }>;
}

export interface ServerSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  transport: "stdio" | "streamable_http";
  entrypoint: string | null;
  url: string | null;
  enabled: boolean;
  trust_status: "pending" | "trusted" | "untrusted";
  health_status: string;
  capabilities: Record<string, unknown>;
  server_info: Record<string, unknown>;
  last_checked_at: string | null;
  last_error: string | null;
  created_at: string | null;
  updated_at: string | null;
  tool_count: number | null;
  approved_tool_count: number | null;
}

export interface ServerDetail extends ServerSummary {
  tools: Tool[];
}

export interface DiscoveryResult {
  success: boolean;
  latency_ms: number;
  protocol_version: string | null;
  capabilities: Record<string, unknown>;
  server_info: Record<string, unknown>;
  error: string | null;
  tools: Tool[];
  server: ServerSummary;
  data_origin: string;
  note: string;
}

export interface Entrypoint {
  entrypoint: string;
  size_bytes: number;
  modified_at: string | null;
}

export interface EntrypointResponse {
  root_exists: boolean;
  entrypoints: Entrypoint[];
  note?: string;
}

export interface Policy {
  id: string;
  name: string;
  description: string;
  policy_type: string;
  conditions: Record<string, unknown>;
  action: PolicyAction;
  priority: number;
  enabled: boolean;
  version: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface PolicyVersion {
  id: string;
  policy_id: string;
  version: number;
  snapshot: Record<string, unknown>;
  changed_by: string | null;
  created_at: string | null;
}

export interface PolicyDetail extends Policy {
  versions: PolicyVersion[];
}

export interface RiskCategoryBreakdown {
  raw_score: number;
  normalized_score: number;
  weight: number;
  weighted_contribution: number;
  finding_rule_ids: string[];
}

export interface RiskBreakdown {
  weights: Record<string, number>;
  categories: Record<string, RiskCategoryBreakdown>;
  total: number;
  level: RiskLevel;
  thresholds: Record<string, number>;
  overrides: string[];
  methodology: string;
  redaction_required: boolean;
}

export interface PolicyEvaluation {
  evaluated_at: string;
  persisted: boolean;
  tool: { id: string; name: string; qualified_name: string; server: string; server_slug: string; allowed_roles: RoleName[] };
  role: RoleName;
  decision: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  reasons: string[];
  risk_breakdown: RiskBreakdown;
  findings: Array<{
    rule_id: string;
    rule_name: string;
    category: string;
    severity: Severity;
    confidence: number;
    description: string;
    remediation?: string;
    scope?: string;
  }>;
  policy_matches: Array<{
    policy_id: string | null;
    policy: string;
    action: PolicyAction;
    priority: number;
    reason: string;
    policy_type: string;
  }>;
  authorization: { allowed: boolean; failure: string | null; reasons: string[] };
  draft_included: boolean;
  notes: string[];
}

export interface RequestEvent {
  id: string;
  timestamp: string;
  request_id: string | null;
  correlation_id: string;
  client: string;
  client_role: RoleName;
  server: string;
  server_id: string | null;
  tool: string;
  tool_id: string | null;
  method: string;
  decision: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  threat_category: string | null;
  threat_name: string | null;
  matched_policy: string | null;
  risk_breakdown: RiskBreakdown;
  matched_rules: Array<Record<string, unknown>>;
  latency_ms: number;
  status: string;
  data_origin: DataOrigin;
  approval_id: string | null;
  error: string | null;
}

export interface RequestEventDetail extends RequestEvent {
  sanitized_payload: Record<string, unknown>;
  direction: string;
  policy_id: string | null;
}

export interface Threat {
  id: string;
  created_at: string;
  updated_at: string;
  rule_id: string;
  rule_name: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  server: string;
  server_id: string | null;
  tool: string;
  tool_id: string | null;
  client: string;
  status: "open" | "investigating" | "resolved" | "false_positive";
  occurrence_count: number;
  first_observed: string;
  last_observed: string;
  recommended_mitigation: string;
  sample_event_id: string | null;
  data_origin: DataOrigin;
  resolved_at: string | null;
  resolution_note: string | null;
}

export interface ThreatSummary {
  generated_at: string;
  window_days: number;
  totals: { all: number; open: number };
  by_status: Array<{ status: string; count: number }>;
  open_by_severity: Array<{ severity: Severity; count: number }>;
  by_category: Array<{ category: string; count: number }>;
  top_rules: Array<{ rule_id: string; rule_name: string; occurrences: number; threats: number }>;
  open_by_server: Array<{ server: string; count: number }>;
  trend: Array<{ date: string; count: number }>;
  data_notes: Record<string, string>;
}

export interface DetectionRule {
  id: string;
  rule_id: string;
  name: string;
  category: string;
  description: string;
  severity: Severity;
  conditions: Record<string, unknown>;
  confidence: number;
  recommended_action: string;
  remediation: string;
  enabled: boolean;
  updated_at: string | null;
}

export interface DetectionRuleList {
  items: DetectionRule[];
  total: number;
  categories: Array<{ category: string; count: number }>;
  limitations: string[];
}

export interface Approval {
  id: string;
  created_at: string;
  expires_at: string;
  client_id: string;
  client_name: string | null;
  server_id: string;
  server_name: string | null;
  tool_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  args_fingerprint: string;
  risk_score: number;
  reasons: string[];
  status: "pending" | "approved" | "rejected" | "expired" | "consumed";
  decided_at: string | null;
  decision_note: string | null;
  consumed_at: string | null;
  request_event_id: string | null;
}

export interface Alert {
  id: string;
  created_at: string;
  severity: Severity;
  title: string;
  description: string;
  status: "open" | "acknowledged";
  related_event_id: string | null;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  data_origin: DataOrigin;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  actor: string;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  details: Record<string, unknown>;
  ip_address: string | null;
  user_agent: string | null;
  outcome: "success" | "failure";
}

export interface AuditLogList extends Paginated<AuditLog> {
  available_actions: string[];
}

export interface GatewaySetting {
  key: string;
  value: Record<string, unknown>;
  description: string;
  updated_at: string | null;
}

export interface SettingsResponse {
  items: GatewaySetting[];
  effective: Record<string, Record<string, unknown>>;
  runtime: {
    environment: string;
    mcp_gateway_path: string;
    mcp_gateway_url: string;
    transport: string;
    rate_limiter_backend: string;
    transactional_approvals: boolean;
    audit_destination: string;
    generated_at: string;
  };
  notes: string[];
}

export interface TestCase {
  id: string;
  name: string;
  category: string;
  description: string;
  label: "benign" | "malicious";
  expected_decision: Decision;
  expected_rule_ids: string[];
  payload: Record<string, unknown>;
  tool_name: string;
  active: boolean;
  data_origin: string;
}

export interface TestCaseList {
  items: TestCase[];
  total: number;
  categories: Array<{ category: string; count: number }>;
  data_origin: string;
  safety: string;
}

export interface LabResult {
  id: string;
  run_id: string;
  test_case_id: string;
  name: string | null;
  category: string | null;
  description: string | null;
  label: string | null;
  input_summary: string;
  expected_decision: string;
  actual_decision: string;
  expected_rule_ids: string[];
  matched_rule_ids: string[];
  risk_score: number;
  latency_ms: number;
  baseline_latency_ms: number | null;
  passed: boolean;
  outcome: "TP" | "FP" | "FN" | "TN";
  data_origin: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface LabSummary {
  total: number;
  passed: number;
  failed: number;
  pass_rate: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

export interface LabRun {
  run_id: string | null;
  executed_at: string | null;
  summary: LabSummary | null;
  results: LabResult[];
  data_origin: string;
  message?: string;
  categories?: string[] | "all";
  persisted?: boolean;
  notes?: string[];
}

export interface LabRunListItem {
  run_id: string;
  executed_at: string;
  finished_at: string;
  total: number;
  passed: number;
  pass_rate: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  data_origin: string;
}

export interface ConfusionMetrics {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  accuracy: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  specificity: number | null;
}

export interface ResearchOverview {
  generated_at: string;
  has_lab_data: boolean;
  total_runs: number;
  total_results: number;
  passed: number;
  pass_rate: number;
  confusion_matrix: ConfusionMetrics;
  latency: {
    samples: number;
    mean_ms: number;
    p50_ms: number;
    p95_ms: number;
    p99_ms: number;
    max_ms: number;
    scope: string;
  };
  risk_distribution: Array<{ bucket: string; count: number }>;
  category_metrics: Array<{
    category: string;
    total: number;
    passed: number;
    pass_rate: number;
    confusion: ConfusionMetrics;
    avg_risk: number;
    avg_latency_ms: number;
  }>;
  label_metrics: Array<{
    label: string;
    total: number;
    passed: number;
    confusion: ConfusionMetrics;
  }>;
  corpus: {
    active_cases: number;
    by_label: Array<{ label: string; count: number }>;
    by_category: Array<{ category: string; count: number }>;
    data_origin: string;
  };
  detection_coverage: {
    enabled_rules: number;
    corpus_categories: number;
    expected_rules_covered: string[];
    expected_rules_missing: string[];
    rules: Array<{ rule_id: string; name: string; category: string; severity: Severity }>;
  };
  latest_run: {
    run_id: string;
    total: number;
    passed: number;
    confusion: ConfusionMetrics;
  } | null;
  live_traffic_reference: {
    window_days: number;
    requests: number;
    blocked: number;
    block_rate: number;
    avg_risk: number;
    note: string;
  };
  methodology: {
    pipeline: string;
    flag_definition: string;
    metrics: string;
    latency: string;
    limitations: string[];
  };
  data_origin: string;
}

export interface BenchmarkResult {
  benchmark: string;
  iterations: number;
  cases: number;
  total_scans: number;
  rules_enabled: number;
  rule_ids: string[];
  findings_observed: number;
  latency_ms: {
    mean: number;
    p50: number;
    p95: number;
    p99: number;
    max: number;
    min: number;
  };
  throughput_scans_per_second: number | null;
  scope: string;
  case_labels: Array<{ case: string; category: string }>;
  data_origin: string;
}

export interface OverviewMetrics {
  requests: number;
  allowed: number;
  blocked: number;
  approval_required: number;
  avg_risk: number;
  avg_latency_ms: number;
  block_rate: number;
  approval_rate: number;
  p95_latency_ms: number;
  active_clients: number;
  open_threats: number;
  critical_threats: number;
  open_alerts: number;
  pending_approvals: number;
  servers_total: number;
  servers_enabled: number;
  servers_trusted: number;
  exposed_tools: number;
}

export interface OverviewData {
  generated_at: string;
  window: { hours: number; from: string; to: string };
  has_traffic: boolean;
  metrics: OverviewMetrics;
  prior_period: OverviewMetrics;
  trend: Array<{
    bucket: string;
    total: number;
    allowed: number;
    blocked: number;
    require_approval: number;
    avg_risk: number;
  }>;
  trend_granularity: string;
  decision_breakdown: Array<{ decision: string; count: number }>;
  risk_breakdown: Array<{ level: string; count: number }>;
  category_breakdown: Array<{ category: string; count: number }>;
  top_tools: Array<{ tool: string; server: string; calls: number; blocks: number; avg_risk: number }>;
  server_health: Array<{ status: string; count: number }>;
  recent_events: RequestEvent[];
  recent_threats: Threat[];
  latest_lab_run: {
    run_id: string;
    executed_at: string;
    total: number;
    passed: number;
    tp: number;
    fp: number;
    fn: number;
    tn: number;
    data_origin: string;
  } | null;
  data_notes: Record<string, string>;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  time: string;
  database: { ok: boolean; error: string | null };
  gateway: {
    transport: string;
    endpoint: string;
    registered_servers: number;
    trusted_servers: number;
    registered_tools: number;
  };
  events: { stored: number; live_subscribers: number };
  components?: import("@/lib/platform-types").HealthComponents;
}

export interface SecuritySocketEvent {
  type: "security_event";
  event_id: string;
  timestamp: string;
  client: string;
  client_role: RoleName;
  server: string;
  tool: string;
  threat_category: string | null;
  threat_name: string | null;
  severity: Severity;
  risk_score: number;
  risk_level: RiskLevel;
  decision: Decision;
  matched_policy: string | null;
  matched_rules: Array<{ rule_id?: string; rule_name?: string; category?: string; severity?: Severity }>;
  latency_ms: number;
  status: string;
  data_origin: DataOrigin;
}

export interface SocketConnected {
  type: "connected";
  user: string;
  role: RoleName;
  server_time: string;
  notice: string;
}

export * from "@/lib/platform-types";
