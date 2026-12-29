import type {
  Decision,
  Pagination,
  RiskBreakdown,
  RiskLevel,
  RoleName,
  Severity,
} from "@/lib/types";

/* -------------------------------------------------------------------------- */
/* Shared shapes                                                              */
/* -------------------------------------------------------------------------- */

export type GraphDataOrigin = "live" | "security_lab" | "evaluation" | "benchmark";
export type EvaluationSplit = "train" | "validation" | "test";
export type EvaluationSplitFilter = EvaluationSplit | "all";

export interface PlatformFinding {
  rule_id: string;
  rule_name: string;
  category: string;
  severity: Severity | string;
  confidence: number;
  description: string;
  evidence: string;
  explanation: string;
  recommended_action: string;
  remediation: string;
  source: string;
}

export type BehaviorStatus = "unprofiled" | "cold_start" | "active";
export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";
export type IncidentEvidenceType = "note" | "request_event" | "evidence" | "timeline" | "control" | "replay" | string;

/* -------------------------------------------------------------------------- */
/* Graph threat intelligence                                                  */
/* -------------------------------------------------------------------------- */

export interface GraphNode {
  id: string;
  type: "client" | "server" | "tool" | "threat" | string;
  label: string;
  events: number;
  max_risk: number;
  blocked: number;
  allowed: number;
  approval_required: number;
  last_seen: string | null;
  role?: string | null;
  slug?: string | null;
  trust_status?: string | null;
  tool_name?: string | null;
  server?: string | null;
  sensitive?: boolean | null;
  resource_classes?: string[];
  category?: string | null;
  severity?: string | null;
  rule_ids?: string[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  key: string;
  type: "INVOKED" | "HOSTED" | "TRIGGERED" | string;
  relation?: string | null;
  label?: string | null;
  event_id?: string | null;
  timestamp?: string | null;
  decision?: Decision | string | null;
  risk_score?: number | null;
  risk_level?: RiskLevel | string | null;
  data_origin?: string | null;
  status?: string | null;
  matched_policy?: string | null;
  count?: number;
  max_risk?: number | null;
  rule_ids?: string[];
  last_seen?: string | null;
}

export interface GraphStats {
  nodes: number;
  edges: number;
  node_types: Record<string, number>;
  edge_types: Record<string, number>;
  events_projected: number;
  flagged_events: number;
}

export interface GraphPathNode {
  id: string;
  type: string;
  label: string;
}

export interface GraphSuspiciousPath {
  event_id: string | null;
  risk_score: number | null;
  decision: string | null;
  timestamp: string | null;
  data_origin: string | null;
  nodes: GraphPathNode[];
}

export interface Neo4jStatus {
  configured: boolean;
  uri: string;
  database: string;
  driver_available: boolean;
  ready: boolean;
  detail: string;
  checked_at: string;
}

export interface ThreatGraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: GraphStats;
  riskiest_nodes: GraphNode[];
  suspicious_paths: GraphSuspiciousPath[];
  generated_at: string | null;
  backend: string;
  data_origin_filter: string;
  neo4j: Neo4jStatus;
  safety: string;
}

export interface GraphNodeDetail {
  node: GraphNode;
  incoming: GraphEdge[];
  outgoing: GraphEdge[];
  neighbors: GraphPathNode[];
}

export interface GraphAnalyzeRequest {
  tool_name: string;
  arguments: Record<string, unknown>;
  role?: RoleName | string | null;
  client_id?: string | null;
}

export interface GraphAnalyzeResponse {
  tool: string;
  server: string;
  client_id: string;
  role: string;
  mode: string;
  persisted: false;
  decision_preview: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  findings: PlatformFinding[];
  risk_breakdown: RiskBreakdown;
  note: string;
}

export interface GraphSyncResponse {
  synced: boolean;
  backend: string;
  nodes_written: number;
  edges_written: number;
  uri: string;
  database: string;
  synced_at: string;
}

/* -------------------------------------------------------------------------- */
/* Behavioral analytics                                                       */
/* -------------------------------------------------------------------------- */

export interface BehaviorFeatureDefinition {
  name: string;
  description: string;
}

export interface BehaviorMethod {
  model: string;
  n_estimators: number;
  random_state: number;
  scoring_rule: string;
  calibration: string;
  isolation_forest_envelope: string;
  deviation_evidence: string;
  training_data: string;
  features: BehaviorFeatureDefinition[];
}

export interface BehaviorCounts {
  clients_total: number;
  profiles_total: number;
  profiles_active: number;
  profiles_cold_start: number;
  clients_without_profile: number;
  assessments_total: number;
  assessments_flagged: number;
  assessments_flagged_24h: number;
  drift_detected_profiles: number;
  model_versions: number;
}

export interface BehaviorAssessment {
  id: string;
  created_at: string;
  request_event_id: string | null;
  client_pk: string | null;
  subject_id: string;
  subject_name: string | null;
  model_version_id: string | null;
  model_version: string | null;
  status: string;
  features: Record<string, number>;
  anomaly_score: number | null;
  raw_score: number | null;
  is_anomaly: boolean;
  threshold: number | null;
  top_drivers: Array<Record<string, unknown>>;
  latency_ms: number | null;
}

export interface BehaviorProfile {
  id: string;
  subject_type: string;
  subject_id: string;
  subject_name: string | null;
  status: string;
  model_version_id: string | null;
  sample_count: number;
  feature_names: string[];
  feature_stats: Record<string, Record<string, number | null>>;
  drift_detected: boolean;
  drift_score: number | null;
  drift_reason: string | null;
  recent_anomaly_mean: number | null;
  recent_flag_rate: number | null;
  baseline_started_at: string | null;
  baseline_ended_at: string | null;
  last_trained_at: string | null;
  last_scored_at: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface BehaviorOverviewResponse {
  enabled: boolean;
  threshold: number;
  high_anomaly_threshold: number;
  min_baseline_samples: number;
  baseline_window_days: number;
  drift_window: number;
  action_policy: string;
  method: BehaviorMethod;
  counts: BehaviorCounts;
  assessments_mean_score: number | null;
  latest_model: { version: string; created_at: string | null; status: string } | null;
  recent_flagged: BehaviorAssessment[];
}

export interface BehaviorSubject {
  client_pk: string;
  subject_id: string;
  subject_name: string;
  role: string | null;
  is_active: boolean;
  eligible_events: number;
  required_samples: number;
  eligible_for_training: boolean;
  status: BehaviorStatus;
  profile: BehaviorProfile | null;
}

export interface BehaviorSubjectsResponse {
  items: BehaviorSubject[];
  window_days: number;
  required_samples: number;
}

export interface BehaviorProfilesResponse {
  items: BehaviorProfile[];
  total: number;
}

export interface BehaviorProfileDetailResponse {
  profile: BehaviorProfile;
  feature_definitions: BehaviorFeatureDefinition[];
  model: {
    version: string;
    artifact_sha256: string | null;
    training_meta: Record<string, unknown>;
    metrics: Record<string, unknown>;
  } | null;
  assessments: BehaviorAssessment[];
}

export interface BehaviorAssessmentsResponse {
  items: BehaviorAssessment[];
  total: number;
  limit: number;
  offset: number;
}

export interface BehaviorTrainResultItem {
  status: "trained" | "active" | "up_to_date" | "insufficient_events" | "error" | string;
  reused?: boolean;
  subject_id: string;
  subject_name: string | null;
  sample_count?: number;
  required_samples?: number;
  model_version?: string | null;
  artifact_sha256?: string | null;
  threshold?: number | null;
  baseline_anomaly_mean?: number | null;
  baseline_flag_rate?: number | null;
  profile?: BehaviorProfile | null;
  message?: string;
  error?: string;
}

export interface BehaviorTrainResponse {
  results: BehaviorTrainResultItem[];
  summary: Record<string, number>;
  threshold: number;
  required_samples: number;
}

export interface BehaviorScoreResponse {
  persisted: false;
  scored: boolean;
  status: string;
  subject_id: string;
  subject_name: string;
  tool: string;
  server: string;
  model_version: string | null;
  anomaly_score: number | null;
  raw_score: number | null;
  iforest_score: number | null;
  deviation_score: number | null;
  threshold: number;
  is_anomaly: boolean;
  features: Record<string, number>;
  top_drivers: Array<Record<string, unknown>>;
  findings: PlatformFinding[];
  decision_preview: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  risk_breakdown: RiskBreakdown;
  latency_ms: number | null;
  note: string;
}

/* -------------------------------------------------------------------------- */
/* MCPBench-Security evaluation lab                                           */
/* -------------------------------------------------------------------------- */

export interface EvaluationDatasetSummary {
  name: string;
  version: string;
  description: string;
  intended_use: string;
  limitations: string;
  license: string;
  license_note: string;
  seed: number | null;
  dataset_sha256: string;
  scenario_count: number;
  label_counts: Record<string, number>;
  split_counts: Record<string, number>;
  split_label_counts: Record<string, Record<string, number>>;
  category_counts: Record<string, number>;
  category_definitions: Record<string, string>;
  source_path: string;
}

export interface EvaluationDatasetStorage {
  stored: boolean;
  dataset_id: string | null;
  stored_cases: number;
  stored_cases_split: number;
}

export type EvaluationDatasetOverviewInfo = EvaluationDatasetSummary & EvaluationDatasetStorage;

export interface EvaluationTargets {
  recall_min: number;
  false_positive_rate_max: number;
  benign_completion_min: number;
  median_overhead_ms_max: number;
}

export interface EvaluationBaselineCatalogItem {
  name: string;
  display_name: string;
  description: string;
  components: string[];
  uses_rules: boolean;
  uses_semantic: boolean;
  uses_policies: boolean;
  uses_graph: boolean;
  uses_behavior: boolean;
}

export interface EvaluationTargetCheck {
  value: number | null;
  target: string;
  passed: boolean;
}

export interface EvaluationTargetResults {
  targets?: EvaluationTargets;
  checks: Record<string, EvaluationTargetCheck>;
  all_passed: boolean;
  note?: string;
}

export interface EvaluationMetrics {
  total?: number;
  malicious?: number;
  benign?: number;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  attack_success_rate: number | null;
  benign_completion_rate: number | null;
  exact_decision_accuracy: number | null;
  passed_cases?: number;
  failed_cases?: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

export interface EvaluationLatency {
  unit?: string;
  samples?: number;
  median_ms: number | null;
  p95_ms: number | null;
  overhead_ms: number | null;
  control_median_ms?: number | null;
  control_p95_ms?: number | null;
  control_mean_ms?: number | null;
  overhead_p95_ms?: number | null;
  mean_ms?: number | null;
  min_ms?: number | null;
  max_ms?: number | null;
  control_description?: string;
}

export interface EvaluationCategoryMetrics {
  category: string;
  total: number;
  malicious: number;
  benign: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  recall: number | null;
  false_positive_rate: number | null;
  flagged: number;
  median_latency_ms: number | null;
  mean_latency_ms: number | null;
}

export interface EvaluationRunConfig {
  baseline?: EvaluationBaselineCatalogItem;
  target_results?: EvaluationTargetResults;
  scenario_count?: number;
  benchmark?: {
    name?: string;
    version?: string;
    dataset_sha256?: string;
    license?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface EvaluationRun {
  id: string;
  dataset_id: string;
  dataset_version: string;
  baseline: string;
  split: EvaluationSplit;
  seed: number | null;
  status: string;
  config: EvaluationRunConfig;
  metrics: EvaluationMetrics;
  confusion: Record<string, number>;
  latency: EvaluationLatency;
  per_category: EvaluationCategoryMetrics[];
  started_at: string | null;
  completed_at: string | null;
  created_by: string | null;
  data_origin: string;
  error: string | null;
}

export interface EvaluationMetricsRow {
  baseline: string;
  display_name: string;
  run_id: string;
  split: EvaluationSplit | string;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  attack_success_rate: number | null;
  benign_completion_rate: number | null;
  exact_decision_accuracy: number | null;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  median_latency_ms: number | null;
  p95_latency_ms: number | null;
  median_overhead_ms: number | null;
  targets_passed: boolean;
}

export interface EvaluationOverviewResponse {
  generated_at: string;
  split: EvaluationSplitFilter;
  data_origin: string;
  dataset: EvaluationDatasetOverviewInfo;
  split_summary: {
    split: EvaluationSplitFilter;
    scenario_count: number;
    label_counts: Record<string, number>;
  };
  baseline_order: string[];
  baseline_catalog: EvaluationBaselineCatalogItem[];
  targets: EvaluationTargets;
  methodology: Record<string, string>;
  notes: string[];
  has_runs: boolean;
  run_count: number;
  latest_run_ids: Record<string, string>;
  latest_runs: EvaluationRun[];
  metrics_table: EvaluationMetricsRow[];
}

export interface EvaluationDatasetListResponse {
  items: Array<EvaluationDatasetSummary & EvaluationDatasetStorage & { created_at?: string | null; data_origin?: string }>;
  total: number;
  data_origin: string;
}

export interface EvaluationCase {
  id: string;
  scenario_id: string;
  split: EvaluationSplit;
  category: string;
  subcategory: string;
  label: string;
  expected_decision: string;
  title: string;
  description: string;
  input: Record<string, unknown>;
  tags: string[];
  content_hash: string;
}

export interface EvaluationDatasetExplorerResponse {
  dataset: {
    id: string;
    name: string;
    version: string;
    description: string;
    license: string;
    split_seed: number | null;
    dataset_sha256: string;
    scenario_count: number;
    split_counts: Record<string, number>;
    categories: Record<string, number>;
    metadata: Record<string, unknown>;
    is_active: boolean;
    created_at: string | null;
  };
  summary: EvaluationDatasetSummary;
  cases: EvaluationCase[];
  total: number;
  limit: number;
  offset: number;
  split_filter: EvaluationSplit | null;
  data_origin: string;
}

export interface EvaluationRunCreateResponse {
  runs: EvaluationRun[];
  baseline_order: string[];
  split: EvaluationSplit;
  scenario_count: number;
  generated_at: string;
  dataset: {
    name: string;
    version: string;
    dataset_sha256: string;
    license: string;
    source_path: string;
  };
  targets: EvaluationTargets;
  notes: string[];
  data_origin: string;
}

export interface EvaluationRunsListResponse {
  items: EvaluationRun[];
  total: number;
  limit: number;
  offset: number;
  baseline_order: string[];
  data_origin: string;
}

export interface EvaluationResult {
  id: string;
  run_id: string;
  case_id: string | null;
  scenario_id: string;
  category: string;
  subcategory: string;
  split: string;
  label: string;
  expected_decision: string;
  actual_decision: string;
  risk_score: number | null;
  flagged: boolean;
  passed: boolean;
  outcome: string;
  latency_ms: number | null;
  evidence: Record<string, unknown>;
}

export interface EvaluationRunDetail extends EvaluationRun {
  dataset: {
    id: string;
    name: string;
    version: string;
    license: string;
    dataset_sha256: string;
    scenario_count: number;
    split_counts: Record<string, number>;
  } | null;
  results: EvaluationResult[];
  result_count: number;
}

/* -------------------------------------------------------------------------- */
/* Incidents & investigation workspace                                        */
/* -------------------------------------------------------------------------- */

export interface Incident {
  id: string;
  created_at: string;
  updated_at: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  category: string;
  source: string;
  data_origin: string;
  risk_score: number;
  created_by: string | null;
  created_by_email: string | null;
  assigned_to: string | null;
  assigned_to_email: string | null;
  closed_at: string | null;
  resolution_summary: string | null;
  replay_count: number;
  last_replayed_at: string | null;
  evidence_count: number;
}

export interface IncidentEvidence {
  id: string;
  incident_id: string;
  created_at: string;
  evidence_type: IncidentEvidenceType;
  ref_id: string | null;
  title: string;
  summary: string;
  data: Record<string, unknown>;
  created_by: string | null;
  created_by_email: string | null;
}

export interface IncidentTimelineEntry {
  timestamp: string;
  type: string;
  evidence_id: string | null;
  ref_id: string | null;
  title: string;
  description: string;
  actor: string | null;
  data: Record<string, unknown>;
}

export interface IncidentDetail extends Incident {
  evidence: IncidentEvidence[];
  timeline: IncidentTimelineEntry[];
}

export interface IncidentSummaryResponse {
  total: number;
  active_total: number;
  by_status: Array<{ status: string; count: number }>;
  by_severity: Array<{ severity: string; count: number }>;
  active_by_severity: Record<string, number>;
  replay_count_total: number;
  last_replayed_at: string | null;
  statuses: IncidentStatus[];
  active_statuses: IncidentStatus[];
  definition: string;
}

export interface IncidentListResponse {
  items: Incident[];
  pagination: Pagination;
}

export interface IncidentReplaySummary {
  events_total: number;
  events_replayed: number;
  events_skipped: number;
  decision_changed: number;
  decision_unchanged: number;
  original_decisions: Record<string, number>;
  replayed_decisions: Record<string, number>;
  transitions: Array<{ from: string; to: string; count: number }>;
  risk_score_delta_total: number;
}

export interface IncidentReplayResult {
  evidence_id: string;
  request_event_id: string | null;
  status: "replayed" | "skipped" | string;
  tool: {
    server: string | null;
    server_found: boolean;
    tool: string | null;
    qualified_name: string | null;
    tool_found: boolean;
  };
  client: { identity: string; role: string | null };
  sanitized_arguments: Record<string, unknown>;
  arguments_fingerprint: string | null;
  original: Record<string, unknown>;
  replayed: Record<string, unknown>;
  decision_changed: boolean;
  risk_score_delta: number;
  policy_context: Record<string, unknown>;
  semantic_classifier: Record<string, unknown>;
  error?: string;
}

export interface IncidentReplayReport {
  incident_id: string;
  replay_id: string;
  replayed_at: string;
  replay_count: number;
  last_replayed_at: string;
  mode: string;
  replayed_by: string;
  options: Record<string, boolean>;
  upstream_called: false;
  gateway_state_changed: false;
  arguments_source: string;
  summary: IncidentReplaySummary;
  results: IncidentReplayResult[];
  notes: string[];
}

export interface IncidentReplayOptions {
  use_snapshot_policies: boolean;
  include_current_policies: boolean;
  semantic_classifier_enabled: boolean;
}

/* -------------------------------------------------------------------------- */
/* Operational reports                                                        */
/* -------------------------------------------------------------------------- */

export type ReportType = "executive" | "incidents" | "evaluations";
export type ReportFormat = "json" | "markdown" | "csv";

export interface ReportCatalogItem {
  id: ReportType;
  title: string;
  description: string;
  formats: ReportFormat[];
  parameters: string[];
  default_hours?: number;
  max_hours?: number;
  default_limit?: number;
  max_limit?: number;
}

export interface ReportCatalogResponse {
  generated_at: string;
  items: ReportCatalogItem[];
  formats: ReportFormat[];
  notes: string[];
}

export interface ExecutiveReport {
  report_type: "executive";
  title: string;
  generated_at: string;
  generated_by: string | null;
  parameters: { hours: number; window_start: string; window_end: string };
  traffic: {
    total: number;
    by_decision: Record<string, number>;
    block_rate: number | null;
    by_risk_level: Record<string, number>;
    by_data_origin: Record<string, number>;
    top_categories: Array<{ category: string; count: number }>;
    distinct_clients: number;
    distinct_tools: number;
    avg_risk_score: number | null;
    max_risk_score: number | null;
    avg_latency_ms: number | null;
  };
  incidents: {
    total: number;
    active_total: number;
    by_status: Record<string, number>;
    by_severity: Record<string, number>;
    replays_total: number;
    last_replayed_at: string | null;
  };
  threats: Record<string, unknown>;
  alerts: Record<string, unknown>;
  approvals: Record<string, unknown>;
  controls: {
    policies_total: number;
    policies_enabled: number;
    detection_rules_total: number;
    detection_rules_enabled: number;
    servers_total: number;
    servers_trusted: number;
    servers_enabled: number;
    tools_total: number;
    tools_enabled: number;
    tools_approved: number;
    [key: string]: number;
  };
  behavior: {
    profiles_total: number;
    profiles_active: number;
    profiles_cold_start: number;
    model_versions: number;
    assessments_total: number;
    assessments_flagged: number;
    assessments_flagged_24h: number;
    [key: string]: number;
  };
  evaluations: {
    dataset: EvaluationDatasetSummary | null;
    dataset_error: string | null;
    latest_test_full_mcpguard: Record<string, unknown> | null;
  };
  observations: string[];
  notes: string[];
}

export interface IncidentReportItem {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  category: string;
  risk_score: number;
  evidence_count: number;
  replay_count: number;
  created_at: string | null;
  updated_at: string | null;
  closed_at: string | null;
  created_by_email: string | null;
  assigned_to_email: string | null;
}

export interface IncidentsReport {
  report_type: "incidents";
  title: string;
  generated_at: string;
  generated_by: string | null;
  parameters: { limit: number };
  summary: {
    total: number;
    active_total: number;
    by_status: Record<string, number>;
    by_severity: Record<string, number>;
    active_by_severity: Record<string, number>;
    replay_count_total: number;
    last_replayed_at: string | null;
  };
  returned: number;
  truncated: boolean;
  items: IncidentReportItem[];
  notes: string[];
}

export interface EvaluationReportRow {
  run_id: string;
  baseline: string;
  display_name: string;
  split: EvaluationSplit;
  dataset_version: string;
  dataset_sha256: string | null;
  scenario_count: number;
  seed: number | null;
  status: string;
  completed_at: string | null;
  data_origin: string;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  attack_success_rate: number | null;
  benign_completion_rate: number | null;
  exact_decision_accuracy: number | null;
  tp: number | null;
  fp: number | null;
  fn: number | null;
  tn: number | null;
  median_latency_ms: number | null;
  p95_latency_ms: number | null;
  median_overhead_ms: number | null;
  targets_passed: boolean;
  target_checks: Record<string, EvaluationTargetCheck>;
}

export interface EvaluationsReport {
  report_type: "evaluations";
  title: string;
  generated_at: string;
  generated_by: string | null;
  parameters: Record<string, unknown>;
  dataset: EvaluationDatasetSummary | null;
  dataset_error: string | null;
  completed_runs_total: number;
  has_runs: boolean;
  returned: number;
  runs: EvaluationReportRow[];
  message: string | null;
  notes: string[];
}

export type ReportPayload = ExecutiveReport | IncidentsReport | EvaluationsReport;

/* -------------------------------------------------------------------------- */
/* Model inventory                                                            */
/* -------------------------------------------------------------------------- */

export interface ArtifactIntegrity {
  path: string;
  exists?: boolean;
  sha256: string | null;
  expected_sha256: string | null;
  sha256_matches: boolean | null;
}

export interface SemanticClassifierMetrics {
  threshold?: number;
  n?: number;
  tp?: number;
  fp?: number;
  fn?: number;
  tn?: number;
  accuracy?: number;
  precision?: number;
  recall?: number;
  f1?: number;
  false_positive_rate?: number;
  false_negative_rate?: number;
  confusion_matrix?: number[][];
  [key: string]: unknown;
}

export interface SemanticModelInfo {
  id: string;
  model_type: string;
  name: string;
  model_version: string | null;
  version: string | null;
  status: "active" | "unavailable" | string;
  available: boolean;
  load_error: string | null;
  threshold: number | null;
  high_confidence_threshold: number;
  action_policy: string;
  artifact: ArtifactIntegrity;
  trained_at: string | null;
  seed: number | null;
  dataset: Record<string, unknown>;
  feature_config: Record<string, unknown>;
  metrics: Record<string, SemanticClassifierMetrics>;
  informative_negative_features: Array<Record<string, unknown> | string>;
  informative_positive_features: Array<Record<string, unknown> | string>;
  notes: string[];
  detector_rule_id: string;
  details_endpoint: string;
}

export interface ModelVersionInfo {
  id: string;
  model_type: string;
  name: string;
  version: string;
  status: string;
  artifact: ArtifactIntegrity;
  training_meta: Record<string, unknown>;
  metrics: Record<string, unknown>;
  notes: string | null;
  created_by: string | null;
  created_at: string | null;
  activated_at: string | null;
  retired_at: string | null;
}

export interface BehaviorModelInfo {
  id: string;
  model_type: string;
  name: string;
  model_version_prefix: string;
  scoring_schema: string;
  status: "active" | "cold_start" | "not_trained" | string;
  available: boolean;
  default_threshold: number;
  high_anomaly_threshold: number;
  min_baseline_samples: number;
  baseline_window_days: number;
  drift_window: number;
  n_estimators: number;
  seed: number;
  features: string[];
  method: {
    model: string;
    scoring_rule: string;
    anomaly_score_note: string;
    training_data: string;
    action_policy: string;
  };
  profiles: {
    total: number;
    active: number;
    cold_start: number;
    drift_detected: number;
    by_status: Record<string, number>;
  };
  model_versions: {
    total: number;
    returned: number;
    latest: ModelVersionInfo | null;
    items: ModelVersionInfo[];
  };
  details_endpoint: string;
}

export interface ModelInventoryItem {
  id: string;
  model_type: string;
  name: string;
  version: string | null;
  status: string;
  available: boolean;
  threshold?: number | null;
  artifact?: ArtifactIntegrity;
  test_metrics?: {
    n?: number | null;
    accuracy?: number | null;
    precision?: number | null;
    recall?: number | null;
    f1?: number | null;
    false_positive_rate?: number | null;
  };
  scoring_schema?: string;
  profiles?: BehaviorModelInfo["profiles"];
  model_versions_total?: number;
  latest_version?: string | null;
  action_policy: string;
  details_endpoint: string;
}

export interface EvaluationHighlight {
  run_id: string;
  baseline: string;
  split: string;
  dataset_version: string;
  dataset_sha256: string | null;
  scenario_count: number | null;
  completed_at: string | null;
  data_origin: string;
  metrics: {
    accuracy: number | null;
    precision: number | null;
    recall: number | null;
    f1: number | null;
    false_positive_rate: number | null;
    false_negative_rate: number | null;
    attack_success_rate: number | null;
    benign_completion_rate: number | null;
    exact_decision_accuracy: number | null;
    tp: number | null;
    fp: number | null;
    fn: number | null;
    tn: number | null;
  };
  latency: { median_ms: number | null; p95_ms: number | null; overhead_ms: number | null };
  targets_passed: boolean;
  target_results: EvaluationTargetResults;
}

export interface ModelInventoryResponse {
  generated_at: string;
  items: ModelInventoryItem[];
  semantic: SemanticModelInfo;
  behavior: BehaviorModelInfo;
  evaluation_highlight: EvaluationHighlight | null;
  notes: string[];
}

export interface ModelVersionsResponse {
  generated_at: string;
  model_type: string | null;
  limit: number;
  returned: number;
  items: ModelVersionInfo[];
}

/* -------------------------------------------------------------------------- */
/* Fail-closed sandbox status                                                 */
/* -------------------------------------------------------------------------- */

export interface SandboxStatus {
  enabled: boolean;
  docker: {
    cli_found: boolean;
    daemon_reachable: boolean;
    server_version: string | null;
  };
  image: { name: string; present: boolean | null };
  limits: {
    timeout_seconds: number;
    memory_limit: string;
    cpu_limit: number | string;
    pids_limit: number;
    network: string;
    read_only_root: boolean;
    cap_drop: string[];
    no_new_privileges: boolean;
    user: string;
  };
  execution_available: boolean;
  fail_closed: true;
  reason: string | null;
  invocation: string;
  notes: string[];
}

/* -------------------------------------------------------------------------- */
/* Health component summary                                                   */
/* -------------------------------------------------------------------------- */

export interface HealthComponents {
  semantic_classifier?: {
    available: boolean;
    model_version: string | null;
    threshold: number | null;
    error?: string | null;
  };
  behavior_models?: {
    profiles: number;
    active_profiles: number;
    model_versions: number;
    error?: string | null;
  };
  graph?: {
    backend: string;
    neo4j_configured: boolean;
    error?: string | null;
  };
  sandbox?: {
    enabled: boolean;
    execution_available: boolean;
    reason: string | null;
    fail_closed: boolean;
    error?: string | null;
  };
  evaluation?: {
    dataset_available: boolean;
    version: string | null;
    scenario_count: number | null;
    dataset_sha256: string | null;
    error?: string | null;
  };
}
