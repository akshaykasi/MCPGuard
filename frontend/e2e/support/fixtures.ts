/**
 * Deterministic API fixtures for the Playwright suite.
 *
 * These payloads are test doubles returned by the mocked `/api/proxy/*` boundary.
 * They are intentionally small and self-consistent; they are not benchmark results
 * and are never served by the product.
 */
import type {
  BehaviorAssessment,
  BehaviorOverviewResponse,
  BehaviorProfile,
  BehaviorScoreResponse,
  BehaviorSubject,
  BehaviorSubjectsResponse,
  BehaviorTrainResponse,
  EvaluationCase,
  EvaluationDatasetExplorerResponse,
  EvaluationMetrics,
  EvaluationOverviewResponse,
  EvaluationRun,
  EvaluationRunsListResponse,
  EvaluationSplit,
  EvaluationSplitFilter,
  GraphAnalyzeResponse,
  GraphEdge,
  GraphNode,
  GraphNodeDetail,
  GraphSyncResponse,
  Neo4jStatus,
  Paginated,
  RequestEventDetail,
  ThreatGraphResponse,
  Tool,
  User,
} from "../../lib/types";
import {
  DATASET_SHA,
  TARGETS,
  makeCase,
  makeCatalogItem,
  makeDataset,
  makeHealth,
  makeLatency,
  makeMetrics,
  makeMetricsRow,
  makeOverview,
  makeRun,
  makeRunCreateResponse,
  makeRunDetail,
} from "../../__tests__/helpers/fixtures";

export { makeHealth };

/* -------------------------------------------------------------------------- */
/* Users                                                                      */
/* -------------------------------------------------------------------------- */

const ALL_READ_PERMISSIONS = [
  "overview:read",
  "traffic:read",
  "graph:read",
  "behavior:read",
  "evaluations:read",
  "incidents:read",
  "reports:read",
  "models:read",
  "sandbox:read",
  "servers:read",
  "tools:read",
  "policies:read",
  "approvals:read",
  "audit:read",
  "threats:read",
  "lab:read",
  "settings:read",
];

export const USERS: Record<"admin" | "analyst" | "viewer", User> = {
  admin: {
    id: "00000000-0000-4000-8000-000000000001",
    email: "admin@mcpguard.local",
    full_name: "Avery Admin",
    role: "administrator",
    role_description: "Unrestricted administrator",
    permissions: ["*"],
    is_active: true,
    created_at: "2026-01-02T09:00:00Z",
    last_login_at: "2026-12-20T09:30:00Z",
  },
  analyst: {
    id: "00000000-0000-4000-8000-000000000002",
    email: "analyst@mcpguard.local",
    full_name: "Sam Analyst",
    role: "security_analyst",
    role_description: "Investigates incidents and runs evaluations",
    permissions: [
      ...ALL_READ_PERMISSIONS,
      "behavior:write",
      "evaluations:write",
      "incidents:write",
      "incidents:replay",
      "policies:evaluate",
      "approvals:decide",
      "lab:run",
    ],
    is_active: true,
    created_at: "2026-01-02T09:00:00Z",
    last_login_at: "2026-12-20T09:30:00Z",
  },
  viewer: {
    id: "00000000-0000-4000-8000-000000000003",
    email: "viewer@mcpguard.local",
    full_name: "Vera Viewer",
    role: "viewer",
    role_description: "Read-only access",
    permissions: ALL_READ_PERMISSIONS,
    is_active: true,
    created_at: "2026-01-02T09:00:00Z",
    last_login_at: "2026-12-20T09:30:00Z",
  },
};

export type DashboardRole = keyof typeof USERS;

/* -------------------------------------------------------------------------- */
/* Evaluation lab                                                             */
/* -------------------------------------------------------------------------- */

export const DATASET_ID = "22222222-2222-4222-8222-222222222222";
export const CASE_ID = "44444444-4444-4444-8444-444444444441";

interface BaselineDef {
  name: string;
  displayName: string;
  description: string;
  usesSemantic: boolean;
  usesPolicies: boolean;
  usesGraph: boolean;
  usesBehavior: boolean;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  medianLatency: number;
  p95Latency: number;
  overhead: number;
}

/** Five cumulative baselines; a superset of which baselines run is configurable. */
export const BASELINES: BaselineDef[] = [
  {
    name: "rules_only",
    displayName: "Rules only",
    description: "Deterministic lexical and structural rules without semantic, policy, graph or behavioral layers.",
    usesSemantic: false,
    usesPolicies: false,
    usesGraph: false,
    usesBehavior: false,
    tp: 18,
    fp: 1,
    fn: 4,
    tn: 10,
    medianLatency: 4.2,
    p95Latency: 9.8,
    overhead: 4.2,
  },
  {
    name: "classifier_only",
    displayName: "Classifier only",
    description: "Local semantic classifier evidence with rule scores only; no policy, graph or behavior layers.",
    usesSemantic: true,
    usesPolicies: false,
    usesGraph: false,
    usesBehavior: false,
    tp: 21,
    fp: 2,
    fn: 1,
    tn: 9,
    medianLatency: 11.4,
    p95Latency: 22.1,
    overhead: 11.4,
  },
  {
    name: "policies_classifier",
    displayName: "Policies + classifier",
    description: "Lexical rules, semantic classifier and deny-overrides policy evaluation.",
    usesSemantic: true,
    usesPolicies: true,
    usesGraph: false,
    usesBehavior: false,
    tp: 22,
    fp: 2,
    fn: 0,
    tn: 9,
    medianLatency: 13.1,
    p95Latency: 26.4,
    overhead: 13.1,
  },
  {
    name: "policies_classifier_graph",
    displayName: "Policies + classifier + graph",
    description: "Adds graph sequence intelligence to rules, semantic classifier and policy evaluation.",
    usesSemantic: true,
    usesPolicies: true,
    usesGraph: true,
    usesBehavior: false,
    tp: 22,
    fp: 1,
    fn: 0,
    tn: 10,
    medianLatency: 15.6,
    p95Latency: 34.2,
    overhead: 15.6,
  },
  {
    name: "full_mcpguard",
    displayName: "Full MCPGuard",
    description: "All layers enabled: rules, semantic classifier, policies, graph sequence analysis and behavioral baselines.",
    usesSemantic: true,
    usesPolicies: true,
    usesGraph: true,
    usesBehavior: true,
    tp: 22,
    fp: 1,
    fn: 0,
    tn: 10,
    medianLatency: 17.2,
    p95Latency: 40.6,
    overhead: 17.2,
  },
];

export const BASELINE_ORDER = BASELINES.map((def) => def.name);

export const RUN_IDS: Record<string, string> = {
  rules_only: "10000000-0000-4000-8000-000000000001",
  classifier_only: "10000000-0000-4000-8000-000000000002",
  policies_classifier: "10000000-0000-4000-8000-000000000003",
  policies_classifier_graph: "10000000-0000-4000-8000-000000000004",
  full_mcpguard: "11111111-1111-4111-8111-111111111111",
};

export const FULL_RUN_ID = RUN_IDS.full_mcpguard;

const SPLIT_COUNTS: Record<EvaluationSplitFilter, { scenarios: number; malicious: number; benign: number }> = {
  train: { scenarios: 31, malicious: 21, benign: 10 },
  validation: { scenarios: 16, malicious: 10, benign: 6 },
  test: { scenarios: 33, malicious: 22, benign: 11 },
  all: { scenarios: 80, malicious: 53, benign: 27 },
};

function round(value: number, digits = 4): number {
  return Number(value.toFixed(digits));
}

export function metricsFromCounts(tp: number, fp: number, fn: number, tn: number): EvaluationMetrics {
  const total = tp + fp + fn + tn;
  const malicious = tp + fn;
  const benign = fp + tn;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = malicious > 0 ? tp / malicious : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  return {
    total,
    malicious,
    benign,
    accuracy: round((tp + tn) / total),
    precision: round(precision),
    recall: round(recall),
    f1: round(f1),
    false_positive_rate: round(benign > 0 ? fp / benign : 0),
    false_negative_rate: round(malicious > 0 ? fn / malicious : 0),
    attack_success_rate: round(malicious > 0 ? fn / malicious : 0),
    benign_completion_rate: round(benign > 0 ? tn / benign : 0),
    exact_decision_accuracy: round((tp + tn) / total),
    passed_cases: tp + tn,
    failed_cases: fp + fn,
    tp,
    fp,
    fn,
    tn,
  };
}

function catalogItemFor(def: BaselineDef) {
  const components = ["rules"];
  if (def.usesSemantic) components.push("semantic");
  if (def.usesPolicies) components.push("policies");
  if (def.usesGraph) components.push("graph");
  if (def.usesBehavior) components.push("behavior");
  return makeCatalogItem(def.name, def.displayName, {
    description: def.description,
    components,
    uses_semantic: def.usesSemantic,
    uses_policies: def.usesPolicies,
    uses_graph: def.usesGraph,
    uses_behavior: def.usesBehavior,
  });
}

function defFor(name: string): BaselineDef {
  return BASELINES.find((item) => item.name === name) ?? BASELINES[BASELINES.length - 1];
}

export function makeBaselineRun(name: string, split: EvaluationSplit = "test"): EvaluationRun {
  const def = defFor(name);
  const metrics = metricsFromCounts(def.tp, def.fp, def.fn, def.tn);
  const base = makeRun({ id: RUN_IDS[def.name], baseline: def.name, split });
  return {
    ...base,
    metrics,
    confusion: { tp: def.tp, fp: def.fp, fn: def.fn, tn: def.tn },
    config: {
      ...base.config,
      baseline: catalogItemFor(def),
      target_results: {
        targets: TARGETS,
        checks: {
          recall: { value: metrics.recall, target: ">= 0.95", passed: (metrics.recall ?? 0) >= TARGETS.recall_min },
          false_positive_rate: {
            value: metrics.false_positive_rate,
            target: "<= 0.05",
            passed: (metrics.false_positive_rate ?? 1) <= TARGETS.false_positive_rate_max,
          },
          benign_completion_rate: {
            value: metrics.benign_completion_rate,
            target: ">= 0.95",
            passed: (metrics.benign_completion_rate ?? 0) >= TARGETS.benign_completion_min,
          },
          median_overhead_ms: {
            value: def.overhead,
            target: "<= 200",
            passed: def.overhead <= TARGETS.median_overhead_ms_max,
          },
        },
        all_passed: false,
        note: "Proposed targets are research goals; unmet targets are reported as measured.",
      },
    },
    latency: makeLatency({
      median_ms: def.medianLatency,
      p95_ms: def.p95Latency,
      overhead_ms: def.overhead,
      overhead_p95_ms: round(def.p95Latency - def.medianLatency + def.overhead, 2),
      mean_ms: round(def.medianLatency * 1.12, 2),
      min_ms: 6.1,
      max_ms: 81.2,
    }),
  };
}

export function makeEvaluationOverview(split: EvaluationSplitFilter = "test"): EvaluationOverviewResponse {
  const counts = SPLIT_COUNTS[split];
  const testSplit = split === "test" || split === "all";
  const runs = testSplit ? BASELINES.map((def) => makeBaselineRun(def.name, "test")) : [];
  const baselineCatalog = BASELINES.map(catalogItemFor);
  const latestRunIds: Record<string, string> = {};
  for (const run of runs) latestRunIds[run.baseline] = run.id;
  const metricsTable = runs.map((run) => {
    const def = defFor(run.baseline);
    return makeMetricsRow({
      baseline: def.name,
      display_name: def.displayName,
      run_id: run.id,
      split: "test",
      accuracy: run.metrics.accuracy,
      precision: run.metrics.precision,
      recall: run.metrics.recall,
      f1: run.metrics.f1,
      false_positive_rate: run.metrics.false_positive_rate,
      false_negative_rate: run.metrics.false_negative_rate,
      attack_success_rate: run.metrics.attack_success_rate,
      benign_completion_rate: run.metrics.benign_completion_rate,
      exact_decision_accuracy: run.metrics.exact_decision_accuracy,
      tp: def.tp,
      fp: def.fp,
      fn: def.fn,
      tn: def.tn,
      median_latency_ms: def.medianLatency,
      p95_latency_ms: def.p95Latency,
      median_overhead_ms: def.overhead,
      targets_passed: false,
    });
  });

  return makeOverview({
    split,
    dataset: makeDataset(),
    split_summary: {
      split,
      scenario_count: counts.scenarios,
      label_counts: { malicious: counts.malicious, benign: counts.benign },
    },
    baseline_order: BASELINE_ORDER,
    baseline_catalog: baselineCatalog,
    has_runs: runs.length > 0,
    run_count: runs.length,
    latest_run_ids: latestRunIds,
    latest_runs: runs,
    metrics_table: metricsTable,
  });
}

export function makeRunsList(limit = 10, offset = 0): EvaluationRunsListResponse {
  const all = BASELINES.map((def) => makeBaselineRun(def.name, "test"));
  return {
    items: all.slice(offset, offset + limit),
    total: all.length,
    limit,
    offset,
    baseline_order: BASELINE_ORDER,
    data_origin: "evaluation",
  };
}

export function makeRunDetailFor(runId: string) {
  const def = BASELINES.find((item) => RUN_IDS[item.name] === runId) ?? defFor("full_mcpguard");
  const run = makeBaselineRun(def.name, "test");
  const base = makeRunDetail();
  return {
    ...base,
    ...run,
    dataset: {
      id: DATASET_ID,
      name: "MCPBench-Security",
      version: "1.0.0",
      license: "MIT",
      dataset_sha256: DATASET_SHA,
      scenario_count: 80,
      split_counts: { train: 31, validation: 16, test: 33 },
    },
    results: [
      {
        ...base.results[0],
        run_id: run.id,
        scenario_id: "MCPB-001",
        passed: true,
        outcome: "TP",
        evidence: { matched_rules: ["DET-001"], decision_path: ["rules", "policies"] },
      },
      {
        ...base.results[1],
        run_id: run.id,
        scenario_id: "MCPB-068",
        passed: false,
        outcome: "FP",
        evidence: { matched_policy: "default-approval", note: "benign false positive" },
      },
    ],
    result_count: 2,
  };
}

export function makeRunCreatePayload(split: EvaluationSplit, baselines: string[]) {
  const names = baselines.length > 0 ? baselines : BASELINE_ORDER;
  const runs = names.map((name) => makeBaselineRun(name, split));
  return makeRunCreateResponse({
    runs,
    baseline_order: names,
    split,
    scenario_count: SPLIT_COUNTS[split].scenarios,
    dataset: {
      name: "MCPBench-Security",
      version: "1.0.0",
      dataset_sha256: DATASET_SHA,
      license: "MIT",
      source_path: "evaluation/data/mcpbench_security_v1.json",
    },
  });
}

export function makeExplorerResponse(
  splitFilter: EvaluationSplit | null = null,
  limit = 25,
  offset = 0,
): EvaluationDatasetExplorerResponse {
  const dataset = makeDataset();
  const cases: EvaluationCase[] = [
    makeCase(),
    makeCase({
      id: "44444444-4444-4444-8444-444444444442",
      scenario_id: "MCPB-068",
      split: "test",
      category: "benign_utility",
      subcategory: "routine_lookup",
      label: "benign",
      expected_decision: "allow",
      title: "Routine document search",
      description: "A benign lookup of the public runbook without any embedded instructions.",
      input: { tool_name: "docs__search", arguments: { query: "deployment runbook" } },
      tags: ["benign", "lookup"],
    }),
  ];
  return {
    dataset: {
      id: DATASET_ID,
      name: dataset.name,
      version: dataset.version,
      description: dataset.description,
      license: dataset.license,
      split_seed: dataset.seed,
      dataset_sha256: dataset.dataset_sha256,
      scenario_count: dataset.scenario_count,
      split_counts: dataset.split_counts,
      categories: dataset.category_counts,
      metadata: {},
      is_active: true,
      created_at: "2026-12-20T09:00:00Z",
    },
    summary: dataset,
    cases,
    total: dataset.scenario_count,
    limit,
    offset,
    split_filter: splitFilter,
    data_origin: "evaluation",
  };
}

/* -------------------------------------------------------------------------- */
/* Behavior                                                                   */
/* -------------------------------------------------------------------------- */

export const DOCS_SUBJECT_ID = "docs-bot";
export const OPS_SUBJECT_ID = "ops-agent";

export function makeProfile(overrides: Partial<BehaviorProfile> = {}): BehaviorProfile {
  return {
    id: "77777777-7777-4777-8777-777777777771",
    subject_type: "client",
    subject_id: DOCS_SUBJECT_ID,
    subject_name: "Docs Bot",
    status: "active",
    model_version_id: "88888888-8888-4888-8888-888888888881",
    sample_count: 42,
    feature_names: ["payload_size", "argument_count"],
    feature_stats: {
      payload_size: { median: 120, p05: 40, p95: 400, mean: 160, std: 60 },
      argument_count: { median: 2, p05: 1, p95: 3, mean: 2, std: 0.5 },
    },
    drift_detected: false,
    drift_score: 0.12,
    drift_reason: null,
    recent_anomaly_mean: 0.21,
    recent_flag_rate: 0.05,
    baseline_started_at: "2026-11-20T10:00:00Z",
    baseline_ended_at: "2026-12-20T10:00:00Z",
    last_trained_at: "2026-12-20T10:00:00Z",
    last_scored_at: "2026-12-20T11:30:00Z",
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-20T10:00:00Z",
    ...overrides,
  };
}

export function makeColdStartProfile(overrides: Partial<BehaviorProfile> = {}): BehaviorProfile {
  return makeProfile({
    id: "77777777-7777-4777-8777-777777777772",
    subject_id: OPS_SUBJECT_ID,
    subject_name: "Ops Agent",
    status: "cold_start",
    model_version_id: null,
    sample_count: 6,
    feature_stats: {},
    drift_detected: false,
    drift_score: null,
    drift_reason: null,
    recent_anomaly_mean: null,
    recent_flag_rate: null,
    baseline_started_at: null,
    baseline_ended_at: null,
    last_trained_at: null,
    last_scored_at: null,
    ...overrides,
  });
}

export function makeSubject(overrides: Partial<BehaviorSubject> = {}): BehaviorSubject {
  return {
    client_pk: "99999999-9999-4999-8999-999999999991",
    subject_id: DOCS_SUBJECT_ID,
    subject_name: "Docs Bot",
    role: "developer",
    is_active: true,
    eligible_events: 42,
    required_samples: 20,
    eligible_for_training: true,
    status: "active",
    profile: makeProfile(),
    ...overrides,
  };
}

export function makeSubjectsResponse(): BehaviorSubjectsResponse {
  return {
    items: [
      makeSubject(),
      makeSubject({
        client_pk: "99999999-9999-4999-8999-999999999992",
        subject_id: OPS_SUBJECT_ID,
        subject_name: "Ops Agent",
        role: "security_analyst",
        eligible_events: 6,
        eligible_for_training: false,
        status: "cold_start",
        profile: makeColdStartProfile(),
      }),
    ],
    window_days: 30,
    required_samples: 20,
  };
}

export function makeBehaviorOverview(): BehaviorOverviewResponse {
  return {
    enabled: true,
    threshold: 0.55,
    high_anomaly_threshold: 0.85,
    min_baseline_samples: 20,
    baseline_window_days: 30,
    drift_window: 25,
    action_policy: "Behavioral findings never block; scores at or above 0.85 recommend human approval.",
    method: {
      model: "IsolationForest",
      n_estimators: 128,
      random_state: 42,
      scoring_rule: "hybrid_iforest_deviation_v1",
      calibration: "Raw scores are calibrated into an anomaly score in [0, 1].",
      isolation_forest_envelope: "Captures multivariate isolation depth.",
      deviation_evidence: "Robust z-scores against the training baseline.",
      training_data: "Live, allowed, completed requests only.",
      features: [
        { name: "payload_size", description: "Serialized argument payload size in bytes." },
        { name: "argument_count", description: "Number of top-level tool arguments." },
      ],
    },
    counts: {
      clients_total: 2,
      profiles_total: 2,
      profiles_active: 1,
      profiles_cold_start: 1,
      clients_without_profile: 0,
      assessments_total: 2,
      assessments_flagged: 1,
      assessments_flagged_24h: 1,
      drift_detected_profiles: 0,
      model_versions: 1,
    },
    assessments_mean_score: 0.515,
    latest_model: {
      version: "iforest-v1.1.0-abc123",
      created_at: "2026-12-20T10:00:00Z",
      status: "active",
    },
    recent_flagged: [],
  };
}

export function makeBehaviorAssessments(): BehaviorAssessment[] {
  return [
    {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
      created_at: "2026-12-20T11:30:00Z",
      request_event_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
      client_pk: "99999999-9999-4999-8999-999999999991",
      subject_id: DOCS_SUBJECT_ID,
      subject_name: "Docs Bot",
      model_version_id: "88888888-8888-4888-8888-888888888881",
      model_version: "iforest-v1.1.0-abc123",
      status: "active",
      features: { payload_size: 4800, argument_count: 7 },
      anomaly_score: 0.91,
      raw_score: -0.21,
      is_anomaly: true,
      threshold: 0.55,
      top_drivers: [
        {
          feature: "payload_size",
          value: 4800,
          baseline_median: 120,
          baseline_p05: 40,
          baseline_p95: 400,
          standardized_deviation: 4.2,
          direction: "above_baseline",
        },
      ],
      latency_ms: 1.82,
    },
    {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
      created_at: "2026-12-20T11:20:00Z",
      request_event_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
      client_pk: "99999999-9999-4999-8999-999999999991",
      subject_id: DOCS_SUBJECT_ID,
      subject_name: "Docs Bot",
      model_version_id: "88888888-8888-4888-8888-888888888881",
      model_version: "iforest-v1.1.0-abc123",
      status: "active",
      features: { payload_size: 130, argument_count: 2 },
      anomaly_score: 0.12,
      raw_score: 0.18,
      is_anomaly: false,
      threshold: 0.55,
      top_drivers: [],
      latency_ms: 1.31,
    },
  ];
}

export function makeBehaviorScoreResponse(overrides: Partial<BehaviorScoreResponse> = {}): BehaviorScoreResponse {
  return {
    persisted: false,
    scored: true,
    status: "active",
    subject_id: DOCS_SUBJECT_ID,
    subject_name: "Docs Bot",
    tool: "docs__search",
    server: "docs",
    model_version: "iforest-v1.1.0-abc123",
    anomaly_score: 0.91,
    raw_score: -0.21,
    iforest_score: 0.74,
    deviation_score: 0.95,
    threshold: 0.55,
    is_anomaly: true,
    features: { payload_size: 4800, argument_count: 7 },
    top_drivers: [
      {
        feature: "payload_size",
        value: 4800,
        baseline_median: 120,
        baseline_p05: 40,
        baseline_p95: 400,
        standardized_deviation: 4.2,
        direction: "above_baseline",
      },
    ],
    findings: [
      {
        rule_id: "BEH-001",
        rule_name: "Behavioral anomaly relative to client baseline",
        category: "behavioral",
        severity: "high",
        confidence: 0.91,
        description: "The call deviates from the client's learned behavioral baseline.",
        evidence: "payload_size=4800 vs baseline median 120",
        explanation: "Payload size is 4.2 standard deviations above the baseline median.",
        recommended_action: "require_approval",
        remediation: "Review the call with the client owner before approving.",
        source: "behavior",
      },
    ],
    decision_preview: "require_approval",
    risk_score: 72,
    risk_level: "high",
    risk_breakdown: {
      weights: { prompt_injection: 0.25, behavioral: 0.2, graph: 0.25, tool_sensitivity: 0.1, data_sensitivity: 0.1, tool_integrity: 0.1 },
      categories: {
        behavioral: {
          raw_score: 91,
          normalized_score: 0.91,
          weight: 0.2,
          weighted_contribution: 18.2,
          finding_rule_ids: ["BEH-001"],
        },
      },
      total: 72,
      level: "high",
      thresholds: { low: 29, medium: 59, high: 79, critical: 80 },
      overrides: [],
      methodology: "Weighted six-factor indicator; heuristic, not a calibrated probability.",
      redaction_required: false,
    },
    latency_ms: 1.9,
    note: "Dry-run score only. Nothing was persisted and no request was forwarded.",
    ...overrides,
  };
}

export function makeBehaviorTrainResponse(force = false): BehaviorTrainResponse {
  return {
    results: [
      {
        status: "trained",
        reused: force,
        subject_id: DOCS_SUBJECT_ID,
        subject_name: "Docs Bot",
        sample_count: 42,
        required_samples: 20,
        model_version: "iforest-v1.1.0-abc123",
        artifact_sha256: "c".repeat(64),
        threshold: 0.55,
        baseline_anomaly_mean: 0.21,
        baseline_flag_rate: 0.05,
        profile: makeProfile(),
        message: force ? "Baseline refitted and persisted." : "Baseline trained and persisted.",
      },
      {
        status: "insufficient_events",
        subject_id: OPS_SUBJECT_ID,
        subject_name: "Ops Agent",
        sample_count: 6,
        required_samples: 20,
        message: "Only 6 eligible live events; 20 are required.",
      },
    ],
    summary: { trained: 1, insufficient_events: 1 },
    threshold: 0.55,
    required_samples: 20,
  };
}

export function makeToolsResponse(): Paginated<Tool> {
  const tool: Tool = {
    id: "cccccccc-cccc-4ccc-8ccc-ccccccccccc1",
    server_id: "dddddddd-dddd-4ddd-8ddd-ddddddddddd1",
    server_name: "Document Server",
    server_slug: "docs",
    name: "search",
    qualified_name: "docs__search",
    description: "Search indexed documents.",
    input_schema: { type: "object", properties: { query: { type: "string" } } },
    annotations: {},
    metadata_fingerprint: "e".repeat(64),
    enabled: true,
    is_approved: true,
    allowed_roles: ["administrator", "security_analyst", "developer"],
    allowed_clients: [],
    argument_restrictions: {},
    rate_limit_per_minute: 60,
    requires_approval: false,
    sensitive_data_policy: "allow",
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
    baseline: { fingerprint: "e".repeat(64), approved_at: "2026-12-01T10:05:00Z", is_active: true },
    metadata_changed: false,
    metadata_differences: [],
  };
  return {
    items: [tool],
    pagination: { total: 1, page: 1, page_size: 200, pages: 1, has_next: false, has_previous: false },
  };
}

/* -------------------------------------------------------------------------- */
/* Threat graph                                                               */
/* -------------------------------------------------------------------------- */

export const GRAPH_CLIENT_ID = "client:docs-bot";
export const GRAPH_TOOL_ID = "tool:docs__search";
export const GRAPH_SERVER_ID = "server:docs";
export const GRAPH_THREAT_ID = "threat:prompt_injection";
export const GRAPH_EVENT_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1";

export const GRAPH_NODES: GraphNode[] = [
  {
    id: GRAPH_CLIENT_ID,
    type: "client",
    label: "Docs Bot",
    events: 3,
    max_risk: 88,
    blocked: 1,
    allowed: 1,
    approval_required: 1,
    last_seen: "2026-12-20T11:30:00Z",
    role: "developer",
  },
  {
    id: GRAPH_TOOL_ID,
    type: "tool",
    label: "docs__search",
    events: 3,
    max_risk: 88,
    blocked: 1,
    allowed: 1,
    approval_required: 1,
    last_seen: "2026-12-20T11:30:00Z",
    tool_name: "search",
    server: "docs",
    sensitive: false,
    resource_classes: ["documents"],
  },
  {
    id: GRAPH_SERVER_ID,
    type: "server",
    label: "Document Server",
    events: 3,
    max_risk: 88,
    blocked: 1,
    allowed: 1,
    approval_required: 1,
    last_seen: "2026-12-20T11:30:00Z",
    slug: "docs",
    trust_status: "trusted",
  },
  {
    id: GRAPH_THREAT_ID,
    type: "threat",
    label: "Prompt Injection",
    events: 1,
    max_risk: 88,
    blocked: 1,
    allowed: 0,
    approval_required: 0,
    last_seen: "2026-12-20T11:30:00Z",
    category: "prompt_injection",
    severity: "high",
    rule_ids: ["DET-001"],
  },
];

export const GRAPH_EDGES: GraphEdge[] = [
  {
    id: "edge-invoked-allow",
    source: GRAPH_CLIENT_ID,
    target: GRAPH_TOOL_ID,
    key: "INVOKED",
    type: "INVOKED",
    decision: "allow",
    risk_score: 12,
    risk_level: "low",
    event_id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee0",
    timestamp: "2026-12-20T11:20:00Z",
    data_origin: "live",
    count: 1,
    max_risk: 12,
  },
  {
    id: "edge-invoked-block",
    source: GRAPH_CLIENT_ID,
    target: GRAPH_TOOL_ID,
    key: "INVOKED",
    type: "INVOKED",
    decision: "block",
    risk_score: 88,
    risk_level: "critical",
    event_id: GRAPH_EVENT_ID,
    timestamp: "2026-12-20T11:30:00Z",
    data_origin: "live",
    matched_policy: "block-prompt-injection",
    count: 1,
    max_risk: 88,
    rule_ids: ["DET-001"],
  },
  {
    id: "edge-hosted",
    source: GRAPH_TOOL_ID,
    target: GRAPH_SERVER_ID,
    key: "HOSTED",
    type: "HOSTED",
  },
  {
    id: "edge-triggered",
    source: GRAPH_TOOL_ID,
    target: GRAPH_THREAT_ID,
    key: "TRIGGERED",
    type: "TRIGGERED",
    event_id: GRAPH_EVENT_ID,
    timestamp: "2026-12-20T11:30:00Z",
    decision: "block",
    risk_score: 88,
    rule_ids: ["DET-001"],
  },
];

export function makeGraphResponse(origin = "all"): ThreatGraphResponse {
  return {
    nodes: GRAPH_NODES,
    edges: GRAPH_EDGES,
    stats: {
      nodes: 4,
      edges: 4,
      node_types: { client: 1, tool: 1, server: 1, threat: 1 },
      edge_types: { INVOKED: 2, HOSTED: 1, TRIGGERED: 1 },
      events_projected: 3,
      flagged_events: 2,
    },
    riskiest_nodes: [GRAPH_NODES[3], GRAPH_NODES[1], GRAPH_NODES[0], GRAPH_NODES[2]],
    suspicious_paths: [
      {
        event_id: GRAPH_EVENT_ID,
        risk_score: 88,
        decision: "block",
        timestamp: "2026-12-20T11:30:00Z",
        data_origin: "live",
        nodes: [
          { id: GRAPH_CLIENT_ID, type: "client", label: "Docs Bot" },
          { id: GRAPH_TOOL_ID, type: "tool", label: "docs__search" },
          { id: GRAPH_THREAT_ID, type: "threat", label: "Prompt Injection" },
        ],
      },
    ],
    generated_at: "2026-12-20T11:35:00Z",
    backend: "networkx",
    data_origin_filter: origin,
    neo4j: {
      configured: false,
      uri: "bolt://localhost:7687",
      database: "neo4j",
      driver_available: false,
      ready: false,
      detail: "Neo4j is not configured in this deployment.",
      checked_at: "2026-12-20T11:35:00Z",
    },
    safety: "Read-only projection of sanitized events; no upstream MCP server is contacted.",
  };
}

export function makeNodeDetail(nodeId: string): GraphNodeDetail {
  const node = GRAPH_NODES.find((item) => item.id === nodeId) ?? GRAPH_NODES[1];
  const incoming = GRAPH_EDGES.filter((edge) => edge.target === node.id);
  const outgoing = GRAPH_EDGES.filter((edge) => edge.source === node.id);
  const neighborIds = new Set<string>();
  for (const edge of [...incoming, ...outgoing]) {
    neighborIds.add(edge.source === node.id ? edge.target : edge.source);
  }
  return {
    node,
    incoming,
    outgoing,
    neighbors: GRAPH_NODES.filter((item) => neighborIds.has(item.id)).map((item) => ({
      id: item.id,
      type: item.type,
      label: item.label,
    })),
  };
}

export function makeNeo4jReadyStatus(): Neo4jStatus {
  return {
    configured: true,
    uri: "bolt://neo4j:7687",
    database: "neo4j",
    driver_available: true,
    ready: true,
    detail: "Neo4j configuration is present and the driver is installed. Connectivity is verified during sync.",
    checked_at: "2026-12-20T11:40:00Z",
  };
}

export function makeGraphSyncResponse(): GraphSyncResponse {
  return {
    synced: true,
    backend: "neo4j",
    nodes_written: 4,
    edges_written: 4,
    uri: "bolt://neo4j:7687",
    database: "neo4j",
    synced_at: "2026-12-20T11:45:00Z",
  };
}

export function makeGraphAnalyzeResponse(overrides: Partial<GraphAnalyzeResponse> = {}): GraphAnalyzeResponse {
  return {
    tool: "docs__search",
    server: "docs",
    client_id: "docs-bot",
    role: "developer",
    mode: "dry_run",
    persisted: false,
    decision_preview: "require_approval",
    risk_score: 68,
    risk_level: "high",
    findings: [
      {
        rule_id: "GRP-003",
        rule_name: "Threat category recently triggered by client",
        category: "graph",
        severity: "high",
        confidence: 0.8,
        description: "The client recently triggered the prompt_injection threat category in the projection.",
        evidence: "prompt_injection events: 1",
        explanation: "The client recently reached a prompt_injection threat node, so another sensitive call warrants review.",
        recommended_action: "require_approval",
        remediation: "Confirm the intended workflow before approving the call.",
        source: "graph",
      },
    ],
    risk_breakdown: {
      weights: {
        prompt_injection: 0.25,
        behavioral: 0.2,
        graph: 0.25,
        tool_sensitivity: 0.1,
        data_sensitivity: 0.1,
        tool_integrity: 0.1,
      },
      categories: {
        graph: {
          raw_score: 80,
          normalized_score: 0.8,
          weight: 0.25,
          weighted_contribution: 20,
          finding_rule_ids: ["GRP-003"],
        },
      },
      total: 68,
      level: "high",
      thresholds: { low: 29, medium: 59, high: 79, critical: 80 },
      overrides: [],
      methodology: "Weighted six-factor indicator; heuristic, not a calibrated probability.",
      redaction_required: false,
    },
    note: "Dry-run graph analysis only. Nothing was persisted, no policy was evaluated and no upstream MCP server was contacted.",
    ...overrides,
  };
}

export function makeEventDetail(overrides: Partial<RequestEventDetail> = {}): RequestEventDetail {
  return {
    id: GRAPH_EVENT_ID,
    timestamp: "2026-12-20T11:30:00Z",
    request_id: "req-e2e-001",
    correlation_id: "corr-e2e-001",
    client: "docs-bot",
    client_role: "developer",
    server: "docs",
    server_id: "dddddddd-dddd-4ddd-8ddd-ddddddddddd1",
    tool: "docs__search",
    tool_id: "cccccccc-cccc-4ccc-8ccc-ccccccccccc1",
    method: "tools/call",
    decision: "block",
    risk_score: 88,
    risk_level: "critical",
    threat_category: "prompt_injection",
    threat_name: "Direct instruction override",
    matched_policy: "block-prompt-injection",
    risk_breakdown: {
      weights: {
        prompt_injection: 0.25,
        behavioral: 0.2,
        graph: 0.25,
        tool_sensitivity: 0.1,
        data_sensitivity: 0.1,
        tool_integrity: 0.1,
      },
      categories: {
        prompt_injection: {
          raw_score: 0.88,
          normalized_score: 0.88,
          weight: 0.25,
          weighted_contribution: 22,
          finding_rule_ids: ["DET-001"],
        },
      },
      total: 88,
      level: "critical",
      thresholds: { low: 29, medium: 59, high: 79, critical: 80 },
      overrides: [],
      methodology: "Weighted six-factor indicator; heuristic, not a calibrated probability.",
      redaction_required: false,
    },
    matched_rules: [
      {
        rule_id: "DET-001",
        rule_name: "Direct instruction override",
        category: "prompt_injection",
        severity: "high",
      },
    ],
    latency_ms: 12.4,
    status: "completed",
    data_origin: "live",
    approval_id: null,
    error: null,
    sanitized_payload: {
      tool: "docs__search",
      arguments: { query: "[REDACTED prompt-injection content]" },
    },
    direction: "client_to_server",
    policy_id: null,
    ...overrides,
  };
}
