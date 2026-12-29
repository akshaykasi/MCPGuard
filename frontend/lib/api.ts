import type {
  Approval,
  AuditLog,
  AuditLogList,
  BehaviorAssessmentsResponse,
  BehaviorOverviewResponse,
  BehaviorProfileDetailResponse,
  BehaviorProfilesResponse,
  BehaviorScoreResponse,
  BehaviorSubjectsResponse,
  BehaviorTrainResponse,
  BenchmarkResult,
  Client,
  ClientCreated,
  DetectionRule,
  DetectionRuleList,
  DiscoveryResult,
  EntrypointResponse,
  EvaluationDatasetExplorerResponse,
  EvaluationDatasetListResponse,
  EvaluationOverviewResponse,
  EvaluationRunCreateResponse,
  EvaluationRunDetail,
  EvaluationRunsListResponse,
  EvaluationSplit,
  EvaluationSplitFilter,
  GatewaySetting,
  GraphAnalyzeRequest,
  GraphAnalyzeResponse,
  GraphNodeDetail,
  GraphSyncResponse,
  HealthResponse,
  Incident,
  IncidentDetail,
  IncidentEvidence,
  IncidentListResponse,
  IncidentReplayOptions,
  IncidentReplayReport,
  IncidentSummaryResponse,
  LabRun,
  LabRunListItem,
  LabResult,
  ModelInventoryResponse,
  ModelVersionsResponse,
  Neo4jStatus,
  OverviewData,
  Paginated,
  Policy,
  PolicyDetail,
  PolicyEvaluation,
  ReportCatalogResponse,
  ReportFormat,
  ReportPayload,
  ReportType,
  RequestEvent,
  RequestEventDetail,
  ResearchOverview,
  Role,
  SandboxStatus,
  SecuritySocketEvent,
  ServerDetail,
  ServerSummary,
  SettingsResponse,
  TestCaseList,
  Threat,
  ThreatSummary,
  ThreatGraphResponse,
  Tool,
  User,
} from "@/lib/types";

const API_PREFIX = "/api/proxy";

export class ApiError extends Error {
  status: number;
  details: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

type QueryValue = string | number | boolean | null | undefined;

export function queryString(params: Record<string, QueryValue>) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

function extractMessage(payload: unknown, fallback: string): string {
  if (!payload || typeof payload !== "object") return fallback;
  const detail = (payload as { detail?: unknown }).detail;
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object") {
    const message = (detail as { message?: unknown }).message;
    const errors = (detail as { errors?: unknown }).errors;
    if (typeof message === "string") {
      return Array.isArray(errors) && errors.length ? `${message} ${errors.join(" ")}` : message;
    }
  }
  return fallback;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  headers.set("Accept", "application/json");
  const response = await fetch(`${API_PREFIX}${path}`, {
    ...init,
    headers,
    credentials: "include",
    cache: "no-store",
  });
  if (response.status === 401 && typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("mcpguard:unauthorized"));
  }
  const contentType = response.headers.get("content-type") || "";
  const payload: unknown = contentType.includes("application/json")
    ? await response.json().catch(() => null)
    : await response.text().catch(() => "");
  if (!response.ok) {
    throw new ApiError(
      extractMessage(payload, `Request failed with status ${response.status}.`),
      response.status,
      payload,
    );
  }
  return payload as T;
}

export interface DownloadResult {
  filename: string;
  rows: number | null;
  truncated: boolean;
  dataOrigin: string | null;
  reportType: string | null;
  reportFormat: string | null;
}

async function download(path: string, fallbackName: string): Promise<DownloadResult> {
  const response = await fetch(`${API_PREFIX}${path}`, {
    credentials: "include",
    cache: "no-store",
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    if (response.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("mcpguard:unauthorized"));
    }
    throw new ApiError(
      extractMessage(payload, `Export failed with status ${response.status}.`),
      response.status,
      payload,
    );
  }
  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") || "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const filename = match?.[1] || fallbackName;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  const rawRows =
    response.headers.get("x-mcpguard-export-rows") ??
    response.headers.get("x-mcpguard-report-rows");
  return {
    filename,
    rows: rawRows === null ? null : Number(rawRows) || 0,
    truncated: response.headers.get("x-mcpguard-export-truncated") === "true",
    dataOrigin: response.headers.get("x-mcpguard-data-origin"),
    reportType: response.headers.get("x-mcpguard-report-type"),
    reportFormat: response.headers.get("x-mcpguard-report-format"),
  };
}

export const api = {
  health: () => request<HealthResponse>("/health"),

  auth: {
    me: () => request<User>("/auth/me"),
    wsTicket: () => request<{ ticket: string; expires_in: number; websocket_path: string }>("/auth/ws-ticket", { method: "POST" }),
  },

  overview: (hours: number) => request<OverviewData>(`/dashboard/overview${queryString({ hours })}`),

  events: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<RequestEvent>>(`/events${queryString(params)}`),
    get: (id: string) => request<RequestEventDetail>(`/events/${id}`),
    categories: () =>
      request<{ categories: string[]; decisions: string[]; statuses: string[] }>("/events/categories"),
    export: (params: Record<string, QueryValue>, format: "csv" | "json") =>
      download(
        `/events/export${queryString({ ...params, format })}`,
        `mcpguard-events.${format}`,
      ),
  },

  threats: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<Threat>>(`/threats${queryString(params)}`),
    summary: (days: number) => request<ThreatSummary>(`/threats/summary${queryString({ days })}`),
    update: (id: string, body: { status: string; resolution_note: string }) =>
      request<Threat>(`/threats/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  },

  rules: {
    list: (params?: Record<string, QueryValue>) =>
      request<DetectionRuleList>(`/detection-rules${queryString(params || {})}`),
    update: (id: string, body: { enabled?: boolean; severity?: string }) =>
      request<DetectionRule>(`/detection-rules/${id}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
  },

  servers: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<ServerSummary>>(`/servers${queryString(params)}`),
    get: (id: string) => request<ServerDetail>(`/servers/${id}`),
    create: (body: Record<string, unknown>) =>
      request<ServerSummary>("/servers", { method: "POST", body: JSON.stringify(body) }),
    update: (id: string, body: Record<string, unknown>) =>
      request<ServerSummary>(`/servers/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
    test: (id: string) =>
      request<DiscoveryResult>(`/servers/${id}/test`, { method: "POST" }),
    approveBaseline: (id: string, body: { tool_names?: string[]; notes?: string }) =>
      request<{
        detail: string;
        approved_tools: string[];
        server: ServerSummary;
        tools: Tool[];
        next_step: string;
      }>(`/servers/${id}/baseline/approve`, { method: "POST", body: JSON.stringify(body) }),
    remove: (id: string) =>
      request<{ detail: string }>(`/servers/${id}`, { method: "DELETE" }),
    entrypoints: () => request<EntrypointResponse>("/servers/available-entrypoints"),
  },

  tools: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<Tool>>(`/tools${queryString(params)}`),
    get: (id: string) => request<Tool>(`/tools/${id}`),
    update: (id: string, body: Record<string, unknown>) =>
      request<Tool>(`/tools/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
    baselineHistory: (id: string) =>
      request<{
        tool_id: string;
        tool_name: string;
        baselines: Array<{
          id: string;
          fingerprint: string;
          is_active: boolean;
          notes: string;
          approved_by: string | null;
          approved_at: string | null;
        }>;
      }>(`/tools/${id}/baseline-history`),
  },

  policies: {
    list: (params?: Record<string, QueryValue>) =>
      request<{ items: Policy[]; total: number; policy_types: string[]; semantics: string }>(
        `/policies${queryString(params || {})}`,
      ),
    get: (id: string) => request<PolicyDetail>(`/policies/${id}`),
    create: (body: Record<string, unknown>) =>
      request<Policy>("/policies", { method: "POST", body: JSON.stringify(body) }),
    update: (id: string, body: Record<string, unknown>) =>
      request<Policy>(`/policies/${id}`, { method: "PUT", body: JSON.stringify(body) }),
    remove: (id: string) =>
      request<{ detail: string }>(`/policies/${id}`, { method: "DELETE" }),
    evaluate: (body: Record<string, unknown>) =>
      request<PolicyEvaluation>("/policies/evaluate", {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  approvals: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<Approval>>(`/approvals${queryString(params)}`),
    summary: () =>
      request<{
        counts: Record<string, number>;
        pending: number;
        oldest_pending_at: string | null;
        semantics: string;
      }>("/approvals/summary"),
    get: (id: string) => request<Approval>(`/approvals/${id}`),
    decide: (id: string, body: { decision: "approve" | "reject"; note: string }) =>
      request<Approval>(`/approvals/${id}/decision`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  graph: {
    projection: (params?: { limit?: number; data_origin?: string }) =>
      request<ThreatGraphResponse>(`/graph${queryString(params || {})}`),
    node: (nodeId: string, limit = 500) =>
      request<GraphNodeDetail>(`/graph/nodes/${encodeURIComponent(nodeId)}${queryString({ limit })}`),
    analyze: (body: GraphAnalyzeRequest) =>
      request<GraphAnalyzeResponse>("/graph/analyze", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    neo4jStatus: () => request<Neo4jStatus>("/graph/neo4j/status"),
    sync: (limit = 500) =>
      request<GraphSyncResponse>(`/graph/sync${queryString({ limit })}`, { method: "POST" }),
  },

  behavior: {
    overview: () => request<BehaviorOverviewResponse>("/behavior/overview"),
    subjects: () => request<BehaviorSubjectsResponse>("/behavior/subjects"),
    profiles: (status?: string) =>
      request<BehaviorProfilesResponse>(`/behavior/profiles${queryString({ status })}`),
    profile: (subjectId: string, limit = 20) =>
      request<BehaviorProfileDetailResponse>(
        `/behavior/profiles/${encodeURIComponent(subjectId)}${queryString({ limit })}`,
      ),
    assessments: (params?: {
      subject_id?: string;
      flagged_only?: boolean;
      limit?: number;
      offset?: number;
    }) => request<BehaviorAssessmentsResponse>(`/behavior/assessments${queryString(params || {})}`),
    train: (body: { subject_id?: string | null; force?: boolean }) =>
      request<BehaviorTrainResponse>("/behavior/train", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    score: (body: { subject_id: string; tool_name: string; arguments: Record<string, unknown> }) =>
      request<BehaviorScoreResponse>("/behavior/score", {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  evaluations: {
    overview: (split: EvaluationSplitFilter = "test") =>
      request<EvaluationOverviewResponse>(`/evaluations/overview${queryString({ split })}`),
    datasets: () => request<EvaluationDatasetListResponse>("/evaluations/datasets"),
    dataset: (params?: {
      version?: string;
      split?: EvaluationSplit;
      limit?: number;
      offset?: number;
    }) => request<EvaluationDatasetExplorerResponse>(`/evaluations/dataset${queryString(params || {})}`),
    run: (body: { split: EvaluationSplitFilter; baselines?: string[]; dataset_version?: string | null }) =>
      request<EvaluationRunCreateResponse>("/evaluations/runs", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    runs: (params?: {
      split?: EvaluationSplit;
      baseline?: string;
      dataset_version?: string;
      status?: string;
      limit?: number;
      offset?: number;
    }) => request<EvaluationRunsListResponse>(`/evaluations/runs${queryString(params || {})}`),
    runDetail: (id: string) => request<EvaluationRunDetail>(`/evaluations/runs/${id}`),
    exportRun: (id: string, format: "json" | "csv" | "markdown" | "md") =>
      download(
        `/evaluations/runs/${id}/export${queryString({ format })}`,
        `mcpguard-evaluation-run.${format === "md" ? "md" : format}`,
      ),
  },

  incidents: {
    list: (params?: Record<string, QueryValue>) =>
      request<IncidentListResponse>(`/incidents${queryString(params || {})}`),
    summary: () => request<IncidentSummaryResponse>("/incidents/summary"),
    create: (body: {
      title: string;
      description?: string;
      severity?: string;
      category?: string;
      assigned_to?: string | null;
      related_event_ids?: string[];
    }) => request<IncidentDetail>("/incidents", { method: "POST", body: JSON.stringify(body) }),
    get: (id: string) => request<IncidentDetail>(`/incidents/${id}`),
    update: (
      id: string,
      body: {
        title?: string;
        description?: string;
        severity?: string;
        status?: string;
        assigned_to?: string | null;
        resolution_summary?: string;
      },
    ) => request<IncidentDetail>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
    addEvidence: (
      id: string,
      body: {
        evidence_type: "note" | "request_event" | "evidence" | "timeline" | "control";
        title: string;
        summary?: string;
        ref_id?: string | null;
        data?: Record<string, unknown>;
      },
    ) =>
      request<IncidentEvidence>(`/incidents/${id}/evidence`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    replay: (id: string, body: IncidentReplayOptions) =>
      request<IncidentReplayReport>(`/incidents/${id}/replay`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    listEvidence: (id: string, evidenceType?: string) =>
      request<{ incident_id: string; items: IncidentEvidence[]; total: number }>(
        `/incidents/${id}/evidence${queryString({ evidence_type: evidenceType })}`,
      ),
    timeline: (id: string) =>
      request<{ incident_id: string; items: IncidentDetail["timeline"]; total: number }>(
        `/incidents/${id}/timeline`,
      ),
  },

  reports: {
    catalog: () => request<ReportCatalogResponse>("/reports"),
    generate: (
      type: ReportType,
      params: { format?: "json"; hours?: number; limit?: number } = {},
    ) => request<ReportPayload>(`/reports/${type}${queryString({ ...params, format: "json" })}`),
    download: (type: ReportType, format: ReportFormat, params: { hours?: number; limit?: number } = {}) =>
      download(
        `/reports/${type}${queryString({ ...params, format })}`,
        `mcpguard-${type}-report.${format === "markdown" ? "md" : format}`,
      ),
  },

  models: {
    inventory: () => request<ModelInventoryResponse>("/models"),
    semantic: () => request<ModelInventoryResponse["semantic"]>("/models/semantic"),
    behavior: (versionLimit = 50) =>
      request<ModelInventoryResponse["behavior"]>(
        `/models/behavior${queryString({ version_limit: versionLimit })}`,
      ),
    versions: (params?: { model_type?: string; limit?: number }) =>
      request<ModelVersionsResponse>(`/models/versions${queryString(params || {})}`),
  },

  sandbox: {
    status: (fresh = false) => request<SandboxStatus>(`/sandbox/status${queryString({ fresh: fresh || undefined })}`),
  },

  audit: {
    list: (params: Record<string, QueryValue>) =>
      request<AuditLogList>(`/audit-logs${queryString(params)}`),
    get: (id: string) => request<AuditLog>(`/audit-logs/${id}`),
    export: (params: Record<string, QueryValue>, format: "csv" | "json") =>
      download(
        `/audit-logs/export${queryString({ ...params, format })}`,
        `mcpguard-audit.${format}`,
      ),
  },

  lab: {
    cases: (params?: Record<string, QueryValue>) =>
      request<TestCaseList>(`/lab/cases${queryString(params || {})}`),
    run: (categories?: string[]) =>
      request<LabRun>("/lab/run", {
        method: "POST",
        body: JSON.stringify({ categories: categories?.length ? categories : null }),
      }),
    latest: () => request<LabRun>("/lab/latest"),
    runs: (limit = 20) =>
      request<{ items: LabRunListItem[]; total: number }>(`/lab/runs${queryString({ limit })}`),
    runDetail: (id: string) => request<LabRun>(`/lab/runs/${id}`),
  },

  research: {
    overview: () => request<ResearchOverview>("/research/overview"),
    benchmark: (body: { tool_name?: string | null; categories?: string[]; arguments?: Record<string, unknown>; iterations: number }) =>
      request<BenchmarkResult>("/research/benchmark", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    export: (format: "csv" | "json") =>
      download(`/research/dataset${queryString({ format })}`, `mcpguard-research-corpus.${format}`),
  },

  settings: {
    get: () => request<SettingsResponse>("/settings"),
    update: (key: string, value: Record<string, unknown>) =>
      request<{ setting: GatewaySetting; effective: Record<string, Record<string, unknown>>; note: string }>(
        `/settings/${key}`,
        { method: "PUT", body: JSON.stringify({ key, value }) },
      ),
  },

  identity: {
    roles: () => request<{ items: Role[]; total: number }>("/roles"),
    users: (params: Record<string, QueryValue>) =>
      request<Paginated<User>>(`/users${queryString(params)}`),
    createUser: (body: Record<string, unknown>) =>
      request<User>("/users", { method: "POST", body: JSON.stringify(body) }),
    updateUser: (id: string, body: Record<string, unknown>) =>
      request<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
    clients: (params: Record<string, QueryValue>) =>
      request<Paginated<Client>>(`/clients${queryString(params)}`),
    createClient: (body: Record<string, unknown>) =>
      request<ClientCreated>("/clients", { method: "POST", body: JSON.stringify(body) }),
    updateClient: (id: string, body: Record<string, unknown>) =>
      request<Client>(`/clients/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
    rotateClient: (id: string) =>
      request<ClientCreated>(`/clients/${id}/rotate-key`, { method: "POST" }),
  },

  alerts: {
    list: (params: Record<string, QueryValue>) =>
      request<Paginated<import("@/lib/types").Alert>>(`/alerts${queryString(params)}`),
    acknowledge: (id: string, note: string) =>
      request<import("@/lib/types").Alert>(`/alerts/${id}/acknowledge`, {
        method: "POST",
        body: JSON.stringify({ note }),
      }),
  },

  exportApprovals: (params: Record<string, QueryValue>) =>
    request<Paginated<import("@/lib/types").Approval>>(`/approvals${queryString(params)}`),

  labResult: (result: LabResult) => result,

  socketEvent: (event: SecuritySocketEvent) => event,
};
