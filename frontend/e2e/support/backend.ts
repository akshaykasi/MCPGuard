import type { Page, Request } from "@playwright/test";
import type {
  BehaviorProfileDetailResponse,
  EvaluationRunCreateResponse,
  EvaluationSplit,
  EvaluationSplitFilter,
} from "../../lib/types";
import {
  BASELINE_ORDER,
  OPS_SUBJECT_ID,
  USERS,
  makeBehaviorAssessments,
  makeBehaviorOverview,
  makeBehaviorScoreResponse,
  makeBehaviorTrainResponse,
  makeColdStartProfile,
  makeEvaluationOverview,
  makeEventDetail,
  makeExplorerResponse,
  makeGraphAnalyzeResponse,
  makeGraphResponse,
  makeGraphSyncResponse,
  makeHealth,
  makeNodeDetail,
  makeProfile,
  makeRunCreatePayload,
  makeRunDetailFor,
  makeRunsList,
  makeSubjectsResponse,
  makeToolsResponse,
  type DashboardRole,
} from "./fixtures";

export const SESSION_COOKIE = "mcpguard_access_token";

export interface PostedRequest {
  method: string;
  path: string;
  /** Parsed JSON body, or `null` when the request had no body. */
  body: unknown;
}

export interface MockBackend {
  /** Requests observed by the mock as `METHOD /path?query`, in arrival order. */
  calls: string[];
  /** Non-GET requests observed by the mock, including their parsed JSON body. */
  posted: PostedRequest[];
}

export interface MockBackendOptions {
  role?: DashboardRole;
}

/** Sets the presence-only session cookie checked by `proxy.ts`. */
export async function signInAs(
  page: Page,
  baseURL: string | undefined,
  role: DashboardRole = "analyst",
): Promise<void> {
  const url = new URL(baseURL || "http://127.0.0.1:3100");
  await page.context().addCookies([
    {
      name: SESSION_COOKIE,
      value: `e2e-session-${role}`,
      domain: url.hostname,
      path: "/",
    },
  ]);
}

function intParam(value: string | null, fallback: number, max: number): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) return fallback;
  return Math.min(Math.floor(parsed), max);
}

function readJson<T>(request: Request): T | null {
  try {
    return request.postDataJSON() as T;
  } catch {
    return null;
  }
}

/**
 * Installs a deterministic mock behind the browser-facing `/api/proxy/*` route.
 * Next.js routing, `proxy.ts` session gating, server rendering and all client
 * state machines still run for real. Register test-specific routes afterwards
 * (Playwright resolves the most recently added handler first) or call
 * `route.fallback()` to delegate to this mock.
 */
export async function mockBackend(page: Page, options: MockBackendOptions = {}): Promise<MockBackend> {
  const user = USERS[options.role ?? "analyst"];
  const calls: string[] = [];
  const posted: PostedRequest[] = [];

  await page.routeWebSocket(/\/ws\/security-events/, (ws) => {
    ws.onMessage(() => {
      // Client pings are intentionally ignored; connected state is pushed once.
    });
    ws.send(
      JSON.stringify({
        type: "connected",
        server_time: "2026-12-20T12:00:00Z",
        notice: null,
      }),
    );
  });

  await page.route("**/api/proxy/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace(/^\/api\/proxy/, "");
    const method = request.method();
    calls.push(`${method} ${path}${url.search}`);
    if (method !== "GET") posted.push({ method, path, body: readJson<unknown>(request) });

    const json = (body: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: "application/json",
        headers: { "cache-control": "no-store" },
        body: JSON.stringify(body),
      });

    if (method === "GET" && path === "/auth/me") return json(user);
    if (method === "GET" && path === "/health") return json(makeHealth());
    if (method === "GET" && path === "/approvals/summary") {
      return json({ pending: 0, oldest_pending_at: null });
    }
    if (method === "POST" && path === "/auth/ws-ticket") {
      return json({ ticket: "e2e-ticket", expires_in: 30, websocket_path: "/ws/security-events" });
    }

    /* ----------------------------- Evaluations ---------------------------- */
    if (method === "GET" && path === "/evaluations/overview") {
      const raw = url.searchParams.get("split") || "test";
      const split: EvaluationSplitFilter =
        raw === "train" || raw === "validation" || raw === "all" || raw === "test" ? raw : "test";
      return json(makeEvaluationOverview(split));
    }
    if (method === "POST" && path === "/evaluations/runs") {
      const body = readJson<{ split?: string; baselines?: string[] }>(request);
      const split: EvaluationSplit =
        body?.split === "train" || body?.split === "validation" ? body.split : "test";
      const baselines = Array.isArray(body?.baselines)
        ? body.baselines.filter((name) => BASELINE_ORDER.includes(name))
        : [...BASELINE_ORDER];
      const payload: EvaluationRunCreateResponse = makeRunCreatePayload(split, baselines);
      return json(payload, 201);
    }
    if (method === "GET" && path === "/evaluations/runs") {
      const limit = Math.max(1, intParam(url.searchParams.get("limit"), 10, 100));
      const offset = intParam(url.searchParams.get("offset"), 0, 10_000);
      return json(makeRunsList(limit, offset));
    }
    const exportMatch = /^\/evaluations\/runs\/([^/]+)\/export$/.exec(path);
    if (method === "GET" && exportMatch) {
      const runId = decodeURIComponent(exportMatch[1]);
      const format = url.searchParams.get("format") || "json";
      const extension = format === "markdown" || format === "md" ? "md" : format;
      const detail = makeRunDetailFor(runId);
      const body =
        format === "json"
          ? JSON.stringify(detail, null, 2)
          : format === "csv"
            ? "scenario_id,outcome,passed\nMCPB-001,TP,true\nMCPB-068,FP,false\n"
            : "# MCPBench-Security evaluation run\n\nReported as measured.\n";
      const contentType =
        format === "json" ? "application/json" : format === "csv" ? "text/csv" : "text/markdown";
      return route.fulfill({
        status: 200,
        contentType,
        headers: {
          "content-disposition": `attachment; filename="mcpguard-evaluation-run.${extension}"`,
          "x-mcpguard-export-rows": "2",
          "x-mcpguard-data-origin": "evaluation",
        },
        body,
      });
    }
    const runMatch = /^\/evaluations\/runs\/([^/]+)$/.exec(path);
    if (method === "GET" && runMatch) {
      return json(makeRunDetailFor(decodeURIComponent(runMatch[1])));
    }
    if (method === "GET" && path === "/evaluations/dataset") {
      const rawSplit = url.searchParams.get("split");
      const splitFilter: EvaluationSplit | null =
        rawSplit === "train" || rawSplit === "validation" || rawSplit === "test" ? rawSplit : null;
      const limit = Math.max(1, intParam(url.searchParams.get("limit"), 25, 100));
      const offset = intParam(url.searchParams.get("offset"), 0, 10_000);
      const payload = makeExplorerResponse(splitFilter, limit, offset);
      if (splitFilter && splitFilter !== "test") {
        return json({ ...payload, cases: [], total: 0 });
      }
      return json(payload);
    }

    /* ------------------------------ Behavior ------------------------------ */
    if (method === "GET" && path === "/behavior/overview") return json(makeBehaviorOverview());
    if (method === "GET" && path === "/behavior/subjects") return json(makeSubjectsResponse());
    if (method === "GET" && path === "/behavior/profiles") {
      const status = url.searchParams.get("status");
      const items = [makeProfile(), makeColdStartProfile()].filter(
        (profile) => !status || profile.status === status,
      );
      return json({ items, total: items.length });
    }
    const profileMatch = /^\/behavior\/profiles\/([^/]+)$/.exec(path);
    if (method === "GET" && profileMatch) {
      const subjectId = decodeURIComponent(profileMatch[1]);
      const profile = subjectId === OPS_SUBJECT_ID ? makeColdStartProfile() : makeProfile();
      const payload: BehaviorProfileDetailResponse = {
        profile,
        feature_definitions: [
          { name: "payload_size", description: "Serialized argument payload size in bytes." },
          { name: "argument_count", description: "Number of top-level tool arguments." },
        ],
        model:
          profile.status === "active"
            ? {
                version: "iforest-v1.1.0-abc123",
                artifact_sha256: "c".repeat(64),
                training_meta: { samples: profile.sample_count, window_days: 30 },
                metrics: {},
              }
            : null,
        assessments: makeBehaviorAssessments().filter((item) => item.subject_id === subjectId),
      };
      return json(payload);
    }
    if (method === "GET" && path === "/behavior/assessments") {
      const flaggedOnly = url.searchParams.get("flagged_only") === "true";
      const subjectFilter = url.searchParams.get("subject_id");
      const limit = Math.max(1, intParam(url.searchParams.get("limit"), 25, 200));
      const offset = intParam(url.searchParams.get("offset"), 0, 10_000);
      const filtered = makeBehaviorAssessments().filter(
        (item) =>
          (!flaggedOnly || item.is_anomaly) && (!subjectFilter || item.subject_id === subjectFilter),
      );
      return json({
        items: filtered.slice(offset, offset + limit),
        total: filtered.length,
        limit,
        offset,
      });
    }
    if (method === "POST" && path === "/behavior/train") {
      const body = readJson<{ subject_id?: string | null; force?: boolean }>(request);
      const payload = makeBehaviorTrainResponse(Boolean(body?.force));
      const subjectId = body?.subject_id ?? null;
      if (!subjectId) return json(payload);
      // A single-subject request only reports that subject's outcome.
      const results = payload.results.filter((item) => item.subject_id === subjectId);
      const summary: Record<string, number> = {};
      for (const item of results) summary[item.status] = (summary[item.status] || 0) + 1;
      return json({ ...payload, results, summary });
    }
    if (method === "POST" && path === "/behavior/score") {
      const body = readJson<{ subject_id?: string; tool_name?: string }>(request);
      return json(
        makeBehaviorScoreResponse({
          tool: body?.tool_name || "docs__search",
          subject_id: body?.subject_id || "docs-bot",
        }),
      );
    }
    if (method === "GET" && path === "/tools") return json(makeToolsResponse());

    /* ------------------------------- Graph -------------------------------- */
    if (method === "GET" && path === "/graph") {
      return json(makeGraphResponse(url.searchParams.get("data_origin") || "all"));
    }
    const nodeMatch = /^\/graph\/nodes\/(.+)$/.exec(path);
    if (method === "GET" && nodeMatch) {
      return json(makeNodeDetail(decodeURIComponent(nodeMatch[1])));
    }
    if (method === "GET" && path === "/graph/neo4j/status") {
      return json(makeGraphResponse().neo4j);
    }
    if (method === "POST" && path === "/graph/analyze") {
      const body = readJson<{
        tool_name?: string;
        role?: string | null;
        client_id?: string | null;
      }>(request);
      return json(
        makeGraphAnalyzeResponse({
          tool: body?.tool_name || "docs__search",
          server: "docs",
          client_id: body?.client_id || "docs-bot",
          role: body?.role || "developer",
        }),
      );
    }
    if (method === "POST" && path === "/graph/sync") {
      return json(makeGraphSyncResponse());
    }

    /* ------------------------------- Events ------------------------------- */
    const eventMatch = /^\/events\/([^/]+)$/.exec(path);
    if (method === "GET" && eventMatch) {
      const eventId = decodeURIComponent(eventMatch[1]);
      return json(makeEventDetail({ id: eventId }));
    }

    return json({ detail: `E2E mock has no handler for ${method} ${path}` }, 404);
  });

  return { calls, posted };
}
