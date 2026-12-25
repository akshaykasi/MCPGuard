"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Clock,
  FlaskConical,
  RefreshCw,
  Server,
  ShieldAlert,
  Timer,
  Wrench,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OverviewData } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import {
  cn,
  formatMs,
  formatNumber,
  formatPercent,
  titleCase,
} from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard, changePercent } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { ChartTooltip, DistributionBar, RiskBar } from "@/components/shared/charts";
import { EmptyState, ErrorState } from "@/components/shared/states";
import { SkeletonCards, Skeleton } from "@/components/ui/skeleton";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { Badge, DataOriginBadge, DecisionBadge, RiskBadge, SeverityBadge } from "@/components/ui/badge";
import { EventDetailDialog } from "@/components/shared/event-detail-dialog";
import { RelativeTime } from "@/components/shared/time";

const WINDOWS = [
  { value: 1, label: "Last hour" },
  { value: 6, label: "Last 6 hours" },
  { value: 24, label: "Last 24 hours" },
  { value: 168, label: "Last 7 days" },
  { value: 720, label: "Last 30 days" },
];

const DECISION_COLORS: Record<string, string> = {
  allow: "#34d399",
  block: "#f87171",
  require_approval: "#fbbf24",
};

export default function OverviewPage() {
  const [hours, setHours] = useState(24);
  const [eventId, setEventId] = useState<string | null>(null);
  const { data, error, loading, refreshing, reload, lastUpdated } = useApiQuery<OverviewData>(
    `/dashboard/overview?hours=${hours}`,
    { pollMs: 10_000 },
  );

  const decisionData = useMemo(() => {
    if (!data) return [];
    return data.decision_breakdown
      .filter((item) => item.count > 0)
      .map((item) => ({ ...item, name: titleCase(item.decision) }));
  }, [data]);

  const metrics = data?.metrics;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Security operations"
        title="Operational overview"
        description="Live gateway traffic, enforcement outcomes and inventory posture. Labelled Security Lab results are kept separate from live metrics."
        actions={
          <>
            <Select
              value={hours}
              onChange={(event) => setHours(Number(event.target.value))}
              className="h-8 w-[150px] text-xs"
              aria-label="Overview time window"
            >
              {WINDOWS.map((window) => (
                <option key={window.value} value={window.value}>
                  {window.label}
                </option>
              ))}
            </Select>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>
            Window: <span className="text-[#93a4bb]">{data?.window.hours ?? hours}h</span>
          </span>
          <span>
            Generated: <span className="text-[#93a4bb]">{data ? new Date(data.generated_at).toLocaleString() : "—"}</span>
          </span>
          {lastUpdated ? (
            <span className="flex items-center gap-1">
              <Clock className="h-3 w-3" /> refreshed <RelativeTime value={new Date(lastUpdated).toISOString()} />
            </span>
          ) : null}
        </div>
      </PageHeader>

      {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}

      {!data && loading ? (
        <div className="space-y-4">
          <SkeletonCards count={6} />
          <div className="grid gap-4 lg:grid-cols-[1.55fr_1fr]">
            <Card><CardContent className="pt-4"><Skeleton className="h-[250px] w-full" /></CardContent></Card>
            <Card><CardContent className="pt-4"><Skeleton className="h-[250px] w-full" /></CardContent></Card>
          </div>
        </div>
      ) : null}

      {data && metrics ? (
        <>
          {!data.has_traffic ? (
            <Callout tone="info" title="No inspected gateway traffic in this window">
              Counts above are zero because no MCP calls were evaluated — MCPGuard does not backfill or
              simulate live traffic. To produce evidence, connect an MCP client to{" "}
              <span className="mono text-[#c3d1e4]">/mcp/gateway</span> with an API key, or run the
              labelled Security Lab in its isolated sandbox.
              <div className="mt-2 flex flex-wrap gap-2">
                <Button asChild variant="outline" size="xs">
                  <Link href="/traffic">Open Live Traffic</Link>
                </Button>
                <Button asChild variant="outline" size="xs">
                  <Link href="/lab">Run Security Lab</Link>
                </Button>
              </div>
            </Callout>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <KpiCard
              label="Inspected requests"
              value={metrics.requests}
              icon={Activity}
              accent="info"
              hint={`${formatNumber(metrics.active_clients)} active clients`}
              delta={changePercent(metrics.requests, data.prior_period.requests)}
              deltaLabel="vs prior window"
            />
            <KpiCard
              label="Block rate"
              value={formatPercent(metrics.block_rate)}
              icon={ShieldAlert}
              accent={metrics.block_rate > 20 ? "danger" : "success"}
              hint={`${formatNumber(metrics.blocked)} blocked · ${formatNumber(metrics.allowed)} allowed`}
              delta={changePercent(metrics.block_rate, data.prior_period.block_rate)}
              deltaLabel="rate change"
            />
            <KpiCard
              label="Open threats"
              value={metrics.open_threats}
              icon={ShieldAlert}
              accent={metrics.critical_threats > 0 ? "danger" : "warning"}
              hint={`${formatNumber(metrics.critical_threats)} critical · ${formatNumber(metrics.open_alerts)} open alerts`}
            />
            <KpiCard
              label="Pending approvals"
              value={metrics.pending_approvals}
              icon={Timer}
              accent={metrics.pending_approvals > 0 ? "warning" : "success"}
              hint="Exact-argument, single-use"
            />
            <KpiCard
              label="Exposed tools"
              value={metrics.exposed_tools}
              icon={Wrench}
              accent="violet"
              hint={`${metrics.servers_enabled}/${metrics.servers_total} servers enabled`}
            />
            <KpiCard
              label="p95 gateway latency"
              value={formatMs(metrics.p95_latency_ms)}
              icon={Clock}
              accent="neutral"
              hint={`avg ${formatMs(metrics.avg_latency_ms)} · avg risk ${metrics.avg_risk}`}
              delta={changePercent(metrics.p95_latency_ms, data.prior_period.p95_latency_ms)}
              deltaLabel="vs prior"
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-[1.55fr_1fr]">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Traffic and enforcement</CardTitle>
                  <CardDescription>
                    Requests per {data.trend_granularity} bucket, split by gateway decision.
                  </CardDescription>
                </div>
                <Badge tone="outline">live only</Badge>
              </CardHeader>
              <CardContent>
                <div className="h-[254px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={data.trend} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
                      <defs>
                        <linearGradient id="totalFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.28} />
                          <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.02} />
                        </linearGradient>
                        <linearGradient id="blockedFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#f87171" stopOpacity={0.24} />
                          <stop offset="100%" stopColor="#f87171" stopOpacity={0.01} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 4" vertical={false} />
                      <XAxis
                        dataKey="bucket"
                        tickFormatter={(value: string) =>
                          hours <= 24
                            ? new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                            : new Date(value).toLocaleDateString([], { month: "short", day: "numeric" })
                        }
                        axisLine={false}
                        tickLine={false}
                        minTickGap={28}
                      />
                      <YAxis allowDecimals={false} axisLine={false} tickLine={false} width={38} />
                      <Tooltip
                        content={(props) => (
                          <ChartTooltip
                            active={props.active}
                            payload={props.payload as never}
                            label={props.label}
                            labelFormatter={(value) => new Date(String(value)).toLocaleString()}
                          />
                        )}
                      />
                      <Area type="monotone" dataKey="total" name="Requests" stroke="#38bdf8" strokeWidth={1.8} fill="url(#totalFill)" />
                      <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#f87171" strokeWidth={1.4} fill="url(#blockedFill)" />
                      <Area type="monotone" dataKey="require_approval" name="Approval required" stroke="#fbbf24" strokeWidth={1.2} fill="transparent" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Decision mix</CardTitle>
                  <CardDescription>Gateway enforcement outcome for the window.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                {decisionData.length ? (
                  <div className="flex items-center gap-3">
                    <div className="relative h-[174px] w-[174px] shrink-0">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={decisionData}
                            dataKey="count"
                            nameKey="name"
                            innerRadius={54}
                            outerRadius={78}
                            paddingAngle={2}
                            stroke="none"
                          >
                            {decisionData.map((entry) => (
                              <Cell key={entry.decision} fill={DECISION_COLORS[entry.decision] || "#64748b"} />
                            ))}
                          </Pie>
                          <Tooltip
                            content={(props) => (
                              <ChartTooltip
                                active={props.active}
                                payload={props.payload as never}
                                label={props.payload?.[0]?.name as string}
                              />
                            )}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                        <span className="mono text-xl font-semibold text-[#eef5ff]">{formatNumber(metrics.requests)}</span>
                        <span className="text-[9px] uppercase tracking-wider text-[#6d7f97]">requests</span>
                      </div>
                    </div>
                    <div className="min-w-0 flex-1 space-y-2.5">
                      {[
                        { key: "allow", label: "Allowed", color: "#34d399" },
                        { key: "block", label: "Blocked", color: "#f87171" },
                        { key: "require_approval", label: "Approval", color: "#fbbf24" },
                      ].map((item) => {
                        const count = data.decision_breakdown.find((entry) => entry.decision === item.key)?.count || 0;
                        return (
                          <div key={item.key}>
                            <div className="flex items-center justify-between text-[10.5px]">
                              <span className="flex items-center gap-1.5 text-[#93a4bb]">
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.color }} />
                                {item.label}
                              </span>
                              <span className="mono text-[#d2deed]">{formatNumber(count)}</span>
                            </div>
                            <div className="mt-1 h-1 overflow-hidden rounded-full bg-white/[0.05]">
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${metrics.requests ? (count / metrics.requests) * 100 : 0}%`,
                                  backgroundColor: item.color,
                                }}
                              />
                            </div>
                          </div>
                        );
                      })}
                      <div className="hairline-top pt-2.5">
                        <p className="text-[9.5px] text-[#61738b]">
                          Approval decision rate {formatPercent(metrics.approval_rate)} · avg risk {metrics.avg_risk}
                        </p>
                      </div>
                    </div>
                  </div>
                ) : (
                  <EmptyState
                    icon={Activity}
                    title="No decisions yet"
                    description="Enforcement outcomes appear after the first gateway request is evaluated."
                    compact
                  />
                )}
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.55fr_1fr]">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Recent inspected requests</CardTitle>
                  <CardDescription>Newest sanitized gateway evidence. Select a row for full detail.</CardDescription>
                </div>
                <Button asChild variant="ghost" size="xs">
                  <Link href="/traffic">
                    All traffic <ArrowUpRight />
                  </Link>
                </Button>
              </CardHeader>
              <CardContent className="px-2 pb-2">
                {data.recent_events.length ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-[11.5px]">
                      <thead>
                        <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                          <th className="px-2.5 py-1.5 text-left font-medium">Time</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Tool</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Client</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Decision</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Risk</th>
                          <th className="px-2.5 py-1.5 text-right font-medium">Latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.recent_events.map((event) => (
                          <tr
                            key={event.id}
                            className="cursor-pointer border-t border-line/50 transition-colors hover:bg-white/[0.025]"
                            onClick={() => setEventId(event.id)}
                          >
                            <td className="whitespace-nowrap px-2.5 py-2 text-[#7d8fa7]">
                              <RelativeTime value={event.timestamp} />
                            </td>
                            <td className="max-w-[210px] truncate px-2.5 py-2 text-[#d2deed]">
                              <span className="mono text-[10.5px]">{event.tool}</span>
                              <span className="ml-1.5 text-[9.5px] text-[#5f7189]">{event.server}</span>
                            </td>
                            <td className="max-w-[130px] truncate px-2.5 py-2 text-[#93a4bb]">{event.client}</td>
                            <td className="px-2.5 py-2"><DecisionBadge decision={event.decision} /></td>
                            <td className="px-2.5 py-2"><RiskBadge level={event.risk_level} score={event.risk_score} /></td>
                            <td className="mono px-2.5 py-2 text-right text-[#93a4bb]">{formatMs(event.latency_ms)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <EmptyState
                    icon={Activity}
                    title="No request evidence"
                    description="The gateway stores a sanitized record for each evaluated MCP request."
                    compact
                  />
                )}
              </CardContent>
            </Card>

            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Risk distribution</CardTitle>
                    <CardDescription>Observed request risk levels.</CardDescription>
                  </div>
                </CardHeader>
                <CardContent>
                  <DistributionBar
                    segments={[
                      { label: "Low", value: data.risk_breakdown.find((item) => item.level === "low")?.count || 0, color: "#34d399" },
                      { label: "Medium", value: data.risk_breakdown.find((item) => item.level === "medium")?.count || 0, color: "#fbbf24" },
                      { label: "High", value: data.risk_breakdown.find((item) => item.level === "high")?.count || 0, color: "#fb923c" },
                      { label: "Critical", value: data.risk_breakdown.find((item) => item.level === "critical")?.count || 0, color: "#f87171" },
                    ]}
                  />
                  <div className="mt-4 space-y-2">
                    <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#6d7f97]">Top categories</p>
                    {data.category_breakdown.length ? (
                      data.category_breakdown.slice(0, 5).map((category) => (
                        <div key={category.category} className="flex items-center justify-between gap-2 text-[10.5px]">
                          <span className="truncate text-[#93a4bb]">{titleCase(category.category)}</span>
                          <span className="mono text-[#c6d3e4]">{category.count}</span>
                        </div>
                      ))
                    ) : (
                      <p className="text-[10.5px] text-[#61738b]">No threat categories observed in this window.</p>
                    )}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Server posture</CardTitle>
                    <CardDescription>
                      {formatNumber(metrics.servers_trusted)} trusted · {formatNumber(metrics.servers_enabled)} enabled
                    </CardDescription>
                  </div>
                  <Server className="h-4 w-4 text-[#5f7189]" />
                </CardHeader>
                <CardContent>
                  {data.server_health.length ? (
                    <div className="space-y-2">
                      {data.server_health.map((health) => (
                        <div key={health.status} className="flex items-center justify-between text-[11px]">
                          <span className="capitalize text-[#93a4bb]">{health.status}</span>
                          <Badge tone={health.status === "healthy" ? "success" : health.status === "unreachable" ? "danger" : "warning"}>
                            {health.count}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11px] text-muted">No upstream MCP servers registered.</p>
                  )}
                  <div className="mt-3 flex items-center justify-between border-t border-line/60 pt-2.5 text-[10.5px]">
                    <span className="text-[#7d8fa7]">Exposed approved tools</span>
                    <span className="mono text-[#d2deed]">{metrics.exposed_tools}</span>
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Most active tools</CardTitle>
                  <CardDescription>Volume and block pressure this window.</CardDescription>
                </div>
              </CardHeader>
              <CardContent className="px-2 pb-3">
                {data.top_tools.length ? (
                  <div className="space-y-1">
                    {data.top_tools.map((tool) => (
                      <div key={`${tool.server}-${tool.tool}`} className="rounded-md px-2 py-1.5 hover:bg-white/[0.02]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="mono truncate text-[10.5px] text-[#d2deed]">{tool.tool}</span>
                          <span className="mono text-[10px] text-[#93a4bb]">{tool.calls}</span>
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2">
                          <span className="truncate text-[9.5px] text-[#5f7189]">{tool.server}</span>
                          <RiskBar score={tool.avg_risk} />
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="px-3 py-6 text-center text-[11px] text-muted">No tool calls in this window.</p>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Recent threats</CardTitle>
                  <CardDescription>Aggregated live detections requiring triage.</CardDescription>
                </div>
                <Button asChild variant="ghost" size="xs">
                  <Link href="/threats">Triage <ArrowUpRight /></Link>
                </Button>
              </CardHeader>
              <CardContent className="space-y-2">
                {data.recent_threats.length ? (
                  data.recent_threats.map((threat) => (
                    <div key={threat.id} className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-2">
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-[11px] font-medium text-[#d2deed]">{threat.rule_name}</p>
                        <SeverityBadge severity={threat.severity} />
                      </div>
                      <p className="mt-0.5 truncate text-[9.5px] text-[#6d7f97]">
                        {threat.tool} · {threat.occurrence_count} occurrence{threat.occurrence_count === 1 ? "" : "s"} · {threat.status}
                      </p>
                    </div>
                  ))
                ) : (
                  <p className="py-6 text-center text-[11px] text-muted">No threats observed.</p>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Latest Security Lab run</CardTitle>
                  <CardDescription>Synthetic corpus; never counted as live traffic.</CardDescription>
                </div>
                <DataOriginBadge origin="security_lab" />
              </CardHeader>
              <CardContent>
                {data.latest_lab_run ? (
                  <>
                    <div className="flex items-end justify-between">
                      <div>
                        <p className="mono text-[26px] font-semibold leading-none text-violet-200">
                          {data.latest_lab_run.passed}
                          <span className="text-sm text-[#6d7f97]">/{data.latest_lab_run.total}</span>
                        </p>
                        <p className="mt-1 text-[10px] text-[#7d8fa7]">cases matched expected labels</p>
                      </div>
                      <span className="text-[9.5px] text-[#61738b]">
                        <RelativeTime value={data.latest_lab_run.executed_at} />
                      </span>
                    </div>
                    <div className="mt-3 grid grid-cols-4 gap-1.5">
                      {[
                        { label: "TP", value: data.latest_lab_run.tp, tone: "text-emerald-300" },
                        { label: "FP", value: data.latest_lab_run.fp, tone: "text-amber-300" },
                        { label: "FN", value: data.latest_lab_run.fn, tone: "text-red-300" },
                        { label: "TN", value: data.latest_lab_run.tn, tone: "text-sky-300" },
                      ].map((item) => (
                        <div key={item.label} className="rounded-md border border-line/60 bg-white/[0.015] px-2 py-1.5 text-center">
                          <p className="text-[8.5px] uppercase text-[#6d7f97]">{item.label}</p>
                          <p className={cn("mono text-[13px] font-semibold", item.tone)}>{item.value}</p>
                        </div>
                      ))}
                    </div>
                    <Button asChild variant="outline" size="xs" className="mt-3 w-full">
                      <Link href="/lab">
                        <FlaskConical /> Open lab results
                      </Link>
                    </Button>
                  </>
                ) : (
                  <EmptyState
                    icon={FlaskConical}
                    title="No lab run yet"
                    description="Execute the labelled synthetic corpus to measure detection behavior without touching live traffic."
                    compact
                    action={
                      <Button asChild variant="outline" size="xs">
                        <Link href="/lab">Open Security Lab</Link>
                      </Button>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </div>

          <Callout tone="info" title="How these numbers are produced">
            {data.data_notes.live_metrics} {data.data_notes.lab_metrics} {data.data_notes.methodology}
          </Callout>
        </>
      ) : null}

      <EventDetailDialog
        eventId={eventId}
        open={eventId !== null}
        onOpenChange={(open) => {
          if (!open) setEventId(null);
        }}
      />
    </div>
  );
}
