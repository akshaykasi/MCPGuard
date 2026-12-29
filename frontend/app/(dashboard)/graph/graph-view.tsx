"use client";

import { useMemo, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { Activity, Layers, Network, RefreshCw, ShieldAlert, SlidersHorizontal } from "lucide-react";
import type { ThreatGraphResponse } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { DataOriginBadge } from "@/components/ui/badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label, Select } from "@/components/ui/input";
import { GraphNodeDetailPanel, RiskiestNodes } from "./graph-node-detail";
import { SuspiciousPathsCard } from "./graph-suspicious-paths";
import { GraphAnalyzeCard } from "./graph-analyze-card";
import { GraphNeo4jCard } from "./graph-neo4j-card";

const GraphFlow = dynamic(() => import("./graph-flow").then((mod) => mod.GraphFlow), {
  ssr: false,
  loading: () => (
    <div className="flex h-[560px] items-center justify-center rounded-lg border border-line/80 bg-[#070e18] text-[11.5px] text-muted">
      Loading interactive graph canvas…
    </div>
  ),
});

const ORIGIN_OPTIONS = [
  { value: "all", label: "All data origins" },
  { value: "live", label: "Live gateway traffic" },
  { value: "security_lab", label: "Synthetic lab" },
  { value: "evaluation", label: "Evaluation runs" },
  { value: "benchmark", label: "Benchmark runs" },
];

const LIMIT_OPTIONS = [
  { value: 100, label: "100 recent events" },
  { value: 300, label: "300 recent events" },
  { value: 500, label: "500 recent events" },
  { value: 1000, label: "1,000 recent events" },
  { value: 1500, label: "1,500 recent events (max)" },
];

export default function GraphView() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("graph:read");
  const canSync = hasPermission("policies:write");

  const [origin, setOrigin] = useState("all");
  const [limit, setLimit] = useState(300);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const graphPath = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    if (origin !== "all") params.set("data_origin", origin);
    return `/graph?${params.toString()}`;
  }, [origin, limit]);

  const { data, error, loading, refreshing, reload, lastUpdated } = useApiQuery<ThreatGraphResponse>(
    canRead ? graphPath : null,
  );

  const stats = data?.stats;
  const nodeTypeCounts = stats?.node_types || {};
  const edgeTypeCounts = stats?.edge_types || {};
  const hasGraph = Boolean(data && data.nodes.length > 0);

  const changeOrigin = (value: string) => {
    setOrigin(value);
    setSelectedNodeId(null);
  };
  const changeLimit = (value: number) => {
    setLimit(value);
    setSelectedNodeId(null);
  };

  const flowKey = `${origin}:${limit}:${lastUpdated ?? 0}`;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Operations"
        title="Threat intelligence graph"
        description="Read-only graph projection of recorded, sanitized MCP events. Clients, tools, servers and threat categories are connected by invocation, hosting and trigger relationships so risky chains are visible at a glance."
        actions={
          <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
            <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
          </Button>
        }
      />

      {!canRead ? (
        <PermissionNotice permission="graph:read" />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              label="Graph nodes"
              value={stats ? formatNumber(stats.nodes) : null}
              hint={
                stats
                  ? `${formatNumber(nodeTypeCounts.client || 0)} clients · ${formatNumber(nodeTypeCounts.tool || 0)} tools · ${formatNumber(nodeTypeCounts.server || 0)} servers · ${formatNumber(nodeTypeCounts.threat || 0)} threats`
                  : "awaiting projection"
              }
              icon={Network}
              accent="info"
              loading={loading && !data}
            />
            <KpiCard
              label="Graph edges"
              value={stats ? formatNumber(stats.edges) : null}
              hint={
                stats
                  ? `${formatNumber(edgeTypeCounts.INVOKED || 0)} invoked · ${formatNumber(edgeTypeCounts.HOSTED || 0)} hosted · ${formatNumber(edgeTypeCounts.TRIGGERED || 0)} triggered`
                  : "awaiting projection"
              }
              icon={Layers}
              accent="violet"
              loading={loading && !data}
            />
            <KpiCard
              label="Events projected"
              value={stats ? formatNumber(stats.events_projected) : null}
              hint={
                data
                  ? `source filter: ${data.data_origin_filter} · newest ${formatNumber(limit)} events`
                  : "awaiting projection"
              }
              icon={Activity}
              accent="neutral"
              loading={loading && !data}
            />
            <KpiCard
              label="Flagged events"
              value={stats ? formatNumber(stats.flagged_events) : null}
              hint={
                stats
                  ? stats.flagged_events > 0
                    ? "blocked, approval-required or 60+ risk events in the projection"
                    : "no flagged events in the projection"
                  : "awaiting projection"
              }
              icon={ShieldAlert}
              accent={stats && stats.flagged_events > 0 ? "warning" : "success"}
              loading={loading && !data}
            />
          </div>

          <Card>
            <CardHeader className="flex-col items-stretch gap-3 lg:flex-row lg:items-end lg:justify-between">
              <div className="min-w-0">
                <CardTitle>Projection controls</CardTitle>
                <CardDescription>
                  Narrow the projection by data origin or by how many of the most recent events are read. The graph is
                  rebuilt on the backend for every request; nothing is cached or simulated here.
                </CardDescription>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label htmlFor="graph-origin-filter">Data origin</Label>
                  <Select
                    id="graph-origin-filter"
                    value={origin}
                    onChange={(event) => changeOrigin(event.target.value)}
                    className="h-8 text-xs sm:w-[210px]"
                  >
                    {ORIGIN_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="graph-limit">Event window</Label>
                  <Select
                    id="graph-limit"
                    value={limit}
                    onChange={(event) => changeLimit(Number(event.target.value))}
                    className="h-8 text-xs sm:w-[210px]"
                  >
                    {LIMIT_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
            </CardHeader>
            {data ? (
              <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-line/60 pt-3 text-[10.5px] text-[#7387a1]">
                <SlidersHorizontal className="h-3.5 w-3.5 text-[#5f7189]" />
                <span>
                  backend <span className="mono text-[#a9bbd2]">{data.backend}</span>
                </span>
                <span aria-hidden>·</span>
                <span>
                  generated {formatDateTime(data.generated_at)}
                </span>
                <span aria-hidden>·</span>
                <span>
                  {origin === "all" ? (
                    <Badge tone="outline">all data origins</Badge>
                  ) : (
                    <DataOriginBadge origin={origin} />
                  )}
                </span>
                <span aria-hidden>·</span>
                <span>{data.safety}</span>
              </CardContent>
            ) : null}
          </Card>

          {loading && !data ? (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Threat graph projection</CardTitle>
                  <CardDescription>Building the projection from recorded events…</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <LoadingRows rows={9} columns={4} />
              </CardContent>
            </Card>
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} />
          ) : data ? (
            <>
              {error ? (
                <Callout tone="warning" title="Refresh failed">
                  {error} Showing the most recently loaded projection.
                </Callout>
              ) : null}

              <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
                <Card className="min-w-0">
                  <CardHeader>
                    <div className="min-w-0">
                      <CardTitle>Threat graph projection</CardTitle>
                      <CardDescription>
                        Click a node to inspect its attributes and edges. Drag nodes to rearrange the layout; scroll to
                        zoom and drag the background to pan.
                      </CardDescription>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
                      <Badge tone="outline" className="normal-case tracking-normal">
                        {formatNumber(data.stats.nodes)} nodes / {formatNumber(data.stats.edges)} edges
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2.5">
                    {hasGraph ? (
                      <>
                        <GraphFlow
                          key={flowKey}
                          graph={data}
                          selectedNodeId={selectedNodeId}
                          onSelectNode={setSelectedNodeId}
                        />
                        <p className="text-[9.5px] leading-relaxed text-[#5f7189]">
                          Layout positions are computed in the browser from the returned projection and reset on
                          refresh. Parallel invocations between the same client and tool are aggregated into one edge
                          coloured by the most severe decision. The projection is read-only and never calls an
                          upstream MCP server.
                        </p>
                      </>
                    ) : (
                      <EmptyState
                        icon={Network}
                        title="No events in this projection"
                        description={
                          origin === "all"
                            ? "No recorded request events exist yet, so the threat graph is empty. Send traffic through the MCP gateway or the security lab, then refresh this page."
                            : `No recorded request events match the "${origin}" data origin. Evaluation and benchmark runs may not persist gateway events.`
                        }
                        action={
                          <div className="flex flex-wrap items-center justify-center gap-2">
                            {origin !== "all" ? (
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => changeOrigin("all")}
                              >
                                View all data origins
                              </Button>
                            ) : (
                              <Button asChild variant="outline" size="sm">
                                <Link href="/servers">Browse MCP servers</Link>
                              </Button>
                            )}
                            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
                              <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
                            </Button>
                          </div>
                        }
                      />
                    )}
                  </CardContent>
                </Card>

                <div className="min-w-0">
                  {selectedNodeId ? (
                    <GraphNodeDetailPanel
                      key={selectedNodeId}
                      nodeId={selectedNodeId}
                      limit={limit}
                      onClose={() => setSelectedNodeId(null)}
                      onSelectNode={setSelectedNodeId}
                    />
                  ) : (
                    <RiskiestNodes
                      nodes={data.riskiest_nodes || []}
                      loading={loading && !data}
                      onSelect={setSelectedNodeId}
                    />
                  )}
                </div>
              </div>

              <SuspiciousPathsCard paths={data.suspicious_paths || []} />

              <div className="grid gap-4 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]">
                <GraphAnalyzeCard nodes={data.nodes} />
                <GraphNeo4jCard status={data.neo4j} limit={limit} canWrite={canSync} />
              </div>
            </>
          ) : (
            <EmptyState
              icon={Network}
              title="Projection unavailable"
              description="No graph projection has been loaded yet. Use Refresh to retry."
              action={
                <Button variant="outline" size="sm" onClick={reload}>
                  <RefreshCw /> Refresh
                </Button>
              }
            />
          )}
        </>
      )}
    </div>
  );
}
