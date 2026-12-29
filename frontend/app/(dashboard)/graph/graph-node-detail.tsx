"use client";

import { ArrowLeft, ArrowRight, Network, X } from "lucide-react";
import type { GraphEdge, GraphNode, GraphNodeDetail } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { cn, formatNumber, shortId } from "@/lib/utils";
import { CopyButton } from "@/components/shared/copy";
import { LoadingRows, ErrorState } from "@/components/shared/states";
import { RiskBar } from "@/components/shared/charts";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge, DecisionBadge, RiskBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const TYPE_COLORS: Record<string, string> = {
  client: "#38bdf8",
  tool: "#34d399",
  server: "#a78bfa",
  threat: "#fb7185",
};

export function RiskiestNodes({
  nodes,
  loading,
  onSelect,
}: {
  nodes: GraphNode[];
  loading: boolean;
  onSelect: (nodeId: string) => void;
}) {
  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <div>
          <CardTitle>Riskiest nodes</CardTitle>
          <CardDescription>
            Ranked by the maximum risk score of events touching the node in this projection. Select a node to
            inspect its attributes and edges.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="min-h-0 flex-1">
        {loading ? (
          <LoadingRows rows={6} columns={2} />
        ) : nodes.length === 0 ? (
          <div className="rounded-lg border border-dashed border-line/80 bg-white/[0.012] px-4 py-7 text-center">
            <Network className="mx-auto mb-2 h-4 w-4 text-[#5f7189]" />
            <p className="text-[12px] font-medium text-[#cfdaea]">No ranked nodes</p>
            <p className="mt-1 text-[10.5px] leading-relaxed text-muted">
              Riskiest nodes appear once the projection contains recorded events.
            </p>
          </div>
        ) : (
          <div className="space-y-1.5">
            {nodes.slice(0, 10).map((node, index) => (
              <button
                key={node.id}
                type="button"
                onClick={() => onSelect(node.id)}
                className="flex w-full items-center gap-2.5 rounded-lg border border-line/70 bg-white/[0.015] px-2.5 py-2 text-left transition-colors hover:border-[#314866] hover:bg-white/[0.035] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/30"
              >
                <span className="mono w-5 shrink-0 text-[10px] text-[#5f7189]">{index + 1}</span>
                <span
                  className="h-2 w-2 shrink-0 rounded-full"
                  style={{ backgroundColor: TYPE_COLORS[node.type] || "#64748b" }}
                />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[11.5px] font-medium text-[#dce7f6]">{node.label}</span>
                  <span className="mt-0.5 block truncate text-[9.5px] text-[#6d7f97]">
                    {node.type} · {formatNumber(node.events)} event{node.events === 1 ? "" : "s"}
                    {node.blocked > 0 ? ` · ${formatNumber(node.blocked)} blocked` : ""}
                  </span>
                </span>
                <RiskBar score={node.max_risk} className="shrink-0" />
              </button>
            ))}
            {nodes.length > 10 ? (
              <p className="pt-1 text-[9.5px] text-[#5f7189]">
                Showing the top 10 of {formatNumber(nodes.length)} ranked nodes.
              </p>
            ) : null}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function NodeTypeBadge({ type }: { type: string }) {
  const toneMap: Record<string, "info" | "success" | "violet" | "danger" | "neutral"> = {
    client: "info",
    tool: "success",
    server: "violet",
    threat: "danger",
  };
  return (
    <Badge tone={toneMap[type] || "neutral"}>
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{ backgroundColor: TYPE_COLORS[type] || "#64748b" }}
      />
      {type}
    </Badge>
  );
}

export function GraphNodeDetailPanel({
  nodeId,
  limit,
  onClose,
  onSelectNode,
}: {
  nodeId: string;
  limit: number;
  onClose: () => void;
  onSelectNode: (nodeId: string) => void;
}) {
  const { data, error, loading, reload } = useApiQuery<GraphNodeDetail>(
    `/graph/nodes/${encodeURIComponent(nodeId)}?limit=${limit}`,
  );

  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Network className="h-4 w-4 text-sky-300" />
            Node inspector
          </CardTitle>
          <CardDescription>
            Attributes and connected edges from the current projection (limit {formatNumber(limit)} events).
          </CardDescription>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button variant="ghost" size="icon-xs" onClick={onClose} title="Back to riskiest nodes" aria-label="Back to riskiest nodes">
            <X />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="min-h-0 flex-1">
        {loading && !data ? (
          <LoadingRows rows={7} columns={2} />
        ) : error && !data ? (
          <div className="space-y-2">
            <ErrorState message={error} onRetry={reload} compact />
            <p className="text-[10px] leading-relaxed text-[#61738b]">
              The graph may have been refreshed or the projection changed since this node was selected. Close the
              inspector and pick the node again.
            </p>
          </div>
        ) : data ? (
          <NodeDetailBody detail={data} onSelectNode={onSelectNode} />
        ) : null}
      </CardContent>
    </Card>
  );
}

function NodeDetailBody({
  detail,
  onSelectNode,
}: {
  detail: GraphNodeDetail;
  onSelectNode: (nodeId: string) => void;
}) {
  const { node, incoming, outgoing, neighbors } = detail;
  const attributes: Array<{ label: string; value: React.ReactNode }> = [];
  if (node.role) attributes.push({ label: "Role", value: node.role });
  if (node.slug) attributes.push({ label: "Server slug", value: node.slug });
  if (node.trust_status) {
    attributes.push({ label: "Trust status", value: <Badge tone={node.trust_status === "trusted" ? "success" : "warning"}>{node.trust_status}</Badge> });
  }
  if (node.tool_name) attributes.push({ label: "Tool name", value: node.tool_name });
  if (node.server) attributes.push({ label: "Server", value: node.server });
  if (node.sensitive !== null && node.sensitive !== undefined) {
    attributes.push({ label: "Sensitive tool", value: node.sensitive ? "yes" : "no" });
  }
  if (node.resource_classes?.length) {
    attributes.push({
      label: "Resource classes",
      value: (
        <span className="flex flex-wrap gap-1">
          {node.resource_classes.map((item) => (
            <Badge key={item} tone="outline" className="normal-case tracking-normal">
              {item}
            </Badge>
          ))}
        </span>
      ),
    });
  }
  if (node.category) attributes.push({ label: "Threat category", value: node.category });
  if (node.severity) attributes.push({ label: "Severity", value: <Badge tone="danger">{node.severity}</Badge> });
  if (node.rule_ids?.length) {
    attributes.push({
      label: "Rule IDs",
      value: (
        <span className="flex flex-wrap gap-1">
          {node.rule_ids.map((rule) => (
            <Badge key={rule} tone="outline" className="mono normal-case tracking-normal">
              {rule}
            </Badge>
          ))}
        </span>
      ),
    });
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <p className="truncate text-[14px] font-semibold text-[#edf3fc]">{node.label}</p>
            <div className="mt-1 flex items-center gap-1">
              <span className="mono truncate text-[9.5px] text-[#61738b]" title={node.id}>
                {node.id}
              </span>
              <CopyButton value={node.id} label="Copy node ID" />
            </div>
          </div>
          <NodeTypeBadge type={node.type} />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2">
        <Fact label="Events" value={formatNumber(node.events)} />
        <Fact label="Max risk" value={node.max_risk} extra={<RiskBar score={node.max_risk} className="mt-1" />} />
        <Fact label="Allowed" value={formatNumber(node.allowed)} />
        <Fact label="Blocked" value={formatNumber(node.blocked)} tone={node.blocked > 0 ? "danger" : undefined} />
        <Fact label="Require approval" value={formatNumber(node.approval_required)} tone={node.approval_required > 0 ? "warning" : undefined} />
        <Fact label="Last seen" value={<RelativeTime value={node.last_seen} />} />
      </div>

      {attributes.length > 0 ? (
        <div>
          <p className="mb-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Attributes</p>
          <dl className="space-y-1 rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
            {attributes.map((item) => (
              <div key={item.label} className="flex items-start justify-between gap-3 text-[10.5px]">
                <dt className="shrink-0 text-[#6d7f97]">{item.label}</dt>
                <dd className="min-w-0 text-right text-[#c2cfe0]">{item.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      ) : null}

      <div>
        <p className="mb-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
          Neighbors ({neighbors.length})
        </p>
        {neighbors.length === 0 ? (
          <p className="rounded-md border border-dashed border-line/80 px-2.5 py-2 text-[10.5px] text-muted">
            This node has no connected edges in the projection.
          </p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {neighbors.map((neighbor) => (
              <button
                key={neighbor.id}
                type="button"
                onClick={() => onSelectNode(neighbor.id)}
                title={neighbor.id}
                className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2 py-1 text-[10px] text-[#c2cfe0] transition-colors hover:border-[#314866] hover:bg-white/[0.05]"
              >
                <span
                  className="h-1.5 w-1.5 shrink-0 rounded-full"
                  style={{ backgroundColor: TYPE_COLORS[neighbor.type] || "#64748b" }}
                />
                <span className="truncate">{neighbor.label}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      <EdgeList title="Outgoing edges" edges={outgoing} direction="out" onSelectNode={onSelectNode} />
      <EdgeList title="Incoming edges" edges={incoming} direction="in" onSelectNode={onSelectNode} />
    </div>
  );
}

function Fact({
  label,
  value,
  tone,
  extra,
}: {
  label: string;
  value: React.ReactNode;
  tone?: "danger" | "warning";
  extra?: React.ReactNode;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div
        className={cn(
          "mono mt-1 text-[12px] font-medium",
          tone === "danger" ? "text-red-300" : tone === "warning" ? "text-amber-300" : "text-[#dbe6f5]",
        )}
      >
        {value}
      </div>
      {extra}
    </div>
  );
}

function EdgeList({
  title,
  edges,
  direction,
  onSelectNode,
}: {
  title: string;
  edges: GraphEdge[];
  direction: "in" | "out";
  onSelectNode: (nodeId: string) => void;
}) {
  const visible = edges.slice(0, 12);
  return (
    <div>
      <p className="mb-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
        {title} ({edges.length})
      </p>
      {edges.length === 0 ? (
        <p className="rounded-md border border-dashed border-line/80 px-2.5 py-2 text-[10.5px] text-muted">
          No {direction === "out" ? "outgoing" : "incoming"} edges in the projection.
        </p>
      ) : (
        <div className="space-y-1.5">
          {visible.map((edge) => {
            const otherId = direction === "out" ? edge.target : edge.source;
            const edgeType = edge.type || "EDGE";
            return (
              <div key={edge.id} className="rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 items-start gap-1.5">
                    {direction === "out" ? (
                      <ArrowRight className="mt-0.5 h-3 w-3 shrink-0 text-[#5f7189]" />
                    ) : (
                      <ArrowLeft className="mt-0.5 h-3 w-3 shrink-0 text-[#5f7189]" />
                    )}
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => onSelectNode(otherId)}
                        className="block max-w-full truncate text-left text-[10.5px] font-medium text-[#cfdaea] hover:text-accent"
                        title={otherId}
                      >
                        {otherId}
                      </button>
                      <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[9px] text-[#61738b]">
                        <span className="uppercase tracking-wide">{edgeType}</span>
                        {edge.count && edge.count > 1 ? <span>×{formatNumber(edge.count)}</span> : null}
                        {edge.rule_ids?.length ? <span className="mono">{edge.rule_ids.join(", ")}</span> : null}
                        {edge.last_seen || edge.timestamp ? (
                          <span>
                            <Timestamp value={edge.last_seen || edge.timestamp} />
                          </span>
                        ) : null}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center justify-end gap-1">
                    {edge.decision ? <DecisionBadge decision={edge.decision} /> : null}
                    {edge.risk_score !== undefined && edge.risk_score !== null ? (
                      <RiskBadge level={edge.risk_level} score={edge.risk_score} />
                    ) : edge.max_risk !== undefined && edge.max_risk !== null ? (
                      <Badge tone="outline">max {edge.max_risk}</Badge>
                    ) : null}
                  </div>
                </div>
                {edge.event_id ? (
                  <p className="mono mt-1 text-[9px] text-[#53657d]">event {shortId(edge.event_id, 13)}</p>
                ) : null}
              </div>
            );
          })}
          {edges.length > visible.length ? (
            <p className="text-[9.5px] text-[#5f7189]">
              Showing {visible.length} of {formatNumber(edges.length)} edges. Open the event or refresh with a larger
              projection limit to inspect older edges.
            </p>
          ) : null}
        </div>
      )}
    </div>
  );
}
