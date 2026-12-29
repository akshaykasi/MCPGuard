import { MarkerType, Position, type Edge, type Node } from "@xyflow/react";
import type { GraphNode, ThreatGraphResponse } from "@/lib/types";

export type SecurityNodeData = {
  label: string;
  nodeType: string;
  risk: number;
  events: number;
  blocked: number;
  sublabel: string;
  selected: boolean;
  dimmed: boolean;
};

export type SecurityFlowNode = Node<SecurityNodeData, "security">;
export type SecurityFlowEdge = Edge;

const NODE_GAP = 92;
const SIDE_GAP = 62;
const X_CLIENT = 0;
const X_TOOL = 400;
const X_SIDE = 840;

const DECISION_PRIORITY: Record<string, number> = {
  allow: 1,
  require_approval: 2,
  block: 3,
};

const KNOWN_TYPES = new Set(["client", "tool", "server", "threat"]);

function isKnownType(type: string): boolean {
  return KNOWN_TYPES.has(type);
}

function sublabelFor(node: GraphNode): string {
  switch (node.type) {
    case "client":
      return node.role ? `role · ${node.role}` : "client identity";
    case "server":
      return node.trust_status ? `trust · ${node.trust_status}` : "MCP server";
    case "tool": {
      const parts = [node.server, node.sensitive ? "sensitive" : null].filter(Boolean);
      return parts.length ? parts.join(" · ") : "MCP tool";
    }
    case "threat":
      return node.severity ? `threat · ${node.severity}` : "threat category";
    default:
      return node.type;
  }
}

function toFlowNode(node: GraphNode, x: number, y: number): SecurityFlowNode {
  return {
    id: node.id,
    type: "security",
    position: { x, y },
    sourcePosition: Position.Right,
    targetPosition: Position.Left,
    data: {
      label: node.label || node.id,
      nodeType: isKnownType(node.type) ? node.type : "other",
      risk: Number(node.max_risk || 0),
      events: Number(node.events || 0),
      blocked: Number(node.blocked || 0),
      sublabel: sublabelFor(node),
      selected: false,
      dimmed: false,
    },
  };
}

interface EdgeAggregate {
  source: string;
  target: string;
  type: string;
  count: number;
  maxRisk: number;
  decision: string | null;
}

function styleEdge(aggregate: EdgeAggregate): SecurityFlowEdge {
  const id = `flow:${aggregate.type}:${aggregate.source}->${aggregate.target}`;
  const base = { id, source: aggregate.source, target: aggregate.target };

  if (aggregate.type === "HOSTED") {
    const color = "#4b6180";
    return {
      ...base,
      className: "react-flow__edge-hosted",
      style: { stroke: color, strokeWidth: 1.2, strokeDasharray: "5 5", opacity: 0.8 },
      markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color },
      zIndex: 0,
    };
  }

  if (aggregate.type === "TRIGGERED") {
    const color = "#fb7185";
    return {
      ...base,
      className: "react-flow__edge-triggered",
      style: {
        stroke: color,
        strokeWidth: 1.5 + Math.min(1.2, aggregate.maxRisk / 100),
        strokeDasharray: "2 4",
        opacity: 0.92,
      },
      markerEnd: { type: MarkerType.ArrowClosed, width: 13, height: 13, color },
      zIndex: 1,
    };
  }

  // INVOKED edges are coloured by the most severe decision between the pair.
  const decision = aggregate.decision || "allow";
  const color = decision === "block" ? "#f87171" : decision === "require_approval" ? "#fbbf24" : "#34d399";
  const isAllowed = decision === "allow";
  const label =
    !isAllowed && aggregate.type === "INVOKED"
      ? `${decision.replace("_", " ")}${aggregate.count > 1 ? ` ×${aggregate.count}` : ""}`
      : undefined;

  return {
    ...base,
    className: "react-flow__edge-invoked",
    style: {
      stroke: color,
      strokeWidth: decision === "block" ? 2.3 : decision === "require_approval" ? 2 : 1.2 + Math.min(1.1, aggregate.maxRisk / 90),
      opacity: isAllowed ? 0.5 : 0.92,
    },
    label,
    labelStyle: { fill: color, fontSize: 9, fontWeight: 600 },
    labelBgStyle: { fill: "#0b1422", fillOpacity: 0.92 },
    labelBgPadding: [4, 2],
    labelBgBorderRadius: 4,
    markerEnd: { type: MarkerType.ArrowClosed, width: 13, height: 13, color },
    zIndex: 1,
  };
}

export function buildFlowElements(graph: Pick<ThreatGraphResponse, "nodes" | "edges">): {
  nodes: SecurityFlowNode[];
  edges: SecurityFlowEdge[];
} {
  const clients: GraphNode[] = [];
  const tools: GraphNode[] = [];
  const servers: GraphNode[] = [];
  const threats: GraphNode[] = [];
  const others: GraphNode[] = [];

  for (const node of graph.nodes) {
    if (node.type === "client") clients.push(node);
    else if (node.type === "tool") tools.push(node);
    else if (node.type === "server") servers.push(node);
    else if (node.type === "threat") threats.push(node);
    else others.push(node);
  }

  clients.sort((a, b) => a.label.localeCompare(b.label));
  tools.sort((a, b) => `${a.server || ""}${a.label}`.localeCompare(`${b.server || ""}${b.label}`));
  others.sort((a, b) => a.label.localeCompare(b.label));
  servers.sort((a, b) => a.label.localeCompare(b.label));
  threats.sort((a, b) => a.label.localeCompare(b.label));

  const leftTools = [...tools, ...others];
  const leftRows = Math.max(clients.length, leftTools.length, 1);
  const leftHeight = leftRows * NODE_GAP;

  const serverHeight = servers.length * SIDE_GAP;
  const threatGap = servers.length > 0 && threats.length > 0 ? 80 : 0;
  const rightHeight = serverHeight + threatGap + threats.length * SIDE_GAP;
  const canvasHeight = Math.max(leftHeight, rightHeight, NODE_GAP);

  const nodes: SecurityFlowNode[] = [];
  const nodeIds = new Set<string>();

  const clientsTop = (canvasHeight - clients.length * NODE_GAP) / 2;
  clients.forEach((node, index) => {
    nodes.push(toFlowNode(node, X_CLIENT, clientsTop + index * NODE_GAP));
    nodeIds.add(node.id);
  });

  const toolsTop = (canvasHeight - leftTools.length * NODE_GAP) / 2;
  leftTools.forEach((node, index) => {
    nodes.push(toFlowNode(node, X_TOOL, toolsTop + index * NODE_GAP));
    nodeIds.add(node.id);
  });

  const rightTop = (canvasHeight - rightHeight) / 2;
  servers.forEach((node, index) => {
    nodes.push(toFlowNode(node, X_SIDE, rightTop + index * SIDE_GAP));
    nodeIds.add(node.id);
  });
  const threatsTop = rightTop + serverHeight + threatGap;
  threats.forEach((node, index) => {
    nodes.push(toFlowNode(node, X_SIDE, threatsTop + index * SIDE_GAP));
    nodeIds.add(node.id);
  });

  const aggregates = new Map<string, EdgeAggregate>();
  for (const edge of graph.edges) {
    if (!nodeIds.has(edge.source) || !nodeIds.has(edge.target)) continue;
    const key = `${edge.type}:${edge.source}->${edge.target}`;
    const risk = Number(edge.risk_score ?? edge.max_risk ?? 0) || 0;
    const increment = edge.type === "INVOKED" ? 1 : Math.max(1, Number(edge.count ?? 1) || 1);
    const existing = aggregates.get(key);
    if (!existing) {
      aggregates.set(key, {
        source: edge.source,
        target: edge.target,
        type: edge.type,
        count: increment,
        maxRisk: risk,
        decision: edge.decision || null,
      });
      continue;
    }
    existing.count += increment;
    existing.maxRisk = Math.max(existing.maxRisk, risk);
    if (edge.decision) {
      const current = existing.decision ? DECISION_PRIORITY[existing.decision] || 0 : 0;
      const next = DECISION_PRIORITY[edge.decision] || 0;
      if (next >= current) existing.decision = edge.decision;
    }
  }

  const edges = Array.from(aggregates.values())
    .sort((a, b) => a.type.localeCompare(b.type) || a.source.localeCompare(b.source) || a.target.localeCompare(b.target))
    .map(styleEdge);

  return { nodes, edges };
}

export function miniMapColor(node: Node): string {
  const type = (node.data as Partial<SecurityNodeData> | undefined)?.nodeType;
  if (type === "client") return "#38bdf8";
  if (type === "tool") return "#34d399";
  if (type === "server") return "#a78bfa";
  if (type === "threat") return "#fb7185";
  return "#64748b";
}
