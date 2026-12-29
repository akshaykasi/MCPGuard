"use client";

import { useMemo } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MiniMap,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  type Edge,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Bot, CircleDot, Server, ShieldAlert, Wrench, type LucideIcon } from "lucide-react";
import type { ThreatGraphResponse } from "@/lib/types";
import { cn } from "@/lib/utils";
import {
  buildFlowElements,
  miniMapColor,
  type SecurityFlowEdge,
  type SecurityFlowNode,
} from "./graph-layout";

interface NodeMeta {
  icon: LucideIcon;
  chip: string;
  highRiskBorder: string;
  label: string;
}

const NODE_META: Record<string, NodeMeta> = {
  client: {
    icon: Bot,
    chip: "border-sky-500/25 bg-sky-500/10 text-sky-300",
    highRiskBorder: "border-amber-500/60",
    label: "Client",
  },
  tool: {
    icon: Wrench,
    chip: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
    highRiskBorder: "border-amber-500/60",
    label: "Tool",
  },
  server: {
    icon: Server,
    chip: "border-violet-500/25 bg-violet-500/10 text-violet-300",
    highRiskBorder: "border-amber-500/60",
    label: "Server",
  },
  threat: {
    icon: ShieldAlert,
    chip: "border-red-500/25 bg-red-500/10 text-red-300",
    highRiskBorder: "border-red-500/60",
    label: "Threat",
  },
  other: {
    icon: CircleDot,
    chip: "border-line bg-white/5 text-muted",
    highRiskBorder: "border-amber-500/60",
    label: "Other",
  },
};

const HANDLE_STYLE = { width: 7, height: 7, background: "#42566f", border: "1px solid #0b1422" };

// React Flow v13 styles its chrome through CSS custom properties instead of a
// color-mode prop, so the dark dashboard palette is applied on the wrapper.
const FLOW_STYLE = {
  "--xy-background-color": "#070e18",
  "--xy-controls-button-background-color": "#0f1c2e",
  "--xy-controls-button-background-color-hover": "#172a42",
  "--xy-controls-button-color": "#a9bbd2",
  "--xy-controls-button-color-hover": "#edf3fc",
  "--xy-controls-button-border-color": "#233650",
  "--xy-controls-box-shadow": "0 8px 24px -12px rgba(0,0,0,0.8)",
  "--xy-minimap-background-color": "#0b1422",
  "--xy-minimap-mask-background-color": "rgba(4,10,18,0.72)",
  "--xy-minimap-mask-stroke-color": "#2c405f",
  "--xy-minimap-node-stroke-color": "#0b1422",
  "--xy-attribution-background-color": "rgba(11,20,34,0.78)",
} as React.CSSProperties;

function SecurityNode({ data }: NodeProps<SecurityFlowNode>) {
  const meta = NODE_META[data.nodeType] || NODE_META.other;
  const Icon = meta.icon;
  const highRisk = data.risk >= 60;
  const mediumRisk = data.risk >= 30;
  return (
    <div
      className={cn(
        "relative flex h-[60px] w-[216px] items-center gap-2.5 rounded-lg border bg-[#0c1727]/95 px-2.5 py-2 shadow-[0_10px_28px_-14px_rgba(0,0,0,0.9)] transition-[opacity,border-color,box-shadow]",
        highRisk ? meta.highRiskBorder : "border-[#24364e]",
        data.selected && "border-accent/80 ring-2 ring-accent/30",
        data.dimmed && "opacity-30",
      )}
    >
      <Handle type="target" position={Position.Left} style={HANDLE_STYLE} isConnectable={false} />
      <span className={cn("flex h-7 w-7 shrink-0 items-center justify-center rounded-md border", meta.chip)}>
        <Icon className="h-3.5 w-3.5" />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[11px] font-medium text-[#e2ebf8]" title={data.label}>
          {data.label}
        </span>
        <span className="mt-0.5 block truncate text-[9px] text-[#7387a1]" title={data.sublabel}>
          {data.sublabel}
        </span>
      </span>
      <span className="flex shrink-0 flex-col items-end gap-0.5">
        <span
          className={cn(
            "mono rounded px-1 py-0.5 text-[9.5px] font-semibold leading-none",
            highRisk
              ? "bg-red-500/15 text-red-300"
              : mediumRisk
                ? "bg-amber-500/15 text-amber-300"
                : "bg-emerald-500/10 text-emerald-300",
          )}
          title="Maximum recorded event risk score at this node"
        >
          {data.risk}
        </span>
        <span className="whitespace-nowrap text-[8.5px] leading-none text-[#61738b]">
          {data.events} evt{data.blocked > 0 ? ` · ${data.blocked} blk` : ""}
        </span>
      </span>
      <Handle type="source" position={Position.Right} style={HANDLE_STYLE} isConnectable={false} />
    </div>
  );
}

const nodeTypes = { security: SecurityNode };

export function GraphFlow({
  graph,
  selectedNodeId,
  onSelectNode,
}: {
  graph: Pick<ThreatGraphResponse, "nodes" | "edges">;
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null) => void;
}) {
  return (
    <ReactFlowProvider>
      <GraphFlowInner graph={graph} selectedNodeId={selectedNodeId} onSelectNode={onSelectNode} />
    </ReactFlowProvider>
  );
}

function GraphFlowInner({
  graph,
  selectedNodeId,
  onSelectNode,
}: {
  graph: Pick<ThreatGraphResponse, "nodes" | "edges">;
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null) => void;
}) {
  const initial = useMemo(() => buildFlowElements(graph), [graph]);
  const [nodes, , onNodesChange] = useNodesState<SecurityFlowNode>(initial.nodes);
  const [edges, , onEdgesChange] = useEdgesState<SecurityFlowEdge>(initial.edges);

  const displayNodes = useMemo<SecurityFlowNode[]>(
    () =>
      nodes.map((node) => {
        const selected = node.id === selectedNodeId;
        const dimmed = Boolean(selectedNodeId) && !selected;
        if (node.data.selected === selected && node.data.dimmed === dimmed) return node;
        return { ...node, data: { ...node.data, selected, dimmed } };
      }),
    [nodes, selectedNodeId],
  );

  const displayEdges = useMemo<Edge[]>(
    () =>
      edges.map((edge) => {
        if (!selectedNodeId) return edge;
        const connected = edge.source === selectedNodeId || edge.target === selectedNodeId;
        const className = connected ? edge.className : cn(edge.className, "opacity-20");
        return className === edge.className ? edge : { ...edge, className };
      }),
    [edges, selectedNodeId],
  );

  return (
    <div
      className="h-[560px] w-full overflow-hidden rounded-lg border border-line/80 bg-[#070e18]"
      style={FLOW_STYLE}
    >
      <ReactFlow
        nodes={displayNodes}
        edges={displayEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={nodeTypes}
        onNodeClick={(_, node) => onSelectNode(node.id)}
        onPaneClick={() => onSelectNode(null)}
        fitView
        fitViewOptions={{ padding: 0.2, maxZoom: 1.05, minZoom: 0.15 }}
        minZoom={0.08}
        maxZoom={1.75}
        nodesConnectable={false}
        deleteKeyCode={null}
        proOptions={{ hideAttribution: false }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1c2b40" />
        <Controls showInteractive={false} position="bottom-left" />
        <MiniMap
          position="bottom-right"
          pannable
          zoomable
          nodeColor={miniMapColor}
          maskColor="rgba(4, 10, 18, 0.72)"
        />
        <Panel position="top-left" className="m-2.5">
          <div className="flex max-w-[620px] flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-line/80 bg-[#0b1422]/92 px-2.5 py-1.5 text-[9.5px] text-[#9fb0c6] shadow-lg backdrop-blur">
            <span className="flex items-center gap-1.5">
              <span className="h-1 w-4 rounded-full bg-emerald-400" /> invoked · allow
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-1 w-4 rounded-full bg-amber-400" /> require approval
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-1 w-4 rounded-full bg-red-400" /> block
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0 w-4 border-t border-dashed border-[#5a7192]" /> hosted
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0 w-4 border-t-2 border-dotted border-rose-400" /> triggered
            </span>
          </div>
        </Panel>
      </ReactFlow>
    </div>
  );
}
