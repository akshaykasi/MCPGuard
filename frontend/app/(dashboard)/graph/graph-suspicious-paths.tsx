"use client";

import { useState } from "react";
import { Activity, ArrowRight, GitBranch } from "lucide-react";
import type { GraphSuspiciousPath } from "@/lib/types";
import { EmptyState } from "@/components/shared/states";
import { EventDetailDialog } from "@/components/shared/event-detail-dialog";
import { RiskBar } from "@/components/shared/charts";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge, DataOriginBadge, DecisionBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const PATH_NODE_COLORS: Record<string, string> = {
  client: "#38bdf8",
  tool: "#34d399",
  server: "#a78bfa",
  threat: "#fb7185",
};

export function SuspiciousPathsCard({ paths }: { paths: GraphSuspiciousPath[] }) {
  const [eventId, setEventId] = useState<string | null>(null);

  return (
    <>
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <CardTitle className="flex items-center gap-2">
              <GitBranch className="h-4 w-4 text-amber-300" />
              Suspicious paths
            </CardTitle>
            <CardDescription>
              Invoked calls in this projection that were blocked, required approval or scored 60+, ordered by risk.
              Each path links the invoking client to the tool and any threat categories triggered by the event.
            </CardDescription>
          </div>
          <Badge tone={paths.length > 0 ? "warning" : "neutral"} className="shrink-0">
            {paths.length} path{paths.length === 1 ? "" : "s"}
          </Badge>
        </CardHeader>
        <CardContent>
          {paths.length === 0 ? (
            <EmptyState
              icon={GitBranch}
              title="No suspicious paths in this projection"
              description="Paths appear when recorded invocations are blocked, require approval, or reach a risk score of 60 or higher. Allowed low-risk calls remain visible in the graph canvas."
              compact
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Path</TableHead>
                  <TableHead>Decision</TableHead>
                  <TableHead>Risk</TableHead>
                  <TableHead>Data origin</TableHead>
                  <TableHead>Recorded</TableHead>
                  <TableHead className="text-right">Event</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {paths.map((path, index) => (
                  <TableRow key={`${path.event_id || "path"}-${index}`}>
                    <TableCell className="min-w-[260px] max-w-[440px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {path.nodes.map((node, nodeIndex) => (
                          <span key={`${node.id}-${nodeIndex}`} className="inline-flex items-center gap-1.5">
                            {nodeIndex > 0 ? <ArrowRight className="h-3 w-3 text-[#4b5f7a]" /> : null}
                            <span
                              className="inline-flex max-w-[190px] items-center gap-1.5 rounded-md border border-line/80 bg-white/[0.02] px-1.5 py-0.5 text-[10px] text-[#c2cfe0]"
                              title={`${node.type}: ${node.id}`}
                            >
                              <span
                                className="h-1.5 w-1.5 shrink-0 rounded-full"
                                style={{ backgroundColor: PATH_NODE_COLORS[node.type] || "#64748b" }}
                              />
                              <span className="truncate">{node.label}</span>
                            </span>
                          </span>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      <DecisionBadge decision={path.decision} />
                    </TableCell>
                    <TableCell>
                      {path.risk_score !== null && path.risk_score !== undefined ? (
                        <RiskBar score={path.risk_score} />
                      ) : (
                        <span className="text-[10.5px] text-[#5f7189]">—</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <DataOriginBadge origin={path.data_origin} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Timestamp value={path.timestamp} className="text-[10.5px] text-[#9fb0c6]" />
                      <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                        <RelativeTime value={path.timestamp} />
                      </p>
                    </TableCell>
                    <TableCell className="text-right">
                      {path.event_id ? (
                        <Button variant="outline" size="xs" onClick={() => setEventId(path.event_id)}>
                          <Activity /> Inspect
                        </Button>
                      ) : (
                        <span className="text-[10.5px] text-[#5f7189]">no event reference</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <EventDetailDialog
        eventId={eventId}
        open={Boolean(eventId)}
        onOpenChange={(open) => {
          if (!open) setEventId(null);
        }}
      />
    </>
  );
}
