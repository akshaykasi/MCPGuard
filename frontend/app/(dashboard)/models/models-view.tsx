"use client";

import { RefreshCw, ShieldQuestion } from "lucide-react";
import type { ModelInventoryResponse } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SemanticClassifierCard } from "./semantic-card";
import { BehaviorBaselinesCard } from "./behavior-card";
import { EvaluationHighlightCard } from "./evaluation-highlight-card";
import { SandboxStatusCard } from "./sandbox-status-card";

export default function ModelsView() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("models:read");
  const { data, error, loading, refreshing, reload } = useApiQuery<ModelInventoryResponse>(
    canRead ? "/models" : null,
  );

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Governance"
        title="Models & artifacts"
        description="Read-only inventory of the probabilistic security components, their checksummed artifacts, training metrics and the latest persisted benchmark result. Nothing on this page retrains, activates or executes models; configuration lives in Settings and behavioral training lives in Behavior analytics."
        actions={
          <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
            <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
          </Button>
        }
      />

      {!canRead ? (
        <PermissionNotice permission="models:read" />
      ) : loading && !data ? (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Model inventory</CardTitle>
              <CardDescription>Loading model metadata and verifying artifact checksums…</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <LoadingRows rows={5} columns={4} />
          </CardContent>
        </Card>
      ) : error && !data ? (
        <ErrorState message={error} onRetry={reload} />
      ) : data ? (
        <>
          {error ? (
            <Callout tone="warning" title="Refresh failed">
              {error} Showing the most recently loaded inventory.
            </Callout>
          ) : null}

          <div className="flex flex-wrap items-center gap-2 text-[10.5px] text-[#61738b]">
            <span>Snapshot generated {formatDateTime(data.generated_at)}</span>
            <span aria-hidden>·</span>
            <span>
              <span className="mono text-[#8fa2bb]">{data.items.length}</span> registered component
              {data.items.length === 1 ? "" : "s"}
            </span>
          </div>

          {data.items.length === 0 ? (
            <EmptyState
              icon={ShieldQuestion}
              title="No model inventory reported"
              description="The backend returned an empty model inventory. Semantic classification and behavioral baselines appear here once the backend exposes them."
            />
          ) : (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Registered components</CardTitle>
                  <CardDescription>
                    Each probabilistic component contributes evidence to the six-factor risk score; none is an
                    autonomous authorization mechanism.
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Component</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Version</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Key figures</TableHead>
                      <TableHead>Action policy</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell>
                          <p className="text-[12px] font-medium text-[#dce7f6]">{item.name}</p>
                          <p className="mono mt-0.5 text-[10px] text-[#61738b]">{item.id}</p>
                        </TableCell>
                        <TableCell className="mono text-[11px] text-[#9fb0c6]">{item.model_type}</TableCell>
                        <TableCell className="mono text-[11px] text-[#c2cfe0]">{item.version || "—"}</TableCell>
                        <TableCell>
                          <StatusBadge status={item.status} />
                        </TableCell>
                        <TableCell className="text-[11px] text-[#9fb0c6]">
                          {item.id === "semantic_classifier"
                            ? `threshold ${item.threshold ?? "—"} · ${item.test_metrics?.n ?? "—"} test cases`
                            : item.profiles
                              ? `${item.profiles.active} active / ${item.profiles.total} profiles · ${item.model_versions_total ?? 0} versions`
                              : "—"}
                          {item.scoring_schema ? (
                            <p className="mono mt-0.5 text-[10px] text-[#61738b]">{item.scoring_schema}</p>
                          ) : null}
                        </TableCell>
                        <TableCell className="max-w-[280px] text-[10.5px] leading-relaxed text-[#8698b0]">
                          {item.action_policy}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}

          <SemanticClassifierCard semantic={data.semantic} />
          <BehaviorBaselinesCard behavior={data.behavior} />
          <EvaluationHighlightCard highlight={data.evaluation_highlight} />

          {data.notes.length ? (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Inventory notes</CardTitle>
                  <CardDescription>Scope and safety properties reported by the backend.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <ul className="space-y-1.5 text-[11px] leading-relaxed text-muted">
                  {data.notes.map((note) => (
                    <li key={note} className="flex gap-2">
                      <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[#4b5f7a]" />
                      <span>{note}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          ) : null}
        </>
      ) : (
        <EmptyState
          icon={ShieldQuestion}
          title="No inventory available"
          description="No model inventory has been loaded yet. Use Refresh to retry."
        />
      )}

      <SandboxStatusCard />
    </div>
  );
}
