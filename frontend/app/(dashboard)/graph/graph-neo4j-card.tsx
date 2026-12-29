"use client";

import { useState } from "react";
import { Database, RefreshCw, Upload } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { GraphSyncResponse, Neo4jStatus } from "@/lib/types";
import { cn, formatDateTime, formatNumber } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { RelativeTime } from "@/components/shared/time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function GraphNeo4jCard({
  status,
  limit,
  canWrite,
}: {
  status: Neo4jStatus | null;
  limit: number;
  canWrite: boolean;
}) {
  const [freshStatus, setFreshStatus] = useState<Neo4jStatus | null>(null);
  const [checking, setChecking] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncResult, setSyncResult] = useState<GraphSyncResponse | null>(null);

  const effective = freshStatus ?? status;

  const recheck = async () => {
    setChecking(true);
    setStatusError(null);
    try {
      const fresh = await api.graph.neo4jStatus();
      setFreshStatus(fresh);
    } catch (cause) {
      setStatusError(cause instanceof ApiError ? cause.message : "Unable to query Neo4j status.");
    } finally {
      setChecking(false);
    }
  };

  const runSync = async () => {
    setSyncing(true);
    setSyncError(null);
    try {
      const result = await api.graph.sync(limit);
      setSyncResult(result);
      setConfirmOpen(false);
      toast.success(
        `Neo4j sync complete: ${formatNumber(result.nodes_written)} nodes and ${formatNumber(result.edges_written)} edges written.`,
      );
    } catch (cause) {
      const message = cause instanceof ApiError ? cause.message : "Unable to sync the graph to Neo4j.";
      setSyncError(message);
      setConfirmOpen(false);
      toast.error(message);
    } finally {
      setSyncing(false);
    }
  };

  const canSync = canWrite && Boolean(effective?.ready);

  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Database className="h-4 w-4 text-violet-300" />
            Neo4j synchronisation
          </CardTitle>
          <CardDescription>
            Optional mirror of the projection for interactive graph exploration. NetworkX remains the source of
            truth for this page and sync never runs implicitly.
          </CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={() => void recheck()} disabled={checking}>
          <RefreshCw className={cn(checking && "animate-spin")} /> {checking ? "Checking…" : "Recheck status"}
        </Button>
      </CardHeader>
      <CardContent className="flex-1 space-y-3.5">
        {statusError ? (
          <Callout tone="warning" title="Status check failed">
            {statusError}
          </Callout>
        ) : null}

        {!effective ? (
          <p className="rounded-md border border-dashed border-line/80 bg-white/[0.012] px-3 py-3 text-[11px] leading-relaxed text-muted">
            No Neo4j status has been loaded yet. The projection request reports it automatically; you can also use
            Recheck status.
          </p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={effective.configured ? "success" : "neutral"}>
                configured: {String(effective.configured)}
              </Badge>
              <Badge tone={effective.driver_available ? "success" : "neutral"}>
                driver: {String(effective.driver_available)}
              </Badge>
              <Badge tone={effective.ready ? "success" : "warning"}>ready: {String(effective.ready)}</Badge>
            </div>

            <Callout tone={effective.ready ? "info" : "warning"} title={effective.ready ? "Neo4j configuration present" : "Sync unavailable"}>
              {effective.detail}
              {effective.ready ? (
                <p className="mt-1 text-[10px] leading-relaxed text-[#8698b0]">
                  <span className="mono">ready</span> reflects configuration, password presence and driver
                  availability. Connectivity is only verified when a sync actually runs.
                </p>
              ) : null}
            </Callout>

            <div className="grid gap-2 sm:grid-cols-2">
              <Fact label="URI" value={effective.uri || "—"} mono />
              <Fact label="Database" value={effective.database || "—"} mono />
              <Fact label="Checked at" value={formatDateTime(effective.checked_at)} hint={<RelativeTime value={effective.checked_at} />} />
              <Fact label="Sync limit" value={`${formatNumber(limit)} events`} hint="applies across all data origins" />
            </div>
          </>
        )}

        <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Explicit sync</p>
          <p className="mt-1.5 text-[10.5px] leading-relaxed text-[#9fb0c6]">
            Push the current projection (up to {formatNumber(limit)} recent events across all data origins) into
            Neo4j using idempotent <span className="mono">MERGE</span> writes. Matching nodes and relationships are
            created or updated. Every sync is recorded in the audit log as{" "}
            <span className="mono">graph.sync</span>.
          </p>
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setConfirmOpen(true)}
              disabled={!canSync || syncing}
              title={
                !canWrite
                  ? "Requires the policies:write permission"
                  : !effective?.ready
                    ? "Neo4j is not ready"
                    : "Sync the graph to Neo4j"
              }
            >
              <Upload /> {syncing ? "Syncing…" : "Sync graph to Neo4j"}
            </Button>
            {!canWrite ? (
              <span className="text-[10px] text-amber-200/80">
                Requires <span className="mono">policies:write</span> (administrator).
              </span>
            ) : !effective?.ready ? (
              <span className="text-[10px] text-amber-200/80">
                Disabled until Neo4j reports <span className="mono">ready: true</span>.
              </span>
            ) : (
              <span className="text-[10px] text-[#61738b]">A confirmation dialog is shown before writing.</span>
            )}
          </div>
        </div>

        {syncError ? (
          <Callout tone="danger" title="Sync failed">
            {syncError}
          </Callout>
        ) : null}

        {syncResult ? (
          <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.05] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-emerald-300/90">
                Last sync completed
              </p>
              <Badge tone={syncResult.synced ? "success" : "warning"}>synced: {String(syncResult.synced)}</Badge>
            </div>
            <div className="mt-2.5 grid gap-2 sm:grid-cols-2">
              <Fact label="Nodes written" value={formatNumber(syncResult.nodes_written)} mono />
              <Fact label="Edges written" value={formatNumber(syncResult.edges_written)} mono />
              <Fact label="Database" value={syncResult.database} mono />
              <Fact label="Synced at" value={formatDateTime(syncResult.synced_at)} />
            </div>
            <p className="mono mt-2 break-all text-[9.5px] text-[#7387a1]">
              backend {syncResult.backend} · {syncResult.uri}
            </p>
            <p className="mt-1.5 text-[9.5px] leading-relaxed text-[#6d7f97]">
              Written through the backend <span className="mono">POST /graph/sync</span> endpoint and recorded in the
              audit log as <span className="mono">graph.sync</span>.
            </p>
          </div>
        ) : null}
      </CardContent>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!syncing) setConfirmOpen(open);
        }}
        title="Sync graph projection to Neo4j?"
        description={`Merge the current projection of up to ${formatNumber(limit)} recent events into Neo4j database "${effective?.database || "—"}" at ${effective?.uri || "the configured URI"}. Connectivity is verified during the sync; the operation is audited as graph.sync.`}
        confirmLabel="Sync now"
        busy={syncing}
        onConfirm={runSync}
      />
    </Card>
  );
}

function Fact({
  label,
  value,
  mono,
  hint,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
  hint?: React.ReactNode;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className={cn("mt-1 break-words text-[11px] text-[#d2deed]", mono && "mono text-[10.5px]")}>{value}</div>
      {hint ? <div className="mt-1 text-[9.5px] text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
