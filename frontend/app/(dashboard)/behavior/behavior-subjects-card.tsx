"use client";

import Link from "next/link";
import { BrainCircuit, RefreshCw, Users } from "lucide-react";
import type { BehaviorSubject, BehaviorSubjectsResponse } from "@/lib/types";
import { cn, formatNumber, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export function BehaviorSubjectsCard({
  data,
  error,
  loading,
  refreshing,
  reload,
  canWrite,
  onTrain,
}: {
  data: BehaviorSubjectsResponse | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
  reload: () => void;
  canWrite: boolean;
  onTrain: (subject: BehaviorSubject) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Users className="h-4 w-4 text-sky-300" />
            Clients &amp; baseline eligibility
          </CardTitle>
          <CardDescription>
            Every registered MCP client is a behavioral subject keyed by its{" "}
            <span className="mono">client_id</span>. Eligibility counts only live, allowed and completed
            requests inside the trailing {data?.window_days ?? 30}-day window; a baseline needs at least{" "}
            {data?.required_samples ?? 20} such events.
          </CardDescription>
        </div>
        <Button variant="ghost" size="icon-xs" onClick={reload} disabled={refreshing || loading} title="Reload subjects">
          <RefreshCw className={cn(refreshing && "animate-spin")} />
        </Button>
      </CardHeader>
      <CardContent>
        {loading && !data ? (
          <LoadingRows rows={4} columns={5} />
        ) : error && !data ? (
          <ErrorState message={error} onRetry={reload} compact />
        ) : data ? (
          <>
            {error ? (
              <Callout tone="warning" title="Refresh failed" className="mb-3">
                {error} Showing the most recently loaded subjects.
              </Callout>
            ) : null}

            {data.items.length === 0 ? (
              <EmptyState
                icon={Users}
                title="No MCP clients registered"
                description="Behavioral subjects are the registered MCP clients. Register a client and send allowed live requests through the gateway before training baselines."
                action={
                  <Button asChild variant="outline" size="sm">
                    <Link href="/servers">Browse MCP servers</Link>
                  </Button>
                }
                compact
              />
            ) : (
              <>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Client</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead>Eligible history</TableHead>
                      <TableHead>Profile status</TableHead>
                      <TableHead>Last trained</TableHead>
                      <TableHead className="text-right">Baseline</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((subject) => (
                      <SubjectRow
                        key={subject.subject_id}
                        subject={subject}
                        requiredSamples={data.required_samples}
                        canWrite={canWrite}
                        onTrain={onTrain}
                      />
                    ))}
                  </TableBody>
                </Table>
                <p className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] leading-relaxed text-[#61738b]">
                  <span>
                    {data.items.length} client{data.items.length === 1 ? "" : "s"} · window{" "}
                    {data.window_days} days · minimum {data.required_samples} eligible events
                  </span>
                  {!canWrite ? (
                    <span className="text-amber-200/80">
                      Training requires <span className="mono">behavior:write</span> (administrator or
                      security analyst).
                    </span>
                  ) : null}
                </p>
              </>
            )}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

function SubjectRow({
  subject,
  requiredSamples,
  canWrite,
  onTrain,
}: {
  subject: BehaviorSubject;
  requiredSamples: number;
  canWrite: boolean;
  onTrain: (subject: BehaviorSubject) => void;
}) {
  const eligible = Math.max(0, subject.eligible_events);
  const required = Math.max(1, subject.required_samples || requiredSamples);
  const pct = Math.min(100, Math.round((eligible / required) * 100));
  const missing = Math.max(0, required - eligible);
  const profile = subject.profile;
  const trainLabel = profile?.status === "active" ? "Retrain" : "Train";

  return (
    <TableRow>
      <TableCell className="min-w-[190px]">
        <div className="flex items-center gap-1.5">
          <span className="truncate text-[12px] font-medium text-[#dce7f6]" title={subject.subject_name}>
            {subject.subject_name}
          </span>
          {!subject.is_active ? <Badge tone="neutral">inactive</Badge> : null}
        </div>
        <p className="mono mt-0.5 truncate text-[10px] text-[#61738b]" title={subject.subject_id}>
          {subject.subject_id}
        </p>
      </TableCell>
      <TableCell className="whitespace-nowrap text-[11px] text-[#9fb0c6]">
        {subject.role ? titleCase(subject.role.replace(/_/g, " ")) : "—"}
      </TableCell>
      <TableCell className="min-w-[170px]">
        <div className="flex items-baseline justify-between gap-2">
          <span className="mono text-[11px] text-[#c2cfe0]">
            {formatNumber(eligible)} <span className="text-[#61738b]">/ {required}</span>
          </span>
          <span
            className={cn(
              "text-[9.5px]",
              subject.eligible_for_training ? "text-emerald-300/90" : "text-amber-200/80",
            )}
          >
            {subject.eligible_for_training ? "eligible" : `${formatNumber(missing)} more needed`}
          </span>
        </div>
        <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
          <div
            className={cn("h-full rounded-full", subject.eligible_for_training ? "bg-emerald-400" : "bg-amber-400")}
            style={{ width: `${pct}%` }}
          />
        </div>
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1">
          <StatusBadge status={subject.status} />
          {profile?.drift_detected ? <Badge tone="warning">drift</Badge> : null}
        </div>
        {profile?.last_scored_at ? (
          <p className="mt-1 text-[9.5px] text-[#61738b]">
            scored <RelativeTime value={profile.last_scored_at} />
          </p>
        ) : null}
      </TableCell>
      <TableCell className="whitespace-nowrap">
        {profile?.last_trained_at ? (
          <>
            <Timestamp value={profile.last_trained_at} className="text-[10.5px] text-[#9fb0c6]" />
            <p className="mt-0.5 text-[9.5px] text-[#61738b]">
              <RelativeTime value={profile.last_trained_at} /> · {formatNumber(profile.sample_count)} samples
            </p>
          </>
        ) : (
          <span className="text-[10.5px] text-[#5f7189]">never</span>
        )}
      </TableCell>
      <TableCell className="text-right">
        {canWrite ? (
          <Button
            variant="outline"
            size="xs"
            onClick={() => onTrain(subject)}
            title={
              subject.eligible_for_training
                ? `Train a behavioral baseline for ${subject.subject_name}`
                : `Only ${eligible} of ${required} eligible events are available — training reports insufficient_events`
            }
          >
            <BrainCircuit /> {trainLabel}
          </Button>
        ) : (
          <span className="text-[10px] text-[#5f7189]">read-only</span>
        )}
      </TableCell>
    </TableRow>
  );
}
