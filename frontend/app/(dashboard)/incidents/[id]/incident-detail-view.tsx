"use client";

import { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  Clock,
  FileText,
  FolderTree,
  History,
  Info,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Repeat,
  ShieldAlert,
  User,
} from "lucide-react";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import type { IncidentDetail, IncidentEvidence, IncidentTimelineEntry } from "@/lib/types";
import {
  cn,
  formatDateTime,
  formatNumber,
  isUuid,
  shortId,
  timeAgo,
  titleCase,
} from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { EventDetailDialog } from "@/components/shared/event-detail-dialog";
import { RiskBar } from "@/components/shared/charts";
import { Badge, DataOriginBadge, DecisionBadge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { IncidentUpdateDialog } from "./incident-update-dialog";
import { AddEvidenceDialog } from "./add-evidence-dialog";
import { ReplayPanel } from "./replay-panel";

const EVIDENCE_TONES: Record<string, "info" | "warning" | "violet" | "neutral" | "success" | "danger"> = {
  note: "info",
  request_event: "warning",
  evidence: "violet",
  timeline: "neutral",
  control: "success",
  replay: "violet",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function BackLink() {
  return (
    <Link
      href="/incidents"
      className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#8698b0] transition-colors hover:text-accent"
    >
      <ArrowLeft className="h-3.5 w-3.5" /> Back to incidents
    </Link>
  );
}

export default function IncidentDetailView({ incidentId }: { incidentId: string }) {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("incidents:read");
  const canWrite = hasPermission("incidents:write");
  const canReplay = hasPermission("incidents:replay");
  const validId = isUuid(incidentId);

  const { data: incident, error, loading, refreshing, reload, setData } = useApiQuery<IncidentDetail>(
    canRead && validId ? `/incidents/${incidentId}` : null,
    { pollMs: 25_000 },
  );

  const [tab, setTab] = useState("overview");
  const [updateOpen, setUpdateOpen] = useState(false);
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  if (!canRead) {
    return (
      <div className="space-y-4">
        <BackLink />
        <PageHeader eyebrow="Investigation" title="Incident workspace" />
        <PermissionNotice permission="incidents:read" />
      </div>
    );
  }

  if (!validId) {
    return (
      <div className="space-y-4">
        <BackLink />
        <PageHeader eyebrow="Investigation" title="Incident workspace" />
        <EmptyState
          icon={FolderTree}
          title="Invalid incident reference"
          description={`"${incidentId}" is not a valid incident identifier. Incident identifiers are UUIDs.`}
          action={
            <Button asChild variant="outline" size="sm">
              <Link href="/incidents">Return to incidents</Link>
            </Button>
          }
        />
      </div>
    );
  }

  if (error && !incident) {
    const notFound = /not found/i.test(error);
    return (
      <div className="space-y-4">
        <BackLink />
        <PageHeader eyebrow="Investigation" title="Incident workspace" />
        {notFound ? (
          <EmptyState
            icon={ShieldAlert}
            title="Incident not found"
            description="This incident does not exist or is not visible to your account. It may have been removed or the link may be incorrect."
            action={
              <Button asChild variant="outline" size="sm">
                <Link href="/incidents">Return to incidents</Link>
              </Button>
            }
          />
        ) : (
          <ErrorState message={error} onRetry={reload} />
        )}
      </div>
    );
  }

  if (loading && !incident) {
    return (
      <div className="space-y-4">
        <BackLink />
        <PageHeader
          eyebrow="Investigation"
          title="Loading incident…"
          description="Fetching the incident record, evidence snapshots and investigation timeline."
        />
        <Card>
          <CardContent className="pt-4">
            <LoadingRows rows={8} columns={4} />
          </CardContent>
        </Card>
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="space-y-4">
        <BackLink />
        <PageHeader eyebrow="Investigation" title="Incident workspace" />
        <EmptyState
          icon={FolderTree}
          title="Incident unavailable"
          description="No incident record was returned. Try refreshing."
          action={
            <Button variant="outline" size="sm" onClick={reload}>
              <RefreshCw /> Retry
            </Button>
          }
        />
      </div>
    );
  }

  const evidence = incident.evidence || [];
  const timeline = incident.timeline || [];
  const requestEvidence = evidence.filter((item) => item.evidence_type === "request_event");
  const closed = incident.status === "resolved" || incident.status === "closed";

  return (
    <div className="space-y-4">
      <BackLink />
      <PageHeader
        eyebrow="Investigation"
        title={incident.title}
        description={`Incident ${incident.id} · opened ${formatDateTime(incident.created_at)}${incident.created_by_email ? ` by ${incident.created_by_email}` : ""} · last updated ${formatDateTime(incident.updated_at)}.`}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing || loading}>
              <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
            </Button>
            {canWrite ? (
              <>
                <Button variant="outline" size="sm" onClick={() => setUpdateOpen(true)}>
                  <Pencil /> Edit incident
                </Button>
                <Button size="sm" onClick={() => setEvidenceOpen(true)}>
                  <Plus /> Add evidence
                </Button>
              </>
            ) : null}
          </>
        }
      />

      {error ? (
        <Callout tone="warning" title="Refresh failed">
          {error} Showing the most recently loaded incident state.
        </Callout>
      ) : null}

      <Card>
        <CardContent className="space-y-3 pt-4">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={incident.status} />
            <SeverityBadge severity={incident.severity} />
            {incident.category ? (
              <Badge tone="outline" className="normal-case tracking-normal">
                {incident.category}
              </Badge>
            ) : null}
            <Badge tone="outline" className="normal-case tracking-normal">
              source: {incident.source}
            </Badge>
            <DataOriginBadge origin={incident.data_origin} />
            {incident.risk_score > 0 ? <RiskBar score={incident.risk_score} /> : null}
            <span className="ml-auto inline-flex items-center gap-1">
              <CopyButton value={incident.id} label="Copy incident ID" size="icon-xs" />
            </span>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <SummaryFact
              icon={User}
              label="Assignee"
              value={
                incident.assigned_to_email ||
                (incident.assigned_to ? shortId(incident.assigned_to, 13) : "unassigned")
              }
              hint={incident.assigned_to && incident.assigned_to_email ? shortId(incident.assigned_to, 13) : undefined}
            />
            <SummaryFact
              icon={FileText}
              label="Evidence"
              value={`${formatNumber(evidence.length)} item${evidence.length === 1 ? "" : "s"}`}
              hint={`${requestEvidence.length} linked request event${requestEvidence.length === 1 ? "" : "s"}`}
            />
            <SummaryFact
              icon={Repeat}
              label="Replays"
              value={formatNumber(incident.replay_count)}
              hint={
                incident.last_replayed_at
                  ? `last ${timeAgo(incident.last_replayed_at)}`
                  : "never replayed"
              }
            />
            <SummaryFact
              icon={Clock}
              label={closed ? "Closed" : "Last updated"}
              value={formatDateTime(closed ? incident.closed_at : incident.updated_at)}
              hint={closed ? "resolution recorded" : "open investigation"}
            />
          </div>
        </CardContent>
      </Card>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="flex h-auto w-full flex-wrap justify-start sm:w-auto">
          <TabsTrigger value="overview">
            <Info /> Overview
          </TabsTrigger>
          <TabsTrigger value="evidence">
            <FileText /> Evidence
            <span className="mono ml-1 text-[10px] text-[#7c8ca4]">{evidence.length}</span>
          </TabsTrigger>
          <TabsTrigger value="timeline">
            <History /> Timeline
            <span className="mono ml-1 text-[10px] text-[#7c8ca4]">{timeline.length}</span>
          </TabsTrigger>
          <TabsTrigger value="replay">
            <Repeat /> Replay
            <span className="mono ml-1 text-[10px] text-[#7c8ca4]">{incident.replay_count}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Description</CardTitle>
                    <CardDescription>Recorded context for this investigation.</CardDescription>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3">
                  {incident.description ? (
                    <p className="whitespace-pre-wrap text-[12px] leading-relaxed text-[#c2cfe0]">
                      {incident.description}
                    </p>
                  ) : (
                    <p className="text-[11.5px] text-muted">
                      No description was recorded. Use Edit incident to add investigation context.
                    </p>
                  )}
                  {incident.resolution_summary ? (
                    <div
                      className={cn(
                        "rounded-lg border p-3",
                        closed
                          ? "border-emerald-500/20 bg-emerald-500/[0.04]"
                          : "border-line/70 bg-white/[0.015]",
                      )}
                    >
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                        Resolution summary
                      </p>
                      <p className="mt-1.5 whitespace-pre-wrap text-[11.5px] leading-relaxed text-[#c2cfe0]">
                        {incident.resolution_summary}
                      </p>
                    </div>
                  ) : closed ? (
                    <Callout tone="warning" title="Resolution summary missing">
                      This incident is {incident.status} but no resolution summary is stored. Update the incident to
                      record one.
                    </Callout>
                  ) : null}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Linked request events</CardTitle>
                    <CardDescription>
                      Request-event evidence can be opened for full detail and is the only evidence type eligible for
                      sanitized replay.
                    </CardDescription>
                  </div>
                  {canWrite ? (
                    <Button variant="outline" size="xs" onClick={() => setEvidenceOpen(true)}>
                      <Plus /> Link event
                    </Button>
                  ) : null}
                </CardHeader>
                <CardContent>
                  {requestEvidence.length === 0 ? (
                    <EmptyState
                      icon={Link2}
                      title="No request events linked"
                      description="Link a request event by UUID to snapshot its sanitized payload and control configuration. Replay becomes available once at least one request event is linked."
                      compact
                    />
                  ) : (
                    <div className="space-y-2">
                      {requestEvidence.map((item) => (
                        <LinkedEventRow
                          key={item.id}
                          evidence={item}
                          onOpenEvent={isUuid(item.ref_id) ? () => setSelectedEventId(item.ref_id) : undefined}
                        />
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Investigation properties</CardTitle>
                  <CardDescription>Identifiers and timestamps stored with the incident.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
                  <Property label="Incident ID" value={incident.id} mono />
                  <Property label="Category" value={incident.category || "—"} />
                  <Property label="Source" value={incident.source} />
                  <Property label="Data origin" value={<DataOriginBadge origin={incident.data_origin} />} />
                  <Property label="Risk score" value={`${incident.risk_score} / 100`} />
                  <Property label="Created" value={formatDateTime(incident.created_at)} />
                  <Property label="Updated" value={formatDateTime(incident.updated_at)} />
                  <Property label="Closed" value={formatDateTime(incident.closed_at)} />
                  <Property
                    label="Created by"
                    value={incident.created_by_email || (incident.created_by ? shortId(incident.created_by, 13) : "—")}
                  />
                  <Property
                    label="Assigned to"
                    value={
                      incident.assigned_to_email ||
                      (incident.assigned_to ? shortId(incident.assigned_to, 13) : "unassigned")
                    }
                  />
                  <Property label="Replay count" value={formatNumber(incident.replay_count)} />
                  <Property label="Last replayed" value={formatDateTime(incident.last_replayed_at)} />
                </dl>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="evidence">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Evidence register</CardTitle>
                <CardDescription>
                  Immutable records linked to this incident in the order they were captured. Structured data may
                  contain sanitized snapshots.
                </CardDescription>
              </div>
              {canWrite ? (
                <Button size="sm" onClick={() => setEvidenceOpen(true)}>
                  <Plus /> Add evidence
                </Button>
              ) : null}
            </CardHeader>
            <CardContent>
              {evidence.length === 0 ? (
                <EmptyState
                  icon={FileText}
                  title="No evidence recorded"
                  description="Add an analyst note, link a request event or record an external control to begin building the investigation record."
                  action={
                    canWrite ? (
                      <Button size="sm" onClick={() => setEvidenceOpen(true)}>
                        <Plus /> Add evidence
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="space-y-2.5">
                  {evidence.map((item) => (
                    <EvidenceCard
                      key={item.id}
                      evidence={item}
                      onOpenEvent={isUuid(item.ref_id) ? () => setSelectedEventId(item.ref_id) : undefined}
                      onOpenReplay={() => setTab("replay")}
                    />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="timeline">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Investigation timeline</CardTitle>
                <CardDescription>
                  Chronological view synthesised from the incident record and every evidence entry, oldest first.
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {timeline.length === 0 ? (
                <EmptyState
                  icon={History}
                  title="Timeline is empty"
                  description="No timeline entries were returned for this incident."
                  compact
                />
              ) : (
                <ol className="relative space-y-3 before:absolute before:bottom-2 before:left-[7px] before:top-2 before:w-px before:bg-line/80">
                  {timeline.map((entry, index) => (
                    <TimelineRow key={`${entry.timestamp}-${entry.type}-${index}`} entry={entry} />
                  ))}
                </ol>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="replay">
          <ReplayPanel incident={incident} canReplay={canReplay} onReplayed={reload} />
        </TabsContent>
      </Tabs>

      {canWrite && updateOpen ? (
        <IncidentUpdateDialog
          incident={incident}
          open={updateOpen}
          onOpenChange={setUpdateOpen}
          onUpdated={(updated: IncidentDetail) => setData(updated)}
        />
      ) : null}
      {canWrite && evidenceOpen ? (
        <AddEvidenceDialog
          incidentId={incident.id}
          open={evidenceOpen}
          onOpenChange={setEvidenceOpen}
          onCreated={reload}
        />
      ) : null}

      <EventDetailDialog
        eventId={selectedEventId}
        open={Boolean(selectedEventId)}
        onOpenChange={(open) => {
          if (!open) setSelectedEventId(null);
        }}
      />
    </div>
  );
}

function SummaryFact({
  icon: Icon,
  label,
  value,
  hint,
}: {
  icon: typeof User;
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="flex items-start gap-2.5 rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-2">
      <Icon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#6d7f97]" />
      <div className="min-w-0">
        <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
        <p className="mt-0.5 truncate text-[11.5px] text-[#d2deed]">{value}</p>
        {hint ? <p className="mt-0.5 truncate text-[9.5px] text-[#61738b]">{hint}</p> : null}
      </div>
    </div>
  );
}

function Property({
  label,
  value,
  mono,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <dt className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</dt>
      <dd className={cn("mt-1 break-words text-[11px] text-[#d2deed]", mono && "mono text-[10.5px]")}>{value}</dd>
    </div>
  );
}

function LinkedEventRow({
  evidence,
  onOpenEvent,
}: {
  evidence: IncidentEvidence;
  onOpenEvent?: () => void;
}) {
  const snapshot = isRecord(evidence.data.event_snapshot) ? evidence.data.event_snapshot : null;
  const decision = typeof snapshot?.decision === "string" ? snapshot.decision : null;
  const riskScore = typeof snapshot?.risk_score === "number" ? snapshot.risk_score : null;
  return (
    <div className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5">
      <div className="min-w-0">
        <p className="text-[11.5px] font-medium text-[#dce7f6]">{evidence.title}</p>
        <p className="mt-0.5 text-[10px] leading-relaxed text-[#8698b0]">{evidence.summary}</p>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[9.5px] text-[#61738b]">
          {evidence.ref_id ? <span className="mono">event {shortId(evidence.ref_id, 13)}</span> : null}
          {decision ? <DecisionBadge decision={decision} /> : null}
          {riskScore !== null ? <Badge tone="outline">risk {riskScore}</Badge> : null}
          <span>
            linked <RelativeTime value={evidence.created_at} />
          </span>
          {evidence.created_by_email ? <span>by {evidence.created_by_email}</span> : null}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        {onOpenEvent ? (
          <Button variant="outline" size="xs" onClick={onOpenEvent}>
            Open event
          </Button>
        ) : null}
      </div>
    </div>
  );
}

function EvidenceCard({
  evidence,
  onOpenEvent,
  onOpenReplay,
}: {
  evidence: IncidentEvidence;
  onOpenEvent?: () => void;
  onOpenReplay?: () => void;
}) {
  const data = isRecord(evidence.data) ? evidence.data : {};
  const dataKeys = Object.keys(data);
  const snapshot = isRecord(data.event_snapshot) ? data.event_snapshot : null;
  const policySnapshot = Array.isArray(data.policy_snapshot) ? data.policy_snapshot : null;
  const replaySummary = isRecord(data.summary) ? data.summary : null;
  const evidenceId = evidence.id;

  return (
    <div className="rounded-xl border border-line/80 bg-white/[0.012] p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2 text-[12px] font-medium text-[#dce7f6]">
            <Badge tone={EVIDENCE_TONES[evidence.evidence_type] || "neutral"}>
              {titleCase(evidence.evidence_type)}
            </Badge>
            <span>{evidence.title}</span>
          </p>
          {evidence.summary ? (
            <p className="mt-1.5 whitespace-pre-wrap text-[11px] leading-relaxed text-[#a9bbd2]">
              {evidence.summary}
            </p>
          ) : null}
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[9.5px] text-[#61738b]">
            <span>
              <Timestamp value={evidence.created_at} />
            </span>
            <span>{evidence.created_by_email || "system"}</span>
            <span className="mono">evidence {shortId(evidenceId, 10)}</span>
            {evidence.ref_id ? (
              <span className="mono" title={evidence.ref_id}>
                ref {shortId(evidence.ref_id, 14)}
              </span>
            ) : null}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {evidence.evidence_type === "request_event" && onOpenEvent ? (
            <Button variant="outline" size="xs" onClick={onOpenEvent}>
              Open request event
            </Button>
          ) : null}
          {evidence.evidence_type === "replay" && onOpenReplay ? (
            <Button variant="outline" size="xs" onClick={onOpenReplay}>
              <Repeat /> View replay
            </Button>
          ) : null}
        </div>
      </div>

      {evidence.evidence_type === "request_event" ? (
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[9.5px] text-[#6d7f97]">
          {snapshot ? (
            <>
              <span>snapshot captured</span>
              {typeof snapshot.decision === "string" ? <DecisionBadge decision={snapshot.decision} /> : null}
              {typeof snapshot.risk_score === "number" ? (
                <Badge tone="outline">recorded risk {snapshot.risk_score}</Badge>
              ) : null}
              {typeof snapshot.risk_level === "string" ? (
                <Badge tone="outline">{snapshot.risk_level}</Badge>
              ) : null}
            </>
          ) : (
            <Badge tone="warning">no event snapshot captured</Badge>
          )}
          {policySnapshot ? (
            <Badge tone="outline" className="normal-case tracking-normal">
              policy snapshot: {policySnapshot.length} enabled
            </Badge>
          ) : null}
        </div>
      ) : null}

      {evidence.evidence_type === "replay" && replaySummary ? (
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[9.5px] text-[#6d7f97]">
          <Badge tone="violet">replayed {String(replaySummary.events_replayed ?? "—")}</Badge>
          <Badge tone="outline">skipped {String(replaySummary.events_skipped ?? "—")}</Badge>
          <Badge tone={Number(replaySummary.decision_changed) > 0 ? "warning" : "neutral"}>
            changed {String(replaySummary.decision_changed ?? "—")}
          </Badge>
        </div>
      ) : null}

      {dataKeys.length > 0 ? (
        <details className="group mt-2.5 rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
          <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
            Structured evidence data ({dataKeys.length} key{dataKeys.length === 1 ? "" : "s"}:{" "}
            <span className="mono">{dataKeys.slice(0, 4).join(", ")}{dataKeys.length > 4 ? ", …" : ""}</span>)
          </summary>
          <div className="mt-2">
            <JsonBlock value={data} maxHeight={260} />
          </div>
        </details>
      ) : null}
    </div>
  );
}

function TimelineRow({ entry }: { entry: IncidentTimelineEntry }) {
  const dataKeys = isRecord(entry.data) ? Object.keys(entry.data) : [];
  const tone = EVIDENCE_TONES[entry.type] || (entry.type === "incident_created" ? "info" : "neutral");
  return (
    <li className="relative pl-6">
      <span
        className={cn(
          "absolute left-0 top-1 flex h-[15px] w-[15px] items-center justify-center rounded-full border bg-[#0b1422]",
          entry.type === "replay"
            ? "border-violet-500/50"
            : entry.type === "timeline"
              ? "border-amber-500/50"
              : "border-emerald-500/40",
        )}
      >
        <span
          className={cn(
            "h-1.5 w-1.5 rounded-full",
            entry.type === "replay"
              ? "bg-violet-300"
              : entry.type === "timeline"
                ? "bg-amber-300"
                : "bg-emerald-300",
          )}
        />
      </span>
      <div className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="flex flex-wrap items-center gap-2 text-[11.5px] font-medium text-[#dce7f6]">
            <Badge tone={tone}>{titleCase(entry.type.replace(/_/g, " "))}</Badge>
            <span>{entry.title}</span>
          </p>
          <Timestamp value={entry.timestamp} className="text-[10px] text-[#7c8ca4]" />
        </div>
        {entry.description ? (
          <p className="mt-1.5 whitespace-pre-wrap text-[10.5px] leading-relaxed text-[#9fb0c6]">
            {entry.description}
          </p>
        ) : null}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[9.5px] text-[#61738b]">
          {entry.actor ? <span>by {entry.actor}</span> : null}
          {entry.ref_id ? (
            <span className="mono" title={entry.ref_id}>
              ref {shortId(entry.ref_id, 14)}
            </span>
          ) : null}
          {entry.evidence_id ? <span className="mono">evidence {shortId(entry.evidence_id, 10)}</span> : null}
        </div>
        {dataKeys.length > 0 ? (
          <details className="mt-2 rounded-md border border-line/60 bg-white/[0.012] px-2.5 py-1.5">
            <summary className="cursor-pointer text-[9.5px] font-medium text-[#7c8ca4] hover:text-foreground">
              Timeline metadata ({dataKeys.join(", ")})
            </summary>
            <div className="mt-1.5">
              <JsonBlock value={entry.data} maxHeight={170} />
            </div>
          </details>
        ) : null}
      </div>
    </li>
  );
}
