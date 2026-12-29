"use client";

import { useMemo, useState } from "react";
import { History, Play, RotateCcw } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type {
  IncidentDetail,
  IncidentEvidence,
  IncidentReplayOptions,
  IncidentReplayReport,
  IncidentReplaySummary,
} from "@/lib/types";
import { cn, formatDateTime, shortId } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { RelativeTime } from "@/components/shared/time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox, Label } from "@/components/ui/input";
import { ReplayEmptyState, ReplayReportView, type ReplayView } from "./replay-report";

const DEFAULT_OPTIONS: IncidentReplayOptions = {
  use_snapshot_policies: true,
  include_current_policies: false,
  semantic_classifier_enabled: true,
};

function isReplaySummary(value: unknown): value is IncidentReplaySummary {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return typeof record.events_total === "number" && typeof record.events_replayed === "number";
}

function viewFromReport(report: IncidentReplayReport): ReplayView {
  return {
    replayId: report.replay_id,
    replayedAt: report.replayed_at,
    replayedBy: report.replayed_by,
    replayCount: report.replay_count,
    mode: report.mode,
    options: report.options || {},
    upstreamCalled: Boolean(report.upstream_called),
    gatewayStateChanged: Boolean(report.gateway_state_changed),
    argumentsSource: report.arguments_source,
    summary: report.summary,
    results: Array.isArray(report.results) ? report.results : [],
    notes: Array.isArray(report.notes) ? report.notes : [],
  };
}

function viewFromEvidence(
  evidence: IncidentEvidence,
  incidentReplayCount: number,
): ReplayView | null {
  const data = evidence.data || {};
  const summary = data.summary;
  if (!isReplaySummary(summary)) return null;
  const results = Array.isArray(data.results) ? data.results : [];
  return {
    replayId: evidence.id,
    replayedAt: typeof data.replayed_at === "string" ? data.replayed_at : evidence.created_at,
    replayedBy:
      evidence.created_by_email || (typeof data.replayed_by === "string" ? data.replayed_by : null),
    replayCount: incidentReplayCount || null,
    mode: typeof data.mode === "string" ? data.mode : "sanitized_in_memory_replay",
    options:
      data.options && typeof data.options === "object"
        ? (data.options as Record<string, boolean>)
        : {},
    upstreamCalled: Boolean(data.upstream_called),
    gatewayStateChanged: Boolean(data.gateway_state_changed),
    argumentsSource:
      typeof data.arguments_source === "string"
        ? data.arguments_source
        : "stored sanitized request-event snapshot",
    summary,
    results: results as ReplayView["results"],
    notes: Array.isArray(data.notes) ? data.notes.filter((note): note is string => typeof note === "string") : [],
  };
}

export function ReplayPanel({
  incident,
  canReplay,
  onReplayed,
}: {
  incident: IncidentDetail;
  canReplay: boolean;
  onReplayed: () => void;
}) {
  const [options, setOptions] = useState<IncidentReplayOptions>(DEFAULT_OPTIONS);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<IncidentReplayReport | null>(null);

  const requestEvents = useMemo(
    () => incident.evidence.filter((item) => item.evidence_type === "request_event"),
    [incident.evidence],
  );
  const replayHistory = useMemo(
    () =>
      incident.evidence
        .filter((item) => item.evidence_type === "replay")
        .slice()
        .sort((a, b) => a.created_at.localeCompare(b.created_at)),
    [incident.evidence],
  );

  const localView = useMemo(() => (report ? viewFromReport(report) : null), [report]);
  const evidenceView = useMemo(() => {
    const latest = replayHistory[replayHistory.length - 1];
    return latest ? viewFromEvidence(latest, incident.replay_count) : null;
  }, [replayHistory, incident.replay_count]);

  let view: ReplayView | null = null;
  let staleStoredReport = false;
  if (localView && evidenceView) {
    const localAt = localView.replayedAt || "";
    const evidenceAt = evidenceView.replayedAt || "";
    view = localAt >= evidenceAt ? localView : evidenceView;
  } else if (localView) {
    view = localView;
  } else if (evidenceView) {
    view = evidenceView;
  } else if (replayHistory.length > 0) {
    staleStoredReport = true;
  }

  const toggle = (key: keyof IncidentReplayOptions) =>
    setOptions((current) => ({ ...current, [key]: !current[key] }));

  const runReplay = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await api.incidents.replay(incident.id, options);
      setReport(result);
      setConfirmOpen(false);
      toast.success(
        `Replay complete: ${result.summary.events_replayed} replayed, ${result.summary.decision_changed} decision change(s), ${result.summary.events_skipped} skipped.`,
      );
      onReplayed();
    } catch (cause) {
      const message = cause instanceof ApiError ? cause.message : "Unable to run the sanitized replay.";
      setError(message);
      setConfirmOpen(false);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <CardTitle className="flex items-center gap-2">
              <RotateCcw className="h-4 w-4 text-violet-300" />
              Sanitized in-memory replay
            </CardTitle>
            <CardDescription>
              Re-evaluate the {requestEvents.length} linked request event{requestEvents.length === 1 ? "" : "s"} in
              memory. The replay report, counters and audit entry are persisted; no upstream MCP server is
              contacted and gateway state is never changed.
            </CardDescription>
          </div>
          <Badge tone={requestEvents.length > 0 ? "info" : "warning"} className="shrink-0">
            {requestEvents.length} request event{requestEvents.length === 1 ? "" : "s"} eligible
          </Badge>
        </CardHeader>
        <CardContent className="space-y-4">
          {!canReplay ? (
            <Callout tone="warning" title="Replay requires incidents:replay">
              Your role can inspect replay reports but cannot trigger a replay. Analysts and administrators hold
              the <span className="mono">incidents:replay</span> permission.
            </Callout>
          ) : null}

          {canReplay && requestEvents.length === 0 ? (
            <Callout tone="warning" title="No request-event evidence linked">
              Replay only evaluates evidence of type <span className="mono">request_event</span>. Add request-event
              evidence by UUID first; notes, control records and other evidence types are not replayable.
            </Callout>
          ) : null}

          {error ? (
            <Callout tone="danger" title="Replay failed">
              {error}
            </Callout>
          ) : null}

          <div className="grid gap-2.5 lg:grid-cols-3">
            <OptionRow
              id="replay-snapshot"
              checked={options.use_snapshot_policies}
              onChange={() => toggle("use_snapshot_policies")}
              disabled={busy || !canReplay}
              label="Use captured control snapshot"
              description="Evaluate the enabled policies and risk configuration snapshotted with each linked event, falling back to current configuration only when no snapshot exists."
            />
            <OptionRow
              id="replay-current"
              checked={options.include_current_policies}
              onChange={() => toggle("include_current_policies")}
              disabled={busy || !canReplay}
              label="Also apply current policies"
              description="Evaluate currently enabled policies in addition to the snapshot. Useful for checking whether a new policy would have changed the recorded decision."
            />
            <OptionRow
              id="replay-semantic"
              checked={options.semantic_classifier_enabled}
              onChange={() => toggle("semantic_classifier_enabled")}
              disabled={busy || !canReplay}
              label="Enable semantic classifier"
              description="Run the locally loaded semantic classifier against stored sanitized arguments when its artifact is available."
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              onClick={() => setConfirmOpen(true)}
              disabled={!canReplay || busy || requestEvents.length === 0}
            >
              <Play /> {busy ? "Replaying…" : "Run sanitized replay"}
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setOptions(DEFAULT_OPTIONS);
                setError(null);
              }}
              disabled={busy}
            >
              Reset options
            </Button>
            <span className="text-[10px] text-[#61738b]">
              {incident.replay_count > 0
                ? `${incident.replay_count} replay${incident.replay_count === 1 ? "" : "s"} recorded · last ${formatDateTime(incident.last_replayed_at)}`
                : "No replay has been recorded for this incident yet."}
            </span>
          </div>
        </CardContent>
      </Card>

      {view ? (
        <ReplayReportView view={view} />
      ) : staleStoredReport ? (
        <Callout tone="warning" title="Stored replay report could not be rendered">
          A replay evidence record exists but its stored report is not in the expected shape. Inspect the raw
          evidence entry in the Evidence tab.
        </Callout>
      ) : (
        <ReplayEmptyState />
      )}

      {replayHistory.length > 0 ? (
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <History className="h-4 w-4 text-[#5f7189]" />
                Replay history
              </CardTitle>
              <CardDescription>
                Every replay is stored as immutable <span className="mono">replay</span> evidence. The most recent
                entry is shown above.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {replayHistory
              .slice()
              .reverse()
              .map((entry, index) => (
                <div
                  key={entry.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-2 text-[10.5px]"
                >
                  <div className="min-w-0">
                    <p className="truncate text-[#cfdaea]">{entry.title}</p>
                    <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                      {formatDateTime(entry.created_at)} · {entry.created_by_email || "system"} ·{" "}
                      <span className="mono">{shortId(entry.id, 10)}</span>
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {index === 0 ? <Badge tone="info">latest</Badge> : null}
                    <span className="text-[9.5px] text-[#6d7f97]">
                      <RelativeTime value={entry.created_at} />
                    </span>
                  </div>
                </div>
              ))}
          </CardContent>
        </Card>
      ) : null}

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!busy) setConfirmOpen(open);
        }}
        title="Run sanitized replay?"
        description={`This re-evaluates ${requestEvents.length} stored request event${requestEvents.length === 1 ? "" : "s"} in memory. No MCP server is called, but the replay report, incident replay counters and an audit record are persisted.`}
        confirmLabel="Run replay"
        busy={busy}
        onConfirm={runReplay}
      />
    </div>
  );
}

function OptionRow({
  id,
  checked,
  onChange,
  disabled,
  label,
  description,
}: {
  id: string;
  checked: boolean;
  onChange: () => void;
  disabled?: boolean;
  label: string;
  description: string;
}) {
  return (
    <label
      htmlFor={id}
      className={cn(
        "flex cursor-pointer gap-2.5 rounded-lg border px-3 py-2.5 transition-colors",
        checked
          ? "border-violet-500/30 bg-violet-500/[0.05]"
          : "border-line/70 bg-white/[0.015] hover:border-line",
        disabled && "cursor-not-allowed opacity-60",
      )}
    >
      <Checkbox
        id={id}
        checked={checked}
        onChange={onChange}
        disabled={disabled}
        className="mt-0.5"
      />
      <span className="min-w-0">
        <Label htmlFor={id} className="block cursor-pointer text-[11.5px] text-[#dce7f6]">
          {label}
        </Label>
        <span className="mt-1 block text-[9.5px] leading-relaxed text-[#6d7f97]">{description}</span>
      </span>
    </label>
  );
}
