"use client";

import { ArrowRight, Repeat, ShieldQuestion } from "lucide-react";
import type {
  IncidentReplayResult,
  IncidentReplaySummary,
  PlatformFinding,
} from "@/lib/types";
import { cn, formatDateTime, shortId, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { JsonBlock } from "@/components/shared/copy";
import { RiskBar } from "@/components/shared/charts";
import { Badge, DecisionBadge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export interface ReplayView {
  replayId: string;
  replayedAt: string | null;
  replayedBy: string | null;
  replayCount: number | null;
  mode: string;
  options: Record<string, boolean>;
  upstreamCalled: boolean;
  gatewayStateChanged: boolean;
  argumentsSource: string;
  summary: IncidentReplaySummary;
  results: IncidentReplayResult[];
  notes: string[];
}

function decisionOf(record: Record<string, unknown> | undefined | null): string | null {
  const value = record?.decision;
  return typeof value === "string" ? value : null;
}

function numberField(record: Record<string, unknown> | undefined | null, key: string): number | null {
  const value = record?.[key];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function stringField(record: Record<string, unknown> | undefined | null, key: string): string | null {
  const value = record?.[key];
  return typeof value === "string" ? value : null;
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function recordList(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is Record<string, unknown> => item !== null && typeof item === "object" && !Array.isArray(item),
  );
}

function formatSignedDelta(value: number) {
  return `${value > 0 ? "+" : ""}${value}`;
}

export function ReplayReportView({ view }: { view: ReplayView }) {
  const summary = view.summary;
  const transitionText = (from: string, to: string) =>
    `${titleCase(from.replace(/_/g, " "))} → ${titleCase(to.replace(/_/g, " "))}`;

  return (
    <div className="space-y-3">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <CardTitle className="flex flex-wrap items-center gap-2">
              <Repeat className="h-4 w-4 text-violet-300" />
              Latest replay report
              <Badge tone="violet" className="normal-case tracking-normal">
                {view.mode}
              </Badge>
            </CardTitle>
            <CardDescription>
              Replayed {formatDateTime(view.replayedAt)}
              {view.replayedBy ? ` by ${view.replayedBy}` : ""}
              {view.replayCount !== null ? ` · replay #${view.replayCount}` : ""}
              {" · "}
              <span className="mono">{shortId(view.replayId, 10)}</span>
            </CardDescription>
          </div>
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
            <Badge tone={view.upstreamCalled ? "danger" : "success"}>
              upstream_called: {String(view.upstreamCalled)}
            </Badge>
            <Badge tone={view.gatewayStateChanged ? "danger" : "success"}>
              gateway_state_changed: {String(view.gatewayStateChanged)}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
            <SummaryTile label="Events total" value={String(summary.events_total)} />
            <SummaryTile label="Replayed" value={String(summary.events_replayed)} />
            <SummaryTile label="Skipped" value={String(summary.events_skipped)} tone={summary.events_skipped > 0 ? "warning" : undefined} />
            <SummaryTile
              label="Decision changed"
              value={String(summary.decision_changed)}
              tone={summary.decision_changed > 0 ? "warning" : "success"}
            />
            <SummaryTile label="Unchanged" value={String(summary.decision_unchanged)} />
            <SummaryTile
              label="Risk delta total"
              value={formatSignedDelta(summary.risk_score_delta_total)}
              tone={summary.risk_score_delta_total > 0 ? "danger" : summary.risk_score_delta_total < 0 ? "success" : undefined}
            />
          </div>

          <div className="grid gap-2.5 lg:grid-cols-2">
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Decision transitions</p>
              {summary.transitions.length === 0 ? (
                <p className="mt-1.5 text-[11px] text-muted">No events were replayed, so there are no transitions.</p>
              ) : (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {summary.transitions.map((transition) => (
                    <Badge
                      key={`${transition.from}->${transition.to}`}
                      tone={transition.from === transition.to ? "neutral" : "warning"}
                      className="normal-case tracking-normal"
                    >
                      {transitionText(transition.from, transition.to)}
                      <span className="mono ml-1">×{transition.count}</span>
                    </Badge>
                  ))}
                </div>
              )}
            </div>
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                Recorded vs replayed decisions
              </p>
              <div className="mt-2 space-y-1.5 text-[10.5px]">
                <DistributionRow label="Recorded" counts={summary.original_decisions} />
                <DistributionRow label="Replayed" counts={summary.replayed_decisions} />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#6d7f97]">
            <span>
              Arguments source: <span className="text-[#a9bbd2]">{view.argumentsSource}</span>
            </span>
            <span>
              Options: snapshot policies {String(Boolean(view.options.use_snapshot_policies))} · current policies{" "}
              {String(Boolean(view.options.include_current_policies))} · semantic classifier{" "}
              {String(Boolean(view.options.semantic_classifier_enabled))}
            </span>
          </div>
        </CardContent>
      </Card>

      {view.notes.length ? (
        <Callout tone="info" title="Replay semantics">
          <ul className="mt-1 space-y-1 text-[10.5px] leading-relaxed">
            {view.notes.map((note) => (
              <li key={note} className="flex gap-1.5">
                <span className="mt-[6px] h-1 w-1 shrink-0 rounded-full bg-sky-300/70" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </Callout>
      ) : null}

      <div className="space-y-2.5">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
          Per-event results ({view.results.length})
        </p>
        {view.results.map((result, index) => (
          <ReplayResultCard key={`${result.evidence_id}-${index}`} result={result} index={index} />
        ))}
      </div>
    </div>
  );
}

function SummaryTile({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone?: "success" | "warning" | "danger";
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p
        className={cn(
          "mono mt-1 text-[15px] font-medium",
          tone === "success" && "text-emerald-300",
          tone === "warning" && "text-amber-300",
          tone === "danger" && "text-red-300",
          !tone && "text-[#dbe6f5]",
        )}
      >
        {value}
      </p>
    </div>
  );
}

function DistributionRow({ label, counts }: { label: string; counts: Record<string, number> }) {
  const entries = Object.entries(counts || {});
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="w-16 text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</span>
      {entries.length === 0 ? (
        <span className="text-[10.5px] text-muted">—</span>
      ) : (
        entries.map(([decision, count]) => (
          <span key={decision} className="inline-flex items-center gap-1">
            <DecisionBadge decision={decision} />
            <span className="mono text-[10.5px] text-[#c2cfe0]">×{count}</span>
          </span>
        ))
      )}
    </div>
  );
}

function ReplayResultCard({ result, index }: { result: IncidentReplayResult; index: number }) {
  const replayed = result.status === "replayed";
  const original = result.original || {};
  const after = result.replayed || {};
  const originalDecision = decisionOf(original);
  const replayedDecision = decisionOf(after);
  const originalRisk = numberField(original, "risk_score");
  const replayedRisk = numberField(after, "risk_score");
  const reasons = stringList(after.reasons);
  const findings = recordList(after.findings) as unknown as PlatformFinding[];
  const policyMatches = recordList(after.policy_matches);
  const toolLabel =
    result.tool?.qualified_name ||
    result.tool?.tool ||
    stringField(original, "tool") ||
    "Unknown tool";
  const policyContext = result.policy_context || {};
  const semantic = result.semantic_classifier || {};
  const hasSemantic = Object.keys(semantic).length > 0;

  return (
    <div className="rounded-xl border border-line/80 bg-white/[0.012] p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2 text-[12px] font-medium text-[#dce7f6]">
            <span className="mono text-[10px] text-[#61738b]">#{index + 1}</span>
            <span className="mono">{toolLabel}</span>
            <DecisionBadge decision={replayedDecision} />
            {result.decision_changed ? (
              <Badge tone="warning">decision changed</Badge>
            ) : (
              <Badge tone="neutral">unchanged</Badge>
            )}
          </p>
          <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[9.5px] text-[#61738b]">
            <span>
              evidence <span className="mono">{shortId(result.evidence_id, 10)}</span>
            </span>
            {result.request_event_id ? (
              <span>
                event <span className="mono">{shortId(result.request_event_id, 10)}</span>
              </span>
            ) : null}
            {result.client?.identity ? (
              <span>
                client <span className="text-[#9fb0c6]">{result.client.identity}</span>
                {result.client.role ? ` (${result.client.role})` : ""}
              </span>
            ) : null}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {!replayed ? (
            <Badge tone="neutral">skipped</Badge>
          ) : result.tool?.server_found === false ? (
            <Badge tone="warning">server not in registry</Badge>
          ) : null}
          {replayed && result.tool?.tool_found === false ? (
            <Badge tone="warning">tool not in registry</Badge>
          ) : null}
        </div>
      </div>

      {!replayed ? (
        <Callout tone="warning" title="Event skipped" className="mt-3">
          {result.error || "This evidence could not be replayed. No decision was produced."}
        </Callout>
      ) : (
        <div className="mt-3 space-y-3">
          <div className="grid gap-2.5 md:grid-cols-2">
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
              <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Recorded decision</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <DecisionBadge decision={originalDecision} />
                {originalRisk !== null ? <RiskBar score={originalRisk} /> : null}
                {stringField(original, "risk_level") ? (
                  <Badge tone="outline" className="normal-case tracking-normal">
                    {stringField(original, "risk_level")}
                  </Badge>
                ) : null}
              </div>
              <dl className="mt-2 space-y-1 text-[10px] leading-relaxed">
                {stringField(original, "matched_policy") ? (
                  <div>
                    <dt className="inline text-[#6d7f97]">Matched policy: </dt>
                    <dd className="inline text-[#c2cfe0]">{stringField(original, "matched_policy")}</dd>
                  </div>
                ) : null}
                {stringField(original, "threat_name") || stringField(original, "threat_category") ? (
                  <div>
                    <dt className="inline text-[#6d7f97]">Threat: </dt>
                    <dd className="inline text-[#c2cfe0]">
                      {[stringField(original, "threat_category"), stringField(original, "threat_name")]
                        .filter(Boolean)
                        .join(" / ")}
                    </dd>
                  </div>
                ) : null}
                {stringField(original, "recorded_at") ? (
                  <div>
                    <dt className="inline text-[#6d7f97]">Recorded: </dt>
                    <dd className="inline text-[#c2cfe0]">{formatDateTime(stringField(original, "recorded_at"))}</dd>
                  </div>
                ) : null}
              </dl>
            </div>

            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
              <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Replayed decision</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <DecisionBadge decision={replayedDecision} />
                {replayedRisk !== null ? <RiskBar score={replayedRisk} /> : null}
                {stringField(after, "risk_level") ? (
                  <Badge tone="outline" className="normal-case tracking-normal">
                    {stringField(after, "risk_level")}
                  </Badge>
                ) : null}
                <span
                  className={cn(
                    "mono text-[10.5px]",
                    result.risk_score_delta > 0
                      ? "text-red-300"
                      : result.risk_score_delta < 0
                        ? "text-emerald-300"
                        : "text-muted",
                  )}
                >
                  Δ {formatSignedDelta(result.risk_score_delta)}
                </span>
              </div>
              {reasons.length ? (
                <ul className="mt-2 space-y-1 text-[10px] leading-relaxed text-[#b8c6d9]">
                  {reasons.slice(0, 6).map((reason, reasonIndex) => (
                    <li key={`${reason}-${reasonIndex}`} className="flex gap-1.5">
                      <span className="mt-[6px] h-1 w-1 shrink-0 rounded-full bg-[#4b5f7a]" />
                      <span>{reason}</span>
                    </li>
                  ))}
                  {reasons.length > 6 ? (
                    <li className="text-[9.5px] text-[#61738b]">+{reasons.length - 6} more reasons in the full record</li>
                  ) : null}
                </ul>
              ) : (
                <p className="mt-2 text-[10px] text-muted">No reasons were reported for the replayed decision.</p>
              )}
              {stringField(after, "approval_reason") ? (
                <p className="mt-1.5 text-[10px] text-amber-200/80">
                  Approval reason: {stringField(after, "approval_reason")}
                </p>
              ) : null}
            </div>
          </div>

          <div className="grid gap-2.5 md:grid-cols-2">
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
              <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                Findings &amp; policy matches
              </p>
              {findings.length === 0 && policyMatches.length === 0 ? (
                <p className="mt-1.5 text-[10px] text-muted">No findings and no policy matches were produced on replay.</p>
              ) : (
                <div className="mt-1.5 space-y-1.5">
                  {findings.slice(0, 8).map((finding, findingIndex) => (
                    <div key={`${finding.rule_id}-${findingIndex}`} className="text-[10px] leading-relaxed">
                      <span className="mono text-[#a9bbd2]">{finding.rule_id}</span>{" "}
                      <span className="text-[#c2cfe0]">{finding.rule_name || finding.category}</span>{" "}
                      <span className="text-[#61738b]">
                        ({finding.category}, {finding.severity}, confidence {finding.confidence})
                      </span>
                    </div>
                  ))}
                  {findings.length > 8 ? (
                    <p className="text-[9.5px] text-[#61738b]">+{findings.length - 8} more findings</p>
                  ) : null}
                  {policyMatches.slice(0, 6).map((match, matchIndex) => (
                    <div key={`policy-${matchIndex}`} className="flex items-center gap-1.5 text-[10px]">
                      <Badge tone="outline" className="normal-case tracking-normal">
                        {stringField(match, "policy") || "policy"}
                      </Badge>
                      <span className="text-[#8698b0]">
                        {stringField(match, "action")} · priority {String(match.priority ?? "—")}
                        {stringField(match, "reason") ? ` — ${stringField(match, "reason")}` : ""}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
              <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Policy context</p>
              <p className="mt-1.5 text-[10px] leading-relaxed text-[#8698b0]">
                Snapshot used: {String(Boolean(policyContext.snapshot_used))} · snapshot available:{" "}
                {String(Boolean(policyContext.snapshot_available))} · snapshot policies:{" "}
                {String(policyContext.snapshot_policy_count ?? "—")} · current policies:{" "}
                {String(policyContext.current_policy_count ?? "—")}
              </p>
              <p className="mt-1 text-[10px] leading-relaxed text-[#8698b0]">
                Sources:{" "}
                <span className="mono text-[#a9bbd2]">
                  {Array.isArray(policyContext.policy_sources) && policyContext.policy_sources.length
                    ? (policyContext.policy_sources as unknown[]).join(", ")
                    : "—"}
                </span>
                {policyContext.config_source ? (
                  <>
                    {" "}
                    · config: <span className="mono text-[#a9bbd2]">{String(policyContext.config_source)}</span>
                  </>
                ) : null}
              </p>
              {policyContext.rate_limit_isolation ? (
                <p className="mt-1.5 text-[9.5px] leading-relaxed text-[#61738b]">
                  {String(policyContext.rate_limit_isolation)}
                </p>
              ) : null}
            </div>
          </div>

          <div>
            <p className="mb-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              Sanitized arguments used for replay
            </p>
            <JsonBlock value={result.sanitized_arguments} maxHeight={150} />
            {result.arguments_fingerprint ? (
              <p className="mono mt-1 break-all text-[9.5px] text-[#61738b]">
                fingerprint {result.arguments_fingerprint}
              </p>
            ) : null}
          </div>

          <details className="group rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
            <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
              Full replay record (JSON)
            </summary>
            <div className="mt-2 space-y-2">
              {hasSemantic ? (
                <div>
                  <p className="mb-1 text-[9.5px] uppercase tracking-wider text-[#6d7f97]">Semantic classifier</p>
                  <JsonBlock value={semantic} maxHeight={160} />
                </div>
              ) : null}
              <JsonBlock value={result} maxHeight={280} />
            </div>
          </details>
        </div>
      )}
    </div>
  );
}

export function ReplayEmptyState() {
  return (
    <div className="rounded-lg border border-dashed border-line/80 bg-white/[0.012] px-4 py-6 text-center">
      <ShieldQuestion className="mx-auto mb-2 h-4 w-4 text-[#5f7189]" />
      <p className="text-[12px] font-medium text-[#cfdaea]">No replay has been run for this incident</p>
      <p className="mx-auto mt-1 max-w-lg text-[10.5px] leading-relaxed text-muted">
        Replay re-evaluates linked request events in memory using their stored sanitized arguments and snapshots.
        It never calls an upstream MCP server, never changes gateway state and only accepts{" "}
        <span className="mono">request_event</span> evidence.
      </p>
    </div>
  );
}

export function ReplayMetaNote({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-1.5 text-[9.5px] leading-relaxed text-[#5f7189]">
      <ArrowRight className="mt-0.5 h-3 w-3 shrink-0" />
      <span>{children}</span>
    </p>
  );
}
