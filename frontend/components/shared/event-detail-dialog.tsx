"use client";

import { Activity, ArrowUpRight, Clock3, Fingerprint, ShieldAlert } from "lucide-react";
import type { RequestEventDetail } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { formatDateTime, formatMs, titleCase } from "@/lib/utils";
import { Badge, DataOriginBadge, DecisionBadge, RiskBadge, SeverityBadge } from "@/components/ui/badge";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { JsonBlock } from "@/components/shared/copy";
import { ErrorState, LoadingRows } from "@/components/shared/states";
import { RiskBar } from "@/components/shared/charts";

export function EventDetailDialog({
  eventId,
  open,
  onOpenChange,
}: {
  eventId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { data, error, loading, reload } = useApiQuery<RequestEventDetail>(
    open && eventId ? `/events/${eventId}` : null,
  );
  const riskCategories = Object.entries(data?.risk_breakdown?.categories || {});
  const riskOverrides = data?.risk_breakdown?.overrides || [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-accent" />
            Request evidence
          </DialogTitle>
          <DialogDescription>
            Sanitized request record from the gateway. This is stored evidence, not a reconstructed
            or simulated event.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {loading && !data ? (
            <LoadingRows rows={5} columns={3} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : data ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <DecisionBadge decision={data.decision} />
                <RiskBadge level={data.risk_level} score={data.risk_score} />
                <DataOriginBadge origin={data.data_origin} />
                <Badge tone="outline">{data.method}</Badge>
                {data.error ? <Badge tone="danger">error</Badge> : null}
              </div>

              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                <Field label="Timestamp" value={formatDateTime(data.timestamp)} />
                <Field label="Tool" value={data.tool} mono />
                <Field label="Server" value={data.server} />
                <Field label="Client" value={data.client} />
                <Field label="Client role" value={titleCase(data.client_role)} />
                <Field label="Latency" value={formatMs(data.latency_ms)} />
                <Field label="Threat category" value={data.threat_category || "None observed"} />
                <Field label="Threat name" value={data.threat_name || "None observed"} />
                <Field label="Matched policy" value={data.matched_policy || "None"} />
                <Field label="Request ID" value={data.request_id || "—"} mono />
                <Field label="Correlation ID" value={data.correlation_id} mono />
                <Field label="Status" value={titleCase(data.status)} />
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <div>
                  <BlockTitle icon={<Fingerprint className="h-3.5 w-3.5" />}>Risk contribution</BlockTitle>
                  {riskCategories.length ? (
                    <div className="mt-2 space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
                      {riskCategories.map(([key, value]) => (
                        <div key={key} className="flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <p className="text-[11px] text-[#9cabc0]">{titleCase(key)}</p>
                            <p className="text-[9px] text-[#61738b]">
                              raw {(value.raw_score * 100).toFixed(0)}% · weight {value.weight.toFixed(2)}
                            </p>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="mono text-[11px] text-[#d2deed]">
                              {value.weighted_contribution.toFixed(1)}
                            </span>
                            <div className="h-1 w-20 overflow-hidden rounded-full bg-white/[0.06]">
                              <div
                                className="h-full rounded-full bg-emerald-400/80"
                                style={{ width: `${Math.min(100, value.weighted_contribution)}%` }}
                              />
                            </div>
                          </div>
                        </div>
                      ))}
                      {riskOverrides.length ? (
                        <p className="border-t border-line/60 pt-2 text-[9.5px] leading-relaxed text-amber-200/90">
                          {riskOverrides.join(" ")}
                        </p>
                      ) : null}
                    </div>
                  ) : (
                    <p className="mt-2 text-[11px] text-muted">No risk contributions recorded.</p>
                  )}
                </div>
                <div>
                  <BlockTitle icon={<ShieldAlert className="h-3.5 w-3.5" />}>Authorization summary</BlockTitle>
                  <div className="mt-2 space-y-1.5 rounded-lg border border-line/70 bg-white/[0.015] p-3 text-[11px] text-[#9cabc0]">
                    <p>
                      Decision: <span className="text-[#d2deed]">{titleCase(data.decision)}</span>
                    </p>
                    <p>
                      Risk score: <RiskBar score={data.risk_score} />
                    </p>
                    <p>
                      Approval:{" "}
                      <span className="mono text-[#d2deed]">{data.approval_id || "none"}</span>
                    </p>
                    <p>
                      Direction: <span className="text-[#d2deed]">{titleCase(data.direction)}</span>
                    </p>
                    {data.error ? <p className="text-red-300">Gateway error: {data.error}</p> : null}
                    {data.approval_id ? (
                      <a
                        href="/traffic"
                        className="inline-flex items-center gap-1 text-[10.5px] text-accent hover:underline"
                      >
                        Approval is handled in the console queue <ArrowUpRight className="h-3 w-3" />
                      </a>
                    ) : null}
                  </div>
                </div>
              </div>

              <div>
                <BlockTitle icon={<Clock3 className="h-3.5 w-3.5" />}>Matched detection rules</BlockTitle>
                {data.matched_rules?.length ? (
                  <div className="mt-2 overflow-hidden rounded-lg border border-line/70">
                    <table className="w-full text-[11px]">
                      <thead className="bg-white/[0.025] text-[9.5px] uppercase tracking-wide text-[#7c8ca4]">
                        <tr>
                          <th className="px-2.5 py-1.5 text-left font-medium">Rule</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Category</th>
                          <th className="px-2.5 py-1.5 text-left font-medium">Severity</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.matched_rules.map((rule, index) => (
                          <tr key={index} className="border-t border-line/60">
                            <td className="px-2.5 py-1.5 text-[#d2deed]">
                              <span className="mono text-[10px] text-accent">{String(rule.rule_id || "—")}</span>{" "}
                              {String(rule.rule_name || "")}
                            </td>
                            <td className="px-2.5 py-1.5 text-[#9cabc0]">{String(rule.category || "—")}</td>
                            <td className="px-2.5 py-1.5">
                              <SeverityBadge severity={String(rule.severity || "low")} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="mt-2 text-[11px] text-muted">No detection rules matched this request.</p>
                )}
              </div>

              <div>
                <BlockTitle icon={<Fingerprint className="h-3.5 w-3.5" />}>Sanitized payload</BlockTitle>
                <JsonBlock value={data.sanitized_payload} maxHeight={260} className="mt-2" />
                <p className="mt-1.5 text-[9.5px] leading-relaxed text-[#5f7189]">
                  Secrets and sensitive identifiers are masked at ingestion. The original payload is
                  neither stored nor displayed.
                </p>
              </div>
            </div>
          ) : null}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={`mt-1 break-words text-[11px] text-[#d2deed] ${mono ? "mono" : ""}`}>{value}</p>
    </div>
  );
}

function BlockTitle({ children, icon }: { children: React.ReactNode; icon: React.ReactNode }) {
  return (
    <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
      {icon}
      {children}
    </p>
  );
}
