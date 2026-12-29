"use client";

import { Activity, Gauge, ListTree } from "lucide-react";
import type { BehaviorAssessment } from "@/lib/types";
import { cn, formatDateTime, formatMs, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AnomalyMeter, fixed, formatFeatureName, parseDrivers } from "./behavior-helpers";

export function BehaviorAssessmentDialog({
  assessment,
  highThreshold,
  onClose,
}: {
  assessment: BehaviorAssessment;
  highThreshold: number;
  onClose: () => void;
}) {
  const drivers = parseDrivers(assessment.top_drivers);
  const features = Object.entries(assessment.features || {}).filter(
    (entry): entry is [string, number] => typeof entry[1] === "number" && Number.isFinite(entry[1]),
  );
  const threshold = assessment.threshold ?? 0.55;
  const scored = assessment.anomaly_score !== null && assessment.anomaly_score !== undefined;

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-amber-500/25 bg-amber-500/10 p-1.5 text-amber-300">
              <Gauge className="h-4 w-4" />
            </span>
            <DialogTitle>Behavioral assessment</DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            Recorded {formatDateTime(assessment.created_at)} for subject{" "}
            <span className="mono">{assessment.subject_name || assessment.subject_id}</span>. Scores are
            relative to this client&apos;s own allowed history and never authorize a block on their own.
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-4">
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusBadge status={assessment.status} />
            <Badge tone={assessment.is_anomaly ? "warning" : "success"}>
              {assessment.is_anomaly ? "flagged anomaly" : "within baseline"}
            </Badge>
            {assessment.model_version ? (
              <Badge tone="violet" className="mono normal-case tracking-normal">
                {assessment.model_version}
              </Badge>
            ) : null}
            <span className="inline-flex items-center gap-1 text-[10px] text-[#61738b]">
              <span className="mono">{assessment.id}</span>
              <CopyButton value={assessment.id} label="Copy assessment ID" />
            </span>
          </div>

          {!scored ? (
            <Callout tone="warning" title="No anomaly score recorded">
              This assessment has no stored anomaly score, so no score can be compared with the
              threshold.
            </Callout>
          ) : (
            <>
              {assessment.anomaly_score !== null && assessment.anomaly_score >= highThreshold ? (
                <Callout tone="warning" title="High anomaly — human approval recommended">
                  The anomaly score is at or above the high-anomaly threshold of{" "}
                  <span className="mono">{highThreshold.toFixed(2)}</span>. The behavioral component
                  recommends human approval rather than an autonomous block; explicit ACLs and policies
                  still decide enforcement.
                </Callout>
              ) : null}

              <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    Anomaly score vs threshold
                  </p>
                  <p className="mono text-[12px] text-[#edf3fc]">
                    {fixed(assessment.anomaly_score, 3)}
                    <span className="ml-1 text-[10px] font-normal text-[#6d7f97]">
                      threshold {fixed(threshold, 2)}
                    </span>
                  </p>
                </div>
                <AnomalyMeter
                  score={assessment.anomaly_score}
                  threshold={threshold}
                  highThreshold={highThreshold}
                  className="mt-2.5"
                />
              </div>

              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                <Fact label="Anomaly score" value={fixed(assessment.anomaly_score, 2)} />
                <Fact
                  label="Raw score"
                  value={assessment.raw_score !== null ? assessment.raw_score.toFixed(4) : "—"}
                  hint="calibrated component inputs"
                />
                <Fact label="Threshold" value={fixed(threshold, 2)} />
                <Fact label="Scoring latency" value={formatMs(assessment.latency_ms)} />
                <Fact
                  label="Recorded"
                  value={formatDateTime(assessment.created_at)}
                  hint={assessment.created_at}
                />
                <Fact label="Model version" value={assessment.model_version || "—"} mono />
                <Fact
                  label="Request event"
                  value={
                    assessment.request_event_id ? (
                      <span className="inline-flex items-center gap-1">
                        <span className="mono text-[10px]" title={assessment.request_event_id}>
                          {assessment.request_event_id.slice(0, 13)}…
                        </span>
                        <CopyButton value={assessment.request_event_id} label="Copy request event ID" />
                      </span>
                    ) : (
                      "—"
                    )
                  }
                />
                <Fact label="Subject" value={assessment.subject_id} mono />
              </div>
            </>
          )}

          <section>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <Activity className="h-3.5 w-3.5 text-amber-300" /> Top drivers ({drivers.length})
            </p>
            {drivers.length === 0 ? (
              <p className="rounded-md border border-dashed border-line/80 px-3 py-2.5 text-[10.5px] leading-relaxed text-muted">
                No single feature moved far enough from the baseline to be reported as a driver (the
                engine requires at least a 0.25 standard-deviation change, or any departure from a
                constant baseline feature).
              </p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line/70">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="h-8 px-2.5">Feature</TableHead>
                      <TableHead className="h-8 px-2 text-right">Value</TableHead>
                      <TableHead className="h-8 px-2 text-right">Baseline median</TableHead>
                      <TableHead className="h-8 px-2 text-right">P05 – P95</TableHead>
                      <TableHead className="h-8 px-2 text-right">Std. deviation</TableHead>
                      <TableHead className="h-8 px-2.5">Direction</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {drivers.map((driver) => (
                      <TableRow key={driver.feature}>
                        <TableCell className="mono px-2.5 py-2 text-[10.5px] text-[#d2deed]">
                          {driver.feature}
                        </TableCell>
                        <TableCell className="mono px-2 py-2 text-right text-[10.5px] text-[#dbe6f5]">
                          {fixed(driver.value, 3)}
                        </TableCell>
                        <TableCell className="mono px-2 py-2 text-right text-[10.5px] text-[#9fb0c6]">
                          {fixed(driver.baseline_median, 3)}
                        </TableCell>
                        <TableCell className="mono whitespace-nowrap px-2 py-2 text-right text-[10.5px] text-[#9fb0c6]">
                          {fixed(driver.baseline_p05, 2)} – {fixed(driver.baseline_p95, 2)}
                        </TableCell>
                        <TableCell
                          className={cn(
                            "mono px-2 py-2 text-right text-[10.5px]",
                            driver.direction === "above_baseline"
                              ? "text-amber-300"
                              : driver.direction === "below_baseline"
                                ? "text-sky-300"
                                : "text-[#9fb0c6]",
                          )}
                        >
                          {driver.standardized_deviation !== null
                            ? `${driver.standardized_deviation > 0 ? "+" : ""}${driver.standardized_deviation.toFixed(2)}σ`
                            : "—"}
                        </TableCell>
                        <TableCell className="px-2.5 py-2 text-[10.5px] text-[#9fb0c6]">
                          {driver.direction === "above_baseline"
                            ? "above baseline"
                            : driver.direction === "below_baseline"
                              ? "below baseline"
                              : "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </section>

          <section>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <ListTree className="h-3.5 w-3.5 text-sky-300" /> Feature vector ({features.length})
            </p>
            {features.length === 0 ? (
              <p className="rounded-md border border-dashed border-line/80 px-3 py-2.5 text-[10.5px] text-muted">
                No feature values were stored with this assessment.
              </p>
            ) : (
              <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {features.map(([name, value]) => (
                  <div
                    key={name}
                    className="flex items-center justify-between gap-2 rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-1.5"
                    title={name}
                  >
                    <span className="truncate text-[10.5px] text-[#9fb0c6]">
                      {titleCase(formatFeatureName(name))}
                    </span>
                    <span className="mono shrink-0 text-[10.5px] text-[#dbe6f5]">{fixed(value, 4)}</span>
                  </div>
                ))}
              </div>
            )}
          </section>

          <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
            <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
              Raw assessment record (JSON)
            </summary>
            <div className="mt-2">
              <JsonBlock value={assessment} maxHeight={220} />
            </div>
          </details>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function Fact({
  label,
  value,
  hint,
  mono,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className={cn("mt-1 break-words text-[11px] text-[#d2deed]", mono && "mono text-[10.5px]")}>
        {value}
      </div>
      {hint ? <div className="mt-1 break-all text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
