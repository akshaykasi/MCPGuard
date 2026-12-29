"use client";

import { Activity, Gauge, ListTree, ShieldAlert, Target } from "lucide-react";
import type { BehaviorScoreResponse } from "@/lib/types";
import { cn, formatMs, formatRate, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { JsonBlock } from "@/components/shared/copy";
import { RiskBar } from "@/components/shared/charts";
import { Badge, DecisionBadge, RiskBadge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AnomalyMeter, fixed, formatFeatureName, parseDrivers } from "./behavior-helpers";

export function BehaviorScoreResult({
  result,
  highThreshold,
}: {
  result: BehaviorScoreResponse;
  highThreshold: number;
}) {
  const drivers = parseDrivers(result.top_drivers);
  const features = Object.entries(result.features || {}).filter(
    (entry): entry is [string, number] => typeof entry[1] === "number" && Number.isFinite(entry[1]),
  );
  const categories = Object.entries(result.risk_breakdown?.categories || {});
  const overrides = result.risk_breakdown?.overrides || [];
  const score = result.anomaly_score;
  const high = result.scored && score !== null && score >= highThreshold;

  return (
    <div className="space-y-3 rounded-xl border border-sky-500/20 bg-sky-500/[0.03] p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-sky-300/80">
            Dry-run preview · nothing persisted
          </p>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-[12.5px] font-medium text-[#e2ebf8]">
            <span className="mono">{result.tool}</span>
            <DecisionBadge decision={result.decision_preview} />
            <RiskBadge level={result.risk_level} score={result.risk_score} />
          </p>
          <p className="mt-1 text-[10px] leading-relaxed text-[#7387a1]">
            subject <span className="mono text-[#a9bbd2]">{result.subject_id}</span> · server{" "}
            <span className="mono text-[#a9bbd2]">{result.server}</span> · model{" "}
            <span className="mono text-[#a9bbd2]">{result.model_version || "none"}</span> · latency{" "}
            <span className="mono text-[#a9bbd2]">{formatMs(result.latency_ms)}</span>
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          <StatusBadge status={result.status} />
          {result.scored ? (
            <Badge tone={result.is_anomaly ? "warning" : "success"}>
              {result.is_anomaly ? "anomaly flagged" : "within baseline"}
            </Badge>
          ) : (
            <Badge tone="neutral">not scored</Badge>
          )}
          <Badge tone="outline" className="normal-case tracking-normal">
            persisted: {String(result.persisted)}
          </Badge>
        </div>
      </div>

      <Callout tone="info">{result.note}</Callout>

      {!result.scored ? (
        <Callout tone="warning" title="No score was produced">
          Client status is <span className="mono">{result.status}</span>. Without an active baseline the
          behavioral engine returns no anomaly score and no finding, so the preview above falls back to{" "}
          <span className="mono">allow</span> with zero risk. This is an absence of behavioral evidence,
          not a safety assessment. Train a baseline for this client (minimum 20 eligible live events)
          and run the dry run again.
          {result.status === "cold_start" ? (
            <span>
              {" "}
              A cold-start profile exists but has no fitted baseline model yet.
            </span>
          ) : null}
        </Callout>
      ) : (
        <>
          <div className="grid gap-2.5 lg:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <div className="flex items-baseline justify-between gap-2">
                <p className="flex items-center gap-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  <Gauge className="h-3.5 w-3.5 text-sky-300" /> Anomaly score vs threshold
                </p>
                <p className="mono text-[13px] text-[#edf3fc]">
                  {fixed(score, 3)}
                  <span className="ml-1 text-[10px] font-normal text-[#6d7f97]">
                    / {fixed(result.threshold, 2)}
                  </span>
                </p>
              </div>
              <AnomalyMeter
                score={score}
                threshold={result.threshold}
                highThreshold={highThreshold}
                className="mt-2.5"
              />
              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                <MiniFact label="Raw score" value={result.raw_score !== null ? result.raw_score.toFixed(4) : "—"} />
                <MiniFact label="Isolation forest" value={fixed(result.iforest_score, 3)} />
                <MiniFact label="Deviation evidence" value={fixed(result.deviation_score, 3)} />
                <MiniFact label="Threshold" value={fixed(result.threshold, 2)} />
              </div>
              {high ? (
                <Callout tone="warning" title="High anomaly — approval recommended" className="mt-3">
                  The score is at or above the high-anomaly threshold of{" "}
                  <span className="mono">{highThreshold.toFixed(2)}</span>. Finding{" "}
                  <span className="mono">BEH-001</span> therefore recommends{" "}
                  <span className="mono">require_approval</span>. Behavioral analytics never block
                  autonomously; explicit ACLs and policies still decide enforcement.
                </Callout>
              ) : result.is_anomaly ? (
                <Callout tone="info" title="Flagged anomaly — monitor only" className="mt-3">
                  The score is above the detection threshold of{" "}
                  <span className="mono">{fixed(result.threshold, 2)}</span> but below the high-anomaly
                  threshold of <span className="mono">{highThreshold.toFixed(2)}</span>. Finding{" "}
                  <span className="mono">BEH-001</span> recommends monitoring; the decision preview is
                  unchanged.
                </Callout>
              ) : (
                <Callout tone="success" title="Within baseline" className="mt-3">
                  The score is below the detection threshold, so no behavioral finding is emitted and the
                  behavioral factor contributes nothing to the risk score.
                </Callout>
              )}
            </div>

            <div className="space-y-2.5">
              <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
                <p className="flex items-center gap-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-300" /> Findings ({result.findings.length})
                </p>
                {result.findings.length === 0 ? (
                  <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted">
                    No behavioral finding was emitted for this call.
                  </p>
                ) : (
                  <div className="mt-2 space-y-2">
                    {result.findings.map((finding, index) => (
                      <div
                        key={`${finding.rule_id}-${index}`}
                        className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone="outline" className="mono normal-case tracking-normal">
                            {finding.rule_id}
                          </Badge>
                          <span className="text-[11px] font-medium text-[#dce7f6]">{finding.rule_name}</span>
                          <SeverityBadge severity={finding.severity} />
                          <span className="text-[9.5px] text-[#6d7f97]">
                            confidence {fixed(finding.confidence, 2)} · action{" "}
                            <span className="mono">{finding.recommended_action}</span>
                          </span>
                        </div>
                        {finding.explanation ? (
                          <p className="mt-1 text-[10px] leading-relaxed text-[#9fb0c6]">{finding.explanation}</p>
                        ) : null}
                        {finding.remediation ? (
                          <p className="mt-1 text-[9.5px] leading-relaxed text-[#7387a1]">
                            Remediation: {finding.remediation}
                          </p>
                        ) : null}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="flex items-center gap-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    <Target className="h-3.5 w-3.5 text-emerald-300" /> Risk score preview ·{" "}
                    {result.risk_score} ({result.risk_level})
                  </p>
                  <RiskBar score={result.risk_score} />
                </div>
                {categories.length === 0 ? (
                  <p className="mt-2 text-[10.5px] text-muted">No risk categories were returned.</p>
                ) : (
                  <div className="mt-2 overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead className="h-7 px-2">Factor</TableHead>
                          <TableHead className="h-7 px-2 text-right">Raw</TableHead>
                          <TableHead className="h-7 px-2 text-right">Weight</TableHead>
                          <TableHead className="h-7 px-2 text-right">Weighted</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {categories.map(([key, item]) => (
                          <TableRow key={key}>
                            <TableCell className="px-2 py-1.5 text-[10.5px] text-[#c2cfe0]">
                              {titleCase(key.replace(/_/g, " "))}
                              {item.finding_rule_ids?.length ? (
                                <p className="mono mt-0.5 text-[9px] text-[#61738b]">
                                  {item.finding_rule_ids.join(", ")}
                                </p>
                              ) : null}
                            </TableCell>
                            <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">
                              {fixed(item.raw_score)}
                            </TableCell>
                            <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">
                              {formatRate(item.weight)}
                            </TableCell>
                            <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">
                              {fixed(item.weighted_contribution)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
                {overrides.length > 0 ? (
                  <div className="mt-2 rounded-md border border-amber-500/25 bg-amber-500/[0.06] px-2.5 py-1.5 text-[10px] leading-relaxed text-amber-100/90">
                    Risk overrides applied: {overrides.join(", ")}
                  </div>
                ) : null}
                {result.risk_breakdown?.methodology ? (
                  <p className="mt-2 text-[9.5px] leading-relaxed text-[#5f7189]">
                    {result.risk_breakdown.methodology}
                  </p>
                ) : null}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="flex items-center gap-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <Activity className="h-3.5 w-3.5 text-amber-300" /> Top drivers ({drivers.length})
            </p>
            {drivers.length === 0 ? (
              <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted">
                No single feature moved far enough from the baseline to be reported as a driver (at least
                a 0.25 standard-deviation change, or any departure from a constant baseline feature).
              </p>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-lg border border-line/70">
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
          </div>

          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="flex items-center gap-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <ListTree className="h-3.5 w-3.5 text-sky-300" /> Feature vector ({features.length})
            </p>
            {features.length === 0 ? (
              <p className="mt-1.5 text-[10.5px] text-muted">No feature values were returned.</p>
            ) : (
              <div className="mt-2 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {features.map(([name, value]) => (
                  <div
                    key={name}
                    className="flex items-center justify-between gap-2 rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-1.5"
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
          </div>
        </>
      )}

      <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
        <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
          Full dry-run response (JSON)
        </summary>
        <div className="mt-2">
          <JsonBlock value={result} maxHeight={260} />
        </div>
      </details>
    </div>
  );
}

function MiniFact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.015] px-2 py-1.5">
      <p className="text-[8.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-0.5 text-[11px] text-[#dbe6f5]">{value}</p>
    </div>
  );
}
