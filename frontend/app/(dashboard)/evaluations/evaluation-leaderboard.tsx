"use client";

import { BarChart3, Eye, Play } from "lucide-react";
import type { EvaluationMetricsRow, EvaluationOverviewResponse } from "@/lib/types";
import { cn, formatDateTime, formatMs, formatNumber, formatRate, shortId } from "@/lib/utils";
import { EmptyState } from "@/components/shared/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  baselineColor,
  splitLabel,
  targetOutcome,
  type TargetCheckSpec,
} from "./evaluation-helpers";

function targetToneClass(
  key: TargetCheckSpec["key"],
  value: number | null | undefined,
  overview: EvaluationOverviewResponse,
): string {
  const outcome = targetOutcome(key, value, overview.targets);
  if (outcome === "unknown") return "text-[#6d7f97]";
  return outcome === "fail" ? "text-amber-300" : "text-[#dbe6f5]";
}

export function EvaluationLeaderboardCard({
  overview,
  onInspect,
  onRun,
  canWrite,
}: {
  overview: EvaluationOverviewResponse;
  onInspect: (runId: string) => void;
  onRun: () => void;
  canWrite: boolean;
}) {
  const catalogByBaseline = new Map(overview.baseline_catalog.map((item) => [item.name, item]));
  const rowByBaseline = new Map(overview.metrics_table.map((row) => [row.baseline, row]));
  const orderedBaselines = overview.baseline_order;
  const hasRuns = overview.metrics_table.length > 0;

  return (
    <Card>
      <CardHeader className="flex-col items-stretch gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <BarChart3 className="h-4 w-4 text-sky-300" />
            Leaderboard · {splitLabel(overview.split)} split
          </CardTitle>
          <CardDescription>
            Latest completed run per baseline on the {splitLabel(overview.split).toLowerCase()} split (
            {formatNumber(overview.split_summary.scenario_count)} scenarios). Each baseline converts its
            own evidence into a decision through the production risk engine. Runs are append-only, so
            earlier results stay in the run history below.
          </CardDescription>
        </div>
        <Badge tone="outline" className="shrink-0 normal-case tracking-normal">
          {overview.split_summary.label_counts.malicious ?? 0} malicious ·{" "}
          {overview.split_summary.label_counts.benign ?? 0} benign
        </Badge>
      </CardHeader>
      <CardContent>
        {!hasRuns ? (
          <EmptyState
            icon={BarChart3}
            title={`No evaluation runs on the ${splitLabel(overview.split).toLowerCase()} split yet`}
            description={`Run one or more of the ${orderedBaselines.length} baselines against MCPBench-Security v${overview.dataset.version} (${formatNumber(overview.split_summary.scenario_count)} scenarios in this split). Every run persists case-level results and is reported whether or not the proposed targets are met.`}
            action={
              canWrite ? (
                <Button size="sm" onClick={onRun}>
                  <Play /> Run evaluation
                </Button>
              ) : (
                <span className="text-[10.5px] text-muted">
                  Your role is read-only for evaluations; an administrator, security analyst or developer
                  can start a run.
                </span>
              )
            }
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="min-w-[210px]">Baseline</TableHead>
                  <TableHead className="text-right">Accuracy</TableHead>
                  <TableHead className="text-right">Precision</TableHead>
                  <TableHead className="text-right">Recall</TableHead>
                  <TableHead className="text-right">F1</TableHead>
                  <TableHead className="text-right">FPR</TableHead>
                  <TableHead className="text-right">FNR</TableHead>
                  <TableHead className="text-right">ASR</TableHead>
                  <TableHead className="text-right">Benign completion</TableHead>
                  <TableHead className="text-right">Exact decision</TableHead>
                  <TableHead className="min-w-[130px]">Latency</TableHead>
                  <TableHead className="min-w-[110px]">Confusion</TableHead>
                  <TableHead>Targets</TableHead>
                  <TableHead className="text-right">Run</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {orderedBaselines.map((baseline) => {
                  const row = rowByBaseline.get(baseline);
                  const catalog = catalogByBaseline.get(baseline);
                  const displayName = row?.display_name || catalog?.display_name || baseline;
                  if (!row) {
                    return (
                      <TableRow key={baseline}>
                        <TableCell>
                          <BaselineLabel baseline={baseline} displayName={displayName} />
                        </TableCell>
                        <TableCell colSpan={13} className="text-[11px] text-[#5f7189]">
                          Not evaluated on the {splitLabel(overview.split).toLowerCase()} split yet.
                        </TableCell>
                      </TableRow>
                    );
                  }
                  return (
                    <LeaderboardRow
                      key={baseline}
                      row={row}
                      displayName={displayName}
                      overview={overview}
                      onInspect={onInspect}
                    />
                  );
                })}
              </TableBody>
            </Table>
            <p className="mt-3 text-[10px] leading-relaxed text-[#61738b]">
              Rates are shown as measured. ASR equals FNR (malicious scenarios not flagged, divided by
              all malicious scenarios) and benign completion equals 1 − FPR by construction. Amber values
              miss a proposed target for that metric; targets are research goals, not guarantees.
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function BaselineLabel({ baseline, displayName }: { baseline: string; displayName: string }) {
  return (
    <div className="flex items-start gap-2">
      <span
        className="mt-1 h-2 w-2 shrink-0 rounded-full"
        style={{ backgroundColor: baselineColor(baseline) }}
      />
      <div className="min-w-0">
        <p className="text-[12px] font-medium text-[#dce7f6]">{displayName}</p>
        <p className="mono mt-0.5 text-[9.5px] text-[#61738b]">{baseline}</p>
      </div>
    </div>
  );
}

function LeaderboardRow({
  row,
  displayName,
  overview,
  onInspect,
}: {
  row: EvaluationMetricsRow;
  displayName: string;
  overview: EvaluationOverviewResponse;
  onInspect: (runId: string) => void;
}) {
  const createdAt = overview.latest_runs.find((run) => run.id === row.run_id)?.completed_at || null;
  return (
    <TableRow>
      <TableCell>
        <BaselineLabel baseline={row.baseline} displayName={displayName} />
        <p className="mt-1 text-[9.5px] text-[#5f7189]">
          {createdAt ? `completed ${formatDateTime(createdAt)}` : `run ${shortId(row.run_id, 8)}`}
        </p>
      </TableCell>
      <NumericCell value={row.accuracy} />
      <NumericCell value={row.precision} />
      <NumericCell
        value={row.recall}
        className={targetToneClass("recall", row.recall, overview)}
        title={`Proposed target: recall ≥ ${formatRate(overview.targets.recall_min, 0)}`}
      />
      <NumericCell value={row.f1} />
      <NumericCell
        value={row.false_positive_rate}
        className={targetToneClass("false_positive_rate", row.false_positive_rate, overview)}
        title={`Proposed target: false-positive rate ≤ ${formatRate(overview.targets.false_positive_rate_max, 0)}`}
      />
      <NumericCell value={row.false_negative_rate} />
      <NumericCell value={row.attack_success_rate} />
      <NumericCell
        value={row.benign_completion_rate}
        className={targetToneClass("benign_completion_rate", row.benign_completion_rate, overview)}
        title={`Proposed target: benign completion ≥ ${formatRate(overview.targets.benign_completion_min, 0)}`}
      />
      <NumericCell value={row.exact_decision_accuracy} />
      <TableCell className="whitespace-nowrap text-[10.5px] leading-relaxed text-[#9fb0c6]">
        <p>
          <span className="text-[#6d7f97]">med</span> <span className="mono">{formatMs(row.median_latency_ms)}</span>
        </p>
        <p>
          <span className="text-[#6d7f97]">p95</span> <span className="mono">{formatMs(row.p95_latency_ms)}</span>
        </p>
        <p className={targetToneClass("median_overhead_ms", row.median_overhead_ms, overview)}>
          <span className="text-[#6d7f97]">overhead</span>{" "}
          <span
            className="mono"
            title={`Proposed target: median overhead ≤ ${formatMs(overview.targets.median_overhead_ms_max)}`}
          >
            {formatMs(row.median_overhead_ms)}
          </span>
        </p>
      </TableCell>
      <TableCell className="whitespace-nowrap text-[10.5px] leading-relaxed">
        <p className="text-[#9fb0c6]">
          TP <span className="mono text-[#dbe6f5]">{row.tp}</span> · FP{" "}
          <span className={cn("mono", row.fp > 0 ? "text-amber-300" : "text-[#dbe6f5]")}>{row.fp}</span>
        </p>
        <p className="text-[#9fb0c6]">
          FN <span className={cn("mono", row.fn > 0 ? "text-red-300" : "text-[#dbe6f5]")}>{row.fn}</span> · TN{" "}
          <span className="mono text-[#dbe6f5]">{row.tn}</span>
        </p>
      </TableCell>
      <TableCell>
        <Badge tone={row.targets_passed ? "success" : "warning"}>
          {row.targets_passed ? "all checks passed" : "targets not met"}
        </Badge>
      </TableCell>
      <TableCell className="text-right">
        <Button variant="outline" size="xs" onClick={() => onInspect(row.run_id)}>
          <Eye /> Inspect
        </Button>
      </TableCell>
    </TableRow>
  );
}

function NumericCell({
  value,
  className,
  title,
}: {
  value: number | null | undefined;
  className?: string;
  title?: string;
}) {
  return (
    <TableCell className={cn("mono whitespace-nowrap text-right text-[11px]", className || "text-[#c2cfe0]")} title={title}>
      {formatRate(value)}
    </TableCell>
  );
}
