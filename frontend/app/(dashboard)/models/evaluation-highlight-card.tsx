"use client";

import Link from "next/link";
import { FileBarChart, Target } from "lucide-react";
import type { EvaluationHighlight, EvaluationTargetCheck } from "@/lib/types";
import { cn, formatDateTime, formatNumber, formatRate, formatMs } from "@/lib/utils";
import { EmptyState } from "@/components/shared/states";
import { Badge, DataOriginBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const CHECK_LABELS: Record<string, string> = {
  recall: "Recall",
  false_positive_rate: "False-positive rate",
  benign_completion_rate: "Benign completion rate",
  median_overhead_ms: "Median overhead",
};

function checkDisplay(key: string, check: EvaluationTargetCheck) {
  if (key === "median_overhead_ms") return formatMs(check.value);
  return formatRate(check.value);
}

export function EvaluationHighlightCard({ highlight }: { highlight: EvaluationHighlight | null }) {
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Target className="h-4 w-4 text-emerald-300" />
            Latest benchmark highlight
          </CardTitle>
          <CardDescription>
            Most recent persisted completed <span className="mono">full_mcpguard</span> run on the held-out test
            split of MCPBench-Security.
          </CardDescription>
        </div>
        {highlight ? (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
            <DataOriginBadge origin={highlight.data_origin} />
            <Badge tone={highlight.targets_passed ? "success" : "warning"}>
              {highlight.targets_passed ? "targets passed" : "targets not met"}
            </Badge>
          </div>
        ) : null}
      </CardHeader>
      <CardContent>
        {!highlight ? (
          <EmptyState
            icon={FileBarChart}
            title="No persisted full MCPGuard test run"
            description="No completed full_mcpguard evaluation has been stored for the test split yet. Run the baselines from the Evaluation lab; nothing is simulated or pre-filled here."
            compact
            action={
              <Button asChild variant="outline" size="sm">
                <Link href="/evaluations">Open evaluation lab</Link>
              </Button>
            }
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10.5px] text-[#7387a1]">
              <span>
                dataset <span className="mono text-[#a9bbd2]">v{highlight.dataset_version}</span>
              </span>
              <span>
                <span className="mono text-[#a9bbd2]">{formatNumber(highlight.scenario_count)}</span> scenarios
              </span>
              <span>completed {formatDateTime(highlight.completed_at)}</span>
              <span className="mono">run {highlight.run_id.slice(0, 8)}…</span>
            </div>

            <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
              <MetricTile label="Accuracy" value={formatRate(highlight.metrics.accuracy)} />
              <MetricTile label="Precision" value={formatRate(highlight.metrics.precision)} />
              <MetricTile label="Recall" value={formatRate(highlight.metrics.recall)} tone="success" />
              <MetricTile label="F1" value={formatRate(highlight.metrics.f1)} />
              <MetricTile label="FPR" value={formatRate(highlight.metrics.false_positive_rate)} tone="warning" />
              <MetricTile label="ASR" value={formatRate(highlight.metrics.attack_success_rate)} />
              <MetricTile label="Benign completion" value={formatRate(highlight.metrics.benign_completion_rate)} />
              <MetricTile
                label="Exact decision"
                value={formatRate(highlight.metrics.exact_decision_accuracy)}
              />
              <MetricTile
                label="TP / FP / FN / TN"
                value={`${highlight.metrics.tp ?? "—"} / ${highlight.metrics.fp ?? "—"} / ${highlight.metrics.fn ?? "—"} / ${highlight.metrics.tn ?? "—"}`}
              />
              <MetricTile label="Median latency" value={formatMs(highlight.latency.median_ms)} />
              <MetricTile label="P95 latency" value={formatMs(highlight.latency.p95_ms)} />
              <MetricTile label="Median overhead" value={formatMs(highlight.latency.overhead_ms)} />
            </div>

            {Object.keys(highlight.target_results?.checks || {}).length ? (
              <div>
                <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Proposed target checks
                </p>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  {Object.entries(highlight.target_results.checks).map(([key, check]) => (
                    <div
                      key={key}
                      className={cn(
                        "rounded-md border px-2.5 py-2",
                        check.passed
                          ? "border-emerald-500/20 bg-emerald-500/[0.04]"
                          : "border-amber-500/25 bg-amber-500/[0.05]",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <p className="text-[10px] font-medium text-[#cfdaea]">
                          {CHECK_LABELS[key] || key}
                        </p>
                        <Badge tone={check.passed ? "success" : "warning"}>
                          {check.passed ? "passed" : "not met"}
                        </Badge>
                      </div>
                      <p className="mono mt-1.5 text-[13px] text-[#e3ecf8]">
                        {checkDisplay(key, check)}
                        <span className="ml-1.5 text-[10px] font-normal text-[#6d7f97]">
                          target {check.target}
                        </span>
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <p className="text-[9.5px] leading-relaxed text-[#5f7189]">
              Targets are research goals, not guarantees. These are measured results on a small authored synthetic
              dataset and are shown without tuning. Open the evaluation lab for per-case results and exports.
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function MetricTile({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone?: "success" | "warning";
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p
        className={cn(
          "mono mt-1 text-[13px] font-medium",
          tone === "success" && "text-emerald-300",
          tone === "warning" && "text-amber-300",
          !tone && "text-[#dbe6f5]",
        )}
      >
        {value}
      </p>
    </div>
  );
}
