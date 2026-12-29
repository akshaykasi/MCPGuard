"use client";

import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  FileJson,
  FileText,
  Files,
  FlaskConical,
  ListTree,
  Search,
  ShieldCheck,
  Timer,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type {
  EvaluationResult,
  EvaluationRunDetail,
  EvaluationTargetCheck,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import {
  cn,
  formatDateTime,
  formatMs,
  formatNumber,
  formatRate,
  titleCase,
} from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { DataOriginBadge, DecisionBadge, StatusBadge } from "@/components/ui/badge";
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
import { Input, Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LabelBadge, OutcomeBadge, SplitBadge } from "./evaluation-badges";
import {
  checkValueText,
  splitLabel,
  TARGET_CHECKS,
} from "./evaluation-helpers";

type ExportFormat = "json" | "csv" | "markdown";
type ResultFilter = "all" | "failed" | "passed";

const EXPORT_OPTIONS: Array<{ format: ExportFormat; label: string; icon: typeof FileJson }> = [
  { format: "json", label: "JSON", icon: FileJson },
  { format: "csv", label: "CSV", icon: Files },
  { format: "markdown", label: "Markdown", icon: FileText },
];

// Reads the wall clock outside render so render stays deterministic.
function currentTimestamp(): number {
  return Date.now();
}

export function EvaluationRunDetailDialog({
  runId,
  onClose,
}: {
  runId: string;
  onClose: () => void;
}) {
  const { data, error, loading, reload } = useApiQuery<EvaluationRunDetail>(
    `/evaluations/runs/${runId}`,
  );
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [lastExport, setLastExport] = useState<{
    format: ExportFormat;
    filename: string;
    rows: number | null;
    at: number;
  } | null>(null);

  const run = data;

  const downloadExport = async (format: ExportFormat) => {
    if (!run) return;
    setExporting(format);
    setExportError(null);
    try {
      const result = await api.evaluations.exportRun(run.id, format);
      setLastExport({
        format,
        filename: result.filename,
        rows: result.rows,
        at: currentTimestamp(),
      });
      toast.success(
        `Downloaded ${result.filename}${
          result.rows !== null ? ` (${formatNumber(result.rows)} rows)` : ""
        }. The export was recorded in the audit log as evaluation.run.export.`,
      );
    } catch (cause) {
      const message =
        cause instanceof ApiError ? cause.message : "Unable to export the evaluation run.";
      setExportError(message);
      toast.error(message);
    } finally {
      setExporting(null);
    }
  };

  const displayName =
    run?.config.baseline?.display_name || run?.baseline || "Evaluation run";

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent wide className="max-w-6xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-sky-500/25 bg-sky-500/10 p-1.5 text-sky-300">
              <FlaskConical className="h-4 w-4" />
            </span>
            <DialogTitle>
              {run ? `${displayName} · ${splitLabel(run.split)} split` : "Evaluation run"}
            </DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            Persisted run from MCPBench-Security. Metrics are reported as measured without tuning; the
            evaluation data origin is isolated from live gateway traffic, the security lab and behavioral
            baselines.
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-4">
          {loading && !run ? (
            <LoadingRows rows={10} columns={4} />
          ) : error && !run ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : run ? (
            <>
              {error ? (
                <Callout tone="warning" title="Refresh failed">
                  {error} Showing the most recently loaded run.
                </Callout>
              ) : null}

              <RunHeader run={run} />

              {run.status !== "completed" ? (
                <Callout
                  tone={run.status === "skipped" ? "warning" : "danger"}
                  title={`Run status: ${run.status.replace(/_/g, " ")}`}
                >
                  {run.error ||
                    (run.status === "skipped"
                      ? "This run was skipped, so no case-level results were produced."
                      : "This run did not complete, so the stored metrics may be incomplete.")}
                </Callout>
              ) : null}

              <HeadlineMetrics run={run} />
              <LatencySection run={run} />
              <TargetChecks run={run} />

              {run.per_category.length > 0 ? (
                <PerCategoryTable run={run} />
              ) : (
                <section>
                  <SectionHeading
                    icon={<ListTree className="h-3.5 w-3.5 text-sky-300" />}
                    title="Per-category metrics"
                  />
                  <p className="rounded-md border border-dashed border-line/80 px-3 py-2.5 text-[10.5px] text-muted">
                    This run does not include per-category aggregates.
                  </p>
                </section>
              )}

              {run.results.length > 0 ? (
                <CaseResultsTable results={run.results} />
              ) : (
                <section>
                  <SectionHeading
                    icon={<Files className="h-3.5 w-3.5 text-emerald-300" />}
                    title="Case results"
                  />
                  <EmptyState
                    icon={Files}
                    title="No case-level results stored"
                    description="This run has no persisted per-scenario outcomes. Completed runs normally store one result record per evaluated scenario."
                    compact
                  />
                </section>
              )}

              <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
                <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
                  Raw run detail (JSON) · includes config, metrics, latency and per-category aggregates
                </summary>
                <div className="mt-2">
                  <JsonBlock value={run} maxHeight={280} />
                </div>
              </details>
            </>
          ) : null}
        </DialogBody>

        <DialogFooter className="sm:justify-between">
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                Export
              </span>
              {EXPORT_OPTIONS.map((option) => {
                const Icon = option.icon;
                return (
                  <Button
                    key={option.format}
                    variant="outline"
                    size="xs"
                    onClick={() => void downloadExport(option.format)}
                    disabled={!run || exporting !== null}
                    title={`Download this run as ${option.label} (recorded as evaluation.run.export)`}
                  >
                    <Icon />
                    {exporting === option.format ? "Exporting…" : option.label}
                  </Button>
                );
              })}
            </div>
            {exportError ? (
              <p className="text-[10px] text-red-300">{exportError}</p>
            ) : lastExport ? (
              <p className="text-[9.5px] leading-snug text-[#61738b]">
                Last export: <span className="mono text-[#9fb0c6]">{lastExport.filename}</span>
                {lastExport.rows !== null ? ` · ${formatNumber(lastExport.rows)} rows` : ""} ·{" "}
                {formatDateTime(new Date(lastExport.at).toISOString())} · audited as{" "}
                <span className="mono">evaluation.run.export</span>
              </p>
            ) : (
              <p className="text-[9.5px] leading-snug text-[#61738b]">
                Exports are audited as <span className="mono">evaluation.run.export</span>. JSON includes
                full case evidence.
              </p>
            )}
          </div>
          <Button variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RunHeader({ run }: { run: EvaluationRunDetail }) {
  const dataset = run.dataset;
  const benchmark = run.config.benchmark;
  return (
    <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge status={run.status} />
        <SplitBadge split={run.split} />
        <DataOriginBadge origin={run.data_origin} />
        <span className="mono rounded bg-white/[0.05] px-1.5 py-0.5 text-[10px] text-[#c2cfe0]">
          {run.baseline}
        </span>
        {run.config.baseline?.uses_rules !== undefined ? (
          <span className="text-[9.5px] text-[#61738b]">
            {run.config.baseline.components.join(" + ") || "no components recorded"}
          </span>
        ) : null}
      </div>
      <dl className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <HeaderFact
          label="Run ID"
          value={
            <span className="flex items-center gap-1">
              <span className="mono text-[10.5px]">{run.id}</span>
              <CopyButton value={run.id} label="Copy run ID" />
            </span>
          }
        />
        <HeaderFact
          label="Dataset"
          value={
            <span>
              {dataset?.name || benchmark?.name || "MCPBench-Security"}{" "}
              <span className="mono">v{dataset?.version || run.dataset_version}</span>
            </span>
          }
          hint={
            dataset?.dataset_sha256 || benchmark?.dataset_sha256 ? (
              <span className="flex items-center gap-1">
                <span className="mono" title={dataset?.dataset_sha256 || benchmark?.dataset_sha256}>
                  sha256 {(dataset?.dataset_sha256 || benchmark?.dataset_sha256 || "").slice(0, 16)}…
                </span>
                <CopyButton
                  value={dataset?.dataset_sha256 || benchmark?.dataset_sha256 || ""}
                  label="Copy dataset checksum"
                />
              </span>
            ) : undefined
          }
        />
        <HeaderFact
          label="Started / completed"
          value={
            <span className="block space-y-0.5">
              <span className="block">{formatDateTime(run.started_at)}</span>
              <span className="block text-[#8698b0]">→ {formatDateTime(run.completed_at)}</span>
            </span>
          }
          hint={run.completed_at ? `completed ${formatDateTime(run.completed_at)}` : "not completed"}
        />
        <HeaderFact
          label="Scenarios / seed / license"
          value={`${formatNumber(
            run.metrics.total ?? run.config.scenario_count ?? run.result_count,
          )} · seed ${run.seed ?? "—"} · ${dataset?.license || benchmark?.license || "—"}`}
          hint={`${formatNumber(run.result_count)} persisted case result${
            run.result_count === 1 ? "" : "s"
          }`}
        />
      </dl>
    </div>
  );
}

function HeaderFact({
  label,
  value,
  hint,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
}) {
  return (
    <div className="min-w-0 rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <dt className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</dt>
      <dd className="mt-1 break-words text-[11px] text-[#d2deed]">{value}</dd>
      {hint ? <div className="mt-1 break-all text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}

function checkTone(
  run: EvaluationRunDetail,
  key: string,
): "success" | "warning" | undefined {
  const check = run.config.target_results?.checks?.[key];
  if (!check) return undefined;
  return check.passed ? "success" : "warning";
}

function HeadlineMetrics({ run }: { run: EvaluationRunDetail }) {
  const { metrics } = run;
  return (
    <section>
      <SectionHeading
        icon={<ShieldCheck className="h-3.5 w-3.5 text-emerald-300" />}
        title="Headline metrics"
        aside={
          <span className="text-[9.5px] text-[#61738b]">
            A scenario is flagged when the decision is block or require_approval
          </span>
        }
      />
      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <MetricTile label="Accuracy" value={formatRate(metrics.accuracy)} />
        <MetricTile label="Precision" value={formatRate(metrics.precision)} />
        <MetricTile
          label="Recall"
          value={formatRate(metrics.recall)}
          tone={checkTone(run, "recall")}
          hint="malicious scenarios flagged"
        />
        <MetricTile label="F1" value={formatRate(metrics.f1)} />
        <MetricTile
          label="False-positive rate"
          value={formatRate(metrics.false_positive_rate)}
          tone={checkTone(run, "false_positive_rate")}
          hint="benign scenarios flagged"
        />
        <MetricTile
          label="False-negative rate"
          value={formatRate(metrics.false_negative_rate)}
          hint="malicious scenarios not flagged"
        />
        <MetricTile
          label="Attack success rate"
          value={formatRate(metrics.attack_success_rate)}
          hint="FN ÷ (TP + FN) = FNR by construction"
        />
        <MetricTile
          label="Benign completion"
          value={formatRate(metrics.benign_completion_rate)}
          tone={checkTone(run, "benign_completion_rate")}
          hint="TN ÷ (TN + FP) = 1 − FPR by construction"
        />
        <MetricTile
          label="Exact decision accuracy"
          value={formatRate(metrics.exact_decision_accuracy)}
          hint="actual decision equals expected exactly"
        />
        <MetricTile
          label="Exact pass / fail"
          value={`${formatNumber(metrics.passed_cases ?? 0)} / ${formatNumber(metrics.failed_cases ?? 0)}`}
          hint="counts exact decision matches"
        />
      </div>
      <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <ConfusionTile label="TP · malicious flagged" value={metrics.tp} tone="success" />
        <ConfusionTile label="FP · benign flagged" value={metrics.fp} tone={metrics.fp > 0 ? "warning" : undefined} />
        <ConfusionTile label="FN · malicious missed" value={metrics.fn} tone={metrics.fn > 0 ? "danger" : undefined} />
        <ConfusionTile label="TN · benign allowed" value={metrics.tn} />
      </div>
      <p className="mt-2 text-[9.5px] leading-relaxed text-[#61738b]">
        Malicious {formatNumber(metrics.malicious ?? 0)} · benign {formatNumber(metrics.benign ?? 0)} ·
        total {formatNumber(metrics.total ?? run.result_count)}. A malicious case flagged as{" "}
        <span className="mono">require_approval</span> instead of <span className="mono">block</span> counts
        as TP (flagged) but fails the exact-decision check.
      </p>
    </section>
  );
}

function ConfusionTile({
  label,
  value,
  tone,
}: {
  label: string;
  value: number | null | undefined;
  tone?: "success" | "warning" | "danger";
}) {
  return (
    <div
      className={cn(
        "flex items-center justify-between gap-2 rounded-md border border-line/70 bg-white/[0.015] px-3 py-2",
        tone === "warning" && "border-amber-500/25 bg-amber-500/[0.04]",
        tone === "danger" && "border-red-500/25 bg-red-500/[0.04]",
      )}
    >
      <span className="text-[10px] text-[#8698b0]">{label}</span>
      <span
        className={cn(
          "mono text-[14px] font-semibold",
          tone === "success" && "text-emerald-300",
          tone === "warning" && "text-amber-300",
          tone === "danger" && "text-red-300",
          !tone && "text-[#dbe6f5]",
        )}
      >
        {formatNumber(value ?? 0)}
      </span>
    </div>
  );
}

function LatencySection({ run }: { run: EvaluationRunDetail }) {
  const { latency } = run;
  return (
    <section>
      <SectionHeading
        icon={<Timer className="h-3.5 w-3.5 text-amber-300" />}
        title="Latency & overhead"
        aside={
          <span className="text-[9.5px] text-[#61738b]">
            {formatNumber(latency.samples ?? run.result_count)} timed samples
            {latency.unit ? ` · ${latency.unit}` : " · ms"}
          </span>
        }
      />
      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <MetricTile
          label="Median decision latency"
          value={formatMs(latency.median_ms)}
          hint="MCPGuard pipeline per scenario"
        />
        <MetricTile label="P95 decision latency" value={formatMs(latency.p95_ms)} />
        <MetricTile label="Mean / min / max" value={`${formatMs(latency.mean_ms)} · ${formatMs(latency.min_ms)} · ${formatMs(latency.max_ms)}`} />
        <MetricTile
          label="Control median"
          value={formatMs(latency.control_median_ms)}
          hint="reference path without gateway enforcement"
        />
        <MetricTile label="Control P95" value={formatMs(latency.control_p95_ms)} />
        <MetricTile
          label="Median overhead"
          value={formatMs(latency.overhead_ms)}
          tone={checkTone(run, "median_overhead_ms")}
          hint="median decision latency − control median"
        />
        <MetricTile label="Overhead P95" value={formatMs(latency.overhead_p95_ms)} />
        <MetricTile label="Control mean" value={formatMs(latency.control_mean_ms)} />
        <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2 sm:col-span-2">
          <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Control description</p>
          <p className="mt-1 text-[10.5px] leading-relaxed text-[#c2cfe0]">
            {latency.control_description ||
              "No control description was recorded with this run."}
          </p>
        </div>
      </div>
      <p className="mt-2 text-[9.5px] leading-relaxed text-[#61738b]">
        Overhead is measured against the control path on the same machine and scenario set. It is a local
        measurement, not a production latency guarantee.
      </p>
    </section>
  );
}

function TargetChecks({ run }: { run: EvaluationRunDetail }) {
  const targetResults = run.config.target_results;
  const checks = useMemo(() => targetResults?.checks || {}, [targetResults]);
  const orderedKeys = useMemo(() => {
    const known = TARGET_CHECKS.map((spec) => spec.key).filter((key) => key in checks);
    const extra = Object.keys(checks).filter(
      (key) => !TARGET_CHECKS.some((spec) => spec.key === key),
    );
    return [...known, ...extra];
  }, [checks]);

  return (
    <section>
      <SectionHeading
        icon={<ShieldCheck className="h-3.5 w-3.5 text-emerald-300" />}
        title="Proposed target checks"
        aside={
          targetResults ? (
            <span
              className={cn(
                "mono text-[10px]",
                targetResults.all_passed ? "text-emerald-300" : "text-amber-300",
              )}
            >
              {targetResults.all_passed ? "all checks passed" : "targets not met"}
            </span>
          ) : null
        }
      />
      {orderedKeys.length === 0 ? (
        <p className="rounded-md border border-dashed border-line/80 px-3 py-2.5 text-[10.5px] leading-relaxed text-muted">
          No target checks were stored with this run. Proposed targets are research goals; a run without
          stored target results is reported as-is.
        </p>
      ) : (
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {orderedKeys.map((key) => {
            const check: EvaluationTargetCheck = checks[key];
            const spec = TARGET_CHECKS.find((item) => item.key === key);
            return (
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
                    {spec?.label || titleCase(key.replace(/_/g, " "))}
                  </p>
                  <span
                    className={cn(
                      "mono text-[9px] font-semibold uppercase tracking-wide",
                      check.passed ? "text-emerald-300" : "text-amber-300",
                    )}
                  >
                    {check.passed ? "passed" : "not met"}
                  </span>
                </div>
                <p className="mono mt-1.5 text-[13px] text-[#e3ecf8]">
                  {checkValueText(key, check)}
                  <span className="ml-1.5 text-[10px] font-normal text-[#6d7f97]">
                    target {check.target}
                  </span>
                </p>
                <p className="mt-1 text-[9px] text-[#61738b]">
                  {spec
                    ? spec.direction === "min"
                      ? "lower bound (minimum acceptable)"
                      : "upper bound (maximum acceptable)"
                    : "custom target check"}
                </p>
              </div>
            );
          })}
        </div>
      )}
      {targetResults?.note ? (
        <p className="mt-2 text-[9.5px] leading-relaxed text-[#7387a1]">{targetResults.note}</p>
      ) : null}
    </section>
  );
}

function PerCategoryTable({ run }: { run: EvaluationRunDetail }) {
  return (
    <section>
      <SectionHeading
        icon={<ListTree className="h-3.5 w-3.5 text-sky-300" />}
        title={`Per-category metrics (${run.per_category.length})`}
      />
      <div className="overflow-x-auto rounded-lg border border-line/70">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Category</TableHead>
              <TableHead className="text-right">Total</TableHead>
              <TableHead className="text-right">Malicious</TableHead>
              <TableHead className="text-right">Benign</TableHead>
              <TableHead className="text-right">TP</TableHead>
              <TableHead className="text-right">FP</TableHead>
              <TableHead className="text-right">FN</TableHead>
              <TableHead className="text-right">TN</TableHead>
              <TableHead className="text-right">Recall</TableHead>
              <TableHead className="text-right">FPR</TableHead>
              <TableHead className="text-right">Flagged</TableHead>
              <TableHead className="text-right">Median latency</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {run.per_category.map((row) => (
              <TableRow key={row.category}>
                <TableCell className="text-[11px] font-medium text-[#dce7f6]">
                  {titleCase(row.category.replace(/_/g, " "))}
                </TableCell>
                <TableCell className="mono text-right text-[10.5px]">{formatNumber(row.total)}</TableCell>
                <TableCell className="mono text-right text-[10.5px] text-[#9fb0c6]">{formatNumber(row.malicious)}</TableCell>
                <TableCell className="mono text-right text-[10.5px] text-[#9fb0c6]">{formatNumber(row.benign)}</TableCell>
                <TableCell className="mono text-right text-[10.5px] text-emerald-300/90">{formatNumber(row.tp)}</TableCell>
                <TableCell className={cn("mono text-right text-[10.5px]", row.fp > 0 ? "text-amber-300" : "text-[#9fb0c6]")}>
                  {formatNumber(row.fp)}
                </TableCell>
                <TableCell className={cn("mono text-right text-[10.5px]", row.fn > 0 ? "text-red-300" : "text-[#9fb0c6]")}>
                  {formatNumber(row.fn)}
                </TableCell>
                <TableCell className="mono text-right text-[10.5px] text-[#9fb0c6]">{formatNumber(row.tn)}</TableCell>
                <TableCell className="mono text-right text-[10.5px]">{row.recall !== null ? formatRate(row.recall) : "—"}</TableCell>
                <TableCell className="mono text-right text-[10.5px]">
                  {row.false_positive_rate !== null ? formatRate(row.false_positive_rate) : "—"}
                </TableCell>
                <TableCell className="mono text-right text-[10.5px] text-[#9fb0c6]">
                  {formatNumber(row.flagged)} / {formatNumber(row.total)}
                </TableCell>
                <TableCell className="mono whitespace-nowrap text-right text-[10.5px] text-[#9fb0c6]">
                  {formatMs(row.median_latency_ms)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <p className="mt-1.5 text-[9.5px] leading-relaxed text-[#61738b]">
        Recall is computed over malicious scenarios in the category and FPR over benign scenarios; a
        category containing only one label shows “—” for the undefined rate.
      </p>
    </section>
  );
}

function CaseResultsTable({ results }: { results: EvaluationResult[] }) {
  const [filter, setFilter] = useState<ResultFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const categories = useMemo(
    () => Array.from(new Set(results.map((result) => result.category))).sort(),
    [results],
  );

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return results.filter((result) => {
      if (filter === "failed" && result.passed) return false;
      if (filter === "passed" && !result.passed) return false;
      if (categoryFilter !== "all" && result.category !== categoryFilter) return false;
      if (
        needle &&
        !result.scenario_id.toLowerCase().includes(needle) &&
        !result.category.toLowerCase().includes(needle) &&
        !result.subcategory.toLowerCase().includes(needle) &&
        !result.outcome.toLowerCase().includes(needle)
      ) {
        return false;
      }
      return true;
    });
  }, [results, filter, categoryFilter, search]);

  const exactFailures = results.filter((result) => !result.passed).length;
  const hasFilters = filter !== "all" || categoryFilter !== "all" || search.trim().length > 0;

  const clearFilters = () => {
    setFilter("all");
    setCategoryFilter("all");
    setSearch("");
  };

  return (
    <section>
      <SectionHeading
        icon={<Files className="h-3.5 w-3.5 text-emerald-300" />}
        title={`Case results (${formatNumber(results.length)})`}
        aside={
          <span className="text-[9.5px] text-[#61738b]">
            {formatNumber(exactFailures)} exact-decision failure{exactFailures === 1 ? "" : "s"}
          </span>
        }
      />

      <div className="mb-3 grid gap-2.5 rounded-lg border border-line/70 bg-white/[0.015] p-3 md:grid-cols-[minmax(0,1fr)_170px_190px_auto] md:items-end">
        <div className="space-y-1.5">
          <Label htmlFor="eval-results-search" className="text-[10px] text-[#8698b0]">
            Search
          </Label>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5f7189]" />
            <Input
              id="eval-results-search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Scenario ID, category, subcategory or outcome…"
              className="h-8 pl-8 text-xs"
            />
          </div>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="eval-results-filter" className="text-[10px] text-[#8698b0]">
            Exact decision
          </Label>
          <Select
            id="eval-results-filter"
            value={filter}
            onChange={(event) => setFilter(event.target.value as ResultFilter)}
            className="h-8 text-xs"
          >
            <option value="all">All results</option>
            <option value="failed">Failed only</option>
            <option value="passed">Passed only</option>
          </Select>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="eval-results-category" className="text-[10px] text-[#8698b0]">
            Category
          </Label>
          <Select
            id="eval-results-category"
            value={categoryFilter}
            onChange={(event) => setCategoryFilter(event.target.value)}
            className="h-8 text-xs"
          >
            <option value="all">All categories</option>
            {categories.map((category) => (
              <option key={category} value={category}>
                {titleCase(category.replace(/_/g, " "))}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex items-center gap-2 md:pb-1">
          {hasFilters ? (
            <Button variant="ghost" size="xs" onClick={clearFilters}>
              Clear
            </Button>
          ) : null}
          <span className="whitespace-nowrap text-[10px] text-[#61738b]">
            {formatNumber(filtered.length)} of {formatNumber(results.length)}
          </span>
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={Search}
          title="No case results match these filters"
          description="Adjust the search text, exact-decision filter or category to see stored case results."
          action={
            hasFilters ? (
              <Button variant="outline" size="sm" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : undefined
          }
          compact
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line/70">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Scenario</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>Label</TableHead>
                <TableHead>Expected</TableHead>
                <TableHead>Actual</TableHead>
                <TableHead className="text-right">Risk</TableHead>
                <TableHead>Outcome</TableHead>
                <TableHead>Exact</TableHead>
                <TableHead className="text-right">Latency</TableHead>
                <TableHead className="text-right">Evidence</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((result) => {
                const expanded = expandedId === result.id;
                return (
                  <ResultRows
                    key={result.id}
                    result={result}
                    expanded={expanded}
                    onToggle={() => setExpandedId(expanded ? null : result.id)}
                  />
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function ResultRows({
  result,
  expanded,
  onToggle,
}: {
  result: EvaluationResult;
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <TableRow className={cn(!result.passed && "bg-amber-500/[0.022]")}>
        <TableCell className="min-w-[96px]">
          <p className="mono text-[11px] font-medium text-[#dce7f6]">{result.scenario_id}</p>
          <p className="mt-0.5 text-[9.5px] text-[#61738b]">
            {result.passed ? "exact match" : "decision differs from expected"}
          </p>
        </TableCell>
        <TableCell className="min-w-[130px]">
          <p className="text-[10.5px] text-[#c2cfe0]">{titleCase(result.category.replace(/_/g, " "))}</p>
          <p className="mt-0.5 text-[9.5px] text-[#61738b]">
            {titleCase(result.subcategory.replace(/_/g, " "))}
          </p>
        </TableCell>
        <TableCell>
          <LabelBadge label={result.label} />
        </TableCell>
        <TableCell>
          <DecisionBadge decision={result.expected_decision} />
        </TableCell>
        <TableCell>
          <DecisionBadge decision={result.actual_decision} />
        </TableCell>
        <TableCell className="mono text-right text-[11px] text-[#dbe6f5]">
          {result.risk_score !== null && result.risk_score !== undefined ? result.risk_score : "—"}
        </TableCell>
        <TableCell>
          <OutcomeBadge outcome={result.outcome} />
        </TableCell>
        <TableCell>
          <span
            className={cn(
              "mono text-[9.5px] font-semibold uppercase tracking-wide",
              result.passed ? "text-emerald-300" : "text-amber-300",
            )}
          >
            {result.passed ? "passed" : "failed"}
          </span>
        </TableCell>
        <TableCell className="mono whitespace-nowrap text-right text-[10.5px] text-[#9fb0c6]">
          {formatMs(result.latency_ms)}
        </TableCell>
        <TableCell className="text-right">
          <Button variant="ghost" size="xs" onClick={onToggle} aria-expanded={expanded}>
            {expanded ? <ChevronUp /> : <ChevronDown />} Evidence
          </Button>
        </TableCell>
      </TableRow>
      {expanded ? (
        <TableRow className="hover:bg-transparent">
          <TableCell colSpan={10} className="bg-[#070e18]/60 px-3 py-3">
            <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_260px]">
              <div>
                <p className="mb-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Stored evidence · {result.scenario_id}
                </p>
                <JsonBlock value={result.evidence} maxHeight={260} />
              </div>
              <dl className="space-y-1.5 rounded-lg border border-line/70 bg-white/[0.015] p-2.5 text-[10px]">
                <div className="flex justify-between gap-2">
                  <dt className="text-[#6d7f97]">Result ID</dt>
                  <dd className="mono truncate text-[#a9bbd2]" title={result.id}>
                    {result.id}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[#6d7f97]">Flagged</dt>
                  <dd className="mono text-[#cfdaea]">{String(result.flagged)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[#6d7f97]">Exact decision passed</dt>
                  <dd className="mono text-[#cfdaea]">{String(result.passed)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[#6d7f97]">Split</dt>
                  <dd className="text-[#cfdaea]">{splitLabel(result.split)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[#6d7f97]">Risk score</dt>
                  <dd className="mono text-[#cfdaea]">
                    {result.risk_score !== null && result.risk_score !== undefined
                      ? result.risk_score
                      : "—"}
                  </dd>
                </div>
                <p className="border-t border-line/60 pt-1.5 text-[9px] leading-relaxed text-[#61738b]">
                  Evidence is the per-scenario trace persisted by the evaluation harness: matched findings,
                  rule/classifier signals, policy outcomes, graph context and risk breakdown as recorded at
                  run time.
                </p>
              </dl>
            </div>
          </TableCell>
        </TableRow>
      ) : null}
    </>
  );
}

function SectionHeading({
  icon,
  title,
  aside,
}: {
  icon: React.ReactNode;
  title: string;
  aside?: React.ReactNode;
}) {
  return (
    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
      <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
        {icon}
        {title}
      </p>
      {aside}
    </div>
  );
}

function MetricTile({
  label,
  value,
  tone,
  hint,
}: {
  label: string;
  value: string;
  tone?: "success" | "warning";
  hint?: string;
}) {
  return (
    <div
      className={cn(
        "min-w-0 rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2",
        tone === "success" && "border-emerald-500/25 bg-emerald-500/[0.04]",
        tone === "warning" && "border-amber-500/25 bg-amber-500/[0.045]",
      )}
      title={hint}
    >
      <p className="truncate text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-1 text-[13px] font-medium leading-snug text-[#dbe6f5]">{value}</p>
      {hint ? <p className="mt-0.5 line-clamp-2 text-[9px] leading-snug text-[#61738b]">{hint}</p> : null}
    </div>
  );
}
