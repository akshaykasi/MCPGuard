"use client";

import { useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Eye,
  FileJson,
  FileText,
  Files,
  History,
  Play,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type {
  EvaluationRun,
  EvaluationRunsListResponse,
  EvaluationSplit,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import {
  cn,
  formatDateTime,
  formatMs,
  formatNumber,
  formatRate,
  shortId,
} from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { Timestamp } from "@/components/shared/time";
import { DataOriginBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SplitBadge } from "./evaluation-badges";
import { splitLabel } from "./evaluation-helpers";

type ExportFormat = "json" | "csv" | "markdown";
type SplitFilter = "all" | EvaluationSplit;

interface LastExport {
  runId: string;
  baseline: string;
  format: ExportFormat;
  filename: string;
  rows: number | null;
  at: number;
}

const SPLIT_OPTIONS: SplitFilter[] = ["all", "train", "validation", "test"];
const LIMIT_OPTIONS = [10, 25, 50];
const EXPORT_BUTTONS: Array<{
  format: ExportFormat;
  label: string;
  title: string;
  icon: typeof FileJson;
}> = [
  { format: "json", label: "JSON", title: "Export as JSON", icon: FileJson },
  { format: "csv", label: "CSV", title: "Export as CSV", icon: Files },
  { format: "markdown", label: "MD", title: "Export as Markdown", icon: FileText },
];

function currentTimestamp(): number {
  return Date.now();
}

export function EvaluationRunHistoryCard({
  baselineOrder,
  canWrite,
  onInspect,
  onRun,
}: {
  baselineOrder: string[];
  canWrite: boolean;
  onInspect: (runId: string) => void;
  onRun: () => void;
}) {
  const [splitFilter, setSplitFilter] = useState<SplitFilter>("all");
  const [baselineFilter, setBaselineFilter] = useState("all");
  const [limit, setLimit] = useState(10);
  const [offset, setOffset] = useState(0);
  const [exporting, setExporting] = useState<{ runId: string; format: ExportFormat } | null>(null);
  const [lastExport, setLastExport] = useState<LastExport | null>(null);

  const params = new URLSearchParams();
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  if (splitFilter !== "all") params.set("split", splitFilter);
  if (baselineFilter !== "all") params.set("baseline", baselineFilter);
  const path = `/evaluations/runs?${params.toString()}`;
  const hasFilters = splitFilter !== "all" || baselineFilter !== "all";

  const clearFilters = () => {
    setSplitFilter("all");
    setBaselineFilter("all");
    setOffset(0);
  };

  const downloadExport = async (run: EvaluationRun, format: ExportFormat) => {
    setExporting({ runId: run.id, format });
    try {
      const result = await api.evaluations.exportRun(run.id, format);
      const displayName = run.config.baseline?.display_name || run.baseline;
      setLastExport({
        runId: run.id,
        baseline: displayName,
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
      toast.error(
        cause instanceof ApiError ? cause.message : "Unable to export the evaluation run.",
      );
    } finally {
      setExporting(null);
    }
  };

  return (
    <Card>
      <CardHeader className="flex-col items-stretch gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <History className="h-4 w-4 text-sky-300" />
            Run history
          </CardTitle>
          <CardDescription>
            Append-only log of persisted evaluation runs, newest first. Every run keeps its own
            case-level results and can be inspected or exported; previous runs are never overwritten when
            a baseline is re-run.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 rounded-lg border border-line/70 bg-white/[0.015] p-3 md:grid-cols-[minmax(0,180px)_minmax(0,240px)_150px_auto] md:items-end">
          <div className="space-y-1.5">
            <Label htmlFor="run-history-split" className="text-[10px] text-[#8698b0]">
              Split
            </Label>
            <Select
              id="run-history-split"
              value={splitFilter}
              onChange={(event) => {
                setSplitFilter(event.target.value as SplitFilter);
                setOffset(0);
              }}
              className="h-8 text-xs"
            >
              {SPLIT_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {splitLabel(option)}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="run-history-baseline" className="text-[10px] text-[#8698b0]">
              Baseline
            </Label>
            <Select
              id="run-history-baseline"
              value={baselineFilter}
              onChange={(event) => {
                setBaselineFilter(event.target.value);
                setOffset(0);
              }}
              className="h-8 text-xs"
            >
              <option value="all">All baselines</option>
              {baselineOrder.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="run-history-limit" className="text-[10px] text-[#8698b0]">
              Rows per page
            </Label>
            <Select
              id="run-history-limit"
              value={limit}
              onChange={(event) => {
                setLimit(Number(event.target.value));
                setOffset(0);
              }}
              className="h-8 text-xs"
            >
              {LIMIT_OPTIONS.map((size) => (
                <option key={size} value={size}>
                  {size} per page
                </option>
              ))}
            </Select>
          </div>
          <div className="flex items-center gap-2 md:pb-1">
            {hasFilters ? (
              <Button variant="ghost" size="xs" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : null}
          </div>
        </div>

        <RunHistoryData
          key={path}
          path={path}
          offset={offset}
          limit={limit}
          hasFilters={hasFilters}
          baselineFilter={baselineFilter}
          splitFilter={splitFilter}
          canWrite={canWrite}
          exporting={exporting}
          lastExport={lastExport}
          onClearFilters={clearFilters}
          onInspect={onInspect}
          onRun={onRun}
          onExport={(run, format) => void downloadExport(run, format)}
          onOffsetChange={setOffset}
        />
      </CardContent>
    </Card>
  );
}

function RunHistoryData({
  path,
  offset,
  limit,
  hasFilters,
  baselineFilter,
  splitFilter,
  canWrite,
  exporting,
  lastExport,
  onClearFilters,
  onInspect,
  onRun,
  onExport,
  onOffsetChange,
}: {
  path: string;
  offset: number;
  limit: number;
  hasFilters: boolean;
  baselineFilter: string;
  splitFilter: SplitFilter;
  canWrite: boolean;
  exporting: { runId: string; format: ExportFormat } | null;
  lastExport: LastExport | null;
  onClearFilters: () => void;
  onInspect: (runId: string) => void;
  onRun: () => void;
  onExport: (run: EvaluationRun, format: ExportFormat) => void;
  onOffsetChange: (offset: number) => void;
}) {
  const { data, error, loading, refreshing, reload } =
    useApiQuery<EvaluationRunsListResponse>(path);

  if (loading && !data) {
    return <LoadingRows rows={6} columns={8} />;
  }
  if (error && !data) {
    return <ErrorState message={error} onRetry={reload} compact />;
  }
  if (!data) return null;

  const items = data.items;
  const total = data.total;
  const start = total === 0 || items.length === 0 ? 0 : offset + 1;
  const end = offset + items.length;
  const hasPrev = offset > 0;
  const hasNext = offset + data.limit < total;

  const filterSummary = [
    splitFilter !== "all" ? `split: ${splitFilter}` : null,
    baselineFilter !== "all" ? `baseline: ${baselineFilter}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <div className="space-y-3">
      {error ? (
        <Callout tone="warning" title="Refresh failed">
          {error} Showing the most recently loaded runs.
        </Callout>
      ) : null}

      {lastExport ? (
        <p className="text-[9.5px] leading-relaxed text-[#61738b]">
          Last export: <span className="mono text-[#9fb0c6]">{lastExport.filename}</span> (
          {lastExport.baseline} · {lastExport.format.toUpperCase()}
          {lastExport.rows !== null ? ` · ${formatNumber(lastExport.rows)} rows` : ""}) at{" "}
          {formatDateTime(new Date(lastExport.at).toISOString())} · recorded in the audit log as{" "}
          <span className="mono">evaluation.run.export</span>
        </p>
      ) : null}

      {total === 0 ? (
        hasFilters ? (
          <EmptyState
            icon={History}
            title="No evaluation runs match these filters"
            description={`No persisted run matches ${filterSummary}. Clear the filters to see every recorded run.`}
            action={
              <Button variant="outline" size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            }
            compact
          />
        ) : (
          <EmptyState
            icon={History}
            title="No evaluation runs recorded yet"
            description="Run one or more MCPBench-Security baselines to persist case-level results. Each run is stored permanently and reported here whether or not the proposed targets are met."
            action={
              canWrite ? (
                <Button size="sm" onClick={onRun}>
                  <Play /> Run evaluation
                </Button>
              ) : (
                <span className="text-[10.5px] text-muted">
                  Your role can read evaluations but cannot start runs.
                </span>
              )
            }
            compact
          />
        )
      ) : items.length === 0 ? (
        <EmptyState
          icon={History}
          title="This page is empty"
          description="The run history changed while paging. Return to the first page to reload the newest runs."
          action={
            <Button variant="outline" size="sm" onClick={() => onOffsetChange(0)}>
              Back to first page
            </Button>
          }
          compact
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line/70">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="min-w-[240px]">Run</TableHead>
                <TableHead>Split</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Recall</TableHead>
                <TableHead className="text-right">FPR</TableHead>
                <TableHead className="text-right">Median overhead</TableHead>
                <TableHead>Origin</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((run) => {
                const displayName = run.config.baseline?.display_name || run.baseline;
                const runBusy = exporting?.runId === run.id;
                return (
                  <TableRow key={run.id}>
                    <TableCell className="min-w-[240px]">
                      <p className="text-[12px] font-medium text-[#dce7f6]">{displayName}</p>
                      <p className="mono mt-0.5 text-[9.5px] text-[#61738b]">
                        {run.baseline} · run {shortId(run.id, 8)}
                      </p>
                      <p className="mt-1 text-[9.5px] text-[#7387a1]">
                        {run.completed_at ? (
                          <>
                            completed <Timestamp value={run.completed_at} />
                          </>
                        ) : (
                          <>started {formatDateTime(run.started_at)}</>
                        )}
                        {run.dataset_version ? ` · dataset v${run.dataset_version}` : ""}
                      </p>
                    </TableCell>
                    <TableCell>
                      <SplitBadge split={run.split} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={run.status} />
                    </TableCell>
                    <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                      {formatRate(run.metrics.recall)}
                    </TableCell>
                    <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                      {formatRate(run.metrics.false_positive_rate)}
                    </TableCell>
                    <TableCell className="mono whitespace-nowrap text-right text-[11px] text-[#c2cfe0]">
                      {formatMs(run.latency.overhead_ms)}
                    </TableCell>
                    <TableCell>
                      <DataOriginBadge origin={run.data_origin} />
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-1">
                        <Button variant="outline" size="xs" onClick={() => onInspect(run.id)}>
                          <Eye /> Inspect
                        </Button>
                        {EXPORT_BUTTONS.map((option) => {
                          const Icon = option.icon;
                          return (
                            <Button
                              key={option.format}
                              variant="ghost"
                              size="icon-xs"
                              onClick={() => onExport(run, option.format)}
                              disabled={exporting !== null}
                              title={`${option.title} (audited as evaluation.run.export)`}
                              aria-label={`${option.title} for ${displayName} on ${run.split} split`}
                            >
                              <Icon className={cn(runBusy && exporting?.format === option.format && "animate-pulse")} />
                            </Button>
                          );
                        })}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[10.5px] text-[#7387a1]">
          {total === 0
            ? "No runs"
            : items.length === 0
              ? `No rows on this page · ${formatNumber(total)} total`
              : `Showing ${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(total)} run${
                  total === 1 ? "" : "s"
                }`}
          {filterSummary ? ` · ${filterSummary}` : ""}
          {refreshing ? " · refreshing…" : ""}
        </p>
        <div className="flex items-center gap-1.5">
          <Button
            variant="outline"
            size="xs"
            onClick={() => onOffsetChange(Math.max(0, offset - limit))}
            disabled={!hasPrev}
          >
            <ChevronLeft /> Previous
          </Button>
          <Button
            variant="outline"
            size="xs"
            onClick={() => onOffsetChange(offset + limit)}
            disabled={!hasNext}
          >
            Next <ChevronRight />
          </Button>
        </div>
      </div>
    </div>
  );
}
