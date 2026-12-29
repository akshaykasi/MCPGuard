"use client";

import { useMemo, useState, type FormEvent } from "react";
import { FlaskConical, Play } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  EvaluationOverviewResponse,
  EvaluationRunCreateResponse,
  EvaluationSplit,
  EvaluationSplitFilter,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { cn, formatDateTime, formatMs, formatNumber, formatRate, shortId } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { ErrorState, LoadingRows } from "@/components/shared/states";
import { Badge } from "@/components/ui/badge";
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
import { Checkbox, Label, Select } from "@/components/ui/input";
import { baselineColor, RUN_SPLIT_OPTIONS, splitLabel } from "./evaluation-helpers";

const DEFAULT_BASELINES = [
  "rules_only",
  "classifier_only",
  "policies_classifier",
  "policies_classifier_graph",
  "full_mcpguard",
];

export function EvaluationRunDialog({
  initialSplit,
  onCancel,
  onCompleted,
}: {
  initialSplit: EvaluationSplitFilter;
  onCancel: () => void;
  onCompleted: (response: EvaluationRunCreateResponse) => void;
}) {
  const [split, setSplit] = useState<EvaluationSplit>(initialSplit === "all" ? "test" : initialSplit);
  const [selected, setSelected] = useState<string[]>(DEFAULT_BASELINES);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { data, error: catalogError, reload } = useApiQuery<EvaluationOverviewResponse>(
    `/evaluations/overview?split=${split}`,
  );
  // The hook keeps the previous payload while a new split loads; only trust a payload that matches.
  const overview = data && data.split === split ? data : null;
  const catalog = useMemo(
    () => (overview ? overview.baseline_catalog : []),
    [overview],
  );
  const order = overview?.baseline_order?.length ? overview.baseline_order : DEFAULT_BASELINES;
  const catalogErrorForSplit = !overview && catalogError ? catalogError : null;
  const loadingCatalog = !overview && !catalogErrorForSplit;

  const toggle = (name: string, checked: boolean) => {
    setSelected((current) =>
      checked ? Array.from(new Set([...current, name])) : current.filter((item) => item !== name),
    );
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (selected.length === 0) {
      setError("Select at least one baseline to run.");
      return;
    }
    const ordered = order.filter((name) => selected.includes(name));
    setBusy(true);
    setError(null);
    try {
      const response = await api.evaluations.run({ split, baselines: ordered });
      onCompleted(response);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to start the evaluation run.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) onCancel();
      }}
    >
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-sky-500/25 bg-sky-500/10 p-1.5 text-sky-300">
              <FlaskConical className="h-4 w-4" />
            </span>
            <DialogTitle>Run MCPBench-Security evaluation</DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            Execute the selected baselines against the bundled dataset split. The backend runs them
            synchronously, persists one run per baseline with case-level outcomes and records the request
            in the audit log as <span className="mono">evaluation.run.create</span>.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(event) => void submit(event)} className="flex min-h-0 flex-1 flex-col">
          <DialogBody className="space-y-3.5">
            <div className="grid gap-3 sm:grid-cols-[180px_minmax(0,1fr)] sm:items-end">
              <div className="space-y-1.5">
                <Label htmlFor="evaluation-run-split">Dataset split</Label>
                <Select
                  id="evaluation-run-split"
                  value={split}
                  onChange={(event) => setSplit(event.target.value as EvaluationSplit)}
                  className="h-8 text-xs"
                  disabled={busy}
                >
                  {RUN_SPLIT_OPTIONS.map((option) => (
                    <option key={option} value={option}>
                      {splitLabel(option)}
                    </option>
                  ))}
                </Select>
              </div>
              <p className="text-[10.5px] leading-relaxed text-[#8698b0]">
                {overview
                  ? `${formatNumber(overview.split_summary.scenario_count)} scenarios in this split (${formatNumber(overview.split_summary.label_counts.malicious ?? 0)} malicious, ${formatNumber(overview.split_summary.label_counts.benign ?? 0)} benign) · dataset v${overview.dataset.version}.`
                  : loadingCatalog
                    ? "Loading dataset split details…"
                    : "Dataset split details are unavailable."}
                {split === "test"
                  ? " The test split is the held-out set used for reported metrics."
                  : split === "train"
                    ? " The train split is intended for development and coverage checks."
                    : " The validation split is intended for checking protocol and thresholds."}
              </p>
            </div>

            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Baselines ({selected.length} of {order.length} selected)
                </p>
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => setSelected(order)}
                    disabled={busy}
                    type="button"
                  >
                    Select all
                  </Button>
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => setSelected([])}
                    disabled={busy}
                    type="button"
                  >
                    Clear
                  </Button>
                </div>
              </div>

              {loadingCatalog ? (
                <div className="mt-3">
                  <LoadingRows rows={4} columns={2} />
                </div>
              ) : catalogErrorForSplit ? (
                <ErrorState
                  message={catalogErrorForSplit}
                  onRetry={reload}
                  compact
                />
              ) : catalog.length === 0 ? (
                <p className="mt-3 text-[10.5px] text-muted">No baselines were returned by the backend.</p>
              ) : (
                <div className="mt-2.5 space-y-1.5">
                  {order.map((name) => {
                    const item = catalog.find((entry) => entry.name === name);
                    if (!item) return null;
                    const checked = selected.includes(name);
                    const latestRun = overview?.latest_runs.find((run) => run.baseline === name);
                    return (
                      <label
                        key={name}
                        className={cn(
                          "flex cursor-pointer items-start gap-2.5 rounded-lg border px-2.5 py-2 transition-colors",
                          checked
                            ? "border-sky-500/30 bg-sky-500/[0.05]"
                            : "border-line/70 bg-white/[0.012] hover:border-[#314866]",
                        )}
                      >
                        <Checkbox
                          checked={checked}
                          onChange={(event) => toggle(name, event.target.checked)}
                          disabled={busy}
                          className="mt-0.5"
                        />
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-1.5">
                            <span
                              className="h-2 w-2 shrink-0 rounded-full"
                              style={{ backgroundColor: baselineColor(name) }}
                            />
                            <span className="text-[11.5px] font-medium text-[#dce7f6]">
                              {item.display_name}
                            </span>
                            <span className="mono text-[9.5px] text-[#61738b]">{item.name}</span>
                            <Badge tone="outline" className="normal-case tracking-normal">
                              {item.components.length} component{item.components.length === 1 ? "" : "s"}
                            </Badge>
                          </span>
                          <span className="mt-1 block text-[10px] leading-relaxed text-[#8698b0]">
                            {item.description}
                          </span>
                          <span className="mt-1 block text-[9.5px] text-[#61738b]">
                            {latestRun
                              ? `Latest ${split} run: ${shortId(latestRun.id, 8)}${
                                  latestRun.completed_at ? ` · ${formatDateTime(latestRun.completed_at)}` : ""
                                }`
                              : `No completed ${split} run stored yet.`}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            <Callout tone="info">
              Evaluation events are written with data origin <span className="mono">evaluation</span> and
              are isolated from live gateway traffic, the security lab and behavioral training data. A new
              run is persisted for every selected baseline; earlier runs are kept. Execution may take a
              few seconds per baseline depending on split size.
            </Callout>

            {error ? (
              <Callout tone="danger" title="Evaluation run failed">
                {error}
              </Callout>
            ) : null}
          </DialogBody>

          <DialogFooter>
            <Button variant="outline" size="sm" onClick={onCancel} disabled={busy}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={busy || selected.length === 0 || loadingCatalog || Boolean(catalogErrorForSplit)}
            >
              <Play />
              {busy
                ? "Running evaluation… this can take a moment"
                : `Run ${selected.length} baseline${selected.length === 1 ? "" : "s"} on ${splitLabel(split).toLowerCase()} split`}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function EvaluationRunCompletedBanner({
  response,
  onDismiss,
  onInspect,
}: {
  response: EvaluationRunCreateResponse;
  onDismiss: () => void;
  onInspect: (runId: string) => void;
}) {
  const anyTargetsPassed = response.runs.some((run) => run.config.target_results?.all_passed);
  return (
    <section
      className={
        anyTargetsPassed
          ? "rounded-xl border border-emerald-500/25 bg-emerald-500/[0.045] p-4"
          : "rounded-xl border border-amber-500/25 bg-amber-500/[0.045] p-4"
      }
      aria-live="polite"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[12.5px] font-semibold text-[#edf3fc]">
            Evaluation completed · {response.runs.length} baseline{response.runs.length === 1 ? "" : "s"} on{" "}
            {splitLabel(response.split).toLowerCase()} split
          </p>
          <p className="mt-1 text-[10.5px] text-[#9fb0c6]">
            {formatNumber(response.scenario_count)} scenarios per baseline · {response.dataset.name} v
            {response.dataset.version} · generated {formatDateTime(response.generated_at)}. Targets are
            reported per run below.
          </p>
        </div>
        <Button variant="ghost" size="xs" onClick={onDismiss}>
          Dismiss
        </Button>
      </div>
      <div className="mt-3 space-y-1.5">
        {response.runs.map((run) => {
          const displayName = run.config.baseline?.display_name || run.baseline;
          const allPassed = Boolean(run.config.target_results?.all_passed);
          return (
            <div
              key={run.id}
              className="flex flex-col gap-1.5 rounded-lg border border-line/60 bg-[#08111d]/70 px-2.5 py-2 sm:flex-row sm:items-center sm:justify-between sm:gap-3"
            >
              <div className="min-w-0">
                <p className="flex flex-wrap items-center gap-1.5 text-[11.5px] font-medium text-[#dce7f6]">
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ backgroundColor: baselineColor(run.baseline) }}
                  />
                  {displayName}
                  <span className="mono text-[9.5px] font-normal text-[#61738b]">{run.baseline}</span>
                </p>
                <p className="mono mt-0.5 text-[10px] text-[#9fb0c6]">
                  recall {formatRate(run.metrics.recall)} · FPR {formatRate(run.metrics.false_positive_rate)} ·
                  benign {formatRate(run.metrics.benign_completion_rate)} · median overhead{" "}
                  {formatMs(run.latency.overhead_ms)}
                </p>
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                <Badge tone={allPassed ? "success" : "warning"}>
                  {allPassed ? "all target checks passed" : "targets not met"}
                </Badge>
                <Button variant="outline" size="xs" onClick={() => onInspect(run.id)}>
                  Inspect run
                </Button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
