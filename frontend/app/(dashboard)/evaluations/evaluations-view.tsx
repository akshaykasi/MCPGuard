"use client";

import { useState } from "react";
import {
  BarChart3,
  Layers,
  Play,
  RefreshCw,
  ShieldCheck,
  Target,
} from "lucide-react";
import type {
  EvaluationCase,
  EvaluationOverviewResponse,
  EvaluationRunCreateResponse,
  EvaluationSplitFilter,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatNumber, formatRate } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard, type KpiAccent } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EvaluationCaseDialog } from "./evaluation-case-dialog";
import { DatasetDocumentationCard } from "./evaluation-dataset-card";
import { EvaluationDatasetExplorer } from "./evaluation-dataset-explorer";
import { passedCheckCount, SPLIT_ORDER, splitLabel } from "./evaluation-helpers";
import { EvaluationLeaderboardCard } from "./evaluation-leaderboard";
import { BaselinesCatalogCard, MethodologyCard } from "./evaluation-reference";
import { EvaluationRunCompletedBanner, EvaluationRunDialog } from "./evaluation-run-dialog";
import { EvaluationRunDetailDialog } from "./evaluation-run-detail-dialog";
import { EvaluationRunHistoryCard } from "./evaluation-run-history";

const DEFAULT_BASELINE_ORDER = [
  "rules_only",
  "classifier_only",
  "policies_classifier",
  "policies_classifier_graph",
  "full_mcpguard",
];

export default function EvaluationsView() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("evaluations:read");
  const canWrite = hasPermission("evaluations:write");

  const [split, setSplit] = useState<EvaluationSplitFilter>("test");
  const [historyNonce, setHistoryNonce] = useState(0);
  const [runDialogOpen, setRunDialogOpen] = useState(false);
  const [detailRunId, setDetailRunId] = useState<string | null>(null);
  const [caseItem, setCaseItem] = useState<EvaluationCase | null>(null);
  const [completed, setCompleted] = useState<EvaluationRunCreateResponse | null>(null);

  const overviewQuery = useApiQuery<EvaluationOverviewResponse>(
    canRead ? `/evaluations/overview?split=${split}` : null,
  );
  // useApiQuery keeps the previous payload while a new split loads, so only a payload
  // whose split matches the selected tab is treated as current.
  const overview =
    overviewQuery.data && overviewQuery.data.split === split ? overviewQuery.data : null;
  const overviewError = !overview ? overviewQuery.error : null;
  const overviewPending = !overview && !overviewError;
  const refreshing =
    overviewQuery.refreshing || overviewPending || overviewQuery.loading;

  const refreshAll = () => {
    overviewQuery.reload();
    setHistoryNonce((value) => value + 1);
  };

  const handleRunCompleted = (response: EvaluationRunCreateResponse) => {
    setCompleted(response);
    setRunDialogOpen(false);
    setSplit(response.split);
    overviewQuery.reload();
    setHistoryNonce((value) => value + 1);
  };

  const latestRuns = overview?.latest_runs ?? [];
  const latestFull = latestRuns.find((run) => run.baseline === "full_mcpguard");
  const fullChecks = passedCheckCount(latestFull?.config.target_results?.checks);
  const aggregateChecks = latestRuns.reduce(
    (acc, run) => {
      const counts = passedCheckCount(run.config.target_results?.checks);
      return { passed: acc.passed + counts.passed, total: acc.total + counts.total };
    },
    { passed: 0, total: 0 },
  );
  const missingBaselines = overview
    ? overview.baseline_order.filter(
        (name) => !latestRuns.some((run) => run.baseline === name),
      )
    : [];

  const baselinesAccent: KpiAccent = !overview
    ? "neutral"
    : latestRuns.length === 0
      ? "neutral"
      : latestRuns.length >= overview.baseline_order.length
        ? "success"
        : "info";
  const recallPassed = latestFull?.config.target_results?.checks?.recall?.passed;
  const recallAccent: KpiAccent = latestFull ? (recallPassed ? "success" : "warning") : "neutral";
  const checksAccent: KpiAccent =
    aggregateChecks.total === 0
      ? "neutral"
      : aggregateChecks.passed === aggregateChecks.total
        ? "success"
        : "warning";

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Research"
        title="Evaluation lab"
        description="Reproducible evaluation of MCPGuard against MCPBench-Security: a versioned, authored benchmark of malicious and benign MCP scenarios across five cumulative baselines. Every run is persisted with case-level outcomes and reported as measured, whether or not the proposed research targets are met."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={refreshAll} disabled={!canRead || refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
            </Button>
            {canRead && canWrite ? (
              <Button size="sm" onClick={() => setRunDialogOpen(true)}>
                <Play /> Run evaluation
              </Button>
            ) : canRead ? (
              <span
                className="text-[10.5px] text-[#61738b]"
                title="Starting an evaluation run requires the evaluations:write permission (administrator, security analyst or developer)."
              >
                Read-only · requires <span className="mono">evaluations:write</span> to run
              </span>
            ) : null}
          </>
        }
      />

      {!canRead ? (
        <PermissionNotice permission="evaluations:read" />
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Tabs
              value={split}
              onValueChange={(value) => setSplit(value as EvaluationSplitFilter)}
            >
              <TabsList>
                {SPLIT_ORDER.map((option) => (
                  <TabsTrigger key={option} value={option}>
                    {splitLabel(option)}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <p className="text-[10.5px] text-[#61738b]">
              {overview
                ? `${splitLabel(split)} split · ${formatNumber(overview.split_summary.scenario_count)} scenarios · ${formatNumber(overview.split_summary.label_counts.malicious ?? 0)} malicious / ${formatNumber(overview.split_summary.label_counts.benign ?? 0)} benign · dataset v${overview.dataset.version}`
                : "Test is the held-out reporting split; validation and train are development splits."}
            </p>
          </div>

          {completed ? (
            <EvaluationRunCompletedBanner
              response={completed}
              onDismiss={() => setCompleted(null)}
              onInspect={(runId) => setDetailRunId(runId)}
            />
          ) : null}

          {overview ? (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard
                label="Scenarios in split"
                value={overview.split_summary.scenario_count}
                hint={`${formatNumber(overview.split_summary.label_counts.malicious ?? 0)} malicious · ${formatNumber(overview.split_summary.label_counts.benign ?? 0)} benign · dataset v${overview.dataset.version}`}
                icon={Layers}
                accent="info"
              />
              <KpiCard
                label="Baselines evaluated"
                value={`${latestRuns.length}/${overview.baseline_order.length}`}
                hint={
                  latestRuns.length === 0
                    ? "no completed runs on this split yet"
                    : missingBaselines.length > 0
                      ? `awaiting: ${missingBaselines.join(", ")}`
                      : "latest completed run per baseline"
                }
                icon={BarChart3}
                accent={baselinesAccent}
              />
              <KpiCard
                label="Full MCPGuard recall"
                value={latestFull ? formatRate(latestFull.metrics.recall) : "—"}
                hint={
                  latestFull
                    ? `target ≥ ${formatRate(overview.targets.recall_min, 0)} · ${fullChecks.passed}/${fullChecks.total} target checks met`
                    : "no full_mcpguard run on this split yet"
                }
                icon={Target}
                accent={recallAccent}
              />
              <KpiCard
                label="Target checks passed"
                value={
                  aggregateChecks.total > 0
                    ? `${aggregateChecks.passed}/${aggregateChecks.total}`
                    : "—"
                }
                hint={
                  aggregateChecks.total > 0
                    ? `across ${latestRuns.length} latest baseline run${latestRuns.length === 1 ? "" : "s"} · ${formatNumber(overview.run_count)} stored run${overview.run_count === 1 ? "" : "s"} total`
                    : `${formatNumber(overview.run_count)} stored run${overview.run_count === 1 ? "" : "s"} · no target checks on this split yet`
                }
                icon={ShieldCheck}
                accent={checksAccent}
              />
            </div>
          ) : overviewPending ? (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard label="Scenarios in split" value={null} icon={Layers} loading />
              <KpiCard label="Baselines evaluated" value={null} icon={BarChart3} loading />
              <KpiCard label="Full MCPGuard recall" value={null} icon={Target} loading />
              <KpiCard label="Target checks passed" value={null} icon={ShieldCheck} loading />
            </div>
          ) : null}

          {overviewQuery.error && overview ? (
            <Callout tone="warning" title="Overview refresh failed">
              {overviewQuery.error} Showing the most recently loaded overview for the{" "}
              {splitLabel(overview.split).toLowerCase()} split.
            </Callout>
          ) : null}

          {overviewPending ? (
            <Card>
              <CardContent className="pt-4">
                <LoadingRows rows={9} columns={7} />
              </CardContent>
            </Card>
          ) : overviewError ? (
            <ErrorState
              message={overviewError}
              onRetry={overviewQuery.reload}
            />
          ) : overview ? (
            <>
              <EvaluationLeaderboardCard
                overview={overview}
                onInspect={(runId) => setDetailRunId(runId)}
                onRun={() => setRunDialogOpen(true)}
                canWrite={canWrite}
              />

              <div className="grid gap-4 xl:grid-cols-2 xl:items-start">
                <BaselinesCatalogCard catalog={overview.baseline_catalog} />
                <MethodologyCard
                  targets={overview.targets}
                  methodology={overview.methodology}
                  notes={overview.notes}
                />
              </div>

              <DatasetDocumentationCard dataset={overview.dataset} split={split} />
            </>
          ) : null}

          <EvaluationRunHistoryCard
            key={`history:${historyNonce}`}
            baselineOrder={overview?.baseline_order ?? DEFAULT_BASELINE_ORDER}
            canWrite={canWrite}
            onInspect={(runId) => setDetailRunId(runId)}
            onRun={() => setRunDialogOpen(true)}
          />

          <EvaluationDatasetExplorer onInspect={setCaseItem} />
        </>
      )}

      {canRead && canWrite && runDialogOpen ? (
        <EvaluationRunDialog
          initialSplit={split}
          onCancel={() => setRunDialogOpen(false)}
          onCompleted={handleRunCompleted}
        />
      ) : null}

      {detailRunId ? (
        <EvaluationRunDetailDialog
          key={detailRunId}
          runId={detailRunId}
          onClose={() => setDetailRunId(null)}
        />
      ) : null}

      {caseItem ? (
        <EvaluationCaseDialog item={caseItem} onClose={() => setCaseItem(null)} />
      ) : null}
    </div>
  );
}
