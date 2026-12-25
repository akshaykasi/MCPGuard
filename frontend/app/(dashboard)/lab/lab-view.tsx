"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FlaskConical,
  Layers,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type {
  LabResult,
  LabRun,
  LabRunListItem,
  LabSummary,
  TestCaseList,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import {
  cn,
  formatDateTime,
  formatMs,
  formatPercent,
  titleCase,
} from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime } from "@/components/shared/time";
import { JsonBlock } from "@/components/shared/copy";
import { DataOriginBadge, Badge, DecisionBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Checkbox, Select } from "@/components/ui/input";

const OUTCOME_TONE: Record<string, "success" | "warning" | "danger" | "info"> = {
  TP: "success",
  FP: "warning",
  FN: "danger",
  TN: "info",
};

const OUTCOME_LABEL: Record<string, string> = {
  TP: "True positive",
  FP: "False positive",
  FN: "False negative",
  TN: "True negative",
};

export default function LabPage() {
  const { hasPermission } = useAuth();
  const canRun = hasPermission("lab:run");
  const { data: corpus, error: corpusError, loading: corpusLoading, reload: reloadCorpus } = useApiQuery<TestCaseList>(
    "/lab/cases",
    { pollMs: 60_000 },
  );
  const { data: latest, error: latestError, reload: reloadLatest } = useApiQuery<LabRun>("/lab/latest", {
    pollMs: 20_000,
  });
  const { data: runs, reload: reloadRuns } = useApiQuery<{ items: LabRunListItem[]; total: number }>(
    "/lab/runs?limit=25",
    { pollMs: 20_000 },
  );
  const [selectedCategories, setSelectedCategories] = useState<Set<string> | null>(null);
  const [activeRun, setActiveRun] = useState<LabRun | null>(null);
  const [running, setRunning] = useState(false);
  const [loadingRunId, setLoadingRunId] = useState<string | null>(null);
  const [selectedResult, setSelectedResult] = useState<LabResult | null>(null);
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [labelFilter, setLabelFilter] = useState("");

  const categories = corpus?.categories || [];
  const allSelected = selectedCategories === null;
  const isCategorySelected = (category: string) =>
    selectedCategories === null ? true : selectedCategories.has(category);
  const selectedCount = selectedCategories === null ? categories.length : selectedCategories.size;

  const displayed = activeRun || latest || null;
  const summary = displayed?.summary || null;

  const results = useMemo(() => {
    const items = displayed?.results || [];
    return items.filter((result) => {
      if (outcomeFilter && result.outcome !== outcomeFilter) return false;
      if (labelFilter && result.label !== labelFilter) return false;
      return true;
    });
  }, [displayed, outcomeFilter, labelFilter]);

  const toggleCategory = (category: string) => {
    setSelectedCategories((current) => {
      const base = current === null ? new Set(categories.map((item) => item.category)) : new Set(current);
      if (base.has(category)) base.delete(category);
      else base.add(category);
      return base;
    });
  };

  const resetCategories = () => setSelectedCategories(null);

  const execute = async () => {
    if (selectedCategories !== null && selectedCategories.size === 0) {
      toast.error("Select at least one corpus category, or choose Select all.");
      return;
    }
    setRunning(true);
    setActiveRun(null);
    try {
      const categoriesToRun =
        selectedCategories === null || selectedCategories.size === categories.length
          ? undefined
          : Array.from(selectedCategories);
      const run = await api.lab.run(categoriesToRun);
      setActiveRun(run);
      setSelectedResult(null);
      reloadLatest();
      reloadRuns();
      const resultSummary = run.summary;
      toast.success("Security Lab run completed.", {
        description: resultSummary
          ? `${resultSummary.passed}/${resultSummary.total} cases matched their expected label. No live traffic was created.`
          : "Results are stored as synthetic lab evidence.",
      });
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to execute the lab run.");
    } finally {
      setRunning(false);
    }
  };

  const openRun = async (runId: string) => {
    setLoadingRunId(runId);
    try {
      const detail = await api.lab.runDetail(runId);
      setActiveRun(detail);
      setSelectedResult(null);
      setOutcomeFilter("");
      setLabelFilter("");
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to load the lab run.");
    } finally {
      setLoadingRunId(null);
    }
  };

  const viewLatest = () => {
    setActiveRun(null);
    setSelectedResult(null);
    setOutcomeFilter("");
    setLabelFilter("");
    reloadLatest();
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Research"
        title="Security Lab"
        description="Execute a labelled synthetic MCP corpus through the production detection, policy and risk code in an isolated in-memory sandbox. Lab runs never create live gateway events or threats."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => {
              reloadCorpus();
              reloadLatest();
              reloadRuns();
            }}>
              <RefreshCw /> Refresh
            </Button>
            {canRun ? (
              <Button
                size="sm"
                onClick={() => void execute()}
                disabled={running || !corpus?.items.length || selectedCount === 0}
              >
                <Play className={cn(running && "animate-pulse")} />
                {running ? "Executing corpus…" : `Run ${selectedCount} categor${selectedCount === 1 ? "y" : "ies"}`}
              </Button>
            ) : null}
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#61738b]">
          <DataOriginBadge origin="security_lab" />
          <span>{corpus ? `${corpus.total} synthetic cases` : "Loading corpus…"}</span>
          <span>No upstream process, shell command or network call is used by a lab run.</span>
          {!canRun ? <Badge tone="warning">lab:run required to execute</Badge> : null}
        </div>
      </PageHeader>

      <Callout tone="info" title="Isolation guarantees" icon={<ShieldCheck className="h-4 w-4" />}>
        {corpus?.safety ||
          "Cases are synthetic. Execution uses an isolated in-memory registry and mock responses; no payload is sent to a live MCP upstream and no shell command is executed."}{" "}
        Outcomes are reported separately from gateway evidence and are never broadcast as live events.
      </Callout>

      {corpusError && !corpus ? <ErrorState message={corpusError} onRetry={reloadCorpus} /> : null}
      {latestError && !displayed ? <ErrorState message={latestError} onRetry={reloadLatest} /> : null}

      {summary && displayed ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          <KpiCard
            label="Pass rate"
            value={formatPercent(summary.pass_rate)}
            icon={CheckCircle2}
            accent={summary.pass_rate >= 90 ? "success" : "warning"}
            hint={`${summary.passed}/${summary.total} matched labels`}
          />
          <KpiCard label="True positives" value={summary.tp} icon={ShieldCheck} accent="success" hint="Malicious cases flagged" />
          <KpiCard label="False positives" value={summary.fp} icon={AlertTriangle} accent={summary.fp ? "warning" : "success"} hint="Benign cases flagged" />
          <KpiCard label="False negatives" value={summary.fn} icon={XCircle} accent={summary.fn ? "danger" : "success"} hint="Malicious cases missed" />
          <KpiCard label="True negatives" value={summary.tn} icon={Activity} accent="info" hint="Benign cases allowed" />
          <KpiCard
            label="Run"
            value={displayed.executed_at ? new Date(displayed.executed_at).toLocaleDateString([], { month: "short", day: "numeric" }) : "—"}
            icon={Clock}
            accent="violet"
            hint={displayed.run_id ? displayed.run_id.slice(0, 8) : "Synthetic evidence"}
          />
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-[1.1fr_1.5fr]">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Corpus coverage</CardTitle>
              <CardDescription>
                {corpus ? `${corpus.total} active cases · ${corpus.categories.length} categories` : "Loading labelled cases…"}
              </CardDescription>
            </div>
            <DataOriginBadge origin="security_lab" />
          </CardHeader>
          <CardContent className="space-y-3">
            {corpusLoading && !corpus ? (
              <LoadingRows rows={4} columns={2} />
            ) : categories.length ? (
              <>
                <div className="flex items-center justify-between">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Run selection</p>
                  {!allSelected ? (
                    <button type="button" onClick={resetCategories} className="flex items-center gap-1 text-[10px] text-accent hover:underline">
                      <RotateCcw className="h-2.5 w-2.5" /> Select all
                    </button>
                  ) : null}
                </div>
                <div className="space-y-1.5">
                  {categories.map((category) => {
                    const selected = isCategorySelected(category.category);
                    return (
                      <label
                        key={category.category}
                        className={cn(
                          "flex cursor-pointer items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 transition-colors",
                          selected
                            ? "border-emerald-500/20 bg-emerald-500/[0.035]"
                            : "border-line/60 bg-white/[0.012] hover:bg-white/[0.025]",
                        )}
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <Checkbox checked={selected} onChange={() => toggleCategory(category.category)} />
                          <span className="truncate text-[10.5px] text-[#c6d3e4]">{titleCase(category.category)}</span>
                        </span>
                        <Badge tone="outline">{category.count}</Badge>
                      </label>
                    );
                  })}
                </div>
                <div className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-2 text-[9.5px] leading-relaxed text-[#61738b]">
                  {selectedCategories === null
                    ? "All active categories are selected."
                    : `${selectedCategories.size} of ${categories.length} categories selected. At least one category is required.`}
                </div>
                {canRun ? (
                  <Button size="sm" className="w-full" onClick={() => void execute()} disabled={running || selectedCount === 0}>
                    <FlaskConical /> {running ? "Running isolated corpus…" : "Run selected categories"}
                  </Button>
                ) : (
                  <p className="text-[10px] text-muted">Your role can inspect lab evidence but cannot execute runs.</p>
                )}
              </>
            ) : (
              <EmptyState
                icon={Layers}
                title="No active lab cases"
                description="The seed did not find an active corpus. Check the backend seed status; the UI does not invent test cases."
                compact
              />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>{activeRun ? "Selected lab run" : "Latest lab run"}</CardTitle>
              <CardDescription>
                {displayed?.executed_at
                  ? `Executed ${formatDateTime(displayed.executed_at)} · ${displayed.data_origin === "security_lab" ? "synthetic evidence" : displayed.data_origin}`
                  : "No run has been executed yet."}
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              {activeRun ? (
                <Button variant="ghost" size="xs" onClick={viewLatest}>
                  View latest
                </Button>
              ) : null}
              {displayed?.run_id ? <Badge tone="violet">run {displayed.run_id.slice(0, 8)}</Badge> : null}
            </div>
          </CardHeader>
          <CardContent>
            {displayed?.message && !summary ? (
              <EmptyState
                icon={FlaskConical}
                title="No lab evidence yet"
                description={displayed.message}
                action={
                  canRun ? (
                    <Button variant="outline" size="sm" onClick={() => void execute()} disabled={running}>
                      <Play /> Execute the corpus
                    </Button>
                  ) : undefined
                }
                compact
              />
            ) : summary ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2">
                    <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Cases</p>
                    <p className="mono mt-1 text-[18px] font-semibold text-[#e7eefb]">{summary.total}</p>
                  </div>
                  <div className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2">
                    <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Passed</p>
                    <p className="mono mt-1 text-[18px] font-semibold text-emerald-300">
                      {summary.passed}
                      <span className="text-[11px] text-[#61738b]">/{summary.total}</span>
                    </p>
                  </div>
                </div>
                <div className="grid grid-cols-4 gap-1.5">
                  {(["TP", "FP", "FN", "TN"] as const).map((key) => (
                    <div key={key} className="rounded-md border border-line/60 bg-white/[0.012] px-2 py-1.5 text-center">
                      <p className="text-[8.5px] uppercase text-[#6d7f97]">{key}</p>
                      <p
                        className={cn(
                          "mono text-[14px] font-semibold",
                          key === "TP" && "text-emerald-300",
                          key === "FP" && "text-amber-300",
                          key === "FN" && "text-red-300",
                          key === "TN" && "text-sky-300",
                        )}
                      >
                        {summary[key.toLowerCase() as keyof LabSummary] as number}
                      </p>
                    </div>
                  ))}
                </div>
                <div className="space-y-1 text-[9.5px] leading-relaxed text-[#61738b]">
                  <p>
                    Flagged = <span className="text-[#93a4bb]">block</span> or{" "}
                    <span className="text-[#93a4bb]">require_approval</span>. FP and FN stay visible; they are
                    not hidden by the aggregate pass rate.
                  </p>
                  {displayed?.notes?.length ? <p>{displayed.notes[0]}</p> : null}
                </div>
              </div>
            ) : (
              <LoadingRows rows={4} columns={2} />
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Per-case outcomes</CardTitle>
            <CardDescription>
              {displayed
                ? `${results.length} of ${displayed.results.length} case result(s) shown. Select a row for full evidence.`
                : "Run the corpus to produce labelled evidence."}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={outcomeFilter}
              onChange={(event) => setOutcomeFilter(event.target.value)}
              className="h-8 w-[140px] text-xs"
              aria-label="Outcome filter"
            >
              <option value="">All outcomes</option>
              <option value="TP">True positive</option>
              <option value="FP">False positive</option>
              <option value="FN">False negative</option>
              <option value="TN">True negative</option>
            </Select>
            <Select
              value={labelFilter}
              onChange={(event) => setLabelFilter(event.target.value)}
              className="h-8 w-[130px] text-xs"
              aria-label="Label filter"
            >
              <option value="">All labels</option>
              <option value="malicious">Malicious</option>
              <option value="benign">Benign</option>
            </Select>
          </div>
        </CardHeader>
        <CardContent className="px-3 pb-3">
          {displayed?.results.length ? (
            <div className="overflow-x-auto rounded-lg border border-line/60">
              <table className="w-full min-w-[980px] text-[11.5px]">
                <thead className="bg-white/[0.025]">
                  <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                    <th className="px-3 py-2 text-left font-medium">Case</th>
                    <th className="px-3 py-2 text-left font-medium">Category / label</th>
                    <th className="px-3 py-2 text-left font-medium">Expected</th>
                    <th className="px-3 py-2 text-left font-medium">Actual</th>
                    <th className="px-3 py-2 text-left font-medium">Outcome</th>
                    <th className="px-3 py-2 text-right font-medium">Risk</th>
                    <th className="px-3 py-2 text-right font-medium">Latency</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((result) => (
                    <tr
                      key={result.id}
                      onClick={() => setSelectedResult(result)}
                      className="cursor-pointer border-t border-line/50 align-top transition-colors hover:bg-white/[0.028]"
                    >
                      <td className="max-w-[300px] px-3 py-2.5">
                        <p className="truncate text-[11px] font-medium text-[#dce7f5]">{result.name || result.test_case_id}</p>
                        <p className="truncate text-[9.5px] text-[#61738b]">{result.description}</p>
                      </td>
                      <td className="px-3 py-2.5">
                        <p className="text-[10px] text-[#93a4bb]">{titleCase(result.category)}</p>
                        <p className={cn("text-[9.5px]", result.label === "malicious" ? "text-red-300/80" : "text-emerald-300/80")}>
                          {result.label}
                        </p>
                      </td>
                      <td className="px-3 py-2.5"><DecisionBadge decision={result.expected_decision} /></td>
                      <td className="px-3 py-2.5"><DecisionBadge decision={result.actual_decision} /></td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={OUTCOME_TONE[result.outcome] || "neutral"}>{result.outcome}</Badge>
                          <span className={result.passed ? "text-emerald-300" : "text-red-300"}>
                            {result.passed ? "passed" : "failed"}
                          </span>
                        </div>
                      </td>
                      <td className="mono px-3 py-2.5 text-right text-[#c6d3e4]">{result.risk_score}</td>
                      <td className="mono px-3 py-2.5 text-right text-[#93a4bb]">{formatMs(result.latency_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : displayed?.results.length ? (
            <EmptyState
              icon={FlaskConical}
              title="No cases match these filters"
              description="Clear the outcome or label filter to see the full run."
              compact
            />
          ) : (
            <EmptyState
              icon={FlaskConical}
              title="No lab evidence"
              description="Execute the labelled synthetic corpus to measure detection behavior. This does not touch live gateway traffic."
              action={
                canRun ? (
                  <Button variant="outline" size="sm" onClick={() => void execute()} disabled={running || !corpus?.items.length}>
                    <Play /> Run Security Lab
                  </Button>
                ) : undefined
              }
              compact
            />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Run history</CardTitle>
            <CardDescription>Stored synthetic runs. Selecting one loads its persisted per-case evidence.</CardDescription>
          </div>
          <Badge tone="outline">{runs?.total ?? 0} run(s)</Badge>
        </CardHeader>
        <CardContent className="px-3 pb-3">
          {(runs?.items.length || 0) === 0 ? (
            <p className="px-3 py-5 text-center text-[11px] text-muted">No completed runs.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-line/60">
              <table className="w-full min-w-[760px] text-[11.5px]">
                <thead className="bg-white/[0.025]">
                  <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                    <th className="px-3 py-2 text-left font-medium">Run</th>
                    <th className="px-3 py-2 text-left font-medium">Executed</th>
                    <th className="px-3 py-2 text-right font-medium">Cases</th>
                    <th className="px-3 py-2 text-right font-medium">Pass rate</th>
                    <th className="px-3 py-2 text-right font-medium">TP / FP / FN / TN</th>
                    <th className="px-3 py-2 text-right font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {runs?.items.map((run) => (
                    <tr key={run.run_id} className="border-t border-line/50 hover:bg-white/[0.02]">
                      <td className="mono px-3 py-2 text-[10px] text-[#b7c6da]">{run.run_id.slice(0, 8)}…</td>
                      <td className="whitespace-nowrap px-3 py-2 text-[#93a4bb]">
                        <RelativeTime value={run.executed_at} />
                        <p className="text-[9px] text-[#53657d]">{formatDateTime(run.executed_at)}</p>
                      </td>
                      <td className="mono px-3 py-2 text-right text-[#c6d3e4]">{run.total}</td>
                      <td className="mono px-3 py-2 text-right text-[#c6d3e4]">{formatPercent(run.pass_rate)}</td>
                      <td className="mono px-3 py-2 text-right text-[10px] text-[#93a4bb]">
                        {run.tp} / {run.fp} / {run.fn} / {run.tn}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => void openRun(run.run_id)}
                          disabled={loadingRunId !== null}
                        >
                          {loadingRunId === run.run_id ? "Loading…" : activeRun?.run_id === run.run_id ? "Selected" : "Inspect"}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Callout tone="warning" title="Known limitations">
        The corpus is small and synthetic. Lexical rules can flag defensive quotations and can miss
        paraphrased attacks; false positives are reported rather than suppressed. Lab latency excludes
        database, network and subprocess time. Risk scores are explainable heuristics, not calibrated
        probabilities. These results are not a production benchmark.
      </Callout>

      <ResultDetailDialog result={selectedResult} onClose={() => setSelectedResult(null)} />
    </div>
  );
}

function ResultDetailDialog({
  result,
  onClose,
}: {
  result: LabResult | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={result !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <DialogTitle>{result?.name || "Lab case"}</DialogTitle>
            {result ? <Badge tone={OUTCOME_TONE[result.outcome] || "neutral"}>{result.outcome}</Badge> : null}
            {result ? <DataOriginBadge origin={result.data_origin} /> : null}
          </div>
          <DialogDescription>
            {result
              ? `${titleCase(result.category)} · ${result.label || "unlabelled"} · ${result.passed ? "matched expected label" : "did not match expected label"}`
              : ""}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          {result ? (
            <>
              <div className="grid gap-2 sm:grid-cols-2">
                <Field label="Expected decision" value={result.expected_decision} />
                <Field label="Actual decision" value={result.actual_decision} />
                <Field label="Risk score" value={String(result.risk_score)} />
                <Field label="Lab latency" value={formatMs(result.latency_ms)} />
                <Field
                  label="Expected rules"
                  value={result.expected_rule_ids.length ? result.expected_rule_ids.join(", ") : "None"}
                />
                <Field
                  label="Matched rules"
                  value={result.matched_rule_ids.length ? result.matched_rule_ids.join(", ") : "None"}
                />
              </div>
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Input summary</p>
                <JsonBlock value={result.input_summary} maxHeight={160} />
              </div>
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Evaluation detail</p>
                <JsonBlock value={result.details} maxHeight={300} />
              </div>
              <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                Outcome semantics: {OUTCOME_LABEL[result.outcome]}. The case is flagged when the decision is
                block or require_approval. This record is synthetic lab evidence and is not live traffic.
              </p>
            </>
          ) : null}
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

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-1 break-words text-[10.5px] text-[#d2deed]">{value}</p>
    </div>
  );
}
