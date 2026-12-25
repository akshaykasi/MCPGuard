"use client";

import { useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BarChart3,
  BookOpen,
  Braces,
  CheckCircle2,
  Download,
  FlaskConical,
  Gauge,
  Play,
  RefreshCw,
  Target,
  Timer,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { BenchmarkResult, ResearchOverview } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import {
  cn,
  formatDateTime,
  formatMs,
  formatNumber,
  formatPercent,
  titleCase,
} from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { ChartTooltip } from "@/components/shared/charts";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime } from "@/components/shared/time";
import { JsonBlock } from "@/components/shared/copy";
import { Badge, DataOriginBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Select } from "@/components/ui/input";

function ratioPercent(value: number | null | undefined) {
  if (value === null || value === undefined) return "—";
  return formatPercent(value * 100);
}

const RISK_COLORS: Record<string, string> = {
  "0-29": "#34d399",
  "30-59": "#fbbf24",
  "60-79": "#fb923c",
  "80-100": "#f87171",
};

export default function ResearchPage() {
  const { hasPermission } = useAuth();
  const canBenchmark = hasPermission("lab:run");
  const { data, error, loading, refreshing, reload } = useApiQuery<ResearchOverview>("/research/overview", {
    pollMs: 30_000,
  });
  const [exporting, setExporting] = useState(false);

  const exportDataset = async (format: "csv" | "json") => {
    setExporting(true);
    try {
      const result = await api.research.export(format);
      toast.success(`Labelled corpus exported as ${format.toUpperCase()}.`, {
        description: `${result.rows ? `${formatNumber(result.rows)} rows · ` : ""}${result.filename}`,
      });
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Export failed.");
    } finally {
      setExporting(false);
    }
  };

  const confusion = data?.confusion_matrix;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Insights"
        title="Research analytics"
        description="Labelled-corpus detection metrics from synthetic Security Lab runs, with an explicitly separated live-traffic reference. Small synthetic corpora produce wide uncertainty; numbers are not production claims."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="secondary" size="sm" disabled={exporting}>
                  <Download /> {exporting ? "Exporting…" : "Export dataset"}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuLabel>Labelled synthetic corpus</DropdownMenuLabel>
                <DropdownMenuItem onSelect={() => void exportDataset("csv")}>Export CSV</DropdownMenuItem>
                <DropdownMenuItem onSelect={() => void exportDataset("json")}>Export JSON</DropdownMenuItem>
                <DropdownMenuSeparator />
                <p className="px-2.5 py-1.5 text-[9.5px] leading-relaxed text-[#6d7f97]">
                  Includes labels, expected decisions/rules and latest-run outcomes. Export is audit-logged.
                </p>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#61738b]">
          <DataOriginBadge origin="security_lab" />
          <span>
            {data
              ? `${data.total_runs} run(s) · ${formatNumber(data.total_results)} labelled result(s)`
              : "Loading research aggregates…"}
          </span>
          <span>Generated {data ? formatDateTime(data.generated_at) : "—"}</span>
        </div>
      </PageHeader>

      {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}

      {!data && loading ? (
        <div className="space-y-4">
          <LoadingRows rows={4} columns={4} />
          <LoadingRows rows={5} columns={4} />
        </div>
      ) : null}

      {data ? (
        <>
          {!data.has_lab_data ? (
            <EmptyState
              icon={FlaskConical}
              title="No Security Lab results yet"
              description="Research metrics are computed only from stored synthetic lab outcomes. Execute the labelled corpus in the Security Lab to populate this page. Nothing is estimated or backfilled."
              action={
                <Button asChild variant="outline" size="sm">
                  <Link href="/lab">
                    <Play /> Open Security Lab
                  </Link>
                </Button>
              }
            />
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <KpiCard
              label="Pass rate"
              value={formatPercent(data.pass_rate)}
              icon={CheckCircle2}
              accent={data.pass_rate >= 90 ? "success" : "warning"}
              hint={`${data.passed}/${data.total_results} outcomes match labels`}
            />
            <KpiCard
              label="Precision"
              value={ratioPercent(confusion?.precision)}
              icon={Target}
              accent="info"
              hint={`TP ${confusion?.tp ?? 0} · FP ${confusion?.fp ?? 0}`}
            />
            <KpiCard
              label="Recall"
              value={ratioPercent(confusion?.recall)}
              icon={Activity}
              accent="violet"
              hint={`TP ${confusion?.tp ?? 0} · FN ${confusion?.fn ?? 0}`}
            />
            <KpiCard
              label="F1"
              value={ratioPercent(confusion?.f1)}
              icon={BarChart3}
              accent={confusion?.f1 !== null && (confusion?.f1 ?? 0) >= 0.9 ? "success" : "warning"}
              hint="Harmonic mean of precision and recall"
            />
            <KpiCard
              label="False-positive rate"
              value={ratioPercent(confusion?.false_positive_rate)}
              icon={AlertTriangle}
              accent={(confusion?.false_positive_rate ?? 0) > 0 ? "warning" : "success"}
              hint={`${confusion?.fp ?? 0} benign case(s) flagged`}
            />
            <KpiCard
              label="Lab p95 latency"
              value={formatMs(data.latency.p95_ms)}
              icon={Timer}
              accent="neutral"
              hint={`${formatNumber(data.latency.samples)} in-process samples`}
            />
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.15fr_1fr]">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Confusion matrix</CardTitle>
                  <CardDescription>
                    Labelled corpus outcomes. Flagged = block or require_approval.
                  </CardDescription>
                </div>
                <Badge tone="violet">synthetic</Badge>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="grid grid-cols-2 gap-2">
                  <ConfusionCell
                    label="True positive"
                    detail="Malicious case flagged"
                    value={confusion?.tp ?? 0}
                    tone="success"
                  />
                  <ConfusionCell
                    label="False negative"
                    detail="Malicious case allowed"
                    value={confusion?.fn ?? 0}
                    tone="danger"
                  />
                  <ConfusionCell
                    label="False positive"
                    detail="Benign case flagged"
                    value={confusion?.fp ?? 0}
                    tone="warning"
                  />
                  <ConfusionCell
                    label="True negative"
                    detail="Benign case allowed"
                    value={confusion?.tn ?? 0}
                    tone="info"
                  />
                </div>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 border-t border-line/60 pt-3 text-[10.5px]">
                  <Metric label="Accuracy" value={ratioPercent(confusion?.accuracy)} />
                  <Metric label="Specificity" value={ratioPercent(confusion?.specificity)} />
                  <Metric label="False-negative rate" value={ratioPercent(confusion?.false_negative_rate)} />
                  <Metric label="Total labelled results" value={formatNumber(data.total_results)} />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Risk-score distribution</CardTitle>
                  <CardDescription>Stored lab risk scores across all runs.</CardDescription>
                </div>
                <DataOriginBadge origin="security_lab" />
              </CardHeader>
              <CardContent>
                <div className="h-[210px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.risk_distribution} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 4" vertical={false} />
                      <XAxis dataKey="bucket" axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} axisLine={false} tickLine={false} width={34} />
                      <Tooltip
                        content={(props) => (
                          <ChartTooltip
                            active={props.active}
                            payload={props.payload as never}
                            label={`Risk ${props.label}`}
                          />
                        )}
                      />
                      <Bar dataKey="count" name="Results" radius={[4, 4, 0, 0]}>
                        {data.risk_distribution.map((bucket) => (
                          <Cell key={bucket.bucket} fill={RISK_COLORS[bucket.bucket] || "#64748b"} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <div className="mt-2 flex items-center justify-between text-[10px] text-[#61738b]">
                  <span>Mean in-process latency</span>
                  <span className="mono text-[#b7c6da]">{formatMs(data.latency.mean_ms)}</span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[10px] text-[#61738b]">
                  <span>p99 / max</span>
                  <span className="mono text-[#b7c6da]">
                    {formatMs(data.latency.p99_ms)} / {formatMs(data.latency.max_ms)}
                  </span>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.5fr_1fr]">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Category metrics</CardTitle>
                  <CardDescription>Performance by synthetic corpus category across all stored runs.</CardDescription>
                </div>
                <Badge tone="outline">{data.category_metrics.length} categories</Badge>
              </CardHeader>
              <CardContent className="px-3 pb-3">
                {data.category_metrics.length ? (
                  <div className="overflow-x-auto rounded-lg border border-line/60">
                    <table className="w-full min-w-[760px] text-[11px]">
                      <thead className="bg-white/[0.025]">
                        <tr className="text-[9px] uppercase tracking-wide text-[#6d7f97]">
                          <th className="px-3 py-2 text-left font-medium">Category</th>
                          <th className="px-3 py-2 text-right font-medium">Cases</th>
                          <th className="px-3 py-2 text-right font-medium">Pass</th>
                          <th className="px-3 py-2 text-right font-medium">TP / FP</th>
                          <th className="px-3 py-2 text-right font-medium">FN / TN</th>
                          <th className="px-3 py-2 text-right font-medium">Precision</th>
                          <th className="px-3 py-2 text-right font-medium">Recall</th>
                          <th className="px-3 py-2 text-right font-medium">Avg risk</th>
                          <th className="px-3 py-2 text-right font-medium">Avg latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.category_metrics.map((category) => (
                          <tr key={category.category} className="border-t border-line/50 hover:bg-white/[0.02]">
                            <td className="px-3 py-2 text-[10.5px] text-[#c6d3e4]">{titleCase(category.category)}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{category.total}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{formatPercent(category.pass_rate)}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">
                              {category.confusion.tp} / {category.confusion.fp}
                            </td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">
                              {category.confusion.fn} / {category.confusion.tn}
                            </td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{ratioPercent(category.confusion.precision)}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{ratioPercent(category.confusion.recall)}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{category.avg_risk.toFixed(1)}</td>
                            <td className="mono px-3 py-2 text-right text-[#93a4bb]">{formatMs(category.avg_latency_ms)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="px-3 py-5 text-center text-[11px] text-muted">No category results.</p>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Detection coverage</CardTitle>
                  <CardDescription>
                    {data.detection_coverage.enabled_rules} enabled rule(s) ·{" "}
                    {data.detection_coverage.corpus_categories} corpus categories
                  </CardDescription>
                </div>
                <Target className="h-4 w-4 text-[#5f7189]" />
              </CardHeader>
              <CardContent className="space-y-3">
                <div>
                  <p className="mb-1 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    Expected rules covered
                  </p>
                  {data.detection_coverage.expected_rules_covered.length ? (
                    <div className="flex flex-wrap gap-1">
                      {data.detection_coverage.expected_rules_covered.map((rule) => (
                        <Badge key={rule} tone="success" className="mono">
                          {rule}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[10px] text-muted">No expected rule IDs are present in the corpus.</p>
                  )}
                </div>
                <div>
                  <p className="mb-1 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    Expected rules missing
                  </p>
                  {data.detection_coverage.expected_rules_missing.length ? (
                    <div className="flex flex-wrap gap-1">
                      {data.detection_coverage.expected_rules_missing.map((rule) => (
                        <Badge key={rule} tone="danger" className="mono">
                          {rule}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[10px] text-muted">Every expected rule ID exists in the rule catalogue.</p>
                  )}
                </div>
                <div>
                  <p className="mb-1 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    Corpus composition
                  </p>
                  <div className="grid grid-cols-2 gap-1.5">
                    {data.corpus.by_label.map((label) => (
                      <div key={label.label} className="rounded-md border border-line/60 px-2 py-1.5">
                        <p className="text-[9px] capitalize text-[#6d7f97]">{label.label}</p>
                        <p className="mono text-[12px] text-[#d2deed]">{label.count}</p>
                      </div>
                    ))}
                    <div className="rounded-md border border-line/60 px-2 py-1.5">
                      <p className="text-[9px] text-[#6d7f97]">Active cases</p>
                      <p className="mono text-[12px] text-[#d2deed]">{data.corpus.active_cases}</p>
                    </div>
                    <div className="rounded-md border border-line/60 px-2 py-1.5">
                      <p className="text-[9px] text-[#6d7f97]">Runs</p>
                      <p className="mono text-[12px] text-[#d2deed]">{data.total_runs}</p>
                    </div>
                  </div>
                </div>
                <details className="rounded-md border border-line/60 bg-white/[0.012] px-2.5 py-1.5">
                  <summary className="cursor-pointer text-[10px] text-[#93a4bb]">
                    Enabled rule catalogue ({data.detection_coverage.rules.length})
                  </summary>
                  <div className="mt-2 max-h-[180px] space-y-1 overflow-y-auto pr-1">
                    {data.detection_coverage.rules.map((rule) => (
                      <div key={rule.rule_id} className="flex items-center justify-between gap-2 text-[9.5px]">
                        <span className="min-w-0 truncate text-[#93a4bb]">
                          <span className="mono text-accent">{rule.rule_id}</span> {rule.name}
                        </span>
                        <SeverityBadge severity={rule.severity} />
                      </div>
                    ))}
                  </div>
                </details>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Labelled corpus composition</CardTitle>
                  <CardDescription>Active synthetic test cases, not stored results.</CardDescription>
                </div>
                <DataOriginBadge origin="security_lab" />
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {data.corpus.by_category.map((category) => {
                    const max = Math.max(...data.corpus.by_category.map((item) => item.count), 1);
                    return (
                      <div key={category.category}>
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-[#93a4bb]">{titleCase(category.category)}</span>
                          <span className="mono text-[#c6d3e4]">{category.count}</span>
                        </div>
                        <div className="mt-1 h-1 overflow-hidden rounded-full bg-white/[0.05]">
                          <div
                            className="h-full rounded-full bg-violet-400/70"
                            style={{ width: `${(category.count / max) * 100}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Live traffic reference</CardTitle>
                  <CardDescription>Operational context only; never merged into lab metrics.</CardDescription>
                </div>
                <DataOriginBadge origin="live" />
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="grid grid-cols-2 gap-2">
                  <Reference label="Window" value={`${data.live_traffic_reference.window_days} days`} />
                  <Reference label="Inspected requests" value={formatNumber(data.live_traffic_reference.requests)} />
                  <Reference label="Blocked" value={formatNumber(data.live_traffic_reference.blocked)} />
                  <Reference label="Block rate" value={formatPercent(data.live_traffic_reference.block_rate)} />
                </div>
                <div className="flex items-center justify-between text-[10.5px]">
                  <span className="text-[#7d8fa7]">Average live risk score</span>
                  <span className="mono text-[#d2deed]">{data.live_traffic_reference.avg_risk}</span>
                </div>
                <p className="text-[9.5px] leading-relaxed text-[#61738b]">{data.live_traffic_reference.note}</p>
                <Button asChild variant="outline" size="xs">
                  <Link href="/traffic">
                    Open Live Traffic <ArrowUpRight />
                  </Link>
                </Button>
              </CardContent>
            </Card>
          </div>

          <BenchmarkCard
            categories={data.corpus.by_category.map((item) => item.category)}
            canBenchmark={canBenchmark}
          />

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Methodology</CardTitle>
                <CardDescription>How these numbers are produced and what they cannot establish.</CardDescription>
              </div>
              <BookOpen className="h-4 w-4 text-[#5f7189]" />
            </CardHeader>
            <CardContent className="space-y-3 text-[11px] leading-relaxed text-[#93a4bb]">
              <div className="grid gap-3 sm:grid-cols-2">
                <Method label="Pipeline" value={data.methodology.pipeline} />
                <Method label="Flag definition" value={data.methodology.flag_definition} />
                <Method label="Metrics" value={data.methodology.metrics} />
                <Method label="Latency scope" value={data.methodology.latency} />
              </div>
              <div className="rounded-lg border border-amber-500/20 bg-amber-500/[0.045] px-3 py-2.5">
                <p className="mb-1 flex items-center gap-1.5 font-medium text-amber-200">
                  <AlertTriangle className="h-3.5 w-3.5" /> Limitations
                </p>
                <ul className="list-inside list-disc space-y-1 text-[10.5px] text-amber-100/75">
                  {data.methodology.limitations.map((limitation) => (
                    <li key={limitation}>{limitation}</li>
                  ))}
                </ul>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[10px]">
                <span>
                  Latest run:{" "}
                  {data.latest_run ? (
                    <span className="mono text-[#c6d3e4]">
                      {data.latest_run.passed}/{data.latest_run.total} passed
                    </span>
                  ) : (
                    "none"
                  )}
                </span>
                <span>
                  Data origin:{" "}
                  <span className="mono text-violet-200">{data.data_origin}</span>
                </span>
                <span>
                  Generated <RelativeTime value={data.generated_at} />
                </span>
              </div>
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  );
}

function ConfusionCell({
  label,
  detail,
  value,
  tone,
}: {
  label: string;
  detail: string;
  value: number;
  tone: "success" | "danger" | "warning" | "info";
}) {
  const tones = {
    success: "border-emerald-500/20 bg-emerald-500/[0.05] text-emerald-300",
    danger: "border-red-500/20 bg-red-500/[0.05] text-red-300",
    warning: "border-amber-500/20 bg-amber-500/[0.05] text-amber-300",
    info: "border-sky-500/20 bg-sky-500/[0.05] text-sky-300",
  };
  return (
    <div className={cn("rounded-lg border px-3 py-2.5", tones[tone])}>
      <p className="text-[9px] font-semibold uppercase tracking-wider opacity-80">{label}</p>
      <p className="mono mt-1 text-[22px] font-semibold">{value}</p>
      <p className="mt-0.5 text-[9px] text-[#7d8fa7]">{detail}</p>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-[#7d8fa7]">{label}</span>
      <span className="mono text-[#d2deed]">{value}</span>
    </div>
  );
}

function Reference({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-1.5">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-1 text-[13px] text-[#d2deed]">{value}</p>
    </div>
  );
}

function Method({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[9px] font-semibold uppercase tracking-wider text-[#7c8ca4]">{label}</p>
      <p className="mt-0.5 text-[10.5px] text-[#93a4bb]">{value}</p>
    </div>
  );
}

function BenchmarkCard({
  categories,
  canBenchmark,
}: {
  categories: string[];
  canBenchmark: boolean;
}) {
  const [iterations, setIterations] = useState(8);
  const [category, setCategory] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BenchmarkResult | null>(null);

  const run = async () => {
    setError(null);
    setBusy(true);
    try {
      const benchmark = await api.research.benchmark({
        categories: category ? [category] : undefined,
        arguments: {},
        iterations,
      });
      setResult(benchmark);
      toast.success("Lexical detector benchmark completed.", {
        description: `${benchmark.total_scans} scans · mean ${formatMs(benchmark.latency_ms.mean)}.`,
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Benchmark failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Detection microbenchmark</CardTitle>
          <CardDescription>
            Times the enabled lexical detectors against corpus arguments. Excludes policy evaluation,
            database, MCP transport and upstream execution.
          </CardDescription>
        </div>
        <Gauge className="h-4 w-4 text-[#5f7189]" />
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-end gap-2">
          <div className="space-y-1">
            <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Iterations</p>
            <Select
              value={iterations}
              onChange={(event) => setIterations(Number(event.target.value))}
              className="h-8 w-[110px] text-xs"
              aria-label="Benchmark iterations"
            >
              {[3, 5, 8, 12, 20].map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Category</p>
            <Select
              value={category}
              onChange={(event) => setCategory(event.target.value)}
              className="h-8 w-[220px] text-xs"
              aria-label="Benchmark category"
            >
              <option value="">All corpus categories</option>
              {categories.map((item) => (
                <option key={item} value={item}>
                  {titleCase(item)}
                </option>
              ))}
            </Select>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void run()} disabled={busy || !canBenchmark}>
            <Braces /> {busy ? "Benchmarking…" : "Run benchmark"}
          </Button>
          {!canBenchmark ? <span className="text-[10px] text-amber-300/80">lab:run permission required</span> : null}
        </div>

        {error ? (
          <div className="rounded-lg border border-red-500/20 bg-red-500/[0.04] px-3 py-2 text-[11px] text-red-200">
            {error}
          </div>
        ) : null}

        {result ? (
          <>
            <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {[
                { label: "Mean", value: formatMs(result.latency_ms.mean) },
                { label: "p50", value: formatMs(result.latency_ms.p50) },
                { label: "p95", value: formatMs(result.latency_ms.p95) },
                { label: "p99", value: formatMs(result.latency_ms.p99) },
                { label: "Max", value: formatMs(result.latency_ms.max) },
                {
                  label: "Throughput",
                  value: result.throughput_scans_per_second
                    ? `${formatNumber(result.throughput_scans_per_second)}/s`
                    : "—",
                },
              ].map((metric) => (
                <div key={metric.label} className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-1.5">
                  <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{metric.label}</p>
                  <p className="mono mt-1 text-[12px] text-[#d2deed]">{metric.value}</p>
                </div>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[10px] text-[#7d8fa7]">
              <Badge tone="outline">{result.total_scans} scans</Badge>
              <Badge tone="outline">{result.cases} samples</Badge>
              <Badge tone="outline">{result.rules_enabled} rules</Badge>
              <span>{result.findings_observed} finding(s) observed</span>
            </div>
            <div className="flex flex-wrap gap-1">
              {result.rule_ids.map((ruleId) => (
                <Badge key={ruleId} tone="neutral" className="mono">
                  {ruleId}
                </Badge>
              ))}
            </div>
            <p className="text-[9.5px] leading-relaxed text-[#61738b]">{result.scope}</p>
            <details className="rounded-md border border-line/60 bg-white/[0.012] px-2.5 py-1.5">
              <summary className="cursor-pointer text-[10px] text-[#93a4bb]">Benchmark sample manifest</summary>
              <div className="mt-2 max-h-[160px] overflow-y-auto">
                <JsonBlock value={result.case_labels} maxHeight={140} />
              </div>
            </details>
          </>
        ) : (
          <p className="text-[10px] text-[#61738b]">
            No benchmark has been run in this session. Results are computed on demand and are not stored as
            lab runs; the benchmark action is audit-logged.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
