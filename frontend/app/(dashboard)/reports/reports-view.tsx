"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Braces,
  Download,
  FileBarChart,
  FileJson,
  FileText,
  Files,
  History,
  Info,
  Play,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type {
  ReportCatalogResponse,
  ReportFormat,
  ReportPayload,
  ReportType,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { JsonBlock } from "@/components/shared/copy";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";

const TYPE_ICONS: Record<ReportType, typeof FileText> = {
  executive: FileBarChart,
  incidents: Files,
  evaluations: FileJson,
};

const FORMAT_LABELS: Record<ReportFormat, string> = {
  json: "JSON",
  markdown: "Markdown",
  csv: "CSV",
};

const FORMAT_ICONS: Record<ReportFormat, typeof FileJson> = {
  json: FileJson,
  markdown: FileText,
  csv: Files,
};

// Reads the wall clock outside render so the React purity lint rule can verify
// that render itself stays deterministic.
function currentTimestamp(): number {
  return Date.now();
}

export default function ReportsView() {
  const { hasPermission } = useAuth();
  const canExport = hasPermission("reports:read");
  const catalogQuery = useApiQuery<ReportCatalogResponse>("/reports");
  const catalog = catalogQuery.data;

  const [selectedType, setSelectedType] = useState<ReportType | null>(null);
  const [hours, setHours] = useState<number | null>(null);
  const [limit, setLimit] = useState<number | null>(null);
  const [preview, setPreview] = useState<ReportPayload | null>(null);
  const [previewType, setPreviewType] = useState<ReportType | null>(null);
  const [generating, setGenerating] = useState(false);
  const [generateError, setGenerateError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<ReportFormat | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [lastDownload, setLastDownload] = useState<{
    type: ReportType;
    format: ReportFormat;
    filename: string;
    rows: number | null;
    at: number;
  } | null>(null);

  const items = useMemo(() => catalog?.items || [], [catalog]);
  const activeType: ReportType | null = selectedType ?? items[0]?.id ?? null;
  const activeItem = useMemo(
    () => items.find((item) => item.id === activeType) || null,
    [items, activeType],
  );

  const effectiveHours = hours ?? activeItem?.default_hours ?? 24;
  const effectiveLimit = limit ?? activeItem?.default_limit ?? 50;

  const selectType = (type: ReportType) => {
    setSelectedType(type);
    setPreview(null);
    setPreviewType(null);
    setGenerateError(null);
    setDownloadError(null);
  };

  const changeHours = (value: number) => {
    setHours(value);
    setPreview(null);
    setPreviewType(null);
    setGenerateError(null);
  };

  const changeLimit = (value: number) => {
    setLimit(value);
    setPreview(null);
    setPreviewType(null);
    setGenerateError(null);
  };

  const paramError = (): string | null => {
    if (!activeItem) return "Select a report first.";
    if (activeItem.parameters.includes("hours")) {
      const max = activeItem.max_hours ?? 720;
      if (!Number.isInteger(effectiveHours) || effectiveHours < 1 || effectiveHours > max) {
        return `Hours must be a whole number between 1 and ${max}.`;
      }
    }
    if (activeItem.parameters.includes("limit")) {
      const max = activeItem.max_limit ?? 200;
      if (!Number.isInteger(effectiveLimit) || effectiveLimit < 1 || effectiveLimit > max) {
        return `Limit must be a whole number between 1 and ${max}.`;
      }
    }
    return null;
  };

  const requestParams = (): { hours?: number; limit?: number } => {
    if (!activeItem) return {};
    const params: { hours?: number; limit?: number } = {};
    if (activeItem.parameters.includes("hours")) params.hours = effectiveHours;
    if (activeItem.parameters.includes("limit")) params.limit = effectiveLimit;
    return params;
  };

  const generatePreview = async () => {
    if (!activeItem) return;
    const invalid = paramError();
    if (invalid) {
      setGenerateError(invalid);
      return;
    }
    setGenerating(true);
    setGenerateError(null);
    setDownloadError(null);
    try {
      const payload = await api.reports.generate(activeItem.id, requestParams());
      setPreview(payload);
      setPreviewType(activeItem.id);
    } catch (cause) {
      setPreview(null);
      setPreviewType(null);
      setGenerateError(cause instanceof ApiError ? cause.message : "Unable to generate the report preview.");
    } finally {
      setGenerating(false);
    }
  };

  const downloadReport = async (format: ReportFormat) => {
    if (!activeItem) return;
    const invalid = paramError();
    if (invalid) {
      setDownloadError(invalid);
      return;
    }
    setDownloading(format);
    setDownloadError(null);
    try {
      const result = await api.reports.download(activeItem.id, format, requestParams());
      const downloadedAt = currentTimestamp();
      setLastDownload({
        type: activeItem.id,
        format,
        filename: result.filename,
        rows: result.rows,
        at: downloadedAt,
      });
      toast.success(
        `Downloaded ${result.filename}${result.rows !== null ? ` (${formatNumber(result.rows)} rows)` : ""}. The export was recorded in the audit log.`,
      );
    } catch (cause) {
      const message = cause instanceof ApiError ? cause.message : "Unable to export the report.";
      setDownloadError(message);
      toast.error(message);
    } finally {
      setDownloading(null);
    }
  };

  const previewIsCurrent = preview && previewType === activeType && !generateError;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Governance"
        title="Reports"
        description="Generate operational summaries on demand from data recorded by this deployment. Nothing is pre-generated: choose a report and parameters, preview the JSON, then download JSON, Markdown or CSV where supported."
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>Reports aggregate local MCPGuard data only; no external service is contacted.</span>
          <span>They are operational summaries, not compliance certifications.</span>
        </div>
      </PageHeader>

      {catalogQuery.loading && !catalog ? (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Report catalog</CardTitle>
              <CardDescription>Loading available report definitions.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <LoadingRows rows={3} columns={3} />
          </CardContent>
        </Card>
      ) : catalogQuery.error && !catalog ? (
        <ErrorState message={catalogQuery.error} onRetry={catalogQuery.reload} />
      ) : items.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No reports are registered"
          description="The backend report catalog returned no report definitions. Reports appear here once /api/v1/reports exposes them."
        />
      ) : (
        <>
          <section aria-label="Report catalog" className="grid gap-3 lg:grid-cols-3">
            {items.map((item) => {
              const Icon = TYPE_ICONS[item.id] ?? FileText;
              const selected = item.id === activeType;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => selectType(item.id)}
                  className={cn(
                    "panel panel-hover flex flex-col rounded-xl p-4 text-left transition-colors",
                    selected
                      ? "border-emerald-500/35 bg-emerald-500/[0.045]"
                      : "hover:border-emerald-500/25",
                  )}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span
                      className={cn(
                        "flex h-8 w-8 items-center justify-center rounded-lg border",
                        selected
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-line bg-white/[0.03] text-[#9fb0c6]",
                      )}
                    >
                      <Icon className="h-4 w-4" />
                    </span>
                    {selected ? <Badge tone="success">Selected</Badge> : <Badge tone="outline">Report</Badge>}
                  </div>
                  <h3 className="mt-3 text-[13px] font-semibold tracking-tight text-[#e3ecf8]">{item.title}</h3>
                  <p className="mt-1.5 flex-1 text-[11px] leading-relaxed text-[#8698b0]">{item.description}</p>
                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    {item.formats.map((format) => (
                      <Badge key={format} tone="info" className="normal-case tracking-normal">
                        {FORMAT_LABELS[format] || format}
                      </Badge>
                    ))}
                    {item.parameters.length ? (
                      <span className="text-[9.5px] text-[#61738b]">
                        parameter{item.parameters.length > 1 ? "s" : ""}: {item.parameters.join(", ")}
                      </span>
                    ) : (
                      <span className="text-[9.5px] text-[#61738b]">no parameters</span>
                    )}
                  </div>
                </button>
              );
            })}
          </section>

          {activeItem ? (
            <div className="grid gap-4 lg:grid-cols-[0.9fr_1.1fr]">
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Parameters</CardTitle>
                    <CardDescription>
                      Scope for <span className="text-[#c2cfe0]">{activeItem.title}</span>.
                    </CardDescription>
                  </div>
                  <Braces className="h-4 w-4 text-[#5f7189]" />
                </CardHeader>
                <CardContent className="space-y-3">
                  {activeItem.parameters.includes("hours") ? (
                    <div className="space-y-1.5">
                      <Label htmlFor="report-hours">Time window (hours)</Label>
                      <Input
                        id="report-hours"
                        type="number"
                        min={1}
                        max={activeItem.max_hours ?? 720}
                        step={1}
                        value={effectiveHours}
                        onChange={(event) => changeHours(Number(event.target.value))}
                        className="h-8 text-xs"
                      />
                      <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                        Default {activeItem.default_hours ?? 24} hours, maximum {activeItem.max_hours ?? 720}.
                        The window is evaluated when the report is generated.
                      </p>
                    </div>
                  ) : null}
                  {activeItem.parameters.includes("limit") ? (
                    <div className="space-y-1.5">
                      <Label htmlFor="report-limit">Incident register limit</Label>
                      <Input
                        id="report-limit"
                        type="number"
                        min={1}
                        max={activeItem.max_limit ?? 200}
                        step={1}
                        value={effectiveLimit}
                        onChange={(event) => changeLimit(Number(event.target.value))}
                        className="h-8 text-xs"
                      />
                      <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                        At most {activeItem.max_limit ?? 200} newest incidents are listed; summary counts always
                        cover every incident. Default {activeItem.default_limit ?? 50}.
                      </p>
                    </div>
                  ) : null}
                  {activeItem.parameters.length === 0 ? (
                    <p className="rounded-md border border-line/70 bg-white/[0.015] px-3 py-2 text-[11px] leading-relaxed text-muted">
                      This report takes no parameters. It summarises dataset integrity and the latest persisted
                      evaluation run for each split and baseline.
                    </p>
                  ) : null}

                  {paramError() ? (
                    <p className="rounded-md border border-amber-500/25 bg-amber-500/[0.05] px-3 py-2 text-[10.5px] text-amber-200">
                      {paramError()}
                    </p>
                  ) : null}

                  <div className="flex flex-wrap gap-2 pt-1">
                    <Button
                      size="sm"
                      onClick={() => void generatePreview()}
                      disabled={generating || !canExport}
                    >
                      <Play /> {generating ? "Generating…" : "Generate preview"}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setPreview(null);
                        setPreviewType(null);
                        setGenerateError(null);
                        setDownloadError(null);
                      }}
                      disabled={generating || (!preview && !generateError && !downloadError)}
                    >
                      Clear
                    </Button>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Exports</CardTitle>
                    <CardDescription>
                      Download the report in each supported format. Unsupported combinations are not offered.
                    </CardDescription>
                  </div>
                  <Download className="h-4 w-4 text-[#5f7189]" />
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    {activeItem.formats.map((format) => {
                      const Icon = FORMAT_ICONS[format] ?? FileText;
                      return (
                        <Button
                          key={format}
                          variant="secondary"
                          size="sm"
                          onClick={() => void downloadReport(format)}
                          disabled={downloading !== null || !canExport || Boolean(paramError())}
                        >
                          <Icon />
                          {downloading === format ? "Exporting…" : `Download ${FORMAT_LABELS[format] || format}`}
                        </Button>
                      );
                    })}
                  </div>

                  <Callout tone="info" title="Exports are audited">
                    Each download is recorded in the audit log as{" "}
                    <span className="mono">report.export</span> with the report type, format, row count, parameters
                    and requesting user. Report bodies are never written to the audit log.
                  </Callout>

                  {!canExport ? (
                    <p className="text-[10.5px] text-amber-200">
                      Your role lacks <span className="mono">reports:read</span>, so generation and export are
                      disabled.
                    </p>
                  ) : null}

                  {downloadError ? (
                    <div className="flex items-start gap-2 rounded-md border border-red-500/25 bg-red-500/[0.05] px-3 py-2 text-[10.5px] text-red-200">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>{downloadError}</span>
                    </div>
                  ) : null}

                  {lastDownload ? (
                    <div className="flex items-start gap-2 rounded-md border border-emerald-500/20 bg-emerald-500/[0.04] px-3 py-2 text-[10.5px] text-emerald-100/90">
                      <History className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                      <div className="min-w-0">
                        <p className="break-all">
                          Downloaded <span className="mono">{lastDownload.filename}</span>
                          {lastDownload.rows !== null
                            ? ` · ${formatNumber(lastDownload.rows)} rows`
                            : ""}
                        </p>
                        <p className="mt-0.5 text-[9.5px] text-emerald-200/60">
                          {lastDownload.type} · {FORMAT_LABELS[lastDownload.format]} ·{" "}
                          {formatDateTime(new Date(lastDownload.at).toISOString())}
                        </p>
                      </div>
                    </div>
                  ) : null}

                  {catalog?.notes?.length ? (
                    <ul className="space-y-1.5 rounded-md border border-line/70 bg-white/[0.012] px-3 py-2 text-[9.5px] leading-relaxed text-[#6d7f97]">
                      {catalog.notes.map((note) => (
                        <li key={note} className="flex gap-1.5">
                          <Info className="mt-0.5 h-3 w-3 shrink-0 text-[#5f7189]" />
                          <span>{note}</span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </CardContent>
              </Card>
            </div>
          ) : null}

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Report preview</CardTitle>
                <CardDescription>
                  JSON preview generated from current database state. Generating a preview does not create an audit
                  entry; only downloads are audited.
                </CardDescription>
              </div>
              {previewIsCurrent && preview ? (
                <Badge tone="info">generated {formatDateTime(preview.generated_at)}</Badge>
              ) : null}
            </CardHeader>
            <CardContent>
              {generateError ? (
                <div className="space-y-3">
                  <Callout tone="danger" title="Report generation failed">
                    {generateError}
                  </Callout>
                  <EmptyState
                    icon={AlertTriangle}
                    title="No preview available"
                    description="Nothing was generated. Adjust the parameters or retry once the backend issue is resolved."
                    action={
                      <Button variant="outline" size="sm" onClick={() => void generatePreview()} disabled={generating}>
                        <Play /> Retry
                      </Button>
                    }
                    compact
                  />
                </div>
              ) : preview && previewIsCurrent ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone="success">{titleCase(preview.report_type)} report</Badge>
                    <span className="text-[11px] text-[#9fb0c6]">{preview.title}</span>
                    <span className="text-[10px] text-[#61738b]">
                      generated {formatDateTime(preview.generated_at)}
                      {preview.generated_by ? ` by ${preview.generated_by}` : ""}
                    </span>
                  </div>
                  <PreviewHighlights payload={preview} />
                  <JsonBlock value={preview} maxHeight={460} />
                  <p className="text-[9.5px] leading-relaxed text-[#5f7189]">
                    This preview reflects the database at generation time. Values such as traffic counts,
                    incident totals and evaluation highlights change as new data is recorded.
                  </p>
                </div>
              ) : (
                <EmptyState
                  icon={FileBarChart}
                  title="No report generated yet"
                  description="Choose a report and parameters above, then select Generate preview to inspect the JSON payload. Downloads are available separately in each supported format."
                />
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

function PreviewHighlights({ payload }: { payload: ReportPayload }) {
  const entries: Array<{ label: string; value: string }> = [];
  if (payload.report_type === "executive") {
    entries.push(
      { label: "Requests in window", value: formatNumber(payload.traffic.total) },
      { label: "Blocked", value: formatNumber(payload.traffic.by_decision?.block ?? 0) },
      { label: "Incidents", value: `${formatNumber(payload.incidents.active_total)} active / ${formatNumber(payload.incidents.total)} total` },
      { label: "Policies enabled", value: `${formatNumber(payload.controls.policies_enabled)} / ${formatNumber(payload.controls.policies_total)}` },
      { label: "Active behavior profiles", value: `${formatNumber(payload.behavior.profiles_active)} / ${formatNumber(payload.behavior.profiles_total)}` },
      { label: "Evaluation highlight", value: payload.evaluations.latest_test_full_mcpguard ? "persisted test run present" : "no persisted test run" },
    );
  } else if (payload.report_type === "incidents") {
    entries.push(
      { label: "Incidents total", value: formatNumber(payload.summary.total) },
      { label: "Active", value: formatNumber(payload.summary.active_total) },
      { label: "Replays recorded", value: formatNumber(payload.summary.replay_count_total) },
      { label: "Returned rows", value: `${formatNumber(payload.returned)}${payload.truncated ? " (truncated)" : ""}` },
    );
  } else {
    entries.push(
      { label: "Dataset", value: payload.dataset ? `${payload.dataset.name} v${payload.dataset.version}` : payload.dataset_error || "unavailable" },
      { label: "Completed runs (all time)", value: formatNumber(payload.completed_runs_total) },
      { label: "Headline rows", value: formatNumber(payload.returned) },
    );
  }
  return (
    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
      {entries.map((entry) => (
        <div key={entry.label} className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
          <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{entry.label}</p>
          <p className="mono mt-1 text-[11.5px] text-[#d2deed]">{entry.value}</p>
        </div>
      ))}
    </div>
  );
}
