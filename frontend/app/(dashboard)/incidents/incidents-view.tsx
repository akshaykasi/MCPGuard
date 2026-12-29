"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  ArrowRight,
  Clock,
  FolderTree,
  Plus,
  RefreshCw,
  Repeat,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import type { IncidentListResponse, IncidentSummaryResponse } from "@/lib/types";
import { cn, formatDateTime, formatNumber, timeAgo } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { PaginationControls } from "@/components/shared/pagination";
import { RiskBar } from "@/components/shared/charts";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CreateIncidentDialog } from "./create-incident-dialog";

const SEVERITIES = ["low", "medium", "high", "critical"] as const;
const STATUS_FALLBACK = ["open", "investigating", "contained", "resolved", "closed"] as const;

export default function IncidentsView() {
  const router = useRouter();
  const { hasPermission } = useAuth();
  const canRead = hasPermission("incidents:read");
  const canWrite = hasPermission("incidents:write");

  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [createOpen, setCreateOpen] = useState(false);

  const debouncedCategory = useDebouncedValue(categoryFilter, 350);
  const debouncedSearch = useDebouncedValue(search, 350);

  const summaryQuery = useApiQuery<IncidentSummaryResponse>(
    canRead ? "/incidents/summary" : null,
    { pollMs: 30_000 },
  );

  const listPath = canRead
    ? `/incidents${buildQuery({
        status: statusFilter,
        severity: severityFilter,
        category: debouncedCategory,
        q: debouncedSearch,
        page,
        pageSize,
      })}`
    : null;
  const { data, error, loading, refreshing, reload } = useApiQuery<IncidentListResponse>(listPath, {
    pollMs: 30_000,
  });

  const summary = summaryQuery.data;
  const items = data?.items || [];
  const statusOptions = summary?.statuses?.length ? summary.statuses : [...STATUS_FALLBACK];
  const hasFilters =
    statusFilter !== "all" ||
    severityFilter !== "all" ||
    categoryFilter.trim().length > 0 ||
    search.trim().length > 0;

  const clearFilters = () => {
    setStatusFilter("all");
    setSeverityFilter("all");
    setCategoryFilter("");
    setSearch("");
    setPage(1);
  };

  const refreshAll = () => {
    reload();
    summaryQuery.reload();
  };

  const statusCount = (name: string) => summary?.by_status.find((entry) => entry.status === name)?.count ?? 0;
  const activeCriticalAndHigh =
    (summary?.active_by_severity.critical ?? 0) + (summary?.active_by_severity.high ?? 0);

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Enforcement"
        title="Incidents"
        description="Investigation workspace for suspected security events. Incidents group linked request-event snapshots, analyst notes and control records, and support sanitized in-memory replay to compare how stored events would be decided under the current policy configuration."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={refreshAll} disabled={refreshing || summaryQuery.refreshing}>
              <RefreshCw className={cn((refreshing || summaryQuery.refreshing) && "animate-spin")} /> Refresh
            </Button>
            {canWrite ? (
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus /> New incident
              </Button>
            ) : null}
          </>
        }
      />

      {!canRead ? (
        <PermissionNotice permission="incidents:read" />
      ) : (
        <>
          {summaryQuery.error && !summary ? (
            <Callout tone="warning" title="Incident summary unavailable">
              {summaryQuery.error} The incident list below is still loaded directly from{" "}
              <span className="mono">/incidents</span>.
            </Callout>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              label="Active incidents"
              value={formatNumber(summary?.active_total ?? null)}
              hint={
                summary
                  ? `${formatNumber(statusCount("open"))} open · ${formatNumber(statusCount("investigating"))} investigating · ${formatNumber(statusCount("contained"))} contained`
                  : "awaiting summary"
              }
              icon={ShieldAlert}
              accent={(summary?.active_total ?? 0) > 0 ? "warning" : "success"}
              loading={summaryQuery.loading && !summary}
            />
            <KpiCard
              label="Active high or critical"
              value={summary ? formatNumber(activeCriticalAndHigh) : null}
              hint={summary ? `${formatNumber(summary.active_by_severity.critical ?? 0)} critical · ${formatNumber(summary.active_by_severity.high ?? 0)} high` : "awaiting summary"}
              icon={Activity}
              accent={activeCriticalAndHigh > 0 ? "danger" : "neutral"}
              loading={summaryQuery.loading && !summary}
            />
            <KpiCard
              label="Total incidents"
              value={formatNumber(summary?.total ?? null)}
              hint={summary ? `${formatNumber(statusCount("resolved"))} resolved · ${formatNumber(statusCount("closed"))} closed` : "awaiting summary"}
              icon={FolderTree}
              accent="info"
              loading={summaryQuery.loading && !summary}
            />
            <KpiCard
              label="Replays recorded"
              value={formatNumber(summary?.replay_count_total ?? null)}
              hint={
                summary?.last_replayed_at
                  ? `last replay ${timeAgo(summary.last_replayed_at)}`
                  : "no replay performed yet"
              }
              icon={Repeat}
              accent="violet"
              loading={summaryQuery.loading && !summary}
            />
          </div>

          {summary?.definition ? (
            <Callout tone="info" title="What counts as active">
              {summary.definition}
            </Callout>
          ) : null}

          <Card>
            <CardHeader className="flex-col items-stretch gap-3 xl:flex-row xl:items-end xl:justify-between">
              <div>
                <CardTitle>Incident register</CardTitle>
                <CardDescription>
                  {data
                    ? `${formatNumber(data.pagination.total)} incident${data.pagination.total === 1 ? "" : "s"} match the current filters, newest first.`
                    : "Loading recorded incidents."}
                </CardDescription>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                <div className="space-y-1 xl:w-[220px]">
                  <Label htmlFor="incident-search">Search</Label>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5f7189]" />
                    <Input
                      id="incident-search"
                      value={search}
                      onChange={(event) => {
                        setSearch(event.target.value);
                        setPage(1);
                      }}
                      placeholder="Title, description, category…"
                      className="h-8 pl-8 text-xs"
                    />
                  </div>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="incident-status-filter">Status</Label>
                  <Select
                    id="incident-status-filter"
                    value={statusFilter}
                    onChange={(event) => {
                      setStatusFilter(event.target.value);
                      setPage(1);
                    }}
                    className="h-8 text-xs xl:w-[140px]"
                  >
                    <option value="all">All statuses</option>
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {status}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="incident-severity-filter">Severity</Label>
                  <Select
                    id="incident-severity-filter"
                    value={severityFilter}
                    onChange={(event) => {
                      setSeverityFilter(event.target.value);
                      setPage(1);
                    }}
                    className="h-8 text-xs xl:w-[130px]"
                  >
                    <option value="all">All severities</option>
                    {SEVERITIES.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="incident-category-filter">Category</Label>
                  <Input
                    id="incident-category-filter"
                    value={categoryFilter}
                    onChange={(event) => {
                      setCategoryFilter(event.target.value);
                      setPage(1);
                    }}
                    placeholder="exact category"
                    className="h-8 text-xs xl:w-[150px]"
                  />
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {hasFilters ? (
                <div className="mb-3 flex items-center justify-between gap-2 rounded-md border border-line/70 bg-white/[0.015] px-2.5 py-1.5">
                  <p className="text-[10.5px] text-[#8698b0]">
                    Filters applied. Category matches exactly and search matches title, description or category.
                  </p>
                  <Button variant="ghost" size="xs" onClick={clearFilters}>
                    <X /> Clear filters
                  </Button>
                </div>
              ) : null}

              {loading && !data ? (
                <LoadingRows rows={6} columns={6} />
              ) : error && !data ? (
                <ErrorState message={error} onRetry={reload} />
              ) : items.length === 0 ? (
                <EmptyState
                  icon={ShieldAlert}
                  title={hasFilters ? "No incidents match these filters" : "No incidents recorded yet"}
                  description={
                    hasFilters
                      ? "Adjust or clear the filters to see other investigations."
                      : "Open an incident to preserve linked request events, snapshots, notes and control records for an investigation. Incidents are created manually by analysts and administrators."
                  }
                  action={
                    hasFilters ? (
                      <Button variant="outline" size="sm" onClick={clearFilters}>
                        Clear filters
                      </Button>
                    ) : canWrite ? (
                      <Button size="sm" onClick={() => setCreateOpen(true)}>
                        <Plus /> New incident
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <>
                  {error ? (
                    <div className="mb-3">
                      <Callout tone="warning" title="Refresh failed">
                        {error} Showing the most recently loaded incidents.
                      </Callout>
                    </div>
                  ) : null}
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Incident</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Risk</TableHead>
                        <TableHead className="text-right">Evidence</TableHead>
                        <TableHead className="text-right">Replays</TableHead>
                        <TableHead>Assignee</TableHead>
                        <TableHead>Updated</TableHead>
                        <TableHead className="text-right">Action</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {items.map((incident) => (
                        <TableRow
                          key={incident.id}
                          className="cursor-pointer"
                          onClick={() => router.push(`/incidents/${incident.id}`)}
                        >
                          <TableCell className="max-w-[320px]">
                            <Link
                              href={`/incidents/${incident.id}`}
                              onClick={(event) => event.stopPropagation()}
                              className="text-left text-[12px] font-medium text-[#dce7f6] hover:text-accent"
                            >
                              {incident.title}
                            </Link>
                            <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[9.5px] text-[#61738b]">
                              <span className="mono">{incident.id.slice(0, 8)}</span>
                              {incident.category ? (
                                <>
                                  <span aria-hidden>·</span>
                                  <span>{incident.category}</span>
                                </>
                              ) : null}
                              <span aria-hidden>·</span>
                              <span>source {incident.source}</span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={incident.severity} />
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={incident.status} />
                          </TableCell>
                          <TableCell>
                            {incident.risk_score > 0 ? (
                              <RiskBar score={incident.risk_score} />
                            ) : (
                              <span className="text-[10.5px] text-[#5f7189]">no linked risk</span>
                            )}
                          </TableCell>
                          <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                            {formatNumber(incident.evidence_count ?? 0)}
                          </TableCell>
                          <TableCell className="text-right">
                            <span className="mono text-[11px] text-[#c2cfe0]">{formatNumber(incident.replay_count)}</span>
                            {incident.last_replayed_at ? (
                              <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                                <RelativeTime value={incident.last_replayed_at} />
                              </p>
                            ) : null}
                          </TableCell>
                          <TableCell className="max-w-[150px] truncate text-[10.5px] text-[#9fb0c6]">
                            {incident.assigned_to_email || incident.assigned_to || "unassigned"}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-[10.5px] text-muted">
                            <Timestamp value={incident.updated_at} />
                          </TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={(event) => {
                                event.stopPropagation();
                                router.push(`/incidents/${incident.id}`);
                              }}
                            >
                              Investigate <ArrowRight />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <PaginationControls
                    pagination={data?.pagination}
                    onPageChange={setPage}
                    onPageSizeChange={(size) => {
                      setPageSize(size);
                      setPage(1);
                    }}
                  />
                </>
              )}
            </CardContent>
          </Card>

          {items.length > 0 ? (
            <p className="flex items-center gap-1.5 text-[10px] text-[#5f7189]">
              <Clock className="h-3 w-3" /> Most recently updated incident on this page:{" "}
              {formatDateTime(items[0]?.updated_at)}. Incident records are retained according to the configured
              retention policy.
            </p>
          ) : null}

          {createOpen ? (
            <CreateIncidentDialog
              open={createOpen}
              onOpenChange={setCreateOpen}
              onCreated={(incident) => {
                refreshAll();
                router.push(`/incidents/${incident.id}`);
              }}
            />
          ) : null}
        </>
      )}
    </div>
  );
}

function buildQuery(input: {
  status: string;
  severity: string;
  category: string;
  q: string;
  page: number;
  pageSize: number;
}) {
  const params = new URLSearchParams();
  if (input.status !== "all") params.set("status", input.status);
  if (input.severity !== "all") params.set("severity", input.severity);
  if (input.category.trim()) params.set("category", input.category.trim());
  if (input.q.trim()) params.set("q", input.q.trim());
  params.set("page", String(input.page));
  params.set("page_size", String(input.pageSize));
  return `?${params.toString()}`;
}
