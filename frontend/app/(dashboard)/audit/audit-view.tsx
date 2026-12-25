"use client";

import { useMemo, useState } from "react";
import {
  Download,
  FileSearch,
  Filter,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { toast } from "sonner";
import { api, queryString } from "@/lib/api";
import type { AuditLog, AuditLogList } from "@/lib/types";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { cn, formatDateTime, formatNumber, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { PaginationControls } from "@/components/shared/pagination";
import { RelativeTime } from "@/components/shared/time";
import { JsonBlock } from "@/components/shared/copy";
import { Badge } from "@/components/ui/badge";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input, Select } from "@/components/ui/input";

export default function AuditPage() {
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 350);
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [exporting, setExporting] = useState(false);
  const [selected, setSelected] = useState<AuditLog | null>(null);
  const [detailLoading, setDetailLoading] = useState<string | null>(null);

  const startIso = start ? new Date(`${start}T00:00:00`).toISOString() : undefined;
  const endIso = end ? new Date(`${end}T23:59:59.999`).toISOString() : undefined;

  const filters = useMemo(
    () => ({
      page,
      page_size: pageSize,
      q: search || undefined,
      action: action || undefined,
      outcome: outcome || undefined,
      start: startIso,
      end: endIso,
    }),
    [page, pageSize, search, action, outcome, startIso, endIso],
  );

  const { data, error, loading, refreshing, reload } = useApiQuery<AuditLogList>(
    `/audit-logs${queryString(filters)}`,
    { pollMs: 25_000 },
  );

  const activeFilters = Boolean(search || action || outcome || start || end);

  const inspect = async (row: AuditLog) => {
    setDetailLoading(row.id);
    try {
      const detail = await api.audit.get(row.id);
      setSelected(detail);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to load the audit record.");
    } finally {
      setDetailLoading(null);
    }
  };

  const resetFilters = () => {
    setSearchInput("");
    setAction("");
    setOutcome("");
    setStart("");
    setEnd("");
    setPage(1);
  };

  const runExport = async (format: "csv" | "json") => {
    setExporting(true);
    try {
      const exportFilters = {
        q: search || undefined,
        action: action || undefined,
        outcome: outcome || undefined,
        start: startIso,
        end: endIso,
      };
      const result = await api.audit.export(exportFilters, format);
      toast.success(`Exported ${formatNumber(result.rows)} audit record(s) as ${format.toUpperCase()}.`, {
        description: result.truncated
          ? "The export was truncated at the backend 50,000-row limit."
          : result.filename,
      });
      reload();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Export failed.");
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Governance"
        title="Audit logs"
        description="Immutable administrative evidence for policy changes, inventory updates, approvals, exports and lab executions. Records are written by the backend; the console cannot edit or delete them."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="secondary" size="sm" disabled={exporting}>
                  <Download /> {exporting ? "Exporting…" : "Export"}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuLabel>Filtered audit records</DropdownMenuLabel>
                <DropdownMenuItem onSelect={() => void runExport("csv")}>Export CSV</DropdownMenuItem>
                <DropdownMenuItem onSelect={() => void runExport("json")}>Export JSON</DropdownMenuItem>
                <DropdownMenuSeparator />
                <p className="px-2.5 py-1.5 text-[9.5px] leading-relaxed text-[#6d7f97]">
                  The export itself is audit-logged. Maximum 50,000 rows.
                </p>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>
            {data
              ? `${formatNumber(data.pagination.total)} record(s) matching the current filters`
              : "Loading audit evidence…"}
          </span>
          <span>Only administrators can read audit logs in the seeded role model.</span>
        </div>
      </PageHeader>

      <Callout tone="info" title="What is recorded" icon={<ShieldCheck className="h-4 w-4" />}>
        Administrative actions include actor, timestamp, resource, outcome, IP address and a structured
        detail object. Request-level inspection evidence lives in Live Traffic; this trail covers control-plane
        changes and data exports.
      </Callout>

      <Card>
        <CardHeader className="pb-2">
          <div>
            <CardTitle className="flex items-center gap-1.5">
              <Filter className="h-3.5 w-3.5 text-muted" /> Filters
            </CardTitle>
            <CardDescription>Dates are interpreted in your local timezone and sent as UTC instants.</CardDescription>
          </div>
          {activeFilters ? (
            <Button variant="ghost" size="xs" onClick={resetFilters}>
              <RotateCcw /> Reset
            </Button>
          ) : null}
        </CardHeader>
        <CardContent>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <div className="relative lg:col-span-2">
              <Input
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                placeholder="Search actor, action, resource ID or details…"
                className="pl-8 text-xs"
                aria-label="Search audit logs"
              />
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
            </div>
            <Select
              value={action}
              onChange={(event) => {
                setAction(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Audit action filter"
            >
              <option value="">All actions</option>
              {(data?.available_actions || []).map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </Select>
            <Select
              value={outcome}
              onChange={(event) => {
                setOutcome(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Audit outcome filter"
            >
              <option value="">All outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
            </Select>
            <div className="grid grid-cols-2 gap-2">
              <Input
                type="date"
                value={start}
                onChange={(event) => {
                  setStart(event.target.value);
                  setPage(1);
                }}
                className="text-xs"
                aria-label="Audit start date"
              />
              <Input
                type="date"
                value={end}
                onChange={(event) => {
                  setEnd(event.target.value);
                  setPage(1);
                }}
                className="text-xs"
                aria-label="Audit end date"
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Control-plane trail</CardTitle>
            <CardDescription>
              {data
                ? `${formatNumber(data.pagination.total)} record(s). Select a row to inspect the stored detail object.`
                : "Loading records…"}
            </CardDescription>
          </div>
          <Badge tone="outline">append-only</Badge>
        </CardHeader>
        <CardContent className="px-3 pb-3">
          {loading && !data ? (
            <LoadingRows rows={8} columns={5} />
          ) : (data?.items.length || 0) === 0 ? (
            <EmptyState
              icon={FileSearch}
              title={activeFilters ? "No audit records match these filters" : "No audit records yet"}
              description={
                activeFilters
                  ? "Adjust the filters. The API returns only persisted records and never fabricates placeholders."
                  : "Administrative actions such as policy saves, server changes, approvals and exports will appear here."
              }
              action={
                activeFilters ? (
                  <Button variant="outline" size="sm" onClick={resetFilters}>
                    Reset filters
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <div className="overflow-x-auto rounded-lg border border-line/60">
                <table className="w-full min-w-[1030px] text-[11.5px]">
                  <thead className="bg-white/[0.025]">
                    <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                      <th className="px-3 py-2 text-left font-medium">Timestamp</th>
                      <th className="px-3 py-2 text-left font-medium">Actor</th>
                      <th className="px-3 py-2 text-left font-medium">Action</th>
                      <th className="px-3 py-2 text-left font-medium">Resource</th>
                      <th className="px-3 py-2 text-left font-medium">Outcome</th>
                      <th className="px-3 py-2 text-left font-medium">IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data?.items.map((row) => (
                      <tr
                        key={row.id}
                        onClick={() => void inspect(row)}
                        className={cn(
                          "cursor-pointer border-t border-line/50 transition-colors hover:bg-white/[0.028]",
                          detailLoading === row.id && "opacity-60",
                        )}
                      >
                        <td className="whitespace-nowrap px-3 py-2.5">
                          <RelativeTime value={row.timestamp} className="text-[#b7c6da]" />
                          <p className="mono mt-0.5 text-[9px] text-[#53657d]">{formatDateTime(row.timestamp)}</p>
                        </td>
                        <td className="max-w-[190px] px-3 py-2.5">
                          <p className="flex items-center gap-1 truncate text-[#d2deed]">
                            <UserRound className="h-3 w-3 shrink-0 text-[#61738b]" />
                            {row.actor}
                          </p>
                          <p className="text-[9px] text-[#61738b]">{row.actor_type}</p>
                        </td>
                        <td className="px-3 py-2.5">
                          <p className="mono text-[10.5px] text-[#c6d3e4]">{row.action}</p>
                        </td>
                        <td className="max-w-[170px] px-3 py-2.5">
                          <p className="truncate text-[10.5px] text-[#b7c6da]">{titleCase(row.resource_type)}</p>
                          <p className="mono truncate text-[9px] text-[#53657d]">{row.resource_id || "—"}</p>
                        </td>
                        <td className="px-3 py-2.5">
                          <Badge tone={row.outcome === "success" ? "success" : "danger"}>{row.outcome}</Badge>
                        </td>
                        <td className="mono px-3 py-2.5 text-[10px] text-[#93a4bb]">{row.ip_address || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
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

      <AuditDetailDialog record={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function AuditDetailDialog({
  record,
  onClose,
}: {
  record: AuditLog | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={record !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <DialogTitle className="mono text-[13px]">{record?.action || "Audit record"}</DialogTitle>
            {record ? <Badge tone={record.outcome === "success" ? "success" : "danger"}>{record.outcome}</Badge> : null}
          </div>
          <DialogDescription>
            {record
              ? `${record.actor} · ${formatDateTime(record.timestamp)} · ${record.resource_type}`
              : ""}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          {record ? (
            <>
              <div className="grid gap-2 sm:grid-cols-2">
                <Field label="Record ID" value={record.id} mono />
                <Field label="Actor type" value={record.actor_type} />
                <Field label="Resource ID" value={record.resource_id || "—"} mono />
                <Field label="IP address" value={record.ip_address || "—"} mono />
                <Field label="User agent" value={record.user_agent || "—"} />
                <Field label="Outcome" value={record.outcome} />
              </div>
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Stored details
                </p>
                <JsonBlock value={record.details} maxHeight={340} />
              </div>
              <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                This record is immutable through the dashboard API. Exporting audit logs creates an additional
                <span className="mono"> audit.export</span> record containing the applied filters.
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

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[10.5px] text-[#d2deed]", mono && "mono")}>{value}</p>
    </div>
  );
}
