"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Download,
  Filter,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";
import { api, queryString } from "@/lib/api";
import type { Paginated, RequestEvent } from "@/lib/types";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { useLiveEventFeed, useLiveEvents } from "@/lib/live-events";
import { cn, formatMs, formatNumber, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { EventDetailDialog } from "@/components/shared/event-detail-dialog";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { PaginationControls } from "@/components/shared/pagination";
import { RelativeTime } from "@/components/shared/time";
import { LiveIndicator } from "@/components/shared/live-indicator";
import { Badge, DataOriginBadge, DecisionBadge, RiskBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

const WINDOW_OPTIONS = [
  { value: 1, label: "Last hour" },
  { value: 24, label: "Last 24 hours" },
  { value: 168, label: "Last 7 days" },
  { value: 720, label: "Last 30 days" },
  { value: 0, label: "All time" },
];

export default function TrafficPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 400);
  const [decision, setDecision] = useState("");
  const [risk, setRisk] = useState("");
  const [category, setCategory] = useState("");
  const [origin, setOrigin] = useState("live");
  const [windowHours, setWindowHours] = useState(24);
  const [paused, setPaused] = useState(false);
  const [newEventCount, setNewEventCount] = useState(0);
  const [eventId, setEventId] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const reloadTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const { status } = useLiveEvents();

  const filters = useMemo(
    () => ({
      page,
      page_size: pageSize,
      q: search || undefined,
      decision: decision || undefined,
      risk_level: risk || undefined,
      category: category || undefined,
      data_origin: origin || undefined,
      hours: windowHours || undefined,
    }),
    [page, pageSize, search, decision, risk, category, origin, windowHours],
  );

  const path = useMemo(() => `/events${queryString(filters)}`, [filters]);
  const { data, error, loading, refreshing, reload } = useApiQuery<Paginated<RequestEvent>>(path, {
    pollMs: paused ? undefined : 12_000,
  });
  const { data: categoryData } = useApiQuery<{ categories: string[] }>("/events/categories", {
    pollMs: 60_000,
  });

  const scheduleReload = useCallback(() => {
    if (reloadTimer.current) clearTimeout(reloadTimer.current);
    reloadTimer.current = setTimeout(() => {
      reload();
      reloadTimer.current = null;
    }, 450);
  }, [reload]);

  useLiveEventFeed(() => {
    if (paused) return;
    setNewEventCount((count) => count + 1);
    scheduleReload();
  });

  useEffect(() => {
    return () => {
      if (reloadTimer.current) clearTimeout(reloadTimer.current);
    };
  }, []);

  const resetPage = () => setPage(1);

  const resetFilters = () => {
    setSearchInput("");
    setDecision("");
    setRisk("");
    setCategory("");
    setOrigin("live");
    setWindowHours(24);
    setPage(1);
  };

  const runExport = async (format: "csv" | "json") => {
    setExporting(true);
    try {
      const result = await api.events.export(
        {
          decision: decision || undefined,
          risk_level: risk || undefined,
          category: category || undefined,
          data_origin: origin || undefined,
          hours: windowHours || undefined,
          q: search || undefined,
        },
        format,
      );
      toast.success(`Exported ${result.rows} event${result.rows === 1 ? "" : "s"} as ${format.toUpperCase()}.`, {
        description: result.truncated ? "Export truncated at the backend row limit." : result.filename,
      });
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Export failed.");
    } finally {
      setExporting(false);
    }
  };

  const rows = data?.items || [];
  const activeFilters = Boolean(
    search || decision || risk || category || windowHours !== 24 || origin !== "live",
  );

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Operations"
        title="Live traffic"
        description="Every evaluated MCP tool call with its gateway decision, risk indicators and sanitized evidence. Lab runs never appear here as live traffic."
        actions={
          <>
            <Button
              variant={paused ? "secondary" : "outline"}
              size="sm"
              onClick={() => {
                setPaused((value) => !value);
                setNewEventCount(0);
              }}
            >
              {paused ? <Play /> : <Pause />}
              {paused ? "Resume stream" : "Pause auto-refresh"}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="secondary" size="sm" disabled={exporting}>
                  <Download /> {exporting ? "Exporting…" : "Export"}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuLabel>Filtered evidence</DropdownMenuLabel>
                <DropdownMenuItem onSelect={() => void runExport("csv")}>Export CSV</DropdownMenuItem>
                <DropdownMenuItem onSelect={() => void runExport("json")}>Export JSON</DropdownMenuItem>
                <DropdownMenuSeparator />
                <p className="px-2.5 py-1.5 text-[9.5px] leading-relaxed text-[#6d7f97]">
                  Exports are audit-logged. Maximum 50,000 rows.
                </p>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#61738b]">
          <LiveIndicator compact={false} />
          <span>
            Stream: <span className={status === "connected" ? "text-emerald-300" : "text-amber-300"}>{status}</span>
          </span>
          <span>Gateway evidence only · lab results are reported separately</span>
          {newEventCount > 0 && !paused ? (
            <Badge tone="success" className="normal-case">
              +{newEventCount} live event{newEventCount === 1 ? "" : "s"} received
            </Badge>
          ) : null}
          {paused ? <Badge tone="warning">auto-refresh paused</Badge> : null}
        </div>
      </PageHeader>

      <Card>
        <CardHeader className="pb-2">
          <div>
            <CardTitle className="flex items-center gap-1.5">
              <Filter className="h-3.5 w-3.5 text-muted" /> Filters
            </CardTitle>
            <CardDescription>Filters are applied by the API with a sanitized, paginated result set.</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {activeFilters ? (
              <Button variant="ghost" size="xs" onClick={resetFilters}>
                <RotateCcw /> Reset
              </Button>
            ) : null}
            <span className="mono text-[10px] text-[#6d7f97]">{data ? `${formatNumber(data.pagination.total)} results` : "…"}</span>
          </div>
        </CardHeader>
        <CardContent>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <div className="relative lg:col-span-2">
              <Input
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  resetPage();
                }}
                placeholder="Search tool, client, server, request ID, rule…"
                className="pl-8 text-xs"
                aria-label="Search events"
              />
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
            </div>
            <Select
              aria-label="Decision filter"
              value={decision}
              onChange={(event) => {
                setDecision(event.target.value);
                resetPage();
              }}
              className="text-xs"
            >
              <option value="">All decisions</option>
              <option value="allow">Allow</option>
              <option value="block">Block</option>
              <option value="require_approval">Require approval</option>
            </Select>
            <Select
              aria-label="Risk filter"
              value={risk}
              onChange={(event) => {
                setRisk(event.target.value);
                resetPage();
              }}
              className="text-xs"
            >
              <option value="">All risk levels</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </Select>
            <Select
              aria-label="Category filter"
              value={category}
              onChange={(event) => {
                setCategory(event.target.value);
                resetPage();
              }}
              className="text-xs"
            >
              <option value="">All threat categories</option>
              {(categoryData?.categories || []).map((item) => (
                <option key={item} value={item}>
                  {titleCase(item)}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Time window"
              value={windowHours}
              onChange={(event) => {
                setWindowHours(Number(event.target.value));
                resetPage();
              }}
              className="text-xs"
            >
              {WINDOW_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <span className="text-[10px] uppercase tracking-wide text-[#6d7f97]">Origin</span>
            <div className="flex rounded-md border border-line p-0.5">
              {[
                { value: "live", label: "Live gateway" },
                { value: "", label: "All evidence" },
                { value: "demo", label: "Demo" },
              ].map((option) => (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => {
                    setOrigin(option.value);
                    resetPage();
                  }}
                  className={cn(
                    "rounded px-2 py-1 text-[10px] transition-colors",
                    origin === option.value
                      ? "bg-[#1a2a41] text-[#e2ebf8]"
                      : "text-[#7d8fa7] hover:text-[#c6d3e4]",
                  )}
                >
                  {option.label}
                </button>
              ))}
            </div>
            {origin === "live" ? <DataOriginBadge origin="live" /> : null}
          </div>
        </CardContent>
      </Card>

      {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Request evidence</CardTitle>
            <CardDescription>
              {data
                ? `${formatNumber(data.pagination.total)} matching request${data.pagination.total === 1 ? "" : "s"} in the selected window.`
                : "Loading stored evidence…"}
            </CardDescription>
          </div>
          <Badge tone={paused ? "warning" : "success"}>{paused ? "paused" : "auto-refresh"}</Badge>
        </CardHeader>
        <CardContent className="px-3 pb-3">
          {loading && !data ? (
            <LoadingRows rows={7} columns={6} />
          ) : rows.length === 0 ? (
            <EmptyState
              icon={Radio}
              title={activeFilters ? "No requests match these filters" : "No inspected traffic yet"}
              description={
                activeFilters
                  ? "Adjust or reset the filters. The API returns only stored, sanitized events."
                  : "Connect an MCP client to /mcp/gateway with a registered API key. Each evaluated call will appear here with its real decision and latency. Nothing is simulated."
              }
              action={
                activeFilters ? (
                  <Button variant="outline" size="sm" onClick={resetFilters}>
                    Reset filters
                  </Button>
                ) : (
                  <Button asChild variant="outline" size="sm">
                    <a href="/servers">
                      <ShieldCheck /> Review MCP servers
                    </a>
                  </Button>
                )
              }
            />
          ) : (
            <>
              <div className="overflow-x-auto rounded-lg border border-line/60">
                <table className="w-full min-w-[1060px] text-[11.5px]">
                  <thead className="bg-white/[0.025]">
                    <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                      <th className="px-3 py-2 text-left font-medium">Observed</th>
                      <th className="px-3 py-2 text-left font-medium">Tool / server</th>
                      <th className="px-3 py-2 text-left font-medium">Client</th>
                      <th className="px-3 py-2 text-left font-medium">Decision</th>
                      <th className="px-3 py-2 text-left font-medium">Risk</th>
                      <th className="px-3 py-2 text-left font-medium">Threat</th>
                      <th className="px-3 py-2 text-left font-medium">Policy</th>
                      <th className="px-3 py-2 text-right font-medium">Latency</th>
                      <th className="px-3 py-2 text-left font-medium">Origin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((event) => (
                      <tr
                        key={event.id}
                        onClick={() => setEventId(event.id)}
                        className="cursor-pointer border-t border-line/50 transition-colors hover:bg-white/[0.028]"
                      >
                        <td className="whitespace-nowrap px-3 py-2">
                          <RelativeTime value={event.timestamp} className="text-[#93a4bb]" />
                          <p className="mono mt-0.5 text-[9px] text-[#53657d]">{event.request_id || event.id.slice(0, 8)}</p>
                        </td>
                        <td className="max-w-[250px] px-3 py-2">
                          <p className="mono truncate text-[11px] text-[#dce7f5]">{event.tool}</p>
                          <p className="truncate text-[9.5px] text-[#61738b]">{event.server}</p>
                        </td>
                        <td className="max-w-[160px] px-3 py-2">
                          <p className="truncate text-[#b7c6da]">{event.client}</p>
                          <p className="text-[9.5px] text-[#61738b]">{titleCase(event.client_role)}</p>
                        </td>
                        <td className="px-3 py-2">
                          <DecisionBadge decision={event.decision} />
                          <p className="mt-0.5 text-[9px] text-[#5f7189]">{titleCase(event.status)}</p>
                        </td>
                        <td className="px-3 py-2">
                          <RiskBadge level={event.risk_level} score={event.risk_score} />
                        </td>
                        <td className="max-w-[170px] px-3 py-2">
                          {event.threat_category ? (
                            <>
                              <p className="truncate text-[10.5px] text-amber-200/90">{event.threat_name}</p>
                              <p className="truncate text-[9px] text-[#61738b]">{titleCase(event.threat_category)}</p>
                            </>
                          ) : (
                            <span className="text-[10px] text-[#53657d]">None observed</span>
                          )}
                        </td>
                        <td className="max-w-[150px] px-3 py-2">
                          <p className="truncate text-[10.5px] text-[#93a4bb]">{event.matched_policy || "—"}</p>
                        </td>
                        <td className="mono px-3 py-2 text-right text-[#93a4bb]">{formatMs(event.latency_ms)}</td>
                        <td className="px-3 py-2">
                          <DataOriginBadge origin={event.data_origin} />
                        </td>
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

      <Callout tone="info" title="Evidence handling">
        Stored payloads are sanitized before persistence; secrets, bearer tokens and sensitive
        identifiers are masked. Selecting a row fetches its detail record from the API — the console
        does not reconstruct missing evidence. Security Lab results are synthetic, labelled and never
        broadcast into this live stream.
      </Callout>

      <EventDetailDialog
        eventId={eventId}
        open={eventId !== null}
        onOpenChange={(open) => {
          if (!open) setEventId(null);
        }}
      />
    </div>
  );
}
