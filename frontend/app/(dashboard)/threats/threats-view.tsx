"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Filter,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Tag,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { toast } from "sonner";
import { api, queryString } from "@/lib/api";
import type { DetectionRule, DetectionRuleList, Paginated, Threat, ThreatSummary } from "@/lib/types";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { ChartTooltip, DistributionBar } from "@/components/shared/charts";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { PaginationControls } from "@/components/shared/pagination";
import { RelativeTime } from "@/components/shared/time";
import { JsonBlock } from "@/components/shared/copy";
import { Badge, DecisionBadge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Select } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

const STATUS_OPTIONS = ["open", "investigating", "resolved", "false_positive"];

export default function ThreatsPage() {
  const [tab, setTab] = useState("findings");
  const [days, setDays] = useState(14);
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 400);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selected, setSelected] = useState<Threat | null>(null);

  const threatFilters = useMemo(
    () => ({
      page,
      page_size: pageSize,
      status: status || undefined,
      severity: severity || undefined,
      q: search || undefined,
    }),
    [page, pageSize, status, severity, search],
  );

  const { data, error, loading, refreshing, reload } = useApiQuery<Paginated<Threat>>(
    `/threats${queryString(threatFilters)}`,
    { pollMs: 20_000 },
  );
  const { data: summary, reload: reloadSummary } = useApiQuery<ThreatSummary>(
    `/threats/summary?days=${days}`,
    { pollMs: 30_000 },
  );

  const openBySeverity = summary?.open_by_severity || [];
  const criticalOpen = openBySeverity.find((item) => item.severity === "critical")?.count || 0;
  const highOpen = openBySeverity.find((item) => item.severity === "high")?.count || 0;

  const refreshAll = () => {
    reload();
    reloadSummary();
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Operations"
        title="Threat intelligence"
        description="Aggregated live detections and inventory-integrity findings, deduplicated by rule, server, tool and client. Detection rules are lexical heuristics with explicit limitations."
        actions={
          <>
            <Select
              value={days}
              onChange={(event) => setDays(Number(event.target.value))}
              className="h-8 w-[140px] text-xs"
              aria-label="Threat summary window"
            >
              <option value={7}>Last 7 days</option>
              <option value={14}>Last 14 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
            </Select>
            <Button variant="outline" size="sm" onClick={refreshAll} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
          </>
        }
      />

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="findings">
            <ShieldAlert /> Findings
          </TabsTrigger>
          <TabsTrigger value="rules">
            <SlidersHorizontal /> Detection rules
          </TabsTrigger>
        </TabsList>

        <TabsContent value="findings" className="space-y-4">
          {summary ? (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard label="All threats" value={summary.totals.all} icon={ShieldAlert} accent="info" hint="Deduplicated aggregate records" />
              <KpiCard label="Open + investigating" value={summary.totals.open} icon={Activity} accent={summary.totals.open ? "warning" : "success"} hint={`${criticalOpen} critical · ${highOpen} high`} />
              <KpiCard label="Open by category" value={summary.by_category.length} icon={Tag} accent="violet" hint={summary.by_category[0] ? `Top: ${titleCase(summary.by_category[0].category)}` : "No categories yet"} />
              <KpiCard label="Observed trend" value={`${summary.trend.reduce((sum, item) => sum + item.count, 0)}`} icon={Activity} accent="neutral" hint={`Created in last ${summary.window_days} days`} />
            </div>
          ) : null}

          {summary ? (
            <div className="grid gap-4 lg:grid-cols-[1.5fr_1fr]">
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Threat creation trend</CardTitle>
                    <CardDescription>New aggregated findings by day over the selected window.</CardDescription>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="h-[220px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={summary.trend} margin={{ top: 4, right: 8, left: -22, bottom: 0 }}>
                        <defs>
                          <linearGradient id="threatFill" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#fbbf24" stopOpacity={0.3} />
                            <stop offset="100%" stopColor="#fbbf24" stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 4" vertical={false} />
                        <XAxis
                          dataKey="date"
                          axisLine={false}
                          tickLine={false}
                          minTickGap={26}
                          tickFormatter={(value: string) =>
                            new Date(`${value}T00:00:00`).toLocaleDateString([], { month: "short", day: "numeric" })
                          }
                        />
                        <YAxis allowDecimals={false} axisLine={false} tickLine={false} width={34} />
                        <Tooltip
                          content={(props) => (
                            <ChartTooltip
                              active={props.active}
                              payload={props.payload as never}
                              label={props.label}
                              labelFormatter={(value) => formatDateTime(`${value}T00:00:00`)}
                            />
                          )}
                        />
                        <Area type="monotone" dataKey="count" name="New threats" stroke="#fbbf24" strokeWidth={1.8} fill="url(#threatFill)" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Open severity mix</CardTitle>
                    <CardDescription>Only open and investigating findings.</CardDescription>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  <DistributionBar
                    segments={[
                      { label: "Critical", value: openBySeverity.find((item) => item.severity === "critical")?.count || 0, color: "#f43f5e" },
                      { label: "High", value: highOpen, color: "#f87171" },
                      { label: "Medium", value: openBySeverity.find((item) => item.severity === "medium")?.count || 0, color: "#fbbf24" },
                      { label: "Low", value: openBySeverity.find((item) => item.severity === "low")?.count || 0, color: "#34d399" },
                    ]}
                  />
                  <div>
                    <p className="mb-2 text-[9.5px] font-semibold uppercase tracking-wider text-[#6d7f97]">Top rule occurrences</p>
                    {summary.top_rules.length ? (
                      <div className="space-y-1.5">
                        {summary.top_rules.slice(0, 5).map((rule) => (
                          <div key={rule.rule_id} className="flex items-center justify-between gap-2 text-[10.5px]">
                            <span className="truncate text-[#93a4bb]">
                              <span className="mono text-[9.5px] text-[#6d7f97]">{rule.rule_id}</span>{" "}
                              {rule.rule_name}
                            </span>
                            <span className="mono text-[#d2deed]">{rule.occurrences}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[10.5px] text-[#61738b]">No open rule findings.</p>
                    )}
                  </div>
                </CardContent>
              </Card>
            </div>
          ) : null}

          <Card>
            <CardHeader className="pb-2">
              <div>
                <CardTitle className="flex items-center gap-1.5">
                  <Filter className="h-3.5 w-3.5 text-muted" /> Findings
                </CardTitle>
                <CardDescription>
                  {data ? `${formatNumber(data.pagination.total)} aggregate${data.pagination.total === 1 ? "" : "s"}` : "Loading…"} · each row links to its sample evidence
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              <div className="mb-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                <div className="relative">
                  <Input
                    value={searchInput}
                    onChange={(event) => {
                      setSearchInput(event.target.value);
                      setPage(1);
                    }}
                    placeholder="Search title, rule, tool, server…"
                    className="pl-8 text-xs"
                    aria-label="Search threats"
                  />
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
                </div>
                <Select
                  value={status}
                  onChange={(event) => {
                    setStatus(event.target.value);
                    setPage(1);
                  }}
                  className="text-xs"
                  aria-label="Threat status"
                >
                  <option value="">All statuses</option>
                  {STATUS_OPTIONS.map((option) => (
                    <option key={option} value={option}>
                      {titleCase(option)}
                    </option>
                  ))}
                </Select>
                <Select
                  value={severity}
                  onChange={(event) => {
                    setSeverity(event.target.value);
                    setPage(1);
                  }}
                  className="text-xs"
                  aria-label="Threat severity"
                >
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </Select>
                {(status || severity || search) ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setStatus("");
                      setSeverity("");
                      setSearchInput("");
                      setPage(1);
                    }}
                  >
                    Clear filters
                  </Button>
                ) : null}
              </div>

              {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
              {loading && !data ? (
                <LoadingRows rows={6} columns={5} />
              ) : (data?.items.length || 0) === 0 ? (
                <EmptyState
                  icon={ShieldCheck}
                  title={status || severity || search ? "No threats match these filters" : "No threats observed"}
                  description={
                    status || severity || search
                      ? "Adjust the filters. Threat aggregates are created only from live detections and inventory integrity checks."
                      : "Blocked or approval-worthy detections from real gateway traffic are aggregated here. This page does not generate sample threats."
                  }
                  compact
                />
              ) : (
                <>
                  <div className="overflow-x-auto rounded-lg border border-line/60">
                    <table className="w-full min-w-[980px] text-[11.5px]">
                      <thead className="bg-white/[0.025]">
                        <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                          <th className="px-3 py-2 text-left font-medium">Severity</th>
                          <th className="px-3 py-2 text-left font-medium">Finding</th>
                          <th className="px-3 py-2 text-left font-medium">Tool / server</th>
                          <th className="px-3 py-2 text-left font-medium">Client</th>
                          <th className="px-3 py-2 text-right font-medium">Seen</th>
                          <th className="px-3 py-2 text-left font-medium">Status</th>
                          <th className="px-3 py-2 text-left font-medium">Last observed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data?.items.map((threat) => (
                          <tr
                            key={threat.id}
                            onClick={() => setSelected(threat)}
                            className="cursor-pointer border-t border-line/50 transition-colors hover:bg-white/[0.028]"
                          >
                            <td className="px-3 py-2"><SeverityBadge severity={threat.severity} /></td>
                            <td className="max-w-[320px] px-3 py-2">
                              <p className="truncate text-[11.5px] font-medium text-[#dce7f5]">{threat.title}</p>
                              <p className="truncate text-[9.5px] text-[#61738b]">
                                <span className="mono text-amber-200/80">{threat.rule_id}</span> · {threat.category}
                              </p>
                            </td>
                            <td className="max-w-[190px] px-3 py-2">
                              <p className="mono truncate text-[10.5px] text-[#b7c6da]">{threat.tool}</p>
                              <p className="truncate text-[9.5px] text-[#61738b]">{threat.server}</p>
                            </td>
                            <td className="max-w-[130px] truncate px-3 py-2 text-[#93a4bb]">{threat.client}</td>
                            <td className="mono px-3 py-2 text-right text-[#c6d3e4]">{threat.occurrence_count}</td>
                            <td className="px-3 py-2"><StatusBadge status={threat.status} /></td>
                            <td className="whitespace-nowrap px-3 py-2 text-[#7d8fa7]"><RelativeTime value={threat.last_observed} /></td>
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

          {summary ? (
            <Callout tone="info" title="Aggregation semantics">
              {summary.data_notes?.source} {summary.data_notes?.deduplication} Triage decisions are audit-logged
              and do not delete the underlying request evidence.
            </Callout>
          ) : null}
        </TabsContent>

        <TabsContent value="rules">
          <DetectionRulesTab />
        </TabsContent>
      </Tabs>

      <ThreatDetailDialog
        threat={selected}
        onClose={() => setSelected(null)}
        onUpdated={() => {
          refreshAll();
          setSelected(null);
        }}
      />
    </div>
  );
}

function ThreatDetailDialog({
  threat,
  onClose,
  onUpdated,
}: {
  threat: Threat | null;
  onClose: () => void;
  onUpdated: () => void;
}) {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("threats:write");
  const [status, setStatus] = useState<Threat["status"]>(threat?.status || "open");
  const [note, setNote] = useState(threat?.resolution_note || "");
  const [busy, setBusy] = useState(false);

  const save = async () => {
    if (!threat) return;
    setBusy(true);
    try {
      await api.threats.update(threat.id, { status, resolution_note: note });
      toast.success("Threat triage updated.", { description: "The change was written to the audit trail." });
      onUpdated();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update the threat.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={threat !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
        else if (threat) {
          setStatus(threat.status);
          setNote(threat.resolution_note || "");
        }
      }}
    >
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="pr-8">{threat?.title}</DialogTitle>
          <DialogDescription>
            {threat ? `${threat.rule_id} · ${threat.category} · first observed ${formatDateTime(threat.first_observed)}` : ""}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {threat ? (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <SeverityBadge severity={threat.severity} />
                <StatusBadge status={threat.status} />
                <Badge tone="outline">{threat.occurrence_count} occurrences</Badge>
                <Badge tone="outline">{threat.category}</Badge>
              </div>
              <p className="text-[12px] leading-relaxed text-[#b7c6da]">{threat.description}</p>
              <div className="grid gap-2 sm:grid-cols-2">
                <Field label="Tool" value={threat.tool} mono />
                <Field label="Server" value={threat.server} />
                <Field label="Client" value={threat.client} />
                <Field label="Last observed" value={formatDateTime(threat.last_observed)} />
                <Field label="First observed" value={formatDateTime(threat.first_observed)} />
                <Field label="Sample event" value={threat.sample_event_id || "Not linked"} mono />
              </div>
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Recommended mitigation</p>
                <div className="rounded-lg border border-amber-500/20 bg-amber-500/[0.035] px-3 py-2.5 text-[11.5px] leading-relaxed text-amber-100/85">
                  {threat.recommended_mitigation}
                </div>
              </div>
              {threat.sample_event_id ? (
                <div>
                  <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Sample evidence reference</p>
                  <JsonBlock value={{ sample_event_id: threat.sample_event_id, note: "Open Live Traffic to inspect the sanitized event by timestamp." }} maxHeight={110} />
                </div>
              ) : null}
              {canWrite ? (
                <div className="space-y-2 rounded-lg border border-line/80 bg-white/[0.018] p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Triage decision</p>
                  <div className="grid gap-2 sm:grid-cols-2">
                    <Select
                      value={status}
                      onChange={(event) => setStatus(event.target.value as Threat["status"])}
                      className="text-xs"
                    >
                      {STATUS_OPTIONS.map((option) => (
                        <option key={option} value={option}>
                          {titleCase(option)}
                        </option>
                      ))}
                    </Select>
                    <Input
                      value={note}
                      onChange={(event) => setNote(event.target.value)}
                      placeholder="Resolution note (optional)"
                      className="text-xs"
                      maxLength={2000}
                    />
                  </div>
                </div>
              ) : (
                <p className="text-[10.5px] text-muted">Read-only role: threats:write is required to triage.</p>
              )}
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            Close
          </Button>
          {canWrite ? (
            <Button size="sm" onClick={() => void save()} disabled={busy || !threat}>
              {busy ? "Saving…" : "Save triage"}
            </Button>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[11px] text-[#d2deed]", mono && "mono")}>{value}</p>
    </div>
  );
}

function DetectionRulesTab() {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("policies:write");
  const { data, error, loading, reload, setData } = useApiQuery<DetectionRuleList>("/detection-rules", {
    pollMs: 45_000,
  });
  const [busyId, setBusyId] = useState<string | null>(null);

  const updateRule = async (rule: DetectionRule, body: { enabled?: boolean; severity?: string }) => {
    setBusyId(rule.id);
    try {
      const updated = await api.rules.update(rule.id, body);
      setData((current) =>
        current
          ? { ...current, items: current.items.map((item) => (item.id === updated.id ? updated : item)) }
          : current,
      );
      toast.success(`${rule.rule_id} updated.`, {
        description: "Rule changes affect new evaluations only.",
      });
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update the rule.");
    } finally {
      setBusyId(null);
    }
  };

  if (!hasPermission("policies:read")) {
    return <PermissionNotice permission="policies:read" />;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Detection rule catalogue</CardTitle>
            <CardDescription>
              {data ? `${data.total} rules across ${data.categories.length} categories.` : "Loading rules…"} Changes are
              audited and apply to future evaluations.
            </CardDescription>
          </div>
          <Button variant="outline" size="sm" onClick={reload}>
            <RefreshCw /> Refresh
          </Button>
        </CardHeader>
        <CardContent>
          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? (
            <LoadingRows rows={6} columns={4} />
          ) : data?.items.length ? (
            <div className="overflow-x-auto rounded-lg border border-line/60">
              <table className="w-full min-w-[1030px] text-[11.5px]">
                <thead className="bg-white/[0.025]">
                  <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                    <th className="px-3 py-2 text-left font-medium">Rule</th>
                    <th className="px-3 py-2 text-left font-medium">Category</th>
                    <th className="px-3 py-2 text-left font-medium">Severity</th>
                    <th className="px-3 py-2 text-left font-medium">Confidence</th>
                    <th className="px-3 py-2 text-left font-medium">Recommended</th>
                    <th className="px-3 py-2 text-left font-medium">Enabled</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((rule) => (
                    <tr key={rule.id} className="border-t border-line/50 align-top hover:bg-white/[0.02]">
                      <td className="max-w-[380px] px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <span className="mono text-[9.5px] text-accent">{rule.rule_id}</span>
                          <span className="text-[11.5px] font-medium text-[#dce7f5]">{rule.name}</span>
                        </div>
                        <p className="mt-1 text-[10px] leading-relaxed text-[#7d8fa7]">{rule.description}</p>
                        <p className="mt-1 text-[9.5px] leading-relaxed text-[#61738b]">
                          <span className="text-[#7d8fa7]">Remediation:</span> {rule.remediation}
                        </p>
                      </td>
                      <td className="px-3 py-2.5 text-[10.5px] text-[#93a4bb]">{titleCase(rule.category)}</td>
                      <td className="px-3 py-2.5">
                        {canWrite ? (
                          <Select
                            value={rule.severity}
                            onChange={(event) => void updateRule(rule, { severity: event.target.value })}
                            disabled={busyId === rule.id}
                            className="h-7 w-[105px] text-[10.5px]"
                            aria-label={`Severity for ${rule.rule_id}`}
                          >
                            <option value="low">Low</option>
                            <option value="medium">Medium</option>
                            <option value="high">High</option>
                            <option value="critical">Critical</option>
                          </Select>
                        ) : (
                          <SeverityBadge severity={rule.severity} />
                        )}
                      </td>
                      <td className="mono px-3 py-2.5 text-[#b7c6da]">{rule.confidence.toFixed(2)}</td>
                      <td className="px-3 py-2.5"><DecisionBadge decision={rule.recommended_action === "monitor" ? "allow" : rule.recommended_action} /></td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={rule.enabled}
                            disabled={!canWrite || busyId === rule.id}
                            onCheckedChange={(checked) => void updateRule(rule, { enabled: checked })}
                            aria-label={`Toggle ${rule.rule_id}`}
                          />
                          <span className={rule.enabled ? "text-emerald-300" : "text-muted"}>
                            {rule.enabled ? "on" : "off"}
                          </span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={SlidersHorizontal} title="No detection rules" description="Seed the backend to load the rule catalogue." compact />
          )}
        </CardContent>
      </Card>
      {data?.limitations?.length ? (
        <Callout tone="warning" title="Detection limitations" icon={<AlertTriangle className="h-4 w-4" />}>
          <ul className="list-inside list-disc space-y-1">
            {data.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </Callout>
      ) : null}
      <Callout tone="info" title="Rule scope" icon={<BookOpen className="h-4 w-4" />}>
        Rules inspect flattened tool arguments, response content and authorization conditions. Lexical
        matches can flag defensive quotations. Reported false positives remain visible in Research
        Analytics rather than being hidden.
      </Callout>
    </div>
  );
}
