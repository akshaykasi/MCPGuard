"use client";

import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Inbox,
  RefreshCw,
  ShieldQuestion,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { Approval, Paginated } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber, timeAgo, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { JsonBlock } from "@/components/shared/copy";
import { RelativeTime } from "@/components/shared/time";
import { PaginationControls } from "@/components/shared/pagination";
import { Badge, RiskBadge, StatusBadge } from "@/components/ui/badge";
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
import { Label, Select, Textarea } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const STATUS_FILTERS = ["all", "pending", "approved", "rejected", "expired", "consumed"] as const;
type StatusFilter = (typeof STATUS_FILTERS)[number];

function riskLevelFor(score: number) {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

export default function ApprovalsView() {
  const { hasPermission } = useAuth();
  const canDecide = hasPermission("approvals:decide");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("pending");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const summaryQuery = useApiQuery<{
    counts: Record<string, number>;
    pending: number;
    oldest_pending_at: string | null;
    semantics: string;
  }>("/approvals/summary", { pollMs: 15_000 });

  const listPath = `/approvals${buildQuery(statusFilter, page, pageSize)}`;
  const listQuery = useApiQuery<Paginated<Approval>>(listPath, { pollMs: 15_000 });
  const { data, error, loading, refreshing, reload } = listQuery;

  const summary = summaryQuery.data;
  const items = useMemo(() => data?.items || [], [data]);
  const totalPending = summary?.pending ?? summary?.counts.pending ?? 0;
  const counts = summary?.counts || {};

  const pendingOnPage = useMemo(
    () => items.filter((item) => item.status === "pending").length,
    [items],
  );

  const refreshAll = () => {
    reload();
    summaryQuery.reload();
  };

  const resetFilters = () => {
    setStatusFilter("all");
    setPage(1);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Enforcement"
        title="Approvals"
        description="Calls that policy marks require_approval pause here until an authorised analyst decides. An approval binds one tool and one canonical argument fingerprint, is single-use and expires automatically; it is never a blanket grant."
        actions={
          <Button variant="outline" size="sm" onClick={refreshAll} disabled={refreshing || summaryQuery.refreshing}>
            <RefreshCw className={cn((refreshing || summaryQuery.refreshing) && "animate-spin")} /> Refresh
          </Button>
        }
      />

      {summaryQuery.error && !summary ? (
        <Callout tone="warning" title="Approval summary unavailable">
          {summaryQuery.error} The queue below is still loaded directly from{" "}
          <span className="mono">/approvals</span>.
        </Callout>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Pending decisions"
          value={formatNumber(totalPending)}
          hint={
            summary?.oldest_pending_at
              ? `oldest waiting ${timeAgo(summary.oldest_pending_at)}`
              : "nothing waiting"
          }
          icon={ShieldQuestion}
          accent={totalPending > 0 ? "warning" : "success"}
          loading={summaryQuery.loading && !summary}
        />
        <KpiCard
          label="Approved (all time)"
          value={formatNumber(counts.approved || 0)}
          hint="single-use grants"
          icon={CheckCircle2}
          accent="success"
          loading={summaryQuery.loading && !summary}
        />
        <KpiCard
          label="Rejected"
          value={formatNumber(counts.rejected || 0)}
          hint="denied by a human"
          icon={XCircle}
          accent="danger"
          loading={summaryQuery.loading && !summary}
        />
        <KpiCard
          label="Expired or consumed"
          value={formatNumber((counts.expired || 0) + (counts.consumed || 0))}
          hint={`${formatNumber(counts.expired || 0)} expired · ${formatNumber(counts.consumed || 0)} consumed`}
          icon={Clock}
          accent="neutral"
          loading={summaryQuery.loading && !summary}
        />
      </div>

      {summary?.semantics ? (
        <Callout tone="info" title="Approval semantics">
          {summary.semantics}
        </Callout>
      ) : null}

      <Card>
        <CardHeader className="flex-col items-stretch gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <CardTitle>Decision queue</CardTitle>
            <CardDescription>
              {data
                ? `${formatNumber(data.pagination.total)} request${data.pagination.total === 1 ? "" : "s"} match the current filter, newest first with pending requests prioritised.`
                : "Loading recorded approval requests."}
              {statusFilter === "pending" && items.length > 0
                ? ` ${pendingOnPage} pending on this page.`
                : ""}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor="approval-status-filter">Status</Label>
              <Select
                id="approval-status-filter"
                value={statusFilter}
                onChange={(event) => {
                  setStatusFilter(event.target.value as StatusFilter);
                  setPage(1);
                }}
                className="h-8 w-[160px] text-xs"
              >
                {STATUS_FILTERS.map((value) => (
                  <option key={value} value={value}>
                    {value === "all" ? "All statuses" : titleCase(value)}
                  </option>
                ))}
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {loading && !data ? (
            <LoadingRows rows={6} columns={5} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={Inbox}
              title={
                statusFilter === "pending"
                  ? "No pending approvals"
                  : `No ${statusFilter === "all" ? "" : `${statusFilter} `}approval requests`
              }
              description={
                statusFilter === "pending"
                  ? "Nothing is waiting for a human decision. Requests that policy marks require_approval appear here with their exact arguments and risk reasons."
                  : "No approval requests match this filter. Change the status filter or wait for a require_approval policy decision."
              }
              action={
                statusFilter !== "all" ? (
                  <Button variant="outline" size="sm" onClick={resetFilters}>
                    Show all statuses
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              {error ? (
                <div className="mb-3">
                  <Callout tone="warning" title="Refresh failed">
                    {error} Showing the most recently loaded queue.
                  </Callout>
                </div>
              ) : null}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Tool</TableHead>
                    <TableHead>Client / server</TableHead>
                    <TableHead>Risk</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Requested</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((approval) => (
                    <TableRow key={approval.id} className="cursor-pointer" onClick={() => setSelectedId(approval.id)}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelectedId(approval.id);
                          }}
                          className="mono text-left text-[11.5px] font-medium text-[#dce7f6] hover:text-accent"
                        >
                          {approval.tool_name}
                        </button>
                        {approval.reasons.length ? (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {approval.reasons.slice(0, 2).map((reason) => (
                              <Badge key={reason} tone="warning" className="normal-case tracking-normal">
                                {reason}
                              </Badge>
                            ))}
                            {approval.reasons.length > 2 ? (
                              <span className="text-[9.5px] text-[#61738b]">+{approval.reasons.length - 2} more</span>
                            ) : null}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <p className="text-[11.5px] text-[#cfdaea]">{approval.client_name || approval.client_id}</p>
                        <p className="mt-0.5 text-[10px] text-[#6d7f97]">{approval.server_name || "server"}</p>
                      </TableCell>
                      <TableCell>
                        <RiskBadge level={riskLevelFor(approval.risk_score)} score={approval.risk_score} />
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={approval.status} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[11px] text-muted">
                        <RelativeTime value={approval.created_at} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[11px] text-muted">
                        {approval.status === "pending" ? (
                          <span title={formatDateTime(approval.expires_at)}>
                            in {timeAgo(approval.expires_at).replace(" ago", "")}
                          </span>
                        ) : (
                          <span title={formatDateTime(approval.expires_at)}>—</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelectedId(approval.id);
                          }}
                        >
                          {approval.status === "pending" && canDecide ? "Review" : "Details"}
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

      <ApprovalDetailDialog
        approvalId={selectedId}
        canDecide={canDecide}
        onClose={() => setSelectedId(null)}
        onDecided={refreshAll}
      />
    </div>
  );
}

function buildQuery(status: StatusFilter, page: number, pageSize: number) {
  const params = new URLSearchParams();
  if (status !== "all") params.set("status", status);
  params.set("page", String(page));
  params.set("page_size", String(pageSize));
  return `?${params.toString()}`;
}

function ApprovalDetailDialog({
  approvalId,
  canDecide,
  onClose,
  onDecided,
}: {
  approvalId: string | null;
  canDecide: boolean;
  onClose: () => void;
  onDecided: () => void;
}) {
  const { data, error, loading, reload } = useApiQuery<Approval>(
    approvalId ? `/approvals/${approvalId}` : null,
  );
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"approve" | "reject" | null>(null);

  const close = () => {
    setNote("");
    onClose();
  };

  const decide = async (decision: "approve" | "reject") => {
    if (!approvalId) return;
    setBusy(decision);
    try {
      await api.approvals.decide(approvalId, { decision, note });
      toast.success(
        decision === "approve"
          ? "Approval recorded. It authorises one matching call and is then consumed."
          : "Request rejected. No upstream call will be made.",
      );
      setNote("");
      reload();
      onDecided();
    } catch (cause) {
      toast.error(
        cause instanceof ApiError ? cause.message : "Unable to record the approval decision.",
      );
      reload();
    } finally {
      setBusy(null);
    }
  };

  return (
    <Dialog
      open={Boolean(approvalId)}
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldQuestion className="h-4 w-4 text-amber-300" />
            {data?.status === "pending" ? "Review approval request" : "Approval request"}
          </DialogTitle>
          <DialogDescription>
            Approvals bind the exact tool and canonical argument fingerprint. They are single-use, expire
            automatically and cannot be replayed against different arguments.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {loading && !data ? (
            <LoadingRows rows={5} columns={2} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : data ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={data.status} />
                <RiskBadge level={riskLevelFor(data.risk_score)} score={data.risk_score} />
                <Badge tone="outline" className="normal-case tracking-normal">
                  {data.tool_name}
                </Badge>
              </div>

              <div className="grid gap-2.5 sm:grid-cols-2">
                <Info label="Tool" value={data.tool_name} mono />
                <Info label="Client" value={data.client_name || data.client_id} />
                <Info label="Server" value={data.server_name || data.server_id} mono />
                <Info label="Risk score" value={`${data.risk_score} / 100`} />
                <Info label="Requested" value={formatDateTime(data.created_at)} />
                <Info label="Expires" value={formatDateTime(data.expires_at)} />
                {data.decided_at ? <Info label="Decided" value={formatDateTime(data.decided_at)} /> : null}
                {data.consumed_at ? <Info label="Consumed" value={formatDateTime(data.consumed_at)} /> : null}
              </div>

              <div>
                <BlockLabel>Match reasons</BlockLabel>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {data.reasons.length ? (
                    data.reasons.map((reason) => (
                      <Badge key={reason} tone="warning" className="normal-case tracking-normal">
                        {reason}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-xs text-muted">No additional reasons supplied.</span>
                  )}
                </div>
              </div>

              <div>
                <BlockLabel>Sanitized arguments</BlockLabel>
                <JsonBlock value={data.arguments} maxHeight={220} className="mt-1.5" />
              </div>

              <div className="grid gap-1.5 rounded-lg border border-line/70 bg-white/[0.015] p-3 text-[10.5px] text-muted">
                <p>
                  Argument fingerprint:{" "}
                  <span className="mono break-all text-[#a9bbd2]">{data.args_fingerprint}</span>
                </p>
                <p>
                  Request event:{" "}
                  <span className="mono text-[#a9bbd2]">{data.request_event_id || "not linked"}</span>
                </p>
                {data.decision_note ? (
                  <p>
                    Decision note: <span className="text-[#c7d4e5]">{data.decision_note}</span>
                  </p>
                ) : null}
              </div>

              {data.status === "pending" ? (
                canDecide ? (
                  <div className="space-y-2">
                    <Label htmlFor="approval-decision-note">
                      Decision note <span className="text-[#6d7f97]">(optional)</span>
                    </Label>
                    <Textarea
                      id="approval-decision-note"
                      value={note}
                      onChange={(event) => setNote(event.target.value)}
                      maxLength={2000}
                      placeholder="Reasoning, compensating controls, or change ticket reference…"
                      className="font-sans text-xs"
                      rows={3}
                    />
                    <p className="text-[10px] leading-relaxed text-[#61738b]">
                      The decision is recorded in the audit log. Approving does not execute the call now; it
                      allows the client to execute the exact tool and arguments once before the approval expires.
                    </p>
                  </div>
                ) : (
                  <Callout tone="warning" title="Read-only role">
                    Your role can review requests but not decide them. Backend RBAC requires{" "}
                    <span className="mono">approvals:decide</span> for analysts and administrators.
                  </Callout>
                )
              ) : (
                <Callout
                  tone={data.status === "approved" ? "success" : data.status === "rejected" ? "danger" : "info"}
                  title={`Request ${titleCase(data.status)}`}
                >
                  {data.status === "approved"
                    ? "This approval is single-use. It is consumed on the first matching authorised call or expires unused."
                    : data.status === "consumed"
                      ? "The approval was used for one matching call and cannot be reused."
                      : data.status === "expired"
                        ? "The approval window elapsed before a decision or matching call."
                        : "The request was denied and no upstream call will be made."}
                </Callout>
              )}
            </div>
          ) : (
            <EmptyState icon={Inbox} title="Approval not found" compact />
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={close} disabled={busy !== null}>
            Close
          </Button>
          {data?.status === "pending" && canDecide ? (
            <>
              <Button
                variant="destructive"
                size="sm"
                disabled={busy !== null}
                onClick={() => void decide("reject")}
              >
                <XCircle /> {busy === "reject" ? "Rejecting…" : "Reject"}
              </Button>
              <Button size="sm" disabled={busy !== null} onClick={() => void decide("approve")}>
                <CheckCircle2 /> {busy === "approve" ? "Approving…" : "Approve once"}
              </Button>
            </>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function BlockLabel({ children }: { children: React.ReactNode }) {
  return (
    <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">{children}</p>
  );
}

function Info({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[11.5px] text-[#d2deed]", mono && "mono")}>{value}</p>
    </div>
  );
}
