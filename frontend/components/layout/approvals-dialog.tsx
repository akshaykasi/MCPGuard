"use client";

import { useState } from "react";
import { CheckCircle2, ChevronLeft, Clock, Inbox, ShieldQuestion, XCircle } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { Approval, Paginated } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, timeAgo } from "@/lib/utils";
import { Badge, RiskBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/input";
import { JsonBlock } from "@/components/shared/copy";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime } from "@/components/shared/time";

export function ApprovalsDialog({
  open,
  onOpenChange,
  onCountChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCountChange?: (count: number) => void;
}) {
  const { hasPermission } = useAuth();
  const canDecide = hasPermission("approvals:decide");
  const { data, error, loading, reload } = useApiQuery<Paginated<Approval>>(
    open ? "/approvals?status=pending&page_size=50" : null,
    { pollMs: 12_000 },
  );
  const [selected, setSelected] = useState<Approval | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"approve" | "reject" | null>(null);

  const decide = async (decision: "approve" | "reject") => {
    if (!selected) return;
    setBusy(decision);
    try {
      await api.approvals.decide(selected.id, { decision, note });
      toast.success(decision === "approve" ? "Approval recorded. It can be used once." : "Request rejected.");
      setSelected(null);
      setNote("");
      reload();
      const next = Math.max(0, (data?.pagination.total || 1) - 1);
      onCountChange?.(next);
    } catch (cause) {
      toast.error(cause instanceof ApiError ? cause.message : "Unable to record the decision.");
    } finally {
      setBusy(null);
    }
  };

  const approvals = data?.items || [];

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        onOpenChange(next);
        if (!next) {
          setSelected(null);
          setNote("");
        }
      }}
    >
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {selected ? (
              <button
                type="button"
                onClick={() => {
                  setSelected(null);
                  setNote("");
                }}
                className="rounded p-1 text-muted hover:bg-white/5 hover:text-foreground"
                aria-label="Back to queue"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
            ) : (
              <ShieldQuestion className="h-4 w-4 text-amber-300" />
            )}
            {selected ? "Review approval request" : "Pending human approvals"}
          </DialogTitle>
          <DialogDescription>
            {selected
              ? "Approvals bind the exact tool and canonical argument fingerprint. They are single-use, expire automatically and cannot be replayed."
              : "High-risk calls pause until an authorised analyst decides. No request is executed before a decision."}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          {selected ? (
            <div className="space-y-4">
              <div className="grid gap-2.5 sm:grid-cols-2">
                <Info label="Tool" value={selected.tool_name} mono />
                <Info label="Client" value={selected.client_name || selected.client_id} />
                <Info label="Server" value={selected.server_name || selected.server_id} mono />
                <Info label="Risk" value={`${selected.risk_score} / 100`} />
                <Info label="Requested" value={formatDateTime(selected.created_at)} />
                <Info label="Expires" value={formatDateTime(selected.expires_at)} />
              </div>
              <div>
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Match reasons
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {selected.reasons.length ? (
                    selected.reasons.map((reason) => (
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
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Sanitized arguments
                </p>
                <JsonBlock value={selected.arguments} maxHeight={200} />
              </div>
              <div className="grid gap-1.5 text-[10.5px] text-muted">
                <p>
                  Argument fingerprint: <span className="mono text-[#a9bbd2]">{selected.args_fingerprint}</span>
                </p>
                <p>
                  Replay protection: the approval is consumed on first authorised execution and cannot authorise a
                  different argument set.
                </p>
              </div>
              {canDecide ? (
                <div>
                  <label htmlFor="approval-note" className="mb-1.5 block text-xs font-medium text-[#b9c6d8]">
                    Decision note <span className="text-[#6d7f97]">(optional)</span>
                  </label>
                  <Textarea
                    id="approval-note"
                    value={note}
                    onChange={(event) => setNote(event.target.value)}
                    maxLength={2000}
                    placeholder="Reasoning, compensating controls, or change ticket reference…"
                    className="font-sans text-xs"
                    rows={3}
                  />
                  <div className="mt-3 flex flex-wrap justify-end gap-2">
                    <Button variant="destructive" size="sm" disabled={busy !== null} onClick={() => void decide("reject")}>
                      <XCircle /> {busy === "reject" ? "Rejecting…" : "Reject"}
                    </Button>
                    <Button size="sm" disabled={busy !== null} onClick={() => void decide("approve")}>
                      <CheckCircle2 /> {busy === "approve" ? "Approving…" : "Approve once"}
                    </Button>
                  </div>
                </div>
              ) : (
                <p className="rounded-md border border-line bg-white/[0.02] px-3 py-2 text-[11px] text-muted">
                  Your role can review requests but not decide them. Backend RBAC requires approvals:decide.
                </p>
              )}
            </div>
          ) : loading && !data ? (
            <LoadingRows rows={4} columns={2} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : approvals.length === 0 ? (
            <EmptyState
              icon={Inbox}
              title="No pending approvals"
              description="Nothing is waiting for a human decision. Requests that policy marks require_approval appear here with their exact arguments."
              compact
            />
          ) : (
            <div className="space-y-2">
              {approvals.map((approval) => (
                <button
                  key={approval.id}
                  type="button"
                  onClick={() => setSelected(approval)}
                  className="group w-full rounded-lg border border-line/80 bg-white/[0.018] p-3 text-left transition-colors hover:border-amber-500/25 hover:bg-amber-500/[0.035]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="mono text-[12px] font-medium text-[#dce7f6]">{approval.tool_name}</span>
                    <RiskBadge level={approval.risk_score >= 80 ? "critical" : approval.risk_score >= 60 ? "high" : "medium"} score={approval.risk_score} />
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-muted">
                    <span>{approval.client_name || approval.client_id}</span>
                    <span>·</span>
                    <span>{approval.server_name || "server"}</span>
                    <span>·</span>
                    <span className="inline-flex items-center gap-1">
                      <Clock className="h-3 w-3" /> expires {timeAgo(approval.expires_at)}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {approval.reasons.slice(0, 3).map((reason) => (
                      <Badge key={reason} tone="warning" className="normal-case tracking-normal">
                        {reason}
                      </Badge>
                    ))}
                  </div>
                </button>
              ))}
              <p className={cn("pt-1 text-[10px] text-[#5e7089]")}>
                {data?.pagination.total || approvals.length} pending · auto-expiry enforced by the backend ·{" "}
                {data?.pagination.total ? (
                  <RelativeTime value={approvals[0]?.created_at} />
                ) : (
                  "none waiting"
                )}
              </p>
            </div>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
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


