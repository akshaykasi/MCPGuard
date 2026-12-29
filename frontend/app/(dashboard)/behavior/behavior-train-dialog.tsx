"use client";

import { useState, type FormEvent } from "react";
import { BrainCircuit, ShieldCheck } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  BehaviorSubject,
  BehaviorTrainResponse,
  BehaviorTrainResultItem,
} from "@/lib/types";
import { formatNumber } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Checkbox } from "@/components/ui/input";
import { describeTrainResult } from "./behavior-helpers";

export type TrainTarget = { scope: "all" } | { scope: "subject"; subject: BehaviorSubject };

export function BehaviorTrainDialog({
  target,
  windowDays,
  requiredSamples,
  onCancel,
  onCompleted,
}: {
  target: TrainTarget;
  windowDays: number;
  requiredSamples: number;
  onCancel: () => void;
  onCompleted: (response: BehaviorTrainResponse) => void;
}) {
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isAll = target.scope === "all";
  const subject = target.scope === "subject" ? target.subject : null;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const response = await api.behavior.train({
        subject_id: subject ? subject.subject_id : null,
        force,
      });
      onCompleted(response);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to train behavioral baselines.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) onCancel();
      }}
    >
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-violet-500/25 bg-violet-500/10 p-1.5 text-violet-300">
              <BrainCircuit className="h-4 w-4" />
            </span>
            <DialogTitle>
              {isAll
                ? "Train baselines for all clients"
                : `Train baseline for ${subject?.subject_name || subject?.subject_id}`}
            </DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            {isAll
              ? "Each registered MCP client is evaluated independently against its own history. Clients without enough eligible events are reported and left in cold start."
              : "Fit and persist an isolation-forest behavioral baseline for this client from its own recent history."}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(event) => void submit(event)} className="flex min-h-0 flex-1 flex-col">
          <DialogBody className="space-y-3.5">
            {subject ? (
              <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-[12.5px] font-medium text-[#e2ebf8]">
                      {subject.subject_name}
                    </p>
                    <p className="mono mt-0.5 truncate text-[10px] text-[#61738b]">
                      {subject.subject_id}
                    </p>
                  </div>
                  <StatusBadge status={subject.status} />
                </div>
                <dl className="mt-2.5 grid grid-cols-2 gap-2 text-[10.5px] sm:grid-cols-3">
                  <div>
                    <dt className="text-[#6d7f97]">Role</dt>
                    <dd className="mt-0.5 text-[#c2cfe0]">{subject.role || "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-[#6d7f97]">Eligible history ({windowDays}d)</dt>
                    <dd className="mono mt-0.5 text-[#c2cfe0]">
                      {formatNumber(subject.eligible_events)} / {subject.required_samples}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#6d7f97]">Stored samples</dt>
                    <dd className="mono mt-0.5 text-[#c2cfe0]">
                      {subject.profile ? formatNumber(subject.profile.sample_count) : "—"}
                    </dd>
                  </div>
                </dl>
              </div>
            ) : null}

            <ul className="space-y-1.5 text-[11px] leading-relaxed text-[#9fb0c6]">
              <li className="flex gap-2">
                <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[#4d6a8f]" aria-hidden />
                <span>
                  Training replays up to the last {windowDays} days of{" "}
                  <span className="text-[#cfdaea]">live, allowed, completed</span> requests for each
                  client. Synthetic lab, evaluation and benchmark events are never used as training
                  data.
                </span>
              </li>
              <li className="flex gap-2">
                <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[#4d6a8f]" aria-hidden />
                <span>
                  At least <span className="mono text-[#cfdaea]">{requiredSamples}</span> eligible
                  events are required. A deterministic Isolation Forest plus robust deviation baseline
                  is fitted, a checksummed artifact is written and a model version named{" "}
                  <span className="mono text-[#cfdaea]">iforest-v1.1.0-&lt;matrix digest&gt;</span> is
                  registered.
                </span>
              </li>
              <li className="flex gap-2">
                <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[#4d6a8f]" aria-hidden />
                <span>
                  Without force, an active profile whose training matrix digest and model version are
                  unchanged reports <span className="mono text-[#cfdaea]">up_to_date</span> and reuses
                  the existing baseline. The request is audited as{" "}
                  <span className="mono text-[#cfdaea]">behavior.train</span> and requires the{" "}
                  <span className="mono text-[#cfdaea]">behavior:write</span> permission.
                </span>
              </li>
            </ul>

            {subject && subject.profile?.status === "active" && subject.eligible_events < subject.required_samples ? (
              <Callout tone="warning" title="Not enough current history for a new fit">
                This client has an active baseline but only {formatNumber(subject.eligible_events)} of{" "}
                {subject.required_samples} required eligible events in the {windowDays}-day window.
                Submitting now will report <span className="mono">insufficient_events</span>; the
                existing active baseline is not replaced.
              </Callout>
            ) : null}

            {subject && subject.profile?.status !== "active" && !subject.eligible_for_training ? (
              <Callout tone="warning" title="Not enough eligible history yet">
                {formatNumber(subject.eligible_events)} of {subject.required_samples} required eligible
                events are available. Training now will create or refresh a{" "}
                <span className="mono">cold_start</span> profile without a fitted baseline.
              </Callout>
            ) : null}

            {subject && subject.profile?.status === "active" && subject.eligible_for_training ? (
              <Callout tone="info">
                This client already has an active baseline. Re-running without force reuses it when the
                training matrix is unchanged.
              </Callout>
            ) : null}

            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <Checkbox
                checked={force}
                onChange={(event) => setForce(event.target.checked)}
                disabled={busy}
                className="mt-0.5"
                aria-describedby="behavior-force-hint"
              />
              <span className="min-w-0">
                <span className="flex flex-wrap items-center gap-1.5 text-[11.5px] font-medium text-[#dce7f6]">
                  Force retraining
                  <span className="mono rounded bg-white/[0.055] px-1.5 py-0.5 text-[10px] font-normal text-[#a9bbd2]">
                    force=true
                  </span>
                </span>
                <span id="behavior-force-hint" className="mt-1 block text-[10.5px] leading-relaxed text-[#8698b0]">
                  Refit and rewrite the baseline artifact even when the profile is already active on the
                  same training matrix, reusing the same deterministic model version identifier. Use
                  this only when you intend to regenerate the baseline from the current history.
                </span>
              </span>
            </label>

            {error ? (
              <Callout tone="danger" title="Training request failed">
                {error}
              </Callout>
            ) : null}

            <p className="flex items-start gap-1.5 text-[10px] leading-relaxed text-[#61738b]">
              <ShieldCheck className="mt-0.5 h-3 w-3 shrink-0" />
              Training never forwards requests, never blocks clients and never changes ACLs or policies.
              Anomaly scores are relative prioritization signals, not probabilities of maliciousness.
            </p>
          </DialogBody>

          <DialogFooter>
            <Button variant="outline" size="sm" onClick={onCancel} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={busy}>
              <BrainCircuit />
              {busy ? "Training…" : isAll ? "Train all clients" : force ? "Force retrain baseline" : "Train baseline"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Summary banner rendered after a training request completes. */
export function BehaviorTrainResultBanner({
  result,
  onDismiss,
}: {
  result: BehaviorTrainResponse;
  onDismiss: () => void;
}) {
  const entries = Object.entries(result.summary);
  const hasError = entries.some(([status]) => status === "error");
  const hasSkipped = entries.some(([status]) => status === "insufficient_events");
  const allReused =
    result.results.length > 0 && result.results.every((item) => item.status === "up_to_date");
  const tone = hasError ? "danger" : hasSkipped || allReused ? "warning" : "success";
  const title = hasError
    ? "Training finished with errors"
    : hasSkipped
      ? "Training finished — some clients were skipped"
      : allReused
        ? "Baselines already up to date"
        : "Baselines trained";

  return (
    <section
      className={
        tone === "danger"
          ? "rounded-xl border border-red-500/25 bg-red-500/[0.045] p-4"
          : tone === "warning"
            ? "rounded-xl border border-amber-500/25 bg-amber-500/[0.045] p-4"
            : "rounded-xl border border-emerald-500/25 bg-emerald-500/[0.045] p-4"
      }
      aria-live="polite"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[12.5px] font-semibold text-[#edf3fc]">{title}</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            {entries.length === 0 ? (
              <span className="text-[10.5px] text-[#8698b0]">No clients were processed.</span>
            ) : (
              entries.map(([status, count]) => (
                <span key={status} className="inline-flex items-center gap-1 text-[10.5px] text-[#8698b0]">
                  <StatusBadge status={status} />
                  <span className="mono text-[#cfdaea]">×{count}</span>
                </span>
              ))
            )}
          </div>
        </div>
        <Button variant="ghost" size="xs" onClick={onDismiss}>
          Dismiss
        </Button>
      </div>

      {result.results.length > 0 ? (
        <div className="mt-3 space-y-1.5">
          {result.results.map((item) => (
            <TrainResultRow key={item.subject_id} item={item} />
          ))}
        </div>
      ) : null}
      <p className="mt-2.5 text-[10px] leading-relaxed text-[#7387a1]">
        Recorded in the audit log as <span className="mono">behavior.train</span>. Detection threshold{" "}
        <span className="mono">{result.threshold.toFixed(2)}</span> · minimum baseline samples{" "}
        <span className="mono">{result.required_samples}</span>.
      </p>
    </section>
  );
}

function TrainResultRow({ item }: { item: BehaviorTrainResultItem }) {
  const text = describeTrainResult(item);
  return (
    <div className="flex flex-col gap-1 rounded-lg border border-line/60 bg-[#08111d]/70 px-2.5 py-2 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
      <div className="min-w-0">
        <p className="truncate text-[11.5px] font-medium text-[#dce7f6]">
          {item.subject_name || item.subject_id}
          <span className="mono ml-1.5 text-[9.5px] font-normal text-[#61738b]">{item.subject_id}</span>
        </p>
        <p className="mt-0.5 text-[10.5px] leading-relaxed text-[#9fb0c6]">{text}</p>
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {item.model_version ? (
          <span className="mono text-[9.5px] text-[#7387a1]">{item.model_version}</span>
        ) : null}
        <StatusBadge status={item.status} />
      </div>
    </div>
  );
}
