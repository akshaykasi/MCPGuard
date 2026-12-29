"use client";

import { useMemo } from "react";
import { BrainCircuit, Fingerprint, Gauge } from "lucide-react";
import type { BehaviorProfileDetailResponse } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { cn, formatNumber, formatRate } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge, StatusBadge } from "@/components/ui/badge";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AnomalyMeter, DriverChips, fixed, formatFeatureName, parseDrivers } from "./behavior-helpers";

export function BehaviorProfileDialog({
  subjectId,
  onClose,
}: {
  subjectId: string;
  onClose: () => void;
}) {
  const path = `/behavior/profiles/${encodeURIComponent(subjectId)}?limit=25`;
  const { data, error, loading, reload } = useApiQuery<BehaviorProfileDetailResponse>(path);

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent wide className="max-w-4xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-emerald-500/25 bg-emerald-500/10 p-1.5 text-emerald-300">
              <Fingerprint className="h-4 w-4" />
            </span>
            <DialogTitle>{data?.profile.subject_name || subjectId}</DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            Behavioral baseline profile for subject <span className="mono">{subjectId}</span>. Statistics
            describe the client&apos;s own allowed history; anomaly scores are relative prioritization
            signals, not probabilities of maliciousness.
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-4">
          {loading && !data ? (
            <LoadingRows rows={8} columns={3} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : data ? (
            <>
              {error ? (
                <Callout tone="warning" title="Refresh failed">
                  {error} Showing the most recently loaded profile.
                </Callout>
              ) : null}
              <ProfileDetailBody detail={data} />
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

function ProfileDetailBody({ detail }: { detail: BehaviorProfileDetailResponse }) {
  const { profile, feature_definitions, model, assessments } = detail;
  const definitionByName = useMemo(() => {
    const map = new Map<string, string>();
    for (const entry of feature_definitions) map.set(entry.name, entry.description);
    return map;
  }, [feature_definitions]);
  const featureNames = useMemo(() => {
    const fromProfile = Array.isArray(profile.feature_names) ? profile.feature_names : [];
    if (fromProfile.length > 0) return fromProfile;
    return feature_definitions.map((entry) => entry.name);
  }, [profile.feature_names, feature_definitions]);

  const trainingMeta = model?.training_meta || {};
  const metrics = model?.metrics || {};
  const metaNumber = (key: string) => {
    const value = trainingMeta[key];
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  };
  const metaText = (key: string) => {
    const value = trainingMeta[key];
    return typeof value === "string" && value ? value : null;
  };
  const metricNumber = (key: string) => {
    const value = metrics[key];
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge status={profile.status} />
        {profile.drift_detected ? <Badge tone="warning">drift detected</Badge> : <Badge tone="neutral">no drift</Badge>}
        <Badge tone="outline" className="normal-case tracking-normal">
          subject type: {profile.subject_type}
        </Badge>
        {model ? (
          <Badge tone="violet" className="mono normal-case tracking-normal">
            {model.version}
          </Badge>
        ) : null}
      </div>

      {profile.drift_detected ? (
        <Callout tone="warning" title="Distribution drift detected">
          {profile.drift_reason || "Recent assessments diverge from the training baseline."}
          {profile.drift_score !== null && profile.drift_score !== undefined ? (
            <span>
              {" "}
              Drift score <span className="mono">{fixed(profile.drift_score, 3)}</span>.
            </span>
          ) : null}{" "}
          Consider reviewing recent activity and retraining once a legitimate workflow change is
          confirmed.
        </Callout>
      ) : null}

      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <Fact label="Samples" value={formatNumber(profile.sample_count)} hint="allowed live completed events" />
        <Fact
          label="Recent anomaly mean"
          value={profile.recent_anomaly_mean !== null ? fixed(profile.recent_anomaly_mean, 3) : "—"}
          hint="rolling drift window"
        />
        <Fact
          label="Recent flag rate"
          value={profile.recent_flag_rate !== null ? formatRate(profile.recent_flag_rate) : "—"}
          hint="flagged share in the drift window"
        />
        <Fact
          label="Drift score"
          value={profile.drift_score !== null ? fixed(profile.drift_score, 3) : "—"}
          tone={profile.drift_detected ? "warning" : undefined}
          hint={profile.drift_detected ? "drift detected" : "within expected range"}
        />
        <Fact label="Baseline starts" value={<Timestamp value={profile.baseline_started_at} />} />
        <Fact label="Baseline ends" value={<Timestamp value={profile.baseline_ended_at} />} />
        <Fact
          label="Last trained"
          value={<Timestamp value={profile.last_trained_at} />}
          hint={<RelativeTime value={profile.last_trained_at} />}
        />
        <Fact
          label="Last scored"
          value={<Timestamp value={profile.last_scored_at} />}
          hint={<RelativeTime value={profile.last_scored_at} />}
        />
      </div>

      <section className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
        <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
          <BrainCircuit className="h-3.5 w-3.5 text-violet-300" /> Linked model version
        </p>
        {model ? (
          <>
            <div className="mt-2.5 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <Fact label="Version" value={<span className="mono">{model.version}</span>} />
              <Fact
                label="Artifact SHA-256"
                value={
                  model.artifact_sha256 ? (
                    <span className="flex items-center gap-1">
                      <span className="mono text-[10px]">{model.artifact_sha256.slice(0, 16)}…</span>
                      <CopyButton value={model.artifact_sha256} label="Copy artifact checksum" />
                    </span>
                  ) : (
                    "—"
                  )
                }
              />
              <Fact
                label="Baseline anomaly mean"
                value={metricNumber("baseline_anomaly_mean") !== null ? fixed(metricNumber("baseline_anomaly_mean"), 3) : "—"}
                hint="mean calibrated score on training history"
              />
              <Fact
                label="Baseline flag rate"
                value={metricNumber("baseline_flag_rate") !== null ? formatRate(metricNumber("baseline_flag_rate")) : "—"}
                hint="share of training calls above threshold"
              />
              <Fact label="Training window" value={metaNumber("window_days") !== null ? `${metaNumber("window_days")} days` : "—"} />
              <Fact label="Seed / estimators" value={`${metaNumber("seed") ?? "—"} / ${metaNumber("n_estimators") ?? "—"}`} />
              <Fact label="Threshold" value={metaNumber("threshold") !== null ? fixed(metaNumber("threshold"), 2) : "—"} />
              <Fact label="Training data" value={metaText("training_data_policy") || "—"} />
            </div>
            <details className="mt-3 rounded-md border border-line/70 bg-[#070e18] px-2.5 py-2">
              <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
                Training metadata &amp; metrics (JSON)
              </summary>
              <div className="mt-2 grid gap-2 lg:grid-cols-2">
                <JsonBlock value={model.training_meta} maxHeight={200} />
                <JsonBlock value={model.metrics} maxHeight={200} />
              </div>
            </details>
          </>
        ) : (
          <p className="mt-2 text-[10.5px] leading-relaxed text-muted">
            No model version is linked to this profile yet. A baseline is created when training finds at
            least the required number of eligible live events.
          </p>
        )}
      </section>

      <section>
        <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
          <Gauge className="h-3.5 w-3.5 text-sky-300" /> Baseline feature statistics ({featureNames.length})
        </p>
        {featureNames.length === 0 ? (
          <p className="rounded-md border border-dashed border-line/80 px-3 py-3 text-[10.5px] text-muted">
            This profile does not report feature statistics yet (cold start).
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line/70">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="h-8 px-2.5">Feature</TableHead>
                  <TableHead className="h-8 px-2 text-right">Median</TableHead>
                  <TableHead className="h-8 px-2 text-right">P05</TableHead>
                  <TableHead className="h-8 px-2 text-right">P95</TableHead>
                  <TableHead className="h-8 px-2 text-right">Mean</TableHead>
                  <TableHead className="h-8 px-2 text-right">Std</TableHead>
                  <TableHead className="h-8 px-2 text-right">Min–max</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {featureNames.map((name) => {
                  const stats = profile.feature_stats?.[name] || {};
                  const num = (key: string) => {
                    const value = stats[key];
                    return typeof value === "number" && Number.isFinite(value) ? value : null;
                  };
                  const description = definitionByName.get(name);
                  return (
                    <TableRow key={name}>
                      <TableCell className="min-w-[200px] px-2.5 py-2">
                        <p className="mono text-[10.5px] text-[#d2deed]" title={name}>
                          {formatFeatureName(name)}
                        </p>
                        {description ? (
                          <p className="mt-0.5 text-[9.5px] leading-relaxed text-[#61738b]">{description}</p>
                        ) : null}
                      </TableCell>
                      <TableCell className="mono px-2 py-2 text-right text-[10.5px]">{fixed(num("median"), 3)}</TableCell>
                      <TableCell className="mono px-2 py-2 text-right text-[10.5px]">{fixed(num("p05"), 3)}</TableCell>
                      <TableCell className="mono px-2 py-2 text-right text-[10.5px]">{fixed(num("p95"), 3)}</TableCell>
                      <TableCell className="mono px-2 py-2 text-right text-[10.5px]">{fixed(num("mean"), 3)}</TableCell>
                      <TableCell className="mono px-2 py-2 text-right text-[10.5px]">{fixed(num("std"), 3)}</TableCell>
                      <TableCell className="mono whitespace-nowrap px-2 py-2 text-right text-[10.5px] text-[#8698b0]">
                        {num("min") !== null && num("max") !== null
                          ? `${fixed(num("min"), 2)} – ${fixed(num("max"), 2)}`
                          : "—"}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      <section>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
          Recent assessments ({assessments.length})
        </p>
        {assessments.length === 0 ? (
          <EmptyState
            icon={Gauge}
            title="No assessments recorded for this subject"
            description="Assessments are written when the subject's live requests are scored against an active baseline."
            compact
          />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line/70">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="h-8 px-2.5">Recorded</TableHead>
                  <TableHead className="h-8 px-2.5">Anomaly score</TableHead>
                  <TableHead className="h-8 px-2.5">Verdict</TableHead>
                  <TableHead className="h-8 px-2.5">Top drivers</TableHead>
                  <TableHead className="h-8 px-2 text-right">Latency</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {assessments.map((assessment) => {
                  const threshold = assessment.threshold ?? 0.55;
                  return (
                    <TableRow key={assessment.id}>
                      <TableCell className="whitespace-nowrap px-2.5 py-2">
                        <Timestamp value={assessment.created_at} className="text-[10.5px] text-[#9fb0c6]" />
                        <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                          <RelativeTime value={assessment.created_at} />
                        </p>
                      </TableCell>
                      <TableCell className="min-w-[130px] px-2.5 py-2">
                        <span className="mono text-[11px] text-[#dce7f6]">{fixed(assessment.anomaly_score, 3)}</span>
                        <span className="text-[9.5px] text-[#61738b]"> / {fixed(threshold, 2)}</span>
                        <AnomalyMeter score={assessment.anomaly_score} threshold={threshold} className="mt-1 max-w-[140px]" />
                      </TableCell>
                      <TableCell className="px-2.5 py-2">
                        <Badge tone={assessment.is_anomaly ? "warning" : "success"}>
                          {assessment.is_anomaly ? "flagged" : "within baseline"}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[300px] px-2.5 py-2">
                        <DriverChips drivers={parseDrivers(assessment.top_drivers)} max={2} />
                      </TableCell>
                      <TableCell className="mono whitespace-nowrap px-2 py-2 text-right text-[10.5px] text-[#8698b0]">
                        {assessment.latency_ms !== null ? `${assessment.latency_ms.toFixed(2)} ms` : "—"}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
        <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
          Raw profile response (JSON)
        </summary>
        <div className="mt-2">
          <JsonBlock value={detail} maxHeight={240} />
        </div>
      </details>
    </div>
  );
}

function Fact({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: "warning";
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className={cn("mt-1 break-words text-[11px] text-[#d2deed]", tone === "warning" && "text-amber-300")}>
        {value}
      </div>
      {hint ? <div className="mt-1 text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
