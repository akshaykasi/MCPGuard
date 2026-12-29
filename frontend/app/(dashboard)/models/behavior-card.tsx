"use client";

import { Activity } from "lucide-react";
import type { BehaviorModelInfo, ModelVersionInfo } from "@/lib/types";
import { formatDateTime, formatNumber, formatRate, titleCase } from "@/lib/utils";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { IntegrityBadge } from "./integrity-badge";

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function versionMeta(version: ModelVersionInfo) {
  const meta = version.training_meta;
  const metrics = version.metrics;
  return {
    subject: typeof meta.subject_name === "string" ? meta.subject_name : typeof meta.subject_id === "string" ? meta.subject_id : null,
    samples: asNumber(meta.n_samples),
    anomalyMean: asNumber(metrics.baseline_anomaly_mean),
    flagRate: asNumber(metrics.baseline_flag_rate),
  };
}

export function BehaviorBaselinesCard({ behavior }: { behavior: BehaviorModelInfo }) {
  const versions = behavior.model_versions.items;
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Activity className="h-4 w-4 text-violet-300" />
            {behavior.name}
            <span className="mono text-[11px] font-normal text-[#7387a1]">
              {behavior.model_version_prefix}
            </span>
          </CardTitle>
          <CardDescription>
            Per-subject Isolation Forest baselines combined with feature-deviation evidence. Behavioral scores add
            probabilistic risk evidence and never block a request on their own.
          </CardDescription>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          <StatusBadge status={behavior.status} />
          <Badge tone="outline" className="normal-case tracking-normal">
            {behavior.scoring_schema}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label="Default anomaly threshold" value={String(behavior.default_threshold)} />
          <Fact label="High-anomaly threshold" value={String(behavior.high_anomaly_threshold)} />
          <Fact label="Minimum baseline samples" value={String(behavior.min_baseline_samples)} />
          <Fact label="Baseline window" value={`${behavior.baseline_window_days} days`} />
          <Fact label="Drift window" value={`${behavior.drift_window} assessments`} />
          <Fact label="Isolation Forest trees" value={String(behavior.n_estimators)} />
          <Fact label="Random seed" value={String(behavior.seed)} />
          <Fact
            label="Registered profiles"
            value={`${formatNumber(behavior.profiles.active)} active / ${formatNumber(behavior.profiles.total)} total`}
            hint={`${formatNumber(behavior.profiles.cold_start)} cold start · ${formatNumber(behavior.profiles.drift_detected)} drift detected`}
          />
        </div>

        <div className="grid gap-2.5 lg:grid-cols-3">
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3 lg:col-span-2">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Method</p>
            <dl className="mt-2 space-y-1.5 text-[10.5px] leading-relaxed">
              <div>
                <dt className="inline text-[#6d7f97]">Model: </dt>
                <dd className="inline text-[#c2cfe0]">{behavior.method.model}</dd>
              </div>
              <div>
                <dt className="inline text-[#6d7f97]">Scoring rule: </dt>
                <dd className="inline text-[#c2cfe0]">{behavior.method.scoring_rule}</dd>
              </div>
              <div>
                <dt className="inline text-[#6d7f97]">Anomaly score: </dt>
                <dd className="inline text-[#c2cfe0]">{behavior.method.anomaly_score_note}</dd>
              </div>
              <div>
                <dt className="inline text-[#6d7f97]">Training data: </dt>
                <dd className="inline text-[#c2cfe0]">{behavior.method.training_data}</dd>
              </div>
            </dl>
          </div>
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Action policy</p>
            <p className="mt-1.5 text-[10.5px] leading-relaxed text-[#c2cfe0]">{behavior.method.action_policy}</p>
          </div>
        </div>

        <div>
          <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            Feature vector ({behavior.features.length})
          </p>
          <div className="flex flex-wrap gap-1.5">
            {behavior.features.map((feature) => (
              <Badge key={feature} tone="neutral" className="mono normal-case tracking-normal">
                {feature}
              </Badge>
            ))}
          </div>
        </div>

        <div>
          <p className="mb-2 flex flex-wrap items-center gap-2 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            Registered baseline versions
            <span className="font-normal normal-case tracking-normal text-[#5f7189]">
              {formatNumber(behavior.model_versions.returned)} of {formatNumber(behavior.model_versions.total)} shown
            </span>
          </p>
          {versions.length === 0 ? (
            <p className="rounded-md border border-dashed border-line/80 bg-white/[0.012] px-3 py-3 text-[11px] leading-relaxed text-muted">
              No behavioral baseline versions have been trained yet. A version is registered for each subject once
              at least {behavior.min_baseline_samples} live, allowed, completed requests are available inside the{" "}
              {behavior.baseline_window_days}-day window. Train baselines from Behavior analytics.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Version</TableHead>
                  <TableHead>Subject</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Samples</TableHead>
                  <TableHead className="text-right">Baseline anomaly mean</TableHead>
                  <TableHead className="text-right">Baseline flag rate</TableHead>
                  <TableHead>Artifact</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {versions.map((version) => {
                  const meta = versionMeta(version);
                  return (
                    <TableRow key={version.id}>
                      <TableCell className="mono whitespace-nowrap text-[11px] text-[#dce7f6]">
                        {version.version}
                      </TableCell>
                      <TableCell className="text-[11px] text-[#b8c6d9]">
                        {meta.subject || "—"}
                        <p className="mono mt-0.5 text-[9.5px] text-[#61738b]">{version.model_type}</p>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={version.status} />
                      </TableCell>
                      <TableCell className="mono text-right text-[11px]">
                        {meta.samples === null ? "—" : formatNumber(meta.samples)}
                      </TableCell>
                      <TableCell className="mono text-right text-[11px]">
                        {meta.anomalyMean === null ? "—" : meta.anomalyMean.toFixed(3)}
                      </TableCell>
                      <TableCell className="mono text-right text-[11px]">
                        {formatRate(meta.flagRate)}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          <IntegrityBadge
                            matches={version.artifact.sha256_matches}
                            exists={version.artifact.exists}
                          />
                          <span
                            className="mono max-w-[170px] truncate text-[9.5px] text-[#61738b]"
                            title={version.artifact.sha256 || undefined}
                          >
                            {version.artifact.path}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[10.5px] text-muted">
                        {formatDateTime(version.created_at)}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
          <p className="mt-2 text-[9.5px] leading-relaxed text-[#5f7189]">
            Checksums are recomputed from the files on disk. A missing or modified artifact is reported here and
            causes the affected profile to degrade safely to {titleCase("cold_start")} at scoring time.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

function Fact({
  label,
  value,
  hint,
}: {
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-1 break-words text-[11.5px] text-[#d2deed]">{value}</p>
      {hint ? <p className="mt-1 text-[9.5px] leading-relaxed text-[#61738b]">{hint}</p> : null}
    </div>
  );
}
