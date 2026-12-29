"use client";

import { BookOpen, ListTree, Scale } from "lucide-react";
import type { BehaviorOverviewResponse } from "@/lib/types";
import { formatNumber } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { fixed, formatFeatureName } from "./behavior-helpers";

export function BehaviorMethodCard({ overview }: { overview: BehaviorOverviewResponse }) {
  const { method } = overview;

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-violet-300" />
            Detection method &amp; action policy
          </CardTitle>
          <CardDescription>
            How the hybrid behavioral score is computed from a client&apos;s causal feature vector and how
            the behavioral signal is permitted to influence gateway decisions.
          </CardDescription>
        </div>
        <Badge tone="outline" className="shrink-0 normal-case tracking-normal">
          {formatNumber(method.features.length)} features
        </Badge>
      </CardHeader>
      <CardContent className="space-y-4">
        <Callout tone="info" title="Action policy">
          {overview.action_policy}
          <p className="mt-1">
            In this build, finding <span className="mono">BEH-001</span> is emitted only for flagged
            anomalies. Scores below{" "}
            <span className="mono text-[#dbe6f5]">{overview.high_anomaly_threshold.toFixed(2)}</span>{" "}
            recommend monitoring and leave the decision preview unchanged; scores at or above it recommend{" "}
            <span className="mono text-[#dbe6f5]">require_approval</span>. Behavioral analytics never
            trigger an autonomous block and never override ACLs or explicit policies.
          </p>
        </Callout>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label="Model" value={method.model} />
          <Fact label="Estimators / seed" value={`${method.n_estimators} trees · seed ${method.random_state}`} />
          <Fact
            label="Detection threshold"
            value={fixed(overview.threshold, 2)}
            hint="scores at or above are flagged as anomalies"
          />
          <Fact
            label="High-anomaly threshold"
            value={fixed(overview.high_anomaly_threshold, 2)}
            hint="recommends human approval"
          />
          <Fact
            label="Minimum baseline samples"
            value={`${overview.min_baseline_samples} events`}
            hint="live, allowed and completed requests only"
          />
          <Fact
            label="Baseline window"
            value={`${overview.baseline_window_days} days`}
            hint="history read when training"
          />
          <Fact
            label="Drift window"
            value={`${overview.drift_window} recent assessments`}
            hint="compared with the training baseline"
          />
          <Fact label="Training data" value={method.training_data} hint="synthetic and benchmark events are excluded" />
        </div>

        <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
          <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            <Scale className="h-3.5 w-3.5 text-emerald-300" /> Scoring rule &amp; calibration
          </p>
          <dl className="mt-2 space-y-2 text-[10.5px] leading-relaxed">
            <div className="grid gap-1 sm:grid-cols-[150px_minmax(0,1fr)] sm:gap-3">
              <dt className="text-[#6d7f97]">Combination rule</dt>
              <dd className="mono text-[#c2cfe0]">{method.scoring_rule}</dd>
            </div>
            <div className="grid gap-1 sm:grid-cols-[150px_minmax(0,1fr)] sm:gap-3">
              <dt className="text-[#6d7f97]">Isolation forest calibration</dt>
              <dd className="mono break-words text-[#c2cfe0]">{method.calibration}</dd>
            </div>
            <div className="grid gap-1 sm:grid-cols-[150px_minmax(0,1fr)] sm:gap-3">
              <dt className="text-[#6d7f97]">Isolation forest envelope</dt>
              <dd className="text-[#9fb0c6]">{method.isolation_forest_envelope}</dd>
            </div>
            <div className="grid gap-1 sm:grid-cols-[150px_minmax(0,1fr)] sm:gap-3">
              <dt className="text-[#6d7f97]">Deviation evidence</dt>
              <dd className="text-[#9fb0c6]">{method.deviation_evidence}</dd>
            </div>
          </dl>
        </div>

        <div>
          <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            <ListTree className="h-3.5 w-3.5 text-sky-300" /> Causal features ({method.features.length})
          </p>
          <p className="mt-1 text-[10px] leading-relaxed text-[#61738b]">
            Every feature at time t is computed only from events at or before t (including the current
            request). Training replays the subject&apos;s allowed history in order so a historical row
            never sees future events.
          </p>
          <div className="mt-2.5 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {method.features.map((feature, index) => (
              <div
                key={feature.name}
                className="rounded-lg border border-line/70 bg-white/[0.015] px-2.5 py-2"
              >
                <div className="flex items-baseline gap-1.5">
                  <span className="mono text-[9px] text-[#53657d]">{String(index + 1).padStart(2, "0")}</span>
                  <span className="mono truncate text-[10.5px] font-medium text-[#d2deed]" title={feature.name}>
                    {formatFeatureName(feature.name)}
                  </span>
                </div>
                <p className="mt-1 text-[10px] leading-relaxed text-[#8698b0]">{feature.description}</p>
              </div>
            ))}
          </div>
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
  value: React.ReactNode;
  hint?: string;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className="mt-1 break-words text-[11px] leading-snug text-[#d2deed]">{value}</div>
      {hint ? <div className="mt-1 text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
