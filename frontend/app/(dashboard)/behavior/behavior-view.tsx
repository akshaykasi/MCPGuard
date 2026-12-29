"use client";

import { useMemo, useState } from "react";
import { Activity, BrainCircuit, Fingerprint, RefreshCw, ShieldAlert } from "lucide-react";
import type {
  BehaviorOverviewResponse,
  BehaviorSubject,
  BehaviorSubjectsResponse,
  BehaviorTrainResponse,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatNumber } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { KpiCard } from "@/components/shared/kpi-card";
import { Callout } from "@/components/shared/callout";
import { ErrorState, PermissionNotice } from "@/components/shared/states";
import { Button } from "@/components/ui/button";
import { BehaviorAssessmentsCard } from "./behavior-assessments-card";
import { fixed } from "./behavior-helpers";
import { BehaviorMethodCard } from "./behavior-method-card";
import { BehaviorProfilesCard } from "./behavior-profiles-card";
import { BehaviorScoreCard } from "./behavior-score-card";
import { BehaviorSubjectsCard } from "./behavior-subjects-card";
import {
  BehaviorTrainDialog,
  BehaviorTrainResultBanner,
  type TrainTarget,
} from "./behavior-train-dialog";

export default function BehaviorView() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("behavior:read");
  const canWrite = hasPermission("behavior:write");

  const [profileStatus, setProfileStatus] = useState("");
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [trainTarget, setTrainTarget] = useState<TrainTarget | null>(null);
  const [trainResult, setTrainResult] = useState<BehaviorTrainResponse | null>(null);

  const overviewQuery = useApiQuery<BehaviorOverviewResponse>(
    canRead ? "/behavior/overview" : null,
    { pollMs: 30_000 },
  );
  const subjectsQuery = useApiQuery<BehaviorSubjectsResponse>(
    canRead ? "/behavior/subjects" : null,
    { pollMs: 30_000 },
  );

  const overview = overviewQuery.data;
  const subjects = useMemo<BehaviorSubject[]>(() => subjectsQuery.data?.items ?? [], [subjectsQuery.data]);
  const counts = overview?.counts;
  const highThreshold = overview?.high_anomaly_threshold ?? 0.85;

  const refreshAll = () => {
    overviewQuery.reload();
    subjectsQuery.reload();
    setRefreshNonce((value) => value + 1);
  };

  const handleTrainCompleted = (response: BehaviorTrainResponse) => {
    setTrainResult(response);
    setTrainTarget(null);
    refreshAll();
  };

  const refreshing = overviewQuery.refreshing || subjectsQuery.refreshing;
  const loading = overviewQuery.loading || subjectsQuery.loading;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Operations"
        title="Agent behavior"
        description="Per-client behavioral baselines learned from allowed live history with a calibrated Isolation Forest and robust deviation evidence. Behavioral signals prioritize human review; they never block autonomously or override ACLs and explicit policies."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={refreshAll} disabled={refreshing || loading}>
              <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
            </Button>
            {canRead && canWrite ? (
              <Button
                size="sm"
                onClick={() => setTrainTarget({ scope: "all" })}
                disabled={subjectsQuery.loading || subjects.length === 0}
                title={
                  subjects.length === 0
                    ? "No MCP clients are registered yet"
                    : "Train baselines for every registered client (audited as behavior.train)"
                }
              >
                <BrainCircuit /> Train all clients
              </Button>
            ) : null}
          </>
        }
      />

      {!canRead ? (
        <PermissionNotice permission="behavior:read" />
      ) : (
        <>
          {overviewQuery.error && !overview && !overviewQuery.loading ? (
            <ErrorState
              message={`${overviewQuery.error} Other sections on this page load independently.`}
              onRetry={overviewQuery.reload}
            />
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard
                label="Active baselines"
                value={counts ? counts.profiles_active : null}
                hint={
                  counts
                    ? `${formatNumber(counts.profiles_total)} profiles · ${formatNumber(counts.profiles_cold_start)} cold start · ${formatNumber(counts.clients_without_profile)} clients unprofiled`
                    : "awaiting overview"
                }
                icon={Fingerprint}
                accent={counts && counts.profiles_active > 0 ? "success" : "neutral"}
                loading={overviewQuery.loading && !overview}
              />
              <KpiCard
                label="Assessments scored"
                value={counts ? counts.assessments_total : null}
                hint={
                  overview
                    ? overview.assessments_mean_score !== null
                      ? `mean anomaly score ${fixed(overview.assessments_mean_score, 3)}`
                      : "no anomaly scores recorded yet"
                    : "awaiting overview"
                }
                icon={Activity}
                accent="info"
                loading={overviewQuery.loading && !overview}
              />
              <KpiCard
                label="Flagged anomalies"
                value={counts ? counts.assessments_flagged : null}
                hint={
                  counts
                    ? `${formatNumber(counts.assessments_flagged_24h)} in the last 24h · ${formatNumber(counts.drift_detected_profiles)} profile${counts.drift_detected_profiles === 1 ? "" : "s"} drifting`
                    : "awaiting overview"
                }
                icon={ShieldAlert}
                accent={counts && counts.assessments_flagged > 0 ? "warning" : "success"}
                loading={overviewQuery.loading && !overview}
              />
              <KpiCard
                label="Baseline model versions"
                value={counts ? counts.model_versions : null}
                hint={
                  overview?.latest_model
                    ? `latest ${overview.latest_model.version}`
                    : "no baseline model trained yet"
                }
                icon={BrainCircuit}
                accent="violet"
                loading={overviewQuery.loading && !overview}
              />
            </div>
          )}

          {overview && overviewQuery.error ? (
            <Callout tone="warning" title="Overview refresh failed">
              {overviewQuery.error} Showing the most recently loaded overview; the other sections below
              refresh independently.
            </Callout>
          ) : null}

          {overview && !overview.enabled ? (
            <Callout tone="warning" title="Behavioral analysis is disabled in security settings">
              The security configuration reports behavioral analysis as disabled, so live gateway
              requests are not scored against baselines. Existing profiles, assessments and the manual
              training and dry-run tools below remain available for inspection.
            </Callout>
          ) : null}

          {trainResult ? (
            <BehaviorTrainResultBanner result={trainResult} onDismiss={() => setTrainResult(null)} />
          ) : null}

          <BehaviorSubjectsCard
            data={subjectsQuery.data}
            error={subjectsQuery.error}
            loading={subjectsQuery.loading}
            refreshing={subjectsQuery.refreshing}
            reload={subjectsQuery.reload}
            canWrite={canWrite}
            onTrain={(subject) => setTrainTarget({ scope: "subject", subject })}
          />

          <BehaviorProfilesCard
            key={`${profileStatus}:${refreshNonce}`}
            statusFilter={profileStatus}
            onStatusFilterChange={setProfileStatus}
          />

          <BehaviorAssessmentsCard subjects={subjects} highThreshold={highThreshold} />

          <BehaviorScoreCard subjects={subjects} highThreshold={highThreshold} />

          {overview ? <BehaviorMethodCard overview={overview} /> : null}
        </>
      )}

      {canWrite && trainTarget ? (
        <BehaviorTrainDialog
          target={trainTarget}
          windowDays={overview?.baseline_window_days ?? 30}
          requiredSamples={overview?.min_baseline_samples ?? subjectsQuery.data?.required_samples ?? 20}
          onCancel={() => setTrainTarget(null)}
          onCompleted={handleTrainCompleted}
        />
      ) : null}
    </div>
  );
}
