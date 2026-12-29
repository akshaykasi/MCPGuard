"use client";

import { useState } from "react";
import { Fingerprint, PanelRight, RefreshCw } from "lucide-react";
import type { BehaviorProfilesResponse } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { cn, formatDateTime, formatNumber, formatRate } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { fixed } from "./behavior-helpers";
import { BehaviorProfileDialog } from "./behavior-profile-dialog";

const STATUS_OPTIONS = [
  { value: "", label: "All statuses" },
  { value: "active", label: "Active baselines" },
  { value: "cold_start", label: "Cold start" },
];

export function BehaviorProfilesCard({
  statusFilter,
  onStatusFilterChange,
}: {
  statusFilter: string;
  onStatusFilterChange: (value: string) => void;
}) {
  const path = `/behavior/profiles${statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : ""}`;
  const { data, error, loading, refreshing, reload, lastUpdated } = useApiQuery<BehaviorProfilesResponse>(path);
  const [selectedSubjectId, setSelectedSubjectId] = useState<string | null>(null);

  return (
    <>
      <Card>
        <CardHeader className="flex-col items-stretch gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="min-w-0">
            <CardTitle className="flex items-center gap-2">
              <Fingerprint className="h-4 w-4 text-emerald-300" />
              Behavioral baselines
            </CardTitle>
            <CardDescription>
              Stored per-client profiles. Drift compares recent assessment scores with the training
              baseline; a drifted profile is a review signal, not a policy violation. Open a profile to
              inspect feature statistics, the linked model version and recent assessments.
            </CardDescription>
          </div>
          <div className="flex shrink-0 items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor="behavior-profile-status" className="text-[10px] text-[#8698b0]">
                Status filter
              </Label>
              <Select
                id="behavior-profile-status"
                value={statusFilter}
                onChange={(event) => onStatusFilterChange(event.target.value)}
                className="h-8 text-xs sm:w-[170px]"
              >
                {STATUS_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </div>
            <Button
              variant="outline"
              size="icon-sm"
              onClick={reload}
              disabled={refreshing || loading}
              title="Reload profiles"
              aria-label="Reload profiles"
            >
              <RefreshCw className={cn(refreshing && "animate-spin")} />
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {loading && !data ? (
            <LoadingRows rows={5} columns={6} />
          ) : error && !data ? (
            <ErrorState message={error} onRetry={reload} compact />
          ) : data ? (
            <>
              {error ? (
                <Callout tone="warning" title="Refresh failed" className="mb-3">
                  {error} Showing the most recently loaded profiles.
                </Callout>
              ) : null}

              {data.items.length === 0 ? (
                <EmptyState
                  icon={Fingerprint}
                  title={
                    statusFilter ? `No profiles with status "${statusFilter.replace(/_/g, " ")}"` : "No behavioral baselines yet"
                  }
                  description={
                    statusFilter
                      ? "No stored profile matches this status filter. Switch back to all statuses to see every profile."
                      : "Baselines appear here after training succeeds for a client with enough eligible live history (allowed, completed requests only). Training requires the behavior:write permission."
                  }
                  action={
                    statusFilter ? (
                      <Button variant="outline" size="sm" onClick={() => onStatusFilterChange("")}>
                        Show all profiles
                      </Button>
                    ) : undefined
                  }
                  compact
                />
              ) : (
                <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Subject</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead className="text-right">Samples</TableHead>
                        <TableHead>Drift</TableHead>
                        <TableHead className="text-right">Recent anomaly mean</TableHead>
                        <TableHead className="text-right">Recent flag rate</TableHead>
                        <TableHead>Trained</TableHead>
                        <TableHead>Scored</TableHead>
                        <TableHead className="text-right">Details</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.items.map((profile) => (
                        <TableRow key={profile.id}>
                          <TableCell className="min-w-[180px]">
                            <p className="truncate text-[12px] font-medium text-[#dce7f6]">
                              {profile.subject_name || profile.subject_id}
                            </p>
                            <p className="mono mt-0.5 truncate text-[10px] text-[#61738b]" title={profile.subject_id}>
                              {profile.subject_id}
                            </p>
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={profile.status} />
                          </TableCell>
                          <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                            {formatNumber(profile.sample_count)}
                          </TableCell>
                          <TableCell className="min-w-[90px]">
                            {profile.drift_detected ? (
                              <>
                                <Badge tone="warning">drift</Badge>
                                {profile.drift_score !== null ? (
                                  <p className="mono mt-1 text-[9.5px] text-[#8698b0]">
                                    score {fixed(profile.drift_score, 3)}
                                  </p>
                                ) : null}
                              </>
                            ) : (
                              <span className="text-[10.5px] text-[#5f7189]">none</span>
                            )}
                            {profile.drift_reason ? (
                              <p
                                className="mt-0.5 max-w-[200px] truncate text-[9.5px] text-[#7387a1]"
                                title={profile.drift_reason}
                              >
                                {profile.drift_reason}
                              </p>
                            ) : null}
                          </TableCell>
                          <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                            {profile.recent_anomaly_mean !== null ? fixed(profile.recent_anomaly_mean, 3) : "—"}
                          </TableCell>
                          <TableCell className="mono text-right text-[11px] text-[#c2cfe0]">
                            {profile.recent_flag_rate !== null ? formatRate(profile.recent_flag_rate) : "—"}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Timestamp value={profile.last_trained_at} className="text-[10.5px] text-[#9fb0c6]" />
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {profile.last_scored_at ? (
                              <>
                                <Timestamp value={profile.last_scored_at} className="text-[10.5px] text-[#9fb0c6]" />
                                <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                                  <RelativeTime value={profile.last_scored_at} />
                                </p>
                              </>
                            ) : (
                              <span className="text-[10.5px] text-[#5f7189]">never</span>
                            )}
                          </TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setSelectedSubjectId(profile.subject_id)}
                            >
                              <PanelRight /> Inspect
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#61738b]">
                    <span>
                      {formatNumber(data.items.length)} of {formatNumber(data.total)} profile
                      {data.total === 1 ? "" : "s"}
                      {statusFilter ? ` · filter: ${statusFilter.replace(/_/g, " ")}` : ""}
                    </span>
                    {lastUpdated ? <span>Loaded {formatDateTime(new Date(lastUpdated).toISOString())}</span> : null}
                  </div>
                </>
              )}
            </>
          ) : null}
        </CardContent>
      </Card>

      {selectedSubjectId ? (
        <BehaviorProfileDialog subjectId={selectedSubjectId} onClose={() => setSelectedSubjectId(null)} />
      ) : null}
    </>
  );
}
