"use client";

import { useState } from "react";
import { Activity, ChevronLeft, ChevronRight, Filter, ShieldAlert } from "lucide-react";
import type { BehaviorAssessment, BehaviorAssessmentsResponse, BehaviorSubject } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { formatNumber } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { RelativeTime, Timestamp } from "@/components/shared/time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox, Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { BehaviorAssessmentDialog } from "./behavior-assessment-dialog";
import { AnomalyMeter, DriverChips, assessmentDrivers, fixed } from "./behavior-helpers";

const PAGE_SIZES = [10, 25, 50, 100];

export function BehaviorAssessmentsCard({
  subjects,
  highThreshold,
}: {
  subjects: BehaviorSubject[];
  highThreshold: number;
}) {
  const [subjectFilter, setSubjectFilter] = useState("");
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<BehaviorAssessment | null>(null);

  const params = new URLSearchParams();
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  if (subjectFilter) params.set("subject_id", subjectFilter);
  if (flaggedOnly) params.set("flagged_only", "true");
  const path = `/behavior/assessments?${params.toString()}`;
  const hasFilters = Boolean(subjectFilter) || flaggedOnly;

  const clearFilters = () => {
    setSubjectFilter("");
    setFlaggedOnly(false);
    setOffset(0);
  };

  return (
    <>
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-amber-300" />
              Assessment log
            </CardTitle>
            <CardDescription>
              Persisted behavioral assessments for live gateway requests, newest first. Scores at or
              above the detection threshold are flagged as anomalies; scores at or above{" "}
              {highThreshold.toFixed(2)} recommend human approval. Only assessments with an active status
              are returned by the API.
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 rounded-lg border border-line/70 bg-white/[0.015] p-3 md:grid-cols-[minmax(0,260px)_minmax(0,1fr)_140px] md:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="behavior-assessments-subject" className="text-[10px] text-[#8698b0]">
                Subject
              </Label>
              <Select
                id="behavior-assessments-subject"
                value={subjectFilter}
                onChange={(event) => {
                  setSubjectFilter(event.target.value);
                  setOffset(0);
                }}
                className="h-8 text-xs"
              >
                <option value="">All subjects</option>
                {subjects.map((subject) => (
                  <option key={subject.subject_id} value={subject.subject_id}>
                    {subject.subject_name} · {subject.subject_id} ({subject.status.replace(/_/g, " ")})
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex flex-wrap items-center gap-3 pb-1">
              <label className="flex cursor-pointer items-center gap-2 text-[11px] text-[#b9c6d8]">
                <Checkbox
                  checked={flaggedOnly}
                  onChange={(event) => {
                    setFlaggedOnly(event.target.checked);
                    setOffset(0);
                  }}
                />
                Flagged anomalies only
              </label>
              {hasFilters ? (
                <Button variant="ghost" size="xs" onClick={clearFilters}>
                  <Filter /> Clear filters
                </Button>
              ) : null}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="behavior-assessments-limit" className="text-[10px] text-[#8698b0]">
                Rows per page
              </Label>
              <Select
                id="behavior-assessments-limit"
                value={limit}
                onChange={(event) => {
                  setLimit(Number(event.target.value));
                  setOffset(0);
                }}
                className="h-8 text-xs"
              >
                {PAGE_SIZES.map((size) => (
                  <option key={size} value={size}>
                    {size} per page
                  </option>
                ))}
              </Select>
            </div>
          </div>

          <AssessmentsData
            key={path}
            path={path}
            offset={offset}
            limit={limit}
            highThreshold={highThreshold}
            hasFilters={hasFilters}
            onClearFilters={clearFilters}
            onInspect={setSelected}
            onOffsetChange={setOffset}
          />
        </CardContent>
      </Card>

      {selected ? (
        <BehaviorAssessmentDialog
          assessment={selected}
          highThreshold={highThreshold}
          onClose={() => setSelected(null)}
        />
      ) : null}
    </>
  );
}

function AssessmentsData({
  path,
  offset,
  limit,
  highThreshold,
  hasFilters,
  onClearFilters,
  onInspect,
  onOffsetChange,
}: {
  path: string;
  offset: number;
  limit: number;
  highThreshold: number;
  hasFilters: boolean;
  onClearFilters: () => void;
  onInspect: (assessment: BehaviorAssessment) => void;
  onOffsetChange: (offset: number) => void;
}) {
  const { data, error, loading, refreshing, reload } = useApiQuery<BehaviorAssessmentsResponse>(path);

  if (loading && !data) {
    return <LoadingRows rows={6} columns={6} />;
  }
  if (error && !data) {
    return <ErrorState message={error} onRetry={reload} compact />;
  }
  if (!data) return null;

  const items = data.items;
  const total = data.total;
  const start = total === 0 || items.length === 0 ? 0 : offset + 1;
  const end = offset + items.length;
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;
  const rangeLabel =
    total === 0
      ? "No assessments"
      : items.length === 0
        ? `No rows on this page · ${formatNumber(total)} total`
        : `Showing ${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(total)} assessment${total === 1 ? "" : "s"}`;

  return (
    <div className="space-y-3">
      {error ? (
        <Callout tone="warning" title="Refresh failed">
          {error} Showing the most recently loaded assessments.
        </Callout>
      ) : null}

      {total === 0 ? (
        hasFilters ? (
          <EmptyState
            icon={ShieldAlert}
            title="No assessments match these filters"
            description="No behavioral assessment matches the selected subject or flagged-only filter. Clear the filters to view every persisted assessment."
            action={
              <Button variant="outline" size="sm" onClick={onClearFilters}>
                Clear filters
              </Button>
            }
            compact
          />
        ) : (
          <EmptyState
            icon={Activity}
            title="No behavioral assessments yet"
            description="Assessments are recorded when live requests from a client with an active baseline are scored by the gateway. Train a baseline for a client with eligible history, then send live traffic through the MCP gateway."
            compact
          />
        )
      ) : items.length === 0 ? (
        <EmptyState
          icon={Activity}
          title="This page is empty"
          description="The assessment log changed while paging. Return to the first page to reload the newest assessments."
          action={
            <Button variant="outline" size="sm" onClick={() => onOffsetChange(0)}>
              Back to first page
            </Button>
          }
          compact
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line/70">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Subject</TableHead>
                <TableHead>Recorded</TableHead>
                <TableHead className="min-w-[150px]">Anomaly score</TableHead>
                <TableHead>Verdict</TableHead>
                <TableHead>Top drivers</TableHead>
                <TableHead className="text-right">Latency</TableHead>
                <TableHead className="text-right">Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((assessment) => {
                const threshold = assessment.threshold ?? 0.55;
                const score = assessment.anomaly_score;
                const high = score !== null && score >= highThreshold;
                return (
                  <TableRow key={assessment.id}>
                    <TableCell className="min-w-[170px]">
                      <p className="truncate text-[11.5px] font-medium text-[#dce7f6]">
                        {assessment.subject_name || assessment.subject_id}
                      </p>
                      <p
                        className="mono mt-0.5 truncate text-[9.5px] text-[#61738b]"
                        title={assessment.subject_id}
                      >
                        {assessment.subject_id}
                      </p>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Timestamp value={assessment.created_at} className="text-[10.5px] text-[#9fb0c6]" />
                      <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                        <RelativeTime value={assessment.created_at} />
                      </p>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="mono text-[11.5px] text-[#dce7f6]">
                          {score !== null ? fixed(score, 3) : "—"}
                        </span>
                        <span className="text-[9.5px] text-[#61738b]">
                          thr {fixed(threshold, 2)}
                        </span>
                      </div>
                      <AnomalyMeter
                        score={score}
                        threshold={threshold}
                        highThreshold={highThreshold}
                        className="mt-1 max-w-[160px]"
                      />
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col items-start gap-1">
                        <Badge tone={assessment.is_anomaly ? "warning" : "success"}>
                          {assessment.is_anomaly ? "flagged" : "within baseline"}
                        </Badge>
                        {high ? <Badge tone="danger">approval recommended</Badge> : null}
                      </div>
                    </TableCell>
                    <TableCell className="max-w-[260px]">
                      <DriverChips drivers={assessmentDrivers(assessment)} max={2} />
                    </TableCell>
                    <TableCell className="mono whitespace-nowrap text-right text-[10.5px] text-[#8698b0]">
                      {assessment.latency_ms !== null ? `${assessment.latency_ms.toFixed(2)} ms` : "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button variant="outline" size="xs" onClick={() => onInspect(assessment)}>
                        Inspect
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[10.5px] text-[#7387a1]">
          {rangeLabel}
          {refreshing ? " · refreshing…" : ""}
        </p>
        <div className="flex items-center gap-1.5">
          <Button
            variant="outline"
            size="xs"
            onClick={() => onOffsetChange(Math.max(0, offset - limit))}
            disabled={!hasPrev}
          >
            <ChevronLeft /> Previous
          </Button>
          <Button
            variant="outline"
            size="xs"
            onClick={() => onOffsetChange(offset + limit)}
            disabled={!hasNext}
          >
            Next <ChevronRight />
          </Button>
        </div>
      </div>
    </div>
  );
}
