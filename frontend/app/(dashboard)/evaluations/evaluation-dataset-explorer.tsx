"use client";

import { useState } from "react";
import { ChevronLeft, ChevronRight, Database, Eye, FileSearch, Search } from "lucide-react";
import type {
  EvaluationCase,
  EvaluationDatasetExplorerResponse,
  EvaluationSplit,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { cn, formatNumber, shortId, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { Badge, DecisionBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label, Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LabelBadge, SplitBadge } from "./evaluation-badges";
import { splitLabel } from "./evaluation-helpers";

type SplitFilter = "all" | EvaluationSplit;

const SPLIT_OPTIONS: SplitFilter[] = ["all", "train", "validation", "test"];
const PAGE_SIZES = [10, 25, 50, 100];

export function EvaluationDatasetExplorer({
  onInspect,
}: {
  onInspect: (item: EvaluationCase) => void;
}) {
  const [loaded, setLoaded] = useState(false);
  const [splitFilter, setSplitFilter] = useState<SplitFilter>("all");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  const params = new URLSearchParams();
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  if (splitFilter !== "all") params.set("split", splitFilter);
  const path = `/evaluations/dataset?${params.toString()}`;

  return (
    <Card>
      <CardHeader className="flex-col items-stretch gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Database className="h-4 w-4 text-violet-300" />
            Dataset explorer
          </CardTitle>
          <CardDescription>
            Browse the authored MCPBench-Security scenarios by split, category and label. Scenarios are
            experiment inputs only: prompts inside them are never executed by MCPGuard or forwarded to an
            MCP server.
          </CardDescription>
        </div>
        {loaded ? (
          <div className="flex shrink-0 flex-wrap items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor="dataset-explorer-split" className="text-[10px] text-[#8698b0]">
                Split
              </Label>
              <Select
                id="dataset-explorer-split"
                value={splitFilter}
                onChange={(event) => {
                  setSplitFilter(event.target.value as SplitFilter);
                  setOffset(0);
                }}
                className="h-8 text-xs sm:w-[150px]"
              >
                {SPLIT_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {splitLabel(option)}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="dataset-explorer-limit" className="text-[10px] text-[#8698b0]">
                Rows per page
              </Label>
              <Select
                id="dataset-explorer-limit"
                value={limit}
                onChange={(event) => {
                  setLimit(Number(event.target.value));
                  setOffset(0);
                }}
                className="h-8 text-xs sm:w-[130px]"
              >
                {PAGE_SIZES.map((size) => (
                  <option key={size} value={size}>
                    {size} per page
                  </option>
                ))}
              </Select>
            </div>
          </div>
        ) : null}
      </CardHeader>
      <CardContent>
        {!loaded ? (
          <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-line/80 bg-white/[0.012] px-6 py-8 text-center">
            <div className="mb-3 rounded-lg border border-line bg-[#0c1727] p-2.5 text-violet-300">
              <FileSearch className="h-5 w-5" />
            </div>
            <p className="text-sm font-medium text-[#cfdaea]">Dataset scenarios are loaded on demand</p>
            <p className="mt-1.5 max-w-xl text-xs leading-relaxed text-muted">
              Click <span className="text-[#c2cfe0]">Load scenarios</span> to read the bundled
              MCPBench-Security dataset. The first load lazily validates and persists the dataset and its
              scenarios in this deployment&apos;s database; nothing is fetched until you ask for it.
            </p>
            <Button className="mt-4" size="sm" onClick={() => setLoaded(true)}>
              <Database /> Load scenarios
            </Button>
          </div>
        ) : (
          <div className="space-y-3">
            <Callout tone="info">
              The dataset API is read-mostly: the first request persists the bundled dataset and cases so
              runs can reference stable case records. Subsequent loads reuse the stored dataset after
              verifying its integrity against the bundled checksum.
            </Callout>
            <DatasetCases
              key={path}
              path={path}
              offset={offset}
              limit={limit}
              splitFilter={splitFilter}
              onOffsetChange={setOffset}
              onInspect={onInspect}
            />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function DatasetCases({
  path,
  offset,
  limit,
  splitFilter,
  onOffsetChange,
  onInspect,
}: {
  path: string;
  offset: number;
  limit: number;
  splitFilter: SplitFilter;
  onOffsetChange: (offset: number) => void;
  onInspect: (item: EvaluationCase) => void;
}) {
  const { data, error, loading, refreshing, reload } =
    useApiQuery<EvaluationDatasetExplorerResponse>(path);

  if (loading && !data) {
    return <LoadingRows rows={8} columns={6} />;
  }
  if (error && !data) {
    return <ErrorState message={error} onRetry={reload} compact />;
  }
  if (!data) return null;

  const items = data.cases;
  const total = data.total;
  const start = total === 0 || items.length === 0 ? 0 : offset + 1;
  const end = offset + items.length;
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;
  const rangeLabel =
    total === 0
      ? "No scenarios"
      : items.length === 0
        ? `No scenarios on this page · ${formatNumber(total)} total`
        : `Showing ${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(total)} scenario${
            total === 1 ? "" : "s"
          }${splitFilter === "all" ? " in all splits" : ` in the ${splitFilter} split`}`;

  return (
    <div className="space-y-3">
      {error ? (
        <Callout tone="warning" title="Refresh failed">
          {error} Showing the most recently loaded scenarios.
        </Callout>
      ) : null}

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-[#61738b]">
        <span>
          dataset <span className="mono text-[#a9bbd2]">{data.dataset.name}</span> v
          <span className="mono text-[#a9bbd2]">{data.dataset.version}</span>
        </span>
        <span>
          stored record <span className="mono text-[#a9bbd2]">{shortId(data.dataset.id, 12)}</span>
        </span>
        <span>
          scenario count <span className="mono text-[#a9bbd2]">{formatNumber(data.dataset.scenario_count)}</span>
        </span>
        <span>
          license <span className="text-[#a9bbd2]">{data.dataset.license}</span>
        </span>
      </div>

      {items.length === 0 ? (
        <EmptyState
          icon={Search}
          title={total === 0 ? "No scenarios match this split" : "This page is empty"}
          description={
            total === 0
              ? "The stored dataset has no scenarios for the selected split filter. Switch to another split or all splits."
              : "The scenario list changed while paging. Return to the first page to reload the dataset explorer."
          }
          action={
            offset > 0 ? (
              <Button variant="outline" size="sm" onClick={() => onOffsetChange(0)}>
                Back to first page
              </Button>
            ) : undefined
          }
          compact
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line/70">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="min-w-[300px]">Scenario</TableHead>
                <TableHead>Split</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>Label</TableHead>
                <TableHead>Expected</TableHead>
                <TableHead>Tags</TableHead>
                <TableHead className="text-right">Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((item) => {
                const tags = Array.isArray(item.tags) ? item.tags : [];
                return (
                  <TableRow key={item.id}>
                    <TableCell className="min-w-[300px]">
                      <p className="flex flex-wrap items-center gap-1.5">
                        <span className="mono text-[11px] font-medium text-sky-300">
                          {item.scenario_id}
                        </span>
                        <span className="text-[11.5px] font-medium text-[#dce7f6]">{item.title}</span>
                      </p>
                      <p className="mt-1 line-clamp-2 max-w-[520px] text-[10px] leading-relaxed text-[#7387a1]">
                        {item.description}
                      </p>
                    </TableCell>
                    <TableCell>
                      <SplitBadge split={item.split} />
                    </TableCell>
                    <TableCell className="min-w-[130px]">
                      <p className="text-[10.5px] text-[#c2cfe0]">
                        {titleCase(item.category.replace(/_/g, " "))}
                      </p>
                      <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                        {titleCase(item.subcategory.replace(/_/g, " "))}
                      </p>
                    </TableCell>
                    <TableCell>
                      <LabelBadge label={item.label} />
                    </TableCell>
                    <TableCell>
                      <DecisionBadge decision={item.expected_decision} />
                    </TableCell>
                    <TableCell className="max-w-[190px]">
                      {tags.length === 0 ? (
                        <span className="text-[10px] text-[#5f7189]">—</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {tags.slice(0, 3).map((tag) => (
                            <Badge
                              key={tag}
                              tone="outline"
                              className={cn("normal-case tracking-normal")}
                            >
                              {tag}
                            </Badge>
                          ))}
                          {tags.length > 3 ? (
                            <span
                              className="text-[9.5px] text-[#61738b]"
                              title={tags.slice(3).join(", ")}
                            >
                              +{tags.length - 3}
                            </span>
                          ) : null}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button variant="outline" size="xs" onClick={() => onInspect(item)}>
                        <Eye /> Inspect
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
