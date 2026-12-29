"use client";

import { BookOpen, Database, FileText, Scale, ShieldCheck } from "lucide-react";
import type {
  EvaluationDatasetOverviewInfo,
  EvaluationSplitFilter,
} from "@/lib/types";
import { cn, formatNumber, titleCase } from "@/lib/utils";
import { CopyButton } from "@/components/shared/copy";
import { Badge, DataOriginBadge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { splitLabel } from "./evaluation-helpers";

const SPLIT_KEYS = ["train", "validation", "test"] as const;

export function DatasetDocumentationCard({
  dataset,
  split,
}: {
  dataset: EvaluationDatasetOverviewInfo;
  split: EvaluationSplitFilter;
}) {
  const splitCounts = dataset.split_counts || {};
  const splitLabelCounts = dataset.split_label_counts || {};
  const labelCounts = dataset.label_counts || {};
  const categoryCounts = dataset.category_counts || {};
  const categoryDefinitions = dataset.category_definitions || {};
  const categoryNames = Array.from(
    new Set([...Object.keys(categoryCounts), ...Object.keys(categoryDefinitions)]),
  ).sort();
  const splitNames = Array.from(
    new Set([...SPLIT_KEYS, ...Object.keys(splitCounts), ...Object.keys(splitLabelCounts)]),
  ).filter((name) => name in splitCounts || name in splitLabelCounts);

  return (
    <Card>
      <CardHeader className="flex-col items-stretch gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Database className="h-4 w-4 text-violet-300" />
            Dataset card · {dataset.name} v{dataset.version}
          </CardTitle>
          <CardDescription>
            Versioned, authored benchmark dataset used for every evaluation run. The dataset card records
            provenance, licensing, intended use and limitations alongside the split composition stored for
            this deployment.
          </CardDescription>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <DataOriginBadge origin="evaluation" />
          <Badge tone={dataset.stored ? "success" : "outline"}>
            {dataset.stored ? "stored in database" : "bundled file only"}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5 text-[11px] leading-relaxed text-[#c2cfe0]">
          {dataset.description}
        </p>

        <div className="grid gap-2 lg:grid-cols-2">
          <InfoBox icon={<BookOpen className="h-3.5 w-3.5 text-sky-300" />} title="Intended use" body={dataset.intended_use} />
          <InfoBox
            icon={<ShieldCheck className="h-3.5 w-3.5 text-amber-300" />}
            title="Limitations"
            body={dataset.limitations}
            tone="warning"
          />
        </div>

        <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label="Dataset" value={`${dataset.name}`} hint={`version ${dataset.version}`} />
          <Fact
            label="License"
            value={dataset.license || "—"}
            hint={dataset.license_note || "no license note recorded"}
          />
          <Fact
            label="Split seed"
            value={dataset.seed !== null && dataset.seed !== undefined ? String(dataset.seed) : "—"}
            hint="deterministic train / validation / test assignment"
          />
          <Fact
            label="Scenarios · labels"
            value={`${formatNumber(dataset.scenario_count)} · ${formatNumber(labelCounts.malicious ?? 0)} malicious / ${formatNumber(labelCounts.benign ?? 0)} benign`}
            hint={`source file ${dataset.source_path}`}
          />
          <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2 sm:col-span-2">
            <dt className="flex items-center justify-between gap-2 text-[9px] uppercase tracking-wider text-[#6d7f97]">
              <span>Dataset SHA-256</span>
              <CopyButton value={dataset.dataset_sha256} label="Copy dataset checksum" />
            </dt>
            <dd className="mono mt-1 break-all text-[10.5px] leading-relaxed text-[#d2deed]">
              {dataset.dataset_sha256}
            </dd>
            <p className="mt-1 text-[9.5px] text-[#61738b]">
              Verified by the backend against the bundled dataset file when runs load it.
            </p>
          </div>
          <Fact
            label="Stored dataset record"
            value={
              dataset.stored ? (
                <span className="mono text-[10.5px]">{dataset.dataset_id}</span>
              ) : (
                "Not persisted yet"
              )
            }
            hint={
              dataset.stored
                ? `${formatNumber(dataset.stored_cases)} stored cases · ${formatNumber(
                    dataset.stored_cases_split,
                  )} ${split === "all" ? "in all splits" : `in the ${split} split`}`
                : "Persisted lazily on the first run or dataset explorer load"
            }
          />
          <Fact
            label="Categories"
            value={formatNumber(categoryNames.length)}
            hint="distinct authored scenario categories"
          />
        </dl>

        <div className="grid gap-3 xl:grid-cols-2">
          <section>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <Scale className="h-3.5 w-3.5 text-emerald-300" /> Split composition
            </p>
            <div className="overflow-x-auto rounded-lg border border-line/70">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Split</TableHead>
                    <TableHead className="text-right">Scenarios</TableHead>
                    <TableHead className="text-right">Malicious</TableHead>
                    <TableHead className="text-right">Benign</TableHead>
                    <TableHead>Role</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {splitNames.map((name) => {
                    const counts = splitLabelCounts[name] || {};
                    const total = splitCounts[name] ?? (counts.malicious ?? 0) + (counts.benign ?? 0);
                    return (
                      <TableRow key={name} className={cn(split === name && "bg-sky-500/[0.035]")}>
                        <TableCell className="text-[11px] font-medium text-[#dce7f6]">
                          {splitLabel(name)}
                        </TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatNumber(total)}</TableCell>
                        <TableCell className="mono text-right text-[11px] text-red-300/90">
                          {formatNumber(counts.malicious ?? 0)}
                        </TableCell>
                        <TableCell className="mono text-right text-[11px] text-emerald-300/90">
                          {formatNumber(counts.benign ?? 0)}
                        </TableCell>
                        <TableCell className="text-[10px] text-[#8698b0]">
                          {name === "test"
                            ? "Held-out reporting set"
                            : name === "validation"
                              ? "Protocol and threshold checks"
                              : "Development and coverage"}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                  <TableRow className="bg-white/[0.02]">
                    <TableCell className="text-[11px] font-medium text-[#dce7f6]">All splits</TableCell>
                    <TableCell className="mono text-right text-[11px]">
                      {formatNumber(dataset.scenario_count)}
                    </TableCell>
                    <TableCell className="mono text-right text-[11px] text-red-300/90">
                      {formatNumber(labelCounts.malicious ?? 0)}
                    </TableCell>
                    <TableCell className="mono text-right text-[11px] text-emerald-300/90">
                      {formatNumber(labelCounts.benign ?? 0)}
                    </TableCell>
                    <TableCell className="text-[10px] text-[#8698b0]">
                      Seed {dataset.seed ?? "—"} · license {dataset.license || "—"}
                    </TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </section>

          <section>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <FileText className="h-3.5 w-3.5 text-sky-300" /> Categories &amp; definitions
            </p>
            {categoryNames.length === 0 ? (
              <p className="rounded-md border border-dashed border-line/80 px-3 py-2.5 text-[10.5px] text-muted">
                No category metadata was included in the dataset summary.
              </p>
            ) : (
              <div className="max-h-[300px] space-y-1.5 overflow-y-auto rounded-lg border border-line/70 bg-white/[0.012] p-2.5">
                {categoryNames.map((name) => (
                  <div
                    key={name}
                    className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[11px] font-medium text-[#dce7f6]">
                        {titleCase(name.replace(/_/g, " "))}
                      </p>
                      <span className="mono shrink-0 text-[10px] text-[#9fb0c6]">
                        {formatNumber(categoryCounts[name] ?? 0)} scenario
                        {(categoryCounts[name] ?? 0) === 1 ? "" : "s"}
                      </span>
                    </div>
                    <p className="mt-1 text-[10px] leading-relaxed text-[#8698b0]">
                      {categoryDefinitions[name] || "No category definition recorded."}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        <p className="text-[9.5px] leading-relaxed text-[#5f7189]">
          The dataset is intentionally small and authored for controlled comparison of detection layers; it
          is not a representative sample of production MCP traffic and is never used to train the semantic
          classifier or behavioral baselines. Source: <span className="mono">{dataset.source_path}</span>.
        </p>
      </CardContent>
    </Card>
  );
}

function InfoBox({
  icon,
  title,
  body,
  tone,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
  tone?: "warning";
}) {
  return (
    <div
      className={cn(
        "rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5",
        tone === "warning" && "border-amber-500/20 bg-amber-500/[0.035]",
      )}
    >
      <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#9fb0c6]">
        {icon}
        {title}
      </p>
      <p className="mt-1.5 text-[10.5px] leading-relaxed text-[#c2cfe0]">{body}</p>
    </div>
  );
}

function Fact({
  label,
  value,
  hint,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
}) {
  return (
    <div className="min-w-0 rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className="mt-1 break-words text-[11px] leading-snug text-[#d2deed]">{value}</div>
      {hint ? <div className="mt-1 break-words text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
