"use client";

import { BrainCircuit, Info } from "lucide-react";
import type { SemanticClassifierMetrics, SemanticModelInfo } from "@/lib/types";
import { cn, formatDateTime, formatNumber, formatRate } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { IntegrityBadge } from "./integrity-badge";

const SPLIT_ORDER = ["train", "validation", "test", "validation_threshold_selection"];

function splitLabel(key: string) {
  return key
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function featureText(item: Record<string, unknown> | string): string {
  if (typeof item === "string") return item;
  const name =
    (typeof item.feature === "string" && item.feature) ||
    (typeof item.name === "string" && item.name) ||
    (typeof item.token === "string" && item.token) ||
    (typeof item.term === "string" && item.term) ||
    "";
  const weight =
    typeof item.weight === "number"
      ? item.weight
      : typeof item.coefficient === "number"
        ? item.coefficient
        : typeof item.importance === "number"
          ? item.importance
          : null;
  if (name && weight !== null) return `${name} (${weight >= 0 ? "+" : ""}${weight.toFixed(3)})`;
  if (name) return name;
  return JSON.stringify(item);
}

export function SemanticClassifierCard({ semantic }: { semantic: SemanticModelInfo }) {
  const metricKeys = [
    ...SPLIT_ORDER.filter((key) => key in semantic.metrics),
    ...Object.keys(semantic.metrics).filter((key) => !SPLIT_ORDER.includes(key)),
  ];
  const version = semantic.model_version || semantic.version;
  const artifactOk = semantic.artifact.sha256_matches === true;

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <BrainCircuit className="h-4 w-4 text-sky-300" />
            {semantic.name}
            <span className="mono text-[11px] font-normal text-[#7387a1]">
              {version ? `v${version}` : "unversioned"}
            </span>
          </CardTitle>
          <CardDescription>
            Local TF-IDF + linear semantic prompt-injection classifier. It emits probabilistic evidence as{" "}
            <span className="mono">{semantic.detector_rule_id}</span>; lexical rules stay active alongside it.
          </CardDescription>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          <StatusBadge status={semantic.status} />
          <IntegrityBadge matches={semantic.artifact.sha256_matches} />
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {!semantic.available ? (
          <Callout tone="danger" title="Classifier artifact unavailable">
            {semantic.load_error || "The classifier artifact could not be loaded. Detection falls back to lexical rules only; no semantic score is produced."}
          </Callout>
        ) : null}
        {semantic.available && semantic.artifact.sha256_matches === false ? (
          <Callout tone="warning" title="Artifact checksum mismatch">
            The file on disk does not match the registered SHA-256 expected by the backend. Investigate before
            relying on semantic findings from this deployment.
          </Callout>
        ) : null}

        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          <Fact label="Model version" value={version || "—"} mono />
          <Fact label="Decision threshold" value={semantic.threshold === null ? "—" : String(semantic.threshold)} />
          <Fact
            label="High-confidence threshold"
            value={String(semantic.high_confidence_threshold)}
            hint="SEM-001 escalates to require_approval at or above this score; it never blocks autonomously."
          />
          <Fact label="Detector rule" value={semantic.detector_rule_id} mono />
          <Fact label="Trained at" value={formatDateTime(semantic.trained_at)} />
          <Fact label="Training seed" value={semantic.seed === null ? "—" : String(semantic.seed)} />
        </div>

        <div className="grid gap-2.5 lg:grid-cols-2">
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Action policy</p>
            <p className="mt-1.5 text-[11px] leading-relaxed text-[#c2cfe0]">{semantic.action_policy}</p>
          </div>
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              Artifact integrity
            </p>
            <p className="mono mt-1.5 break-all text-[10.5px] text-[#a9bbd2]">{semantic.artifact.path}</p>
            <div className="mt-2 space-y-1 text-[10px] leading-relaxed text-[#6d7f97]">
              <p className="break-all">
                actual sha256: <span className="mono text-[#9fb0c6]">{semantic.artifact.sha256 || "—"}</span>
              </p>
              <p className="break-all">
                expected sha256:{" "}
                <span className="mono text-[#9fb0c6]">{semantic.artifact.expected_sha256 || "—"}</span>
              </p>
            </div>
            {!artifactOk && semantic.available ? (
              <p className="mt-1.5 text-[10px] text-amber-200/80">
                Checksum could not be confirmed as matching.
              </p>
            ) : null}
          </div>
        </div>

        <div>
          <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            Reported metrics
          </p>
          {metricKeys.length === 0 ? (
            <p className="rounded-md border border-line/70 bg-white/[0.012] px-3 py-2 text-[11px] text-muted">
              No training metrics were recorded with this artifact.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Split</TableHead>
                    <TableHead className="text-right">n</TableHead>
                    <TableHead className="text-right">Accuracy</TableHead>
                    <TableHead className="text-right">Precision</TableHead>
                    <TableHead className="text-right">Recall</TableHead>
                    <TableHead className="text-right">F1</TableHead>
                    <TableHead className="text-right">FPR</TableHead>
                    <TableHead className="text-right">FNR</TableHead>
                    <TableHead className="text-right">TP / FP / FN / TN</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {metricKeys.map((key) => {
                    const row: SemanticClassifierMetrics = semantic.metrics[key] || {};
                    return (
                      <TableRow key={key}>
                        <TableCell className="whitespace-nowrap text-[11.5px] font-medium text-[#dce7f6]">
                          {splitLabel(key)}
                          {key === "test" ? (
                            <Badge tone="info" className="ml-2 normal-case tracking-normal">
                              held-out
                            </Badge>
                          ) : null}
                        </TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatNumber(row.n)}</TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatRate(row.accuracy)}</TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatRate(row.precision)}</TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatRate(row.recall)}</TableCell>
                        <TableCell className="mono text-right text-[11px]">{formatRate(row.f1)}</TableCell>
                        <TableCell className="mono text-right text-[11px]">
                          {formatRate(row.false_positive_rate)}
                        </TableCell>
                        <TableCell className="mono text-right text-[11px]">
                          {formatRate(row.false_negative_rate)}
                        </TableCell>
                        <TableCell className="mono whitespace-nowrap text-right text-[10.5px] text-[#9fb0c6]">
                          {row.tp ?? "—"} / {row.fp ?? "—"} / {row.fn ?? "—"} / {row.tn ?? "—"}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
          <p className="mt-2 text-[9.5px] leading-relaxed text-[#5f7189]">
            Values are reported exactly as stored in the classifier artifact metadata. Threshold selection uses the
            validation split; the test split is held out. Metrics describe the authored synthetic dataset, not
            production traffic.
          </p>
        </div>

        {semantic.informative_positive_features.length > 0 ||
        semantic.informative_negative_features.length > 0 ? (
          <div className="grid gap-2.5 lg:grid-cols-2">
            <FeatureList
              title="Most informative positive features"
              tone="danger"
              items={semantic.informative_positive_features}
            />
            <FeatureList
              title="Most informative negative features"
              tone="success"
              items={semantic.informative_negative_features}
            />
          </div>
        ) : null}

        {semantic.notes.length ? (
          <ul className="space-y-1.5 rounded-md border border-line/70 bg-white/[0.012] px-3 py-2 text-[10px] leading-relaxed text-[#6d7f97]">
            {semantic.notes.map((note) => (
              <li key={note} className="flex gap-1.5">
                <Info className="mt-0.5 h-3 w-3 shrink-0 text-[#5f7189]" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        ) : null}
      </CardContent>
    </Card>
  );
}

function Fact({
  label,
  value,
  hint,
  mono,
}: {
  label: string;
  value: string;
  hint?: string;
  mono?: boolean;
}) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[11.5px] text-[#d2deed]", mono && "mono")}>{value}</p>
      {hint ? <p className="mt-1 text-[9.5px] leading-relaxed text-[#61738b]">{hint}</p> : null}
    </div>
  );
}

function FeatureList({
  title,
  items,
  tone,
}: {
  title: string;
  items: Array<Record<string, unknown> | string>;
  tone: "danger" | "success";
}) {
  return (
    <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
      <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">{title}</p>
      {items.length === 0 ? (
        <p className="mt-1.5 text-[10.5px] text-muted">Not reported.</p>
      ) : (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {items.slice(0, 20).map((item, index) => (
            <Badge
              key={`${featureText(item)}-${index}`}
              tone={tone}
              className="normal-case tracking-normal"
            >
              {featureText(item)}
            </Badge>
          ))}
        </div>
      )}
      <p className="mt-2 text-[9.5px] leading-relaxed text-[#5f7189]">
        Weighted linear-model indicators reported by the artifact; they explain model behaviour on the synthetic
        training corpus and are not a complete account of prompt injection.
      </p>
    </div>
  );
}
