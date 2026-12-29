"use client";

import { BookOpen, Layers, Target } from "lucide-react";
import type {
  EvaluationBaselineCatalogItem,
  EvaluationTargets,
} from "@/lib/types";
import { cn, titleCase } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  baselineColor,
  formatTargetValue,
  targetRequirement,
  TARGET_CHECKS,
} from "./evaluation-helpers";

const FLAGS: Array<{ key: keyof EvaluationBaselineCatalogItem; label: string }> = [
  { key: "uses_rules", label: "Rules" },
  { key: "uses_semantic", label: "Semantic classifier" },
  { key: "uses_policies", label: "Policies" },
  { key: "uses_graph", label: "Graph signals" },
  { key: "uses_behavior", label: "Behavioral analytics" },
];

export function BaselinesCatalogCard({ catalog }: { catalog: EvaluationBaselineCatalogItem[] }) {
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-violet-300" />
            Baselines ({catalog.length})
          </CardTitle>
          <CardDescription>
            Five cumulative configurations isolate the contribution of each detection layer. Every
            baseline maps its findings to a final decision through the production risk engine with the
            default six-factor weights and thresholds.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        {catalog.length === 0 ? (
          <p className="text-[11px] text-muted">No baseline catalog was returned.</p>
        ) : (
          <div className="space-y-2.5">
            {catalog.map((item, index) => (
              <div
                key={item.name}
                className="rounded-lg border border-line/70 bg-white/[0.015] p-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex min-w-0 items-start gap-2">
                    <span className="mono mt-0.5 w-4 shrink-0 text-[10px] text-[#5f7189]">
                      {index + 1}
                    </span>
                    <span
                      className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                      style={{ backgroundColor: baselineColor(item.name) }}
                    />
                    <div className="min-w-0">
                      <p className="text-[12px] font-medium text-[#dce7f6]">{item.display_name}</p>
                      <p className="mono mt-0.5 text-[9.5px] text-[#61738b]">{item.name}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {FLAGS.map((flag) => {
                      const enabled = Boolean(item[flag.key]);
                      return (
                        <Badge
                          key={flag.key}
                          tone={enabled ? "info" : "outline"}
                          className={cn("normal-case tracking-normal", !enabled && "opacity-45")}
                          title={enabled ? `${flag.label}: enabled` : `${flag.label}: not used`}
                        >
                          {flag.label}
                        </Badge>
                      );
                    })}
                  </div>
                </div>
                <p className="mt-2 text-[10.5px] leading-relaxed text-[#9fb0c6]">{item.description}</p>
                {item.components.length > 0 ? (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <span className="text-[9px] uppercase tracking-wider text-[#61738b]">Components</span>
                    {item.components.map((component) => (
                      <span
                        key={component}
                        className="mono rounded bg-white/[0.045] px-1.5 py-0.5 text-[9.5px] text-[#a9bbd2]"
                      >
                        {component}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function MethodologyCard({
  targets,
  methodology,
  notes,
}: {
  targets: EvaluationTargets;
  methodology: Record<string, string>;
  notes: string[];
}) {
  const methodologyEntries = Object.entries(methodology || {});

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Target className="h-4 w-4 text-emerald-300" />
            Proposed targets &amp; methodology
          </CardTitle>
          <CardDescription>
            Proposed research targets for the full MCPGuard pipeline on held-out test data. They are
            goals, not guarantees: measured values are always reported, including when targets are
            missed.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-2 sm:grid-cols-2">
          {TARGET_CHECKS.map((spec) => (
            <div
              key={spec.key}
              className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5"
            >
              <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{spec.label}</p>
              <p className="mono mt-1 text-[15px] font-semibold text-[#dbe6f5]">
                {targetRequirement(spec.key, targets)}
              </p>
              <p className="mt-1 text-[9.5px] leading-relaxed text-[#61738b]">
                {spec.direction === "min" ? "Minimum acceptable value" : "Maximum acceptable value"} ·{" "}
                <span className="mono">
                  {spec.targetKey}={formatTargetValue(spec.key, targets[spec.targetKey])}
                </span>
              </p>
            </div>
          ))}
        </div>

        {methodologyEntries.length > 0 ? (
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <BookOpen className="h-3.5 w-3.5 text-sky-300" /> Methodology
            </p>
            <dl className="mt-2 space-y-2.5 text-[10.5px] leading-relaxed">
              {methodologyEntries.map(([key, value]) => (
                <div key={key} className="grid gap-1 sm:grid-cols-[160px_minmax(0,1fr)] sm:gap-3">
                  <dt className="font-medium text-[#b9c6d8]">{titleCase(key.replace(/_/g, " "))}</dt>
                  <dd className="text-[#9fb0c6]">{value}</dd>
                </div>
              ))}
            </dl>
          </div>
        ) : null}

        {notes.length > 0 ? (
          <div className="rounded-lg border border-amber-500/20 bg-amber-500/[0.045] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-amber-200/90">
              Notes &amp; limitations
            </p>
            <ul className="mt-2 space-y-1.5">
              {notes.map((note, index) => (
                <li key={index} className="flex gap-2 text-[10.5px] leading-relaxed text-[#c2cfe0]">
                  <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-amber-300/70" aria-hidden />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
