"use client";

import { Badge } from "@/components/ui/badge";
import { splitLabel } from "./evaluation-helpers";

/** Label badge for MCPBench-Security scenario labels (malicious / benign). */
export function LabelBadge({ label }: { label: string | null | undefined }) {
  const normalized = (label || "").toLowerCase();
  if (normalized === "malicious") return <Badge tone="danger">malicious</Badge>;
  if (normalized === "benign") return <Badge tone="success">benign</Badge>;
  return <Badge tone="neutral">{label || "unknown"}</Badge>;
}

/** Confusion-matrix outcome badge (TP / FP / FN / TN). */
export function OutcomeBadge({ outcome }: { outcome: string | null | undefined }) {
  const value = (outcome || "").toUpperCase();
  const tone =
    value === "TP" ? "success" : value === "FP" ? "warning" : value === "FN" ? "danger" : "neutral";
  return <Badge tone={tone}>{value || "—"}</Badge>;
}

/** Dataset split chip used in dataset explorers and result tables. */
export function SplitBadge({ split }: { split: string }) {
  const tone = split === "test" ? "violet" : split === "validation" ? "info" : "outline";
  return (
    <Badge tone={tone} className="normal-case tracking-normal">
      {splitLabel(split)}
    </Badge>
  );
}
