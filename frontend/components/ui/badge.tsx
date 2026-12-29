import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wide leading-4 whitespace-nowrap",
  {
    variants: {
      tone: {
        neutral: "border-[#2a3a52] bg-[#162237] text-[#a8b7cc]",
        success: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
        info: "border-sky-500/25 bg-sky-500/10 text-sky-300",
        warning: "border-amber-500/25 bg-amber-500/10 text-amber-300",
        danger: "border-red-500/25 bg-red-500/10 text-red-300",
        critical: "border-rose-500/35 bg-rose-500/15 text-rose-300",
        violet: "border-violet-500/25 bg-violet-500/10 text-violet-300",
        outline: "border-line bg-transparent text-muted",
      },
    },
    defaultVariants: { tone: "neutral" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, tone, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

const decisionTone = {
  allow: "success",
  block: "danger",
  require_approval: "warning",
} as const;

export function DecisionBadge({ decision }: { decision: string | null | undefined }) {
  if (!decision) return <Badge tone="outline">unknown</Badge>;
  return (
    <Badge tone={decisionTone[decision as keyof typeof decisionTone] || "neutral"}>
      {decision.replace(/_/g, " ")}
    </Badge>
  );
}

const riskTones = {
  low: "success",
  medium: "warning",
  high: "danger",
  critical: "critical",
} as const;

export function RiskBadge({ level, score }: { level: string | null | undefined; score?: number | null }) {
  if (!level) return <Badge tone="outline">—</Badge>;
  return (
    <Badge tone={riskTones[level as keyof typeof riskTones] || "neutral"}>
      {level}
      {score !== undefined && score !== null ? <span className="mono opacity-80">{score}</span> : null}
    </Badge>
  );
}

const severityTones = {
  low: "success",
  medium: "warning",
  high: "danger",
  critical: "critical",
} as const;

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!severity) return <Badge tone="outline">—</Badge>;
  return <Badge tone={severityTones[severity as keyof typeof severityTones] || "neutral"}>{severity}</Badge>;
}

const statusTones: Record<string, "success" | "info" | "warning" | "danger" | "neutral" | "violet"> = {
  trusted: "success",
  enabled: "success",
  active: "success",
  approved: "success",
  passed: "success",
  healthy: "success",
  available: "success",
  completed: "success",
  trained: "success",
  up_to_date: "success",
  open: "danger",
  blocked: "danger",
  untrusted: "danger",
  failed: "danger",
  error: "danger",
  unreachable: "danger",
  pending: "warning",
  require_approval: "warning",
  cold_start: "warning",
  insufficient_events: "warning",
  degraded: "warning",
  investigating: "info",
  contained: "violet",
  running: "info",
  acknowledged: "info",
  resolved: "success",
  false_positive: "neutral",
  expired: "neutral",
  consumed: "violet",
  closed: "neutral",
  disabled: "neutral",
  not_trained: "neutral",
  unprofiled: "neutral",
  unavailable: "neutral",
  skipped: "neutral",
  unknown: "neutral",
};

export function StatusBadge({ status, label }: { status: string | null | undefined; label?: string }) {
  if (!status) return <Badge tone="outline">unknown</Badge>;
  return (
    <Badge tone={statusTones[status] || "neutral"}>
      {label || status.replace(/_/g, " ")}
    </Badge>
  );
}

export function DataOriginBadge({ origin }: { origin: string | null | undefined }) {
  if (origin === "live") {
    return (
      <Badge tone="success" className="gap-1.5">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
        Live
      </Badge>
    );
  }
  if (origin === "security_lab") {
    return <Badge tone="violet">Synthetic lab</Badge>;
  }
  if (origin === "evaluation") {
    return <Badge tone="info">Evaluation</Badge>;
  }
  if (origin === "benchmark") {
    return <Badge tone="info">Benchmark</Badge>;
  }
  if (origin === "demo") return <Badge tone="warning">Demo</Badge>;
  return <Badge tone="outline">{origin || "unknown"}</Badge>;
}

export { badgeVariants };
