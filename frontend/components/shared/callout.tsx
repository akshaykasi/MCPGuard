"use client";

import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const tones = {
  info: {
    wrap: "border-sky-500/20 bg-sky-500/[0.055] text-sky-100/90",
    icon: "text-sky-300",
    Icon: Info,
  },
  success: {
    wrap: "border-emerald-500/20 bg-emerald-500/[0.055] text-emerald-100/90",
    icon: "text-emerald-300",
    Icon: CheckCircle2,
  },
  warning: {
    wrap: "border-amber-500/20 bg-amber-500/[0.06] text-amber-100/90",
    icon: "text-amber-300",
    Icon: AlertTriangle,
  },
  danger: {
    wrap: "border-red-500/20 bg-red-500/[0.06] text-red-100/90",
    icon: "text-red-300",
    Icon: ShieldAlert,
  },
} as const;

export function Callout({
  tone = "info",
  title,
  children,
  className,
  icon,
}: {
  tone?: keyof typeof tones;
  title?: string;
  children?: ReactNode;
  className?: string;
  icon?: ReactNode;
}) {
  const config = tones[tone];
  const Icon = config.Icon;
  return (
    <div className={cn("flex gap-3 rounded-lg border px-3.5 py-2.5", config.wrap, className)}>
      <span className={cn("mt-0.5 shrink-0", config.icon)}>{icon || <Icon className="h-4 w-4" />}</span>
      <div className="min-w-0 text-[11.5px] leading-relaxed">
        {title ? <p className="font-medium text-foreground">{title}</p> : null}
        {children ? <div className={cn("text-[#a9bad0]", title && "mt-0.5")}>{children}</div> : null}
      </div>
    </div>
  );
}
