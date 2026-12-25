"use client";

import { useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn, prettyJson } from "@/lib/utils";

export function CopyButton({
  value,
  label = "Copy",
  size = "icon-xs",
  className,
}: {
  value: string;
  label?: string;
  size?: "xs" | "sm" | "icon-xs" | "icon-sm";
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };
  const iconOnly = size.startsWith("icon");
  return (
    <Button
      variant="ghost"
      size={size}
      onClick={() => void copy()}
      className={cn(iconOnly ? "" : "gap-1.5", className)}
      title={copied ? "Copied" : label}
    >
      {copied ? <Check className="text-emerald-300" /> : <Copy />}
      {!iconOnly ? <span>{copied ? "Copied" : label}</span> : null}
    </Button>
  );
}

export function JsonBlock({
  value,
  className,
  maxHeight = 320,
  actions,
}: {
  value: unknown;
  className?: string;
  maxHeight?: number;
  actions?: ReactNode;
}) {
  const text = typeof value === "string" ? value : prettyJson(value);
  return (
    <div className={cn("relative overflow-hidden rounded-lg border border-line bg-[#070e18]", className)}>
      <div className="absolute right-1.5 top-1.5 z-10 flex items-center gap-1">
        {actions}
        <CopyButton value={text} />
      </div>
      <pre
        className="mono overflow-auto p-3 pr-12 text-[11px] leading-relaxed text-[#a9bbd2]"
        style={{ maxHeight }}
      >
        {text}
      </pre>
    </div>
  );
}

export function CodeChip({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <code className={cn("mono rounded bg-white/[0.055] px-1.5 py-0.5 text-[11px] text-[#c3d1e4]", className)}>
      {children}
    </code>
  );
}
