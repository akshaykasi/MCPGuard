import { ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

export function Logo({ compact = false, className }: { compact?: boolean; className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <div className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-emerald-400/30 bg-gradient-to-br from-emerald-400/20 to-sky-400/10 shadow-[0_0_24px_-6px_rgba(52,211,153,0.55)]">
        <ShieldCheck className="h-[18px] w-[18px] text-emerald-300" />
        <span className="absolute -right-0.5 -top-0.5 h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]" />
      </div>
      {!compact ? (
        <div className="min-w-0">
          <p className="text-[14px] font-semibold leading-tight tracking-tight text-[#f0f6ff]">
            MCP<span className="text-emerald-300">Guard</span>
          </p>
          <p className="text-[9px] font-medium uppercase tracking-[0.14em] text-[#6d7f97]">
            Security Gateway
          </p>
        </div>
      ) : null}
    </div>
  );
}
