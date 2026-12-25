import * as React from "react";
import { AlertTriangle, RefreshCw, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { SkeletonRows } from "@/components/ui/skeleton";

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
  compact,
}: {
  icon?: LucideIcon;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
  compact?: boolean;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center rounded-lg border border-dashed border-line/80 bg-white/[0.012] px-6 text-center",
        compact ? "py-7" : "py-12",
        className,
      )}
    >
      {Icon ? (
        <div className="mb-3 rounded-lg border border-line bg-[#0c1727] p-2.5 text-muted">
          <Icon className="h-5 w-5" />
        </div>
      ) : null}
      <p className="text-sm font-medium text-[#cfdaea]">{title}</p>
      {description ? <p className="mt-1.5 max-w-md text-xs leading-relaxed text-muted">{description}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
  compact,
}: {
  message: string;
  onRetry?: () => void;
  compact?: boolean;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center rounded-lg border border-red-500/20 bg-red-500/[0.045] px-6 text-center",
        compact ? "py-6" : "py-10",
      )}
    >
      <AlertTriangle className="mb-2 h-5 w-5 text-red-400" />
      <p className="text-sm font-medium text-red-200">Unable to load</p>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-red-200/60">{message}</p>
      {onRetry ? (
        <Button variant="outline" size="sm" className="mt-4" onClick={onRetry}>
          <RefreshCw /> Retry
        </Button>
      ) : null}
    </div>
  );
}

export function LoadingRows({ rows = 5, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div className="rounded-lg border border-line/60 p-3">
      <SkeletonRows rows={rows} columns={columns} />
    </div>
  );
}

export function PermissionNotice({ permission }: { permission: string }) {
  return (
    <EmptyState
      icon={AlertTriangle}
      title="Insufficient role permissions"
      description={`Your role does not include the ${permission} permission. Ask an administrator for access. This page does not simulate elevated access.`}
    />
  );
}
