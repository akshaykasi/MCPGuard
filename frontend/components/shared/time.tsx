"use client";

import { useTicker } from "@/lib/use-api-query";
import { formatDateTime, timeAgo } from "@/lib/utils";

export function RelativeTime({ value, className }: { value: string | null | undefined; className?: string }) {
  useTicker(20_000);
  return (
    <span className={className} title={formatDateTime(value)}>
      {timeAgo(value)}
    </span>
  );
}

export function Timestamp({ value, className }: { value: string | null | undefined; className?: string }) {
  return (
    <span className={className} title={value || undefined}>
      {formatDateTime(value)}
    </span>
  );
}
