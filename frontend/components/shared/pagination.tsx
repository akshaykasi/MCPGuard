"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import type { Pagination as PaginationMeta } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { cn } from "@/lib/utils";

export function PaginationControls({
  pagination,
  onPageChange,
  onPageSizeChange,
  className,
  pageSizes = [10, 25, 50, 100],
}: {
  pagination: PaginationMeta | null | undefined;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  className?: string;
  pageSizes?: number[];
}) {
  if (!pagination) return null;
  const start = pagination.total === 0 ? 0 : (pagination.page - 1) * pagination.page_size + 1;
  const end = Math.min(pagination.page * pagination.page_size, pagination.total);

  return (
    <div className={cn("flex flex-wrap items-center justify-between gap-3 pt-3", className)}>
      <p className="text-[11.5px] text-muted">
        Showing <span className="mono text-[#c2cfe0]">{start}</span>–
        <span className="mono text-[#c2cfe0]">{end}</span> of{" "}
        <span className="mono text-[#c2cfe0]">{pagination.total}</span>
      </p>
      <div className="flex items-center gap-2">
        {onPageSizeChange ? (
          <Select
            aria-label="Rows per page"
            className="h-7 w-[74px] px-2 text-[11px]"
            value={pagination.page_size}
            onChange={(event) => onPageSizeChange(Number(event.target.value))}
          >
            {pageSizes.map((size) => (
              <option key={size} value={size}>
                {size} / page
              </option>
            ))}
          </Select>
        ) : null}
        <Button
          variant="outline"
          size="icon-sm"
          disabled={!pagination.has_previous}
          onClick={() => onPageChange(pagination.page - 1)}
          aria-label="Previous page"
        >
          <ChevronLeft />
        </Button>
        <span className="mono min-w-14 text-center text-[11px] text-muted">
          {pagination.page} / {Math.max(1, pagination.pages)}
        </span>
        <Button
          variant="outline"
          size="icon-sm"
          disabled={!pagination.has_next}
          onClick={() => onPageChange(pagination.page + 1)}
          aria-label="Next page"
        >
          <ChevronRight />
        </Button>
      </div>
    </div>
  );
}
