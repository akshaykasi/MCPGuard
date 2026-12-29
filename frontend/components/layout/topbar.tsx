"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Bell, ChevronRight, LogOut, Menu, Settings, ShieldCheck, UserRound } from "lucide-react";
import { useState } from "react";
import { useAuth } from "@/lib/auth-context";
import { useApiQuery } from "@/lib/use-api-query";
import { formatNumber, initials, titleCase } from "@/lib/utils";
import { LiveIndicator } from "@/components/shared/live-indicator";
import { ApprovalsDialog } from "@/components/layout/approvals-dialog";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

export const PAGE_META: Record<string, { section: string; title: string }> = {
  "/overview": { section: "Operations", title: "Overview" },
  "/traffic": { section: "Operations", title: "Live Traffic" },
  "/graph": { section: "Operations", title: "Threat Graph" },
  "/behavior": { section: "Operations", title: "Agent Behavior" },
  "/threats": { section: "Operations", title: "Threat Intelligence" },
  "/servers": { section: "Inventory", title: "MCP Servers" },
  "/tools": { section: "Inventory", title: "Tool Permissions" },
  "/policies": { section: "Enforcement", title: "Policies" },
  "/approvals": { section: "Enforcement", title: "Approvals" },
  "/incidents": { section: "Enforcement", title: "Incidents" },
  "/incidents/": { section: "Enforcement", title: "Incident investigation" },
  "/audit": { section: "Enforcement", title: "Audit Logs" },
  "/lab": { section: "Research", title: "Security Lab" },
  "/evaluations": { section: "Research", title: "Evaluation Lab" },
  "/research": { section: "Research", title: "Research Analytics" },
  "/reports": { section: "Governance", title: "Reports" },
  "/models": { section: "Governance", title: "Models" },
  "/settings": { section: "Governance", title: "Settings" },
};

export function resolvePageMeta(pathname: string): { section: string; title: string } {
  if (PAGE_META[pathname]) return PAGE_META[pathname];
  const match = Object.keys(PAGE_META)
    .filter((key) => key.endsWith("/") && pathname.startsWith(key))
    .sort((a, b) => b.length - a.length)[0];
  if (match) return PAGE_META[match];
  return { section: "MCPGuard", title: "Console" };
}

export function Topbar({ onOpenMobileNav }: { onOpenMobileNav: () => void }) {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [approvalsOpen, setApprovalsOpen] = useState(false);
  const { data: approvalSummary, reload: reloadApprovals } = useApiQuery<{
    pending: number;
    oldest_pending_at: string | null;
  }>(user ? "/approvals/summary" : null, { pollMs: 30_000 });
  const meta = resolvePageMeta(pathname);
  const pending = approvalSummary?.pending || 0;

  return (
    <>
      <header className="sticky top-0 z-30 flex h-[58px] items-center justify-between gap-3 border-b border-line/70 bg-[#060b13]/88 px-3 backdrop-blur-md sm:px-5">
        <div className="flex min-w-0 items-center gap-2.5">
          <Button variant="ghost" size="icon-sm" className="lg:hidden" onClick={onOpenMobileNav} aria-label="Open navigation">
            <Menu />
          </Button>
          <div className="hidden items-center gap-1.5 text-[10.5px] text-[#6d7f97] sm:flex">
            <span>{meta.section}</span>
            <ChevronRight className="h-3 w-3" />
            <span className="text-[#a9b8cc]">{meta.title}</span>
          </div>
          <span className="sm:hidden text-xs font-medium text-[#c6d3e4]">{meta.title}</span>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2">
          <LiveIndicator />
          <span className="mx-0.5 hidden h-5 w-px bg-line sm:block" />
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                variant="ghost"
                size="icon-sm"
                className="relative"
                onClick={() => setApprovalsOpen(true)}
                aria-label={`Pending approvals${pending ? `: ${pending}` : ""}`}
              >
                <Bell />
                {pending > 0 ? (
                  <span className="mono absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full border border-[#0b1422] bg-amber-400 px-1 text-[9px] font-bold leading-none text-[#241a02]">
                    {pending > 99 ? "99+" : pending}
                  </span>
                ) : null}
              </Button>
            </TooltipTrigger>
            <TooltipContent>{pending ? `${formatNumber(pending)} pending human approvals` : "No pending approvals"}</TooltipContent>
          </Tooltip>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className="flex items-center gap-2 rounded-lg border border-transparent py-1 pl-1 pr-1.5 text-left transition-colors hover:border-line hover:bg-white/[0.035]"
                aria-label="Account menu"
              >
                <span className="flex h-7 w-7 items-center justify-center rounded-md border border-emerald-500/25 bg-emerald-500/10 text-[10.5px] font-semibold text-emerald-200">
                  {initials(user?.full_name || user?.email || "MG")}
                </span>
                <span className="hidden min-w-0 sm:block">
                  <span className="block max-w-36 truncate text-[11.5px] font-medium leading-tight text-[#dbe6f5]">
                    {user?.full_name || user?.email}
                  </span>
                  <span className="block text-[9.5px] leading-tight text-[#6d7f97]">
                    {titleCase(user?.role)}
                  </span>
                </span>
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60">
              <DropdownMenuLabel>Signed in</DropdownMenuLabel>
              <div className="px-2.5 pb-2">
                <p className="truncate text-[12px] text-[#dbe6f5]">{user?.email}</p>
                <p className="mt-0.5 flex items-center gap-1 text-[10px] text-muted">
                  <ShieldCheck className="h-3 w-3 text-emerald-400" />
                  {titleCase(user?.role)} · {user?.permissions.includes("*") ? "full access" : `${user?.permissions.length || 0} permissions`}
                </p>
              </div>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link href="/settings">
                  <Settings /> Settings
                </Link>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link href="/approvals">
                  <UserRound /> Approval queue
                </Link>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onSelect={() => void logout()}
                className="text-red-300 focus:text-red-200"
              >
                <LogOut /> Sign out
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>

      <ApprovalsDialog
        open={approvalsOpen}
        onOpenChange={(open) => {
          setApprovalsOpen(open);
          if (!open) reloadApprovals();
        }}
      />
    </>
  );
}
