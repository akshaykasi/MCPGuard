"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  BookOpen,
  BrainCircuit,
  ChevronsLeft,
  ChevronsRight,
  ClipboardList,
  Database,
  FileBarChart,
  FileText,
  FlaskConical,
  Inbox,
  Layers,
  LayoutDashboard,
  Network,
  Radio,
  Scale,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  Wrench,
  X,
} from "lucide-react";
import { Logo } from "@/components/layout/logo";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useApiQuery } from "@/lib/use-api-query";
import type { HealthResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

export const NAV_GROUPS = [
  {
    label: "Operations",
    items: [
      { href: "/overview", label: "Overview", icon: LayoutDashboard },
      { href: "/traffic", label: "Live Traffic", icon: Radio },
      { href: "/graph", label: "Threat Graph", icon: Network },
      { href: "/behavior", label: "Agent Behavior", icon: BrainCircuit },
      { href: "/threats", label: "Threat Intelligence", icon: ShieldAlert },
    ],
  },
  {
    label: "Inventory",
    items: [
      { href: "/servers", label: "MCP Servers", icon: Server },
      { href: "/tools", label: "Tool Permissions", icon: Wrench },
    ],
  },
  {
    label: "Enforcement",
    items: [
      { href: "/policies", label: "Policies", icon: Scale },
      { href: "/approvals", label: "Approvals", icon: Inbox },
      { href: "/incidents", label: "Incidents", icon: ClipboardList },
      { href: "/audit", label: "Audit Logs", icon: ScrollText },
    ],
  },
  {
    label: "Research",
    items: [
      { href: "/lab", label: "Security Lab", icon: FlaskConical },
      { href: "/evaluations", label: "Evaluation Lab", icon: FileBarChart },
      { href: "/research", label: "Research Analytics", icon: BarChart3 },
    ],
  },
  {
    label: "Governance",
    items: [
      { href: "/reports", label: "Reports", icon: FileText },
      { href: "/models", label: "Models", icon: Layers },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
] as const;

export function Sidebar({
  collapsed,
  onToggle,
  mobile = false,
  onNavigate,
}: {
  collapsed: boolean;
  onToggle: () => void;
  mobile?: boolean;
  onNavigate?: () => void;
}) {
  const pathname = usePathname();
  const { data: health } = useApiQuery<HealthResponse>("/health", { pollMs: 30_000 });

  const isActive = (href: string) =>
    href === "/overview"
      ? pathname === "/overview"
      : pathname === href || pathname.startsWith(`${href}/`);

  return (
    <aside
      className={cn(
        "flex h-full flex-col border-r border-line/70 bg-[#070d17]/96",
        mobile ? "w-[268px]" : collapsed ? "w-[72px]" : "w-[252px]",
      )}
    >
      <div className={cn("flex h-[58px] shrink-0 items-center border-b border-line/60", collapsed && !mobile ? "justify-center px-2" : "justify-between px-4")}>
        <Link href="/overview" onClick={onNavigate} aria-label="MCPGuard overview">
          <Logo compact={collapsed && !mobile} />
        </Link>
        {mobile ? (
          <button
            type="button"
            onClick={onNavigate}
            className="rounded-md p-1.5 text-muted hover:bg-white/5 hover:text-foreground"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        ) : null}
      </div>

      <nav className="no-scrollbar flex-1 overflow-y-auto px-2.5 py-4">
        {NAV_GROUPS.map((group, groupIndex) => (
          <div key={group.label} className={cn(groupIndex > 0 && "mt-5")}>
            {!collapsed || mobile ? (
              <p className="mb-1.5 px-2 text-[9px] font-semibold uppercase tracking-[0.16em] text-[#596b83]">
                {group.label}
              </p>
            ) : (
              <div className="mx-auto mb-2 h-px w-6 bg-line/70" />
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active = isActive(item.href);
                const Icon = item.icon;
                const link = (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={onNavigate}
                    className={cn(
                      "group relative flex h-[34px] items-center gap-2.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors",
                      active
                        ? "border border-emerald-500/15 bg-emerald-500/[0.085] text-emerald-200"
                        : "border border-transparent text-[#93a3b9] hover:bg-white/[0.035] hover:text-[#dbe6f5]",
                      collapsed && !mobile && "justify-center px-0",
                    )}
                  >
                    {active ? (
                      <span className="absolute -left-2.5 h-4 w-0.5 rounded-r bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.8)]" />
                    ) : null}
                    <Icon className={cn("h-[15px] w-[15px] shrink-0", active ? "text-emerald-300" : "text-[#75869d] group-hover:text-[#b7c6da]")} />
                    {!collapsed || mobile ? <span className="truncate">{item.label}</span> : null}
                  </Link>
                );
                if (collapsed && !mobile) {
                  return (
                    <Tooltip key={item.href}>
                      <TooltipTrigger asChild>{link}</TooltipTrigger>
                      <TooltipContent side="right">{item.label}</TooltipContent>
                    </Tooltip>
                  );
                }
                return link;
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="shrink-0 border-t border-line/60 px-2.5 py-3">
        {collapsed && !mobile ? (
          <Tooltip>
            <TooltipTrigger asChild>
              <div className="mx-auto flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-white/[0.025]">
                <Activity className={cn("h-4 w-4", health?.status === "ok" ? "text-emerald-300" : "text-amber-300")} />
              </div>
            </TooltipTrigger>
            <TooltipContent side="right">
              {health ? `Gateway ${health.status} · ${health.events.stored} events` : "Gateway status unavailable"}
            </TooltipContent>
          </Tooltip>
        ) : (
          <div className="rounded-lg border border-line/80 bg-white/[0.018] px-3 py-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-[10px] font-medium text-[#8a9ab2]">
                <Database className="h-3 w-3" />
                Gateway
              </span>
              <span
                className={cn(
                  "flex items-center gap-1 text-[9.5px] font-semibold uppercase tracking-wide",
                  health?.status === "ok" ? "text-emerald-300" : health ? "text-amber-300" : "text-muted",
                )}
              >
                <span className={cn("h-1.5 w-1.5 rounded-full", health?.status === "ok" ? "bg-emerald-400" : "bg-amber-400")} />
                {health?.status === "ok" ? "Online" : health ? health.status : "…"}
              </span>
            </div>
            {health ? (
              <p className="mono mt-1 text-[9.5px] leading-relaxed text-[#61738b]">
                {health.gateway.registered_servers} servers · {health.gateway.registered_tools} tools
                <br />
                {health.events.stored.toLocaleString()} stored events
              </p>
            ) : (
              <p className="mt-1 text-[9.5px] text-[#61738b]">Reading health…</p>
            )}
          </div>
        )}

        <div className={cn("mt-2 flex items-center gap-1", collapsed && !mobile ? "justify-center" : "justify-between")}>
          <Tooltip>
            <TooltipTrigger asChild>
              <a
                href={`${process.env.NEXT_PUBLIC_BACKEND_URL || "http://127.0.0.1:8000"}/docs`}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-1.5 rounded-md px-1.5 py-1 text-[10px] text-[#6d7f97] transition-colors hover:text-[#b9c8db]"
              >
                <BookOpen className="h-3 w-3" />
                {!collapsed || mobile ? "API docs" : null}
              </a>
            </TooltipTrigger>
            <TooltipContent side="right">OpenAPI reference and live MCP endpoint</TooltipContent>
          </Tooltip>
          {!mobile ? (
            <button
              type="button"
              onClick={onToggle}
              className="rounded-md p-1.5 text-[#61738b] transition-colors hover:bg-white/5 hover:text-[#b9c8db]"
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {collapsed ? <ChevronsRight className="h-3.5 w-3.5" /> : <ChevronsLeft className="h-3.5 w-3.5" />}
            </button>
          ) : null}
        </div>
      </div>
    </aside>
  );
}
