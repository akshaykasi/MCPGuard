"use client";

import { useEffect, useState, useSyncExternalStore, type CSSProperties } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, Loader2 } from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { LiveEventsProvider } from "@/lib/live-events";
import { Sidebar } from "@/components/layout/sidebar";
import { Topbar } from "@/components/layout/topbar";
import { Logo } from "@/components/layout/logo";
import { Button } from "@/components/ui/button";
import { TooltipProvider } from "@/components/ui/tooltip";

const SIDEBAR_STORAGE_KEY = "mcpguard.sidebar.collapsed";
const sidebarListeners = new Set<() => void>();
let sidebarSnapshot: boolean | null = null;

function getSidebarSnapshot() {
  if (sidebarSnapshot === null) {
    sidebarSnapshot = window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1";
  }
  return sidebarSnapshot;
}

function getServerSidebarSnapshot() {
  return false;
}

function subscribeSidebar(listener: () => void) {
  sidebarListeners.add(listener);
  const handleStorage = () => {
    sidebarSnapshot = null;
    listener();
  };
  window.addEventListener("storage", handleStorage);
  return () => {
    sidebarListeners.delete(listener);
    window.removeEventListener("storage", handleStorage);
  };
}

function setSidebarCollapsed(next: boolean) {
  sidebarSnapshot = next;
  window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
  sidebarListeners.forEach((listener) => listener());
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, loading, error, refresh } = useAuth();
  const router = useRouter();
  const collapsed = useSyncExternalStore(
    subscribeSidebar,
    getSidebarSnapshot,
    getServerSidebarSnapshot,
  );
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    if (!loading && !user && !error) {
      router.replace("/login");
    }
  }, [loading, user, error, router]);

  const toggleCollapsed = () => {
    setSidebarCollapsed(!collapsed);
  };

  if (loading) {
    return (
      <div className="grid-surface flex min-h-screen items-center justify-center">
        <div className="flex flex-col items-center gap-4">
          <Logo />
          <div className="flex items-center gap-2 text-[11px] text-muted">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-accent" />
            Verifying session and loading console…
          </div>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="grid-surface flex min-h-screen items-center justify-center px-4">
        <div className="panel w-full max-w-md p-6 text-center">
          <Logo className="justify-center" />
          <AlertTriangle className="mx-auto mt-6 h-5 w-5 text-amber-300" />
          <h1 className="mt-2 text-sm font-semibold text-foreground">Session unavailable</h1>
          <p className="mt-1.5 text-xs leading-relaxed text-muted">
            {error || "The dashboard session could not be verified. Sign in again to continue."}
          </p>
          <div className="mt-5 flex justify-center gap-2">
            <Button variant="outline" size="sm" onClick={() => void refresh()}>
              Retry
            </Button>
            <Button
              size="sm"
              onClick={() => {
                window.location.replace("/login");
              }}
            >
              Sign in
            </Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <LiveEventsProvider>
      <TooltipProvider delayDuration={180}>
        <div
          className="min-h-screen transition-[padding] duration-200 lg:pl-[var(--sidebar-width)]"
          style={{ "--sidebar-width": collapsed ? "72px" : "252px" } as CSSProperties}
        >
          <div className="fixed inset-y-0 left-0 z-40 hidden lg:block">
            <Sidebar collapsed={collapsed} onToggle={toggleCollapsed} />
          </div>

          {mobileOpen ? (
            <div className="fixed inset-0 z-50 lg:hidden">
              <button
                type="button"
                className="absolute inset-0 bg-black/70 backdrop-blur-sm"
                aria-label="Close navigation overlay"
                onClick={() => setMobileOpen(false)}
              />
              <div className="absolute inset-y-0 left-0 rise">
                <Sidebar
                  collapsed={false}
                  onToggle={toggleCollapsed}
                  mobile
                  onNavigate={() => setMobileOpen(false)}
                />
              </div>
            </div>
          ) : null}

          <div className="flex min-h-screen flex-col">
            <Topbar onOpenMobileNav={() => setMobileOpen(true)} />
            <main className="mx-auto w-full max-w-[1640px] flex-1 px-3 py-4 sm:px-5 sm:py-5 lg:px-6">
              <div className="rise">{children}</div>
            </main>
            <footer className="mx-auto flex w-full max-w-[1640px] flex-wrap items-center justify-between gap-2 px-4 pb-4 pt-1 text-[9.5px] text-[#53657d] sm:px-6">
              <span>
                MCPGuard · authenticated MCP Streamable HTTP gateway · heuristic detection, not calibrated
                probabilities
              </span>
              <span className="mono">
                {process.env.NEXT_PUBLIC_WS_URL || "ws://127.0.0.1:8000"}/ws/security-events
              </span>
            </footer>
          </div>
        </div>
      </TooltipProvider>
    </LiveEventsProvider>
  );
}
