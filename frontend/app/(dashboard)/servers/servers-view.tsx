"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Circle,
  FlaskConical,
  Link2,
  Plus,
  RefreshCw,
  Search,
  Server as ServerIcon,
  ShieldCheck,
  Terminal,
  Trash2,
  Unplug,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";
import { api, queryString } from "@/lib/api";
import type {
  DiscoveryResult,
  EntrypointResponse,
  Paginated,
  ServerDetail,
  ServerSummary,
  Tool,
} from "@/lib/types";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { PaginationControls } from "@/components/shared/pagination";
import { RelativeTime } from "@/components/shared/time";
import { JsonBlock } from "@/components/shared/copy";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Checkbox, Input, Label, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";

const TRANSPORT_ICON = {
  stdio: Terminal,
  streamable_http: Link2,
} as const;

interface RegisterPayload {
  name: string;
  description: string;
  transport: "stdio" | "streamable_http";
  entrypoint: string;
  url: string;
}

export default function ServersPage() {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("servers:write");
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 350);
  const [trust, setTrust] = useState("");
  const [enabled, setEnabled] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [registerOpen, setRegisterOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filters = useMemo(
    () => ({
      page,
      page_size: pageSize,
      q: search || undefined,
      trust_status: trust || undefined,
      enabled: enabled || undefined,
    }),
    [page, pageSize, search, trust, enabled],
  );

  const { data, error, loading, refreshing, reload } = useApiQuery<Paginated<ServerSummary>>(
    `/servers${queryString(filters)}`,
    { pollMs: 20_000 },
  );

  const toolSummary = useMemo(() => {
    const items = data?.items || [];
    return {
      enabled: items.filter((item) => item.enabled).length,
      trusted: items.filter((item) => item.trust_status === "trusted").length,
      pending: items.filter((item) => item.trust_status === "pending").length,
      approved: items.reduce((sum, item) => sum + (item.approved_tool_count || 0), 0),
    };
  }, [data]);

  const resetFilters = () => {
    setSearchInput("");
    setTrust("");
    setEnabled("");
    setPage(1);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Inventory"
        title="MCP servers"
        description="Register upstream MCP servers, discover their tools over the real protocol, approve SHA-256 metadata baselines, then explicitly expose them through the gateway."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
            {canWrite ? (
              <Button size="sm" onClick={() => setRegisterOpen(true)}>
                <Plus /> Register server
              </Button>
            ) : null}
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>
            On this page: <span className="text-[#93a4bb]">{toolSummary.trusted}</span> trusted ·{" "}
            <span className="text-[#93a4bb]">{toolSummary.enabled}</span> enabled ·{" "}
            <span className="text-[#93a4bb]">{toolSummary.pending}</span> pending
          </span>
          <span>
            {canWrite
              ? "Registration executes code only when you explicitly test a local stdio server."
              : "Read-only role: servers:write is required to change inventory."}
          </span>
        </div>
      </PageHeader>

      <Callout tone="info" title="Onboarding is deliberately explicit">
        A new server starts <span className="mono">disabled/pending</span>. Testing connects with the MCP
        SDK, negotiates protocol capabilities and stores the discovered tools. Baselines are approved per
        tool; enabling the server exposes only approved tools. No step is inferred or simulated.
      </Callout>

      <Card>
        <CardHeader className="pb-2">
          <div>
            <CardTitle>Registered upstreams</CardTitle>
            <CardDescription>
              {data
                ? `${formatNumber(data.pagination.total)} server registration${data.pagination.total === 1 ? "" : "s"}.`
                : "Loading inventory…"}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {searchInput || trust || enabled ? (
              <Button variant="ghost" size="xs" onClick={resetFilters}>
                Reset filters
              </Button>
            ) : null}
          </div>
        </CardHeader>
        <CardContent>
          <div className="mb-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <div className="relative">
              <Input
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                placeholder="Search name, slug, description…"
                className="pl-8 text-xs"
                aria-label="Search servers"
              />
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
            </div>
            <Select
              value={trust}
              onChange={(event) => {
                setTrust(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Trust status filter"
            >
              <option value="">All trust states</option>
              <option value="pending">Pending</option>
              <option value="trusted">Trusted</option>
              <option value="untrusted">Untrusted</option>
            </Select>
            <Select
              value={enabled}
              onChange={(event) => {
                setEnabled(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Enabled filter"
            >
              <option value="">Enabled and disabled</option>
              <option value="true">Enabled</option>
              <option value="false">Disabled</option>
            </Select>
            <div className="flex items-center justify-end text-[10px] text-[#61738b]">
              {data ? `${toolSummary.approved} approved tools on this page` : ""}
            </div>
          </div>

          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? (
            <LoadingRows rows={6} columns={5} />
          ) : (data?.items.length || 0) === 0 ? (
            <EmptyState
              icon={ServerIcon}
              title={search || trust || enabled ? "No servers match these filters" : "No MCP servers registered"}
              description={
                search || trust || enabled
                  ? "Adjust the filters. Inventory counts come directly from the backend."
                  : "Register a local stdio entrypoint or an allowlisted Streamable HTTP upstream. The server stays disabled until discovery and baseline approval complete."
              }
              action={
                canWrite && !(search || trust || enabled) ? (
                  <Button variant="outline" size="sm" onClick={() => setRegisterOpen(true)}>
                    <Plus /> Register your first server
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <div className="overflow-x-auto rounded-lg border border-line/60">
                <table className="w-full min-w-[900px] text-[11.5px]">
                  <thead className="bg-white/[0.025]">
                    <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                      <th className="px-3 py-2 text-left font-medium">Server</th>
                      <th className="px-3 py-2 text-left font-medium">Transport</th>
                      <th className="px-3 py-2 text-left font-medium">Trust / health</th>
                      <th className="px-3 py-2 text-right font-medium">Approved / tools</th>
                      <th className="px-3 py-2 text-left font-medium">Gateway</th>
                      <th className="px-3 py-2 text-left font-medium">Last checked</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data?.items.map((server) => {
                      const TransportIcon = TRANSPORT_ICON[server.transport];
                      return (
                        <tr
                          key={server.id}
                          onClick={() => setSelectedId(server.id)}
                          className="cursor-pointer border-t border-line/50 transition-colors hover:bg-white/[0.028]"
                        >
                          <td className="max-w-[300px] px-3 py-2.5">
                            <div className="flex items-center gap-2">
                              <span className="rounded-md border border-line bg-white/[0.025] p-1.5 text-[#7d8fa7]">
                                <TransportIcon className="h-3.5 w-3.5" />
                              </span>
                              <div className="min-w-0">
                                <p className="truncate text-[11.5px] font-medium text-[#dce7f5]">{server.name}</p>
                                <p className="mono truncate text-[9.5px] text-[#61738b]">{server.slug}</p>
                              </div>
                            </div>
                          </td>
                          <td className="px-3 py-2.5">
                            <Badge tone="outline">{server.transport === "stdio" ? "stdio" : "HTTP"}</Badge>
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex flex-wrap gap-1">
                              <StatusBadge status={server.trust_status} />
                              <StatusBadge status={server.health_status} />
                            </div>
                          </td>
                          <td className="mono px-3 py-2.5 text-right text-[#c6d3e4]">
                            {server.approved_tool_count ?? 0}
                            <span className="text-[#53657d]"> / {server.tool_count ?? 0}</span>
                          </td>
                          <td className="px-3 py-2.5">
                            <span className={server.enabled ? "text-emerald-300" : "text-[#7d8fa7]"}>
                              {server.enabled ? "exposed" : "disabled"}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-[#93a4bb]">
                            {server.last_checked_at ? <RelativeTime value={server.last_checked_at} /> : "Never tested"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <PaginationControls
                pagination={data?.pagination}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </>
          )}
        </CardContent>
      </Card>

      <Callout tone="warning" title="Trust is not a toggle shortcut">
        Marking a server trusted requires a successful protocol test and at least one approved tool
        baseline. Marking it untrusted immediately disables the server and all of its tools. Live request
        evidence and threats are never fabricated for inventory operations.
      </Callout>

      <RegisterServerDialog
        open={registerOpen}
        onOpenChange={setRegisterOpen}
        canWrite={canWrite}
        onCreated={(server) => {
          reload();
          setSelectedId(server.id);
        }}
      />

      {selectedId ? (
        <ServerDetailDialog
          key={selectedId}
          serverId={selectedId}
          canWrite={canWrite}
          onClose={() => setSelectedId(null)}
          onChanged={reload}
        />
      ) : null}
    </div>
  );
}

function RegisterServerDialog({
  open,
  onOpenChange,
  canWrite,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  canWrite: boolean;
  onCreated: (server: ServerSummary) => void;
}) {
  const [form, setForm] = useState<RegisterPayload>({
    name: "",
    description: "",
    transport: "stdio",
    entrypoint: "",
    url: "",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { data: entrypoints } = useApiQuery<EntrypointResponse>(
    open && canWrite ? "/servers/available-entrypoints" : null,
  );

  const update = (patch: Partial<RegisterPayload>) => setForm((current) => ({ ...current, ...patch }));

  const submit = async () => {
    setError(null);
    if (form.name.trim().length < 2) {
      setError("Server name must be at least 2 characters.");
      return;
    }
    if (form.transport === "stdio" && !form.entrypoint) {
      setError("Select a Python entrypoint from the allowlisted server root.");
      return;
    }
    if (form.transport === "streamable_http" && !form.url.trim()) {
      setError("Enter an allowlisted Streamable HTTP MCP URL.");
      return;
    }
    setBusy(true);
    try {
      const server = await api.servers.create({
        name: form.name.trim(),
        description: form.description.trim(),
        transport: form.transport,
        entrypoint: form.transport === "stdio" ? form.entrypoint : null,
        url: form.transport === "streamable_http" ? form.url.trim() : null,
      });
      toast.success("Server registered in pending state.", {
        description: "Test the connection, then approve a tool baseline before enabling it.",
      });
      setForm({ name: "", description: "", transport: "stdio", entrypoint: "", url: "" });
      onOpenChange(false);
      onCreated(server);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to register the server.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>Register an MCP upstream</DialogTitle>
          <DialogDescription>
            Only local Python entrypoints under <span className="mono">mcp_servers/</span> or explicitly
            allowlisted HTTP hosts are accepted. Registration alone does not execute anything.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          {!canWrite ? (
            <Callout tone="warning" title="Read-only role">
              servers:write is required to register an upstream.
            </Callout>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="server-name">Name</Label>
              <Input
                id="server-name"
                value={form.name}
                onChange={(event) => update({ name: event.target.value })}
                placeholder="Research Lab Server"
                maxLength={150}
                className="text-xs"
                disabled={!canWrite}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="server-transport">Transport</Label>
              <Select
                id="server-transport"
                value={form.transport}
                onChange={(event) =>
                  update({ transport: event.target.value as RegisterPayload["transport"] })
                }
                className="text-xs"
                disabled={!canWrite}
              >
                <option value="stdio">stdio — local Python process</option>
                <option value="streamable_http">Streamable HTTP — allowlisted upstream</option>
              </Select>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="server-description">Description</Label>
            <Textarea
              id="server-description"
              value={form.description}
              onChange={(event) => update({ description: event.target.value })}
              placeholder="What this MCP server exposes and why it is registered."
              maxLength={2000}
              rows={2}
              className="font-sans text-xs"
              disabled={!canWrite}
            />
          </div>

          {form.transport === "stdio" ? (
            <div className="space-y-2">
              <div className="space-y-1.5">
                <Label htmlFor="server-entrypoint">Python entrypoint</Label>
                <Select
                  id="server-entrypoint"
                  value={form.entrypoint}
                  onChange={(event) => update({ entrypoint: event.target.value })}
                  className="text-xs"
                  disabled={!canWrite}
                >
                  <option value="">Select a discovered entrypoint…</option>
                  {(entrypoints?.entrypoints || []).map((entrypoint) => (
                    <option key={entrypoint.entrypoint} value={entrypoint.entrypoint}>
                      {entrypoint.entrypoint} ({Math.max(1, Math.round(entrypoint.size_bytes / 1024))} KB)
                    </option>
                  ))}
                </Select>
              </div>
              {entrypoints ? (
                entrypoints.root_exists ? (
                  <p className="text-[10px] leading-relaxed text-[#61738b]">
                    {entrypoints.entrypoints.length} file(s) discovered. {entrypoints.note}
                  </p>
                ) : (
                  <p className="text-[10px] leading-relaxed text-amber-300/80">
                    The allowlisted server root does not exist on this host. Create{" "}
                    <span className="mono">mcp_servers/</span> and add a Python MCP server before registering.
                  </p>
                )
              ) : null}
              <div className="rounded-lg border border-line/70 bg-white/[0.018] px-3 py-2 text-[10px] leading-relaxed text-[#7d8fa7]">
                <p className="mb-1 flex items-center gap-1.5 font-medium text-[#b7c6da]">
                  <ShieldCheck className="h-3 w-3 text-emerald-300" /> Execution boundary
                </p>
                The child process receives a minimal environment (no dashboard secrets) and is launched with
                the project virtualenv Python. Testing is an explicit administrative action.
              </div>
            </div>
          ) : (
            <div className="space-y-1.5">
              <Label htmlFor="server-url">Upstream MCP URL</Label>
              <Input
                id="server-url"
                value={form.url}
                onChange={(event) => update({ url: event.target.value })}
                placeholder="https://mcp.internal.example.com/mcp"
                maxLength={500}
                className="font-mono text-xs"
                disabled={!canWrite}
              />
              <p className="text-[10px] leading-relaxed text-[#61738b]">
                The host must be present in the backend allowlist. The gateway does not proxy arbitrary URLs.
              </p>
            </div>
          )}

          {error ? (
            <div className="flex items-start gap-2 rounded-lg border border-red-500/25 bg-red-500/[0.055] px-3 py-2 text-[11px] text-red-200">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void submit()} disabled={busy || !canWrite}>
            {busy ? "Registering…" : "Register as pending"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ServerDetailDialog({
  serverId,
  canWrite,
  onClose,
  onChanged,
}: {
  serverId: string;
  canWrite: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { data, error, loading, reload } = useApiQuery<ServerDetail>(`/servers/${serverId}`);
  const [busy, setBusy] = useState<string | null>(null);
  const [discovery, setDiscovery] = useState<DiscoveryResult | null>(null);
  const [selection, setSelection] = useState<Set<string> | null>(null);
  const [notes, setNotes] = useState("");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [untrustOpen, setUntrustedOpen] = useState(false);

  const tools = data?.tools || [];
  const approvable = tools.filter((tool) => !tool.is_approved);
  const activeSelection = selection ?? new Set(approvable.map((tool) => tool.name));
  const server = data;
  const lifecycle = [
    {
      label: "Registered",
      done: Boolean(server),
      detail: "Record created in pending state",
    },
    {
      label: "Protocol test",
      done: Boolean(server?.last_checked_at) && !server?.last_error,
      detail: server?.last_checked_at ? `Checked ${formatDateTime(server.last_checked_at)}` : "No successful test yet",
    },
    {
      label: "Baseline approved",
      done: (server?.approved_tool_count || 0) > 0,
      detail: `${server?.approved_tool_count || 0} of ${server?.tool_count || 0} tool(s)`,
    },
    {
      label: "Trusted",
      done: server?.trust_status === "trusted",
      detail: server?.trust_status || "pending",
    },
    {
      label: "Exposed via gateway",
      done: Boolean(server?.enabled),
      detail: server?.enabled ? "tools/list filters to approved tools" : "disabled",
    },
  ];

  const run = async (key: string, action: () => Promise<void>) => {
    setBusy(key);
    try {
      await action();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "The operation failed.");
    } finally {
      setBusy(null);
    }
  };

  const testConnection = () =>
    run("test", async () => {
      const result = await api.servers.test(serverId);
      setDiscovery(result);
      if (result.success) {
        toast.success("MCP discovery succeeded.", {
          description: `${result.tools.length} tool(s) discovered in ${result.latency_ms.toFixed(0)} ms using protocol ${result.protocol_version || "negotiated"}.`,
        });
      } else {
        toast.error("MCP discovery failed.", { description: result.error || "The upstream did not complete the handshake." });
      }
      reload();
      onChanged();
    });

  const approve = () =>
    run("approve", async () => {
      const names = Array.from(activeSelection);
      if (!names.length) {
        toast.error("Select at least one tool to approve.");
        return;
      }
      const result = await api.servers.approveBaseline(serverId, {
        tool_names: names,
        notes: notes.trim(),
      });
      toast.success(result.detail, { description: result.next_step });
      setNotes("");
      setDiscovery(null);
      reload();
      onChanged();
    });

  const setTrust = (trusted: boolean) =>
    run(trusted ? "trust" : "untrust", async () => {
      await api.servers.update(serverId, { trust_status: trusted ? "trusted" : "untrusted" });
      toast.success(trusted ? "Server marked trusted." : "Server marked untrusted and disabled.");
      setUntrustedOpen(false);
      reload();
      onChanged();
    });

  const setEnabled = (enabled: boolean) =>
    run("enable", async () => {
      await api.servers.update(serverId, { enabled });
      toast.success(enabled ? "Approved tools are now exposed through the gateway." : "Server disabled.");
      reload();
      onChanged();
    });

  const remove = () =>
    run("delete", async () => {
      await api.servers.remove(serverId);
      toast.success("Server registration deleted.");
      setDeleteOpen(false);
      onChanged();
      onClose();
    });

  return (
    <Dialog open onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-4xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <DialogTitle>{server?.name || "MCP server"}</DialogTitle>
            {server ? <StatusBadge status={server.trust_status} /> : null}
            {server ? <StatusBadge status={server.health_status} /> : null}
            {server?.enabled ? <Badge tone="success">gateway enabled</Badge> : null}
          </div>
          <DialogDescription>
            {server
              ? `${server.transport} · ${server.transport === "stdio" ? server.entrypoint : server.url}`
              : "Loading server detail…"}
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-4">
          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? <LoadingRows rows={5} columns={3} /> : null}

          {server ? (
            <>
              <div className="grid gap-2 sm:grid-cols-5">
                {lifecycle.map((step, index) => {
                  const Icon = step.done ? CheckCircle2 : Circle;
                  return (
                    <div
                      key={step.label}
                      className={cn(
                        "rounded-lg border px-2.5 py-2",
                        step.done
                          ? "border-emerald-500/20 bg-emerald-500/[0.04]"
                          : "border-line/70 bg-white/[0.015]",
                      )}
                    >
                      <p className="flex items-center gap-1.5 text-[10px] font-medium text-[#c6d3e4]">
                        <Icon className={cn("h-3 w-3", step.done ? "text-emerald-300" : "text-[#53657d]")} />
                        {index + 1}. {step.label}
                      </p>
                      <p className="mt-1 text-[9px] leading-relaxed text-[#61738b]">{step.detail}</p>
                    </div>
                  );
                })}
              </div>

              {server.last_error ? (
                <div className="rounded-lg border border-red-500/25 bg-red-500/[0.05] px-3 py-2 text-[11px] text-red-200">
                  <span className="font-medium">Last upstream error:</span> {server.last_error}
                </div>
              ) : null}

              <div className="grid gap-3 lg:grid-cols-2">
                <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Protocol state</p>
                  <div className="grid gap-1.5 text-[10.5px]">
                    <Row label="Server info" value={String((server.server_info?.name as string) || "—")} />
                    <Row
                      label="Version"
                      value={String((server.server_info?.version as string) || "—")}
                    />
                    <Row
                      label="Protocol"
                      value={String((server.server_info?.protocolVersion as string) || (server.server_info?.protocol_version as string) || "—")}
                    />
                    <Row
                      label="Capabilities"
                      value={Object.keys(server.capabilities || {}).join(", ") || "None advertised"}
                    />
                    <Row label="Last checked" value={server.last_checked_at ? formatDateTime(server.last_checked_at) : "Never"} />
                  </div>
                </div>
                <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Baseline approval</p>
                  <Label htmlFor="baseline-notes">Approval note</Label>
                  <Input
                    id="baseline-notes"
                    value={notes}
                    onChange={(event) => setNotes(event.target.value)}
                    placeholder="Why this tool surface is trusted"
                    maxLength={1000}
                    className="text-xs"
                    disabled={!canWrite}
                  />
                  <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                    A SHA-256 fingerprint is stored for each tool&apos;s name, description, schema and
                    annotations. Drift after approval is surfaced as metadata changes.
                  </p>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => void approve()}
                    disabled={!canWrite || busy !== null || activeSelection.size === 0}
                  >
                    <ShieldCheck /> Approve {activeSelection.size} tool(s)
                  </Button>
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                    Discovered tools ({tools.length})
                  </p>
                  {approvable.length ? (
                    <button
                      type="button"
                      className="text-[10px] text-accent hover:underline"
                      onClick={() =>
                        setSelection(
                          activeSelection.size === approvable.length
                            ? new Set()
                            : new Set(approvable.map((tool) => tool.name)),
                        )
                      }
                    >
                      {activeSelection.size === approvable.length ? "Clear selection" : "Select all unapproved"}
                    </button>
                  ) : null}
                </div>
                {tools.length ? (
                  <div className="space-y-1.5">
                    {tools.map((tool) => (
                      <ToolBaselineRow
                        key={tool.id}
                        tool={tool}
                        selectable={canWrite && !tool.is_approved}
                        selected={activeSelection.has(tool.name)}
                        onToggle={() => {
                          const next = new Set(activeSelection);
                          if (next.has(tool.name)) next.delete(tool.name);
                          else next.add(tool.name);
                          setSelection(next);
                        }}
                      />
                    ))}
                  </div>
                ) : (
                  <EmptyState
                    icon={Wrench}
                    title="No tools discovered"
                    description="Run a protocol test to connect with the upstream and populate the tool inventory."
                    compact
                  />
                )}
              </div>

              {discovery ? (
                <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={discovery.success ? "success" : "danger"}>
                      {discovery.success ? "discovery succeeded" : "discovery failed"}
                    </Badge>
                    <Badge tone="outline">{discovery.latency_ms.toFixed(1)} ms</Badge>
                    {discovery.protocol_version ? (
                      <Badge tone="info">protocol {discovery.protocol_version}</Badge>
                    ) : null}
                    <span className="text-[10px] text-[#61738b]">{discovery.note}</span>
                  </div>
                  {discovery.error ? (
                    <p className="text-[11px] text-red-200">{discovery.error}</p>
                  ) : (
                    <JsonBlock
                      value={{ server_info: discovery.server_info, capabilities: discovery.capabilities }}
                      maxHeight={180}
                    />
                  )}
                </div>
              ) : null}

              {server.description ? (
                <p className="text-[11px] leading-relaxed text-[#93a4bb]">{server.description}</p>
              ) : null}
            </>
          ) : null}
        </DialogBody>

        <DialogFooter className="sm:justify-between">
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => void testConnection()} disabled={!canWrite || busy !== null}>
              <FlaskConical className={cn(busy === "test" && "animate-pulse")} />
              {busy === "test" ? "Testing over MCP…" : "Test and discover"}
            </Button>
            {server?.trust_status === "trusted" ? (
              <Button variant="outline" size="sm" onClick={() => setUntrustedOpen(true)} disabled={!canWrite || busy !== null}>
                <Unplug /> Mark untrusted
              </Button>
            ) : (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void setTrust(true)}
                disabled={!canWrite || busy !== null || !server?.last_checked_at || (server?.approved_tool_count || 0) === 0}
              >
                <ShieldCheck /> Mark trusted
              </Button>
            )}
            <span className="flex items-center gap-2 rounded-lg border border-line/70 px-2.5 text-[10.5px] text-[#93a4bb]">
              Gateway
              <Switch
                checked={Boolean(server?.enabled)}
                onCheckedChange={(checked) => void setEnabled(checked)}
                disabled={!canWrite || busy !== null}
                aria-label="Expose server through gateway"
              />
            </span>
          </div>
          <div className="flex gap-2">
            <Button variant="ghost" size="sm" onClick={() => setDeleteOpen(true)} disabled={!canWrite || busy !== null}>
              <Trash2 /> Delete
            </Button>
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="Delete this server registration?"
        description="Deletion is refused by the backend when request evidence, threats or approvals reference this server. Prefer disabling and marking it untrusted to preserve audit history."
        confirmLabel="Delete registration"
        destructive
        busy={busy === "delete"}
        onConfirm={remove}
      />
      <ConfirmDialog
        open={untrustOpen}
        onOpenChange={setUntrustedOpen}
        title="Remove trust and disable the server?"
        description="This immediately disables the server and every tool, and marks the trust state untrusted. Existing evidence and baselines are retained for auditability."
        confirmLabel="Mark untrusted"
        destructive
        busy={busy === "untrust"}
        onConfirm={() => setTrust(false)}
      />
    </Dialog>
  );
}

function ToolBaselineRow({
  tool,
  selectable,
  selected,
  onToggle,
}: {
  tool: Tool;
  selectable: boolean;
  selected: boolean;
  onToggle: () => void;
}) {
  return (
    <div
      className={cn(
        "flex items-start gap-2.5 rounded-lg border px-3 py-2",
        selected && selectable ? "border-emerald-500/25 bg-emerald-500/[0.035]" : "border-line/60 bg-white/[0.012]",
      )}
    >
      {selectable ? (
        <Checkbox className="mt-0.5" checked={selected} onChange={onToggle} aria-label={`Select ${tool.name}`} />
      ) : (
        <span className="mt-0.5 text-emerald-300">
          {tool.is_approved ? <CheckCircle2 className="h-4 w-4" /> : <Circle className="h-4 w-4 text-[#53657d]" />}
        </span>
      )}
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mono text-[11px] font-medium text-[#dce7f5]">{tool.name}</span>
          {tool.is_approved ? <Badge tone="success">baseline approved</Badge> : <Badge tone="warning">unapproved</Badge>}
          {tool.metadata_changed ? <Badge tone="danger">metadata drift</Badge> : null}
          {tool.enabled ? <Badge tone="info">enabled</Badge> : null}
        </div>
        <p className="mt-0.5 line-clamp-2 text-[10px] leading-relaxed text-[#7d8fa7]">{tool.description || "No description."}</p>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[9px] text-[#61738b]">
          <span className="mono">fp {tool.metadata_fingerprint.slice(0, 16)}…</span>
          <span>{tool.allowed_roles.length ? `roles: ${tool.allowed_roles.join(", ")}` : "all roles"}</span>
          <span>{tool.requires_approval ? "approval required" : "no approval"}</span>
          <span>sensitive: {tool.sensitive_data_policy}</span>
        </div>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-start justify-between gap-3">
      <span className="shrink-0 text-[#6d7f97]">{label}</span>
      <span className="mono min-w-0 break-words text-right text-[#c6d3e4]">{value}</span>
    </div>
  );
}
