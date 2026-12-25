"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Fingerprint,
  KeyRound,
  RefreshCw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";
import { api, queryString } from "@/lib/api";
import type {
  Paginated,
  RoleName,
  ServerSummary,
  Tool,
} from "@/lib/types";
import { useApiQuery, useDebouncedValue } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime, formatNumber, splitList, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { PaginationControls } from "@/components/shared/pagination";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

const ROLES: RoleName[] = ["administrator", "security_analyst", "developer", "viewer"];

const SENSITIVE_POLICIES = [
  { value: "allow", label: "Allow — return upstream response unchanged" },
  { value: "redact", label: "Redact — mask secrets and identifiers" },
  { value: "block", label: "Block — refuse the call if sensitive data is detected" },
];

export default function ToolsPage() {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("tools:write");
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 350);
  const [serverId, setServerId] = useState("");
  const [enabled, setEnabled] = useState("");
  const [approved, setApproved] = useState("");
  const [approval, setApproval] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: servers } = useApiQuery<Paginated<ServerSummary>>("/servers?page_size=200", {
    pollMs: 60_000,
  });

  const filters = useMemo(
    () => ({
      page,
      page_size: pageSize,
      q: search || undefined,
      server_id: serverId || undefined,
      enabled: enabled || undefined,
      approved: approved || undefined,
      requires_approval: approval || undefined,
    }),
    [page, pageSize, search, serverId, enabled, approved, approval],
  );

  const { data, error, loading, refreshing, reload } = useApiQuery<Paginated<Tool>>(
    `/tools${queryString(filters)}`,
    { pollMs: 20_000 },
  );

  const resetFilters = () => {
    setSearchInput("");
    setServerId("");
    setEnabled("");
    setApproved("");
    setApproval("");
    setPage(1);
  };

  const activeFilters = Boolean(search || serverId || enabled || approved || approval);

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Inventory"
        title="Tool permissions"
        description="Least-privilege access for every discovered MCP tool. Roles, client identities, argument constraints and approval requirements are enforced by the gateway, not by this console."
        actions={
          <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
            <RefreshCw className={cn(refreshing && "animate-spin")} />
            Refresh
          </Button>
        }
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>
            {data
              ? `${formatNumber(data.pagination.total)} tool${data.pagination.total === 1 ? "" : "s"} in the registry`
              : "Loading registry…"}
          </span>
          <span>
            {canWrite
              ? "Permission changes are audited; enabling a tool also requires an approved baseline and trusted server."
              : "Read-only role: tools:write is required to change permissions."}
          </span>
        </div>
      </PageHeader>

      <Callout tone="info" title="Tool names are namespaced at the gateway">
        Upstream tools are exposed as <span className="mono">server_slug__tool_name</span>. Policies may
        target either the short name or the qualified name. A tool with no role list is available to every
        authenticated role, subject to policy.
      </Callout>

      <Card>
        <CardHeader className="pb-2">
          <div>
            <CardTitle>Registry</CardTitle>
            <CardDescription>Select a tool to edit its enforced permission posture.</CardDescription>
          </div>
          {activeFilters ? (
            <Button variant="ghost" size="xs" onClick={resetFilters}>
              Reset filters
            </Button>
          ) : null}
        </CardHeader>
        <CardContent>
          <div className="mb-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <div className="relative lg:col-span-2">
              <Input
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  setPage(1);
                }}
                placeholder="Search tool, qualified name, description…"
                className="pl-8 text-xs"
                aria-label="Search tools"
              />
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
            </div>
            <Select
              value={serverId}
              onChange={(event) => {
                setServerId(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Server filter"
            >
              <option value="">All servers</option>
              {(servers?.items || []).map((server) => (
                <option key={server.id} value={server.id}>
                  {server.name}
                </option>
              ))}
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
            <Select
              value={approved}
              onChange={(event) => {
                setApproved(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Baseline filter"
            >
              <option value="">Any baseline state</option>
              <option value="true">Baseline approved</option>
              <option value="false">No baseline</option>
            </Select>
            <Select
              value={approval}
              onChange={(event) => {
                setApproval(event.target.value);
                setPage(1);
              }}
              className="text-xs"
              aria-label="Approval requirement filter"
            >
              <option value="">Any approval setting</option>
              <option value="true">Requires approval</option>
              <option value="false">No approval</option>
            </Select>
          </div>

          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? (
            <LoadingRows rows={7} columns={6} />
          ) : (data?.items.length || 0) === 0 ? (
            <EmptyState
              icon={Wrench}
              title={activeFilters ? "No tools match these filters" : "No tools discovered yet"}
              description={
                activeFilters
                  ? "Adjust the filters. The API returns the current registry only."
                  : "Register an MCP server, run a protocol test and approve its baseline. Discovered tools appear here with their enforced posture."
              }
              action={
                !activeFilters ? (
                  <Button asChild variant="outline" size="sm">
                    <a href="/servers">Go to MCP servers</a>
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <div className="overflow-x-auto rounded-lg border border-line/60">
                <table className="w-full min-w-[1100px] text-[11.5px]">
                  <thead className="bg-white/[0.025]">
                    <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                      <th className="px-3 py-2 text-left font-medium">Tool</th>
                      <th className="px-3 py-2 text-left font-medium">Server</th>
                      <th className="px-3 py-2 text-left font-medium">Baseline</th>
                      <th className="px-3 py-2 text-left font-medium">Roles</th>
                      <th className="px-3 py-2 text-left font-medium">Approval</th>
                      <th className="px-3 py-2 text-left font-medium">Sensitive data</th>
                      <th className="px-3 py-2 text-right font-medium">Rate limit</th>
                      <th className="px-3 py-2 text-left font-medium">Gateway</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data?.items.map((tool) => (
                      <tr
                        key={tool.id}
                        onClick={() => setSelectedId(tool.id)}
                        className="cursor-pointer border-t border-line/50 align-top transition-colors hover:bg-white/[0.028]"
                      >
                        <td className="max-w-[280px] px-3 py-2.5">
                          <p className="mono truncate text-[11px] font-medium text-[#dce7f5]">{tool.name}</p>
                          <p className="mono truncate text-[9px] text-[#61738b]">{tool.qualified_name}</p>
                          {tool.metadata_changed ? (
                            <p className="mt-1 flex items-center gap-1 text-[9px] text-red-300">
                              <AlertTriangle className="h-2.5 w-2.5" /> metadata drift detected
                            </p>
                          ) : null}
                        </td>
                        <td className="max-w-[160px] px-3 py-2.5">
                          <p className="truncate text-[#b7c6da]">{tool.server_name || "—"}</p>
                          <p className="mono truncate text-[9px] text-[#61738b]">{tool.server_slug}</p>
                        </td>
                        <td className="px-3 py-2.5">
                          <StatusBadge status={tool.is_approved ? "approved" : "pending"} label={tool.is_approved ? "approved" : "unapproved"} />
                        </td>
                        <td className="max-w-[180px] px-3 py-2.5 text-[10px] text-[#93a4bb]">
                          {tool.allowed_roles.length ? tool.allowed_roles.map(titleCase).join(", ") : "All roles"}
                        </td>
                        <td className="px-3 py-2.5">
                          {tool.requires_approval ? <Badge tone="warning">required</Badge> : <Badge tone="outline">not required</Badge>}
                        </td>
                        <td className="px-3 py-2.5">
                          <Badge
                            tone={
                              tool.sensitive_data_policy === "block"
                                ? "danger"
                                : tool.sensitive_data_policy === "redact"
                                  ? "info"
                                  : "outline"
                            }
                          >
                            {tool.sensitive_data_policy}
                          </Badge>
                        </td>
                        <td className="mono px-3 py-2.5 text-right text-[#93a4bb]">
                          {tool.rate_limit_per_minute ? `${tool.rate_limit_per_minute}/min` : "—"}
                        </td>
                        <td className="px-3 py-2.5">
                          <span className={tool.enabled ? "text-emerald-300" : "text-[#7d8fa7]"}>
                            {tool.enabled ? "enabled" : "disabled"}
                          </span>
                          <p className="mt-0.5 text-[9px] text-[#61738b]">
                            {tool.allowed_clients.length ? `${tool.allowed_clients.length} client(s)` : "all clients"}
                          </p>
                        </td>
                      </tr>
                    ))}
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

      <div className="grid gap-4 lg:grid-cols-2">
        <Callout tone="warning" title="Argument constraints are enforced on every call">
          Forbidden regular expressions, denied argument names, maximum string length and path confinement
          are evaluated by the production policy engine before an upstream call is forwarded. Invalid
          patterns are rejected by the API.
        </Callout>
        <Callout tone="info" title="Baselines detect metadata drift">
          Approval stores a SHA-256 fingerprint of the tool name, description, input schema and annotations.
          Any later difference is displayed as drift; it does not automatically disable the tool, but it is
          visible for review.
        </Callout>
      </div>

      {selectedId ? (
        <ToolEditorDialog
          key={selectedId}
          toolId={selectedId}
          canWrite={canWrite}
          onClose={() => setSelectedId(null)}
          onChanged={reload}
        />
      ) : null}
    </div>
  );
}

function ToolEditorDialog({
  toolId,
  canWrite,
  onClose,
  onChanged,
}: {
  toolId: string;
  canWrite: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { data, error, loading, reload } = useApiQuery<Tool>(`/tools/${toolId}`);
  const { data: history, reload: reloadHistory } = useApiQuery<{
    tool_id: string;
    tool_name: string;
    baselines: Array<{
      id: string;
      fingerprint: string;
      is_active: boolean;
      notes: string;
      approved_by: string | null;
      approved_at: string | null;
    }>;
  }>(`/tools/${toolId}/baseline-history`);

  return (
    <Dialog open onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-4xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <DialogTitle>{data?.name || "Tool permissions"}</DialogTitle>
            {data ? (
              <StatusBadge
                status={data.is_approved ? "approved" : "pending"}
                label={data.is_approved ? "baseline approved" : "no baseline"}
              />
            ) : null}
            {data?.enabled ? <Badge tone="success">enabled</Badge> : null}
          </div>
          <DialogDescription>
            {data
              ? `${data.qualified_name} · ${data.server_name || "unknown server"} · fingerprint ${data.metadata_fingerprint.slice(0, 20)}…`
              : "Loading tool detail…"}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? <LoadingRows rows={6} columns={3} /> : null}
          {data ? (
            <ToolEditorBody
              key={`${data.id}-${data.updated_at || ""}`}
              tool={data}
              history={history?.baselines || []}
              canWrite={canWrite}
              onSaved={() => {
                reload();
                reloadHistory();
                onChanged();
              }}
            />
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ToolEditorBody({
  tool,
  history,
  canWrite,
  onSaved,
}: {
  tool: Tool;
  history: Array<{
    id: string;
    fingerprint: string;
    is_active: boolean;
    notes: string;
    approved_by: string | null;
    approved_at: string | null;
  }>;
  canWrite: boolean;
  onSaved: () => void;
}) {
  const [tab, setTab] = useState("access");
  const [roles, setRoles] = useState<RoleName[]>(tool.allowed_roles);
  const [clients, setClients] = useState(tool.allowed_clients.join(", "));
  const [rateLimit, setRateLimit] = useState(
    tool.rate_limit_per_minute ? String(tool.rate_limit_per_minute) : "",
  );
  const [requiresApproval, setRequiresApproval] = useState(tool.requires_approval);
  const [sensitivePolicy, setSensitivePolicy] = useState(tool.sensitive_data_policy);
  const [enabled, setEnabled] = useState(tool.enabled);
  const [patternsText, setPatternsText] = useState(
    (tool.argument_restrictions.forbidden_patterns || [])
      .map((pattern) => `${pattern.label} | ${pattern.regex}`)
      .join("\n"),
  );
  const [deniedNames, setDeniedNames] = useState((tool.argument_restrictions.deny_argument_names || []).join(", "));
  const [maxLength, setMaxLength] = useState(
    tool.argument_restrictions.maximum_string_length
      ? String(tool.argument_restrictions.maximum_string_length)
      : "",
  );
  const [pathNames, setPathNames] = useState((tool.argument_restrictions.path_argument_names || []).join(", "));
  const [pathPrefixes, setPathPrefixes] = useState((tool.argument_restrictions.allowed_path_prefixes || []).join(", "));
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const toggleRole = (role: RoleName) => {
    setRoles((current) => (current.includes(role) ? current.filter((item) => item !== role) : [...current, role]));
  };

  const save = async () => {
    setFormError(null);
    const forbiddenPatterns: Array<{ label: string; regex: string }> = [];
    for (const line of patternsText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const separator = trimmed.indexOf("|");
      const label = separator >= 0 ? trimmed.slice(0, separator).trim() : "forbidden_argument";
      const regex = separator >= 0 ? trimmed.slice(separator + 1).trim() : trimmed;
      if (!regex) {
        setFormError("Every forbidden pattern needs a regular expression.");
        setTab("arguments");
        return;
      }
      try {
        new RegExp(regex);
      } catch (cause) {
        setFormError(
          `Invalid regular expression for '${label}': ${cause instanceof Error ? cause.message : "invalid pattern"}`,
        );
        setTab("arguments");
        return;
      }
      forbiddenPatterns.push({ label: label || "forbidden_argument", regex });
    }

    const restrictions: Record<string, unknown> = {
      forbidden_patterns: forbiddenPatterns,
      deny_argument_names: splitList(deniedNames),
      path_argument_names: splitList(pathNames),
      allowed_path_prefixes: splitList(pathPrefixes),
    };
    if (maxLength.trim()) {
      const parsed = Number(maxLength);
      if (!Number.isInteger(parsed) || parsed < 1) {
        setFormError("Maximum string length must be a positive integer.");
        setTab("arguments");
        return;
      }
      restrictions.maximum_string_length = parsed;
    }

    let parsedRateLimit: number | null = null;
    if (rateLimit.trim()) {
      const parsed = Number(rateLimit);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 10000) {
        setFormError("Rate limit must be a whole number between 1 and 10000, or blank for no limit.");
        setTab("access");
        return;
      }
      parsedRateLimit = parsed;
    }

    setBusy(true);
    try {
      await api.tools.update(tool.id, {
        allowed_roles: roles,
        allowed_clients: splitList(clients),
        argument_restrictions: restrictions,
        rate_limit_per_minute: parsedRateLimit,
        requires_approval: requiresApproval,
        sensitive_data_policy: sensitivePolicy,
        enabled,
      });
      toast.success("Tool permissions updated.", {
        description: "The change is enforced for new gateway calls and recorded in the audit trail.",
      });
      onSaved();
    } catch (cause) {
      setFormError(cause instanceof Error ? cause.message : "Unable to update the tool.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {tool.metadata_changed ? (
        <Callout tone="danger" title="Tool metadata changed after baseline approval">
          <div className="space-y-1">
            <p>The live tool definition differs from the approved fingerprint. Review before continuing.</p>
            {tool.metadata_differences.length ? (
              <ul className="list-inside list-disc space-y-0.5">
                {tool.metadata_differences.map((difference) => (
                  <li key={difference.field}>
                    <span className="mono">{difference.field}</span>:{" "}
                    <span className="line-clamp-2 text-[#a9bad0]">
                      {JSON.stringify(difference.current).slice(0, 180)}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </Callout>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <StatusBadge status={tool.is_approved ? "approved" : "pending"} label={tool.is_approved ? "baseline approved" : "unapproved"} />
        <Badge tone={tool.enabled ? "success" : "outline"}>{tool.enabled ? "gateway enabled" : "gateway disabled"}</Badge>
        <Badge tone="violet">{tool.allowed_roles.length ? `${tool.allowed_roles.length} role(s)` : "all roles"}</Badge>
        <Badge tone="outline">{tool.allowed_clients.length ? `${tool.allowed_clients.length} client(s)` : "all clients"}</Badge>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="access">
            <KeyRound /> Access
          </TabsTrigger>
          <TabsTrigger value="arguments">
            <SlidersHorizontal /> Arguments
          </TabsTrigger>
          <TabsTrigger value="baseline">
            <Fingerprint /> Baseline & schema
          </TabsTrigger>
        </TabsList>

        <TabsContent value="access" className="space-y-3">
          <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-[11px] font-medium text-[#dce7f5]">Expose through gateway</p>
                <p className="mt-0.5 text-[10px] text-[#6d7f97]">
                  Enabling requires an approved baseline and a trusted parent server.
                </p>
              </div>
              <Switch checked={enabled} onCheckedChange={setEnabled} disabled={!canWrite} aria-label="Enable tool" />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Allowed roles</p>
              <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                No selection means every authenticated role. RBAC is still evaluated before policy.
              </p>
              <div className="grid grid-cols-2 gap-1.5">
                {ROLES.map((role) => (
                  <label key={role} className="flex items-center gap-2 text-[10.5px] text-[#b7c6da]">
                    <Checkbox
                      checked={roles.includes(role)}
                      onChange={() => toggleRole(role)}
                      disabled={!canWrite}
                    />
                    {titleCase(role)}
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Client identities</p>
              <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                Comma-separated registered client IDs or exact client names. Leave blank to allow all.
              </p>
              <Input
                value={clients}
                onChange={(event) => setClients(event.target.value)}
                placeholder="e.g. demo-client, analyst-console"
                className="text-xs"
                disabled={!canWrite}
              />
              <p className="text-[9px] text-[#53657d]">
                The API rejects unknown identities; it does not accept wildcard strings.
              </p>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="tool-rate">Rate limit per minute</Label>
              <Input
                id="tool-rate"
                type="number"
                min={1}
                max={10000}
                value={rateLimit}
                onChange={(event) => setRateLimit(event.target.value)}
                placeholder="No limit"
                className="text-xs"
                disabled={!canWrite}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="tool-sensitive">Sensitive data policy</Label>
              <Select
                id="tool-sensitive"
                value={sensitivePolicy}
                onChange={(event) => setSensitivePolicy(event.target.value as Tool["sensitive_data_policy"])}
                className="text-xs"
                disabled={!canWrite}
              >
                {SENSITIVE_POLICIES.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </div>
            <div className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <p className="text-[10.5px] font-medium text-[#dce7f5]">Human approval</p>
                  <p className="mt-0.5 text-[9px] text-[#61738b]">Exact arguments, single use</p>
                </div>
                <Switch
                  checked={requiresApproval}
                  onCheckedChange={setRequiresApproval}
                  disabled={!canWrite}
                  aria-label="Require approval"
                />
              </div>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="arguments" className="space-y-3">
          <div className="space-y-1.5 rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <Label htmlFor="forbidden-patterns">Forbidden argument patterns</Label>
            <p className="text-[9.5px] leading-relaxed text-[#61738b]">
              One rule per line: <span className="mono">label | regular expression</span>. Patterns are
              applied to the flattened argument JSON. A match blocks the call before forwarding.
            </p>
            <Textarea
              id="forbidden-patterns"
              value={patternsText}
              onChange={(event) => setPatternsText(event.target.value)}
              placeholder={"destructive-shell | (?i)(rm\\\\s+-[a-z]*r[a-z]*f)\ninternal-secret | (?i)INTERNAL_SECRET"}
              rows={5}
              className="text-[11px]"
              disabled={!canWrite}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="denied-names">Denied argument names</Label>
              <Input
                id="denied-names"
                value={deniedNames}
                onChange={(event) => setDeniedNames(event.target.value)}
                placeholder="password, api_key, token"
                className="text-xs"
                disabled={!canWrite}
              />
              <p className="text-[9px] text-[#53657d]">Comma-separated, case-insensitive.</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="max-length">Maximum string length</Label>
              <Input
                id="max-length"
                type="number"
                min={1}
                value={maxLength}
                onChange={(event) => setMaxLength(event.target.value)}
                placeholder="Leave blank for no limit"
                className="text-xs"
                disabled={!canWrite}
              />
              <p className="text-[9px] text-[#53657d]">Applies to each string argument individually.</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="path-names">Path argument names</Label>
              <Input
                id="path-names"
                value={pathNames}
                onChange={(event) => setPathNames(event.target.value)}
                placeholder="path, file"
                className="text-xs"
                disabled={!canWrite}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="path-prefixes">Allowed path prefixes</Label>
              <Input
                id="path-prefixes"
                value={pathPrefixes}
                onChange={(event) => setPathPrefixes(event.target.value)}
                placeholder="sandbox/, docs/"
                className="text-xs"
                disabled={!canWrite}
              />
              <p className="text-[9px] text-[#53657d]">
                Relative, forward-slash prefixes. Absolute paths and traversal are rejected.
              </p>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="baseline" className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <Detail label="Qualified name" value={tool.qualified_name} mono />
            <Detail label="Fingerprint" value={tool.metadata_fingerprint} mono />
            <Detail label="Server" value={tool.server_name || "—"} />
            <Detail label="Updated" value={tool.updated_at ? formatDateTime(tool.updated_at) : "—"} />
          </div>

          <div>
            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              Baseline approval history
            </p>
            {history.length ? (
              <div className="space-y-1.5">
                {history.map((baseline) => (
                  <div
                    key={baseline.id}
                    className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      {baseline.is_active ? <Badge tone="success">active</Badge> : <Badge tone="outline">superseded</Badge>}
                      <span className="mono truncate text-[10px] text-[#93a4bb]">{baseline.fingerprint}</span>
                    </div>
                    <p className="mt-1 text-[9.5px] text-[#61738b]">
                      {baseline.approved_at ? `Approved ${formatDateTime(baseline.approved_at)}` : "Approval time unavailable"}
                      {baseline.notes ? ` · ${baseline.notes}` : ""}
                    </p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-[10.5px] text-muted">No baseline approvals recorded for this tool.</p>
            )}
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <div>
              <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Input schema</p>
              <JsonBlock value={tool.input_schema} maxHeight={230} />
            </div>
            <div>
              <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Annotations</p>
              <JsonBlock value={tool.annotations} maxHeight={230} />
            </div>
          </div>
        </TabsContent>
      </Tabs>

      {formError ? (
        <div className="flex items-start gap-2 rounded-lg border border-red-500/25 bg-red-500/[0.055] px-3 py-2 text-[11px] text-red-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{formError}</span>
        </div>
      ) : null}

      {canWrite ? (
        <div className="flex items-center justify-between gap-2 border-t border-line/70 pt-3">
          <p className="text-[9.5px] text-[#61738b]">
            Saving updates the tool record and writes an audit entry. It does not re-approve a changed baseline.
          </p>
          <Button size="sm" onClick={() => void save()} disabled={busy}>
            <ShieldCheck /> {busy ? "Saving…" : "Save permissions"}
          </Button>
        </div>
      ) : (
        <p className="border-t border-line/70 pt-3 text-[10.5px] text-muted">
          Read-only role: tools:write is required to change permissions.
        </p>
      )}
    </div>
  );
}

function Detail({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[11px] text-[#d2deed]", mono && "mono")}>{value}</p>
    </div>
  );
}
