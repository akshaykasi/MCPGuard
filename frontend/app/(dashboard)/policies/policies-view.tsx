"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Braces,
  CheckCircle2,
  FlaskConical,
  Layers,
  Pencil,
  Plus,
  RefreshCw,
  Scale,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, queryString, ApiError } from "@/lib/api";
import type {
  Paginated,
  Policy,
  PolicyAction,
  PolicyDetail,
  PolicyEvaluation,
  RoleName,
  Tool,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import {
  cn,
  formatDateTime,
  prettyJson,
  safeJsonParse,
  titleCase,
} from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { EmptyState, ErrorState, LoadingRows } from "@/components/shared/states";
import { JsonBlock } from "@/components/shared/copy";
import { Badge, DecisionBadge, RiskBadge, StatusBadge } from "@/components/ui/badge";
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

const POLICY_TYPES = [
  { value: "tool_denylist", label: "Tool denylist" },
  { value: "tool_allowlist", label: "Tool allowlist" },
  { value: "server_restriction", label: "Server restriction" },
  { value: "role_permission", label: "Role permission" },
  { value: "argument_restriction", label: "Argument restriction" },
  { value: "sensitive_operation", label: "Sensitive operation" },
  { value: "rate_limit", label: "Rate limit" },
  { value: "data_access", label: "Data access" },
] as const;

const ACTIONS: Array<{ value: PolicyAction; label: string }> = [
  { value: "block", label: "Block" },
  { value: "require_approval", label: "Require approval" },
  { value: "allow", label: "Allow" },
  { value: "monitor", label: "Monitor" },
];

const ROLES: RoleName[] = ["administrator", "security_analyst", "developer", "viewer"];

const TYPE_DESCRIPTIONS: Record<string, string> = {
  tool_denylist: "Deny specific tool names regardless of role or arguments.",
  tool_allowlist: "Deny every tool outside an explicit allowlist, optionally scoped to server slugs.",
  server_restriction: "Deny all calls to specific MCP server slugs.",
  role_permission: "Restrict tools to allowed roles, deny affected roles, or make a role read-only.",
  argument_restriction: "Inspect flattened arguments with regular expressions and block matches.",
  sensitive_operation: "Force human approval for every distinct argument set on selected tools.",
  rate_limit: "Apply a sliding-window limit per client or per tool.",
  data_access: "Flag tools that access governed data classes and append a policy explanation.",
};

const POLICY_TEMPLATES: Record<string, Record<string, unknown>> = {
  tool_denylist: { tools: ["export_customer_data"] },
  tool_allowlist: { allowed_tools: ["secure_search"], server_slugs: [] },
  server_restriction: { denied_servers: ["untrusted-server"] },
  role_permission: {
    tools: ["get_customer_profile"],
    allowed_roles: ["administrator", "security_analyst"],
  },
  argument_restriction: {
    patterns: [{ label: "configured_pattern", regex: "(?i)secret" }],
    scope: "arguments",
  },
  sensitive_operation: { tools: ["export_customer_data"], distinct_arguments: true },
  rate_limit: { limit: 30, window_seconds: 60, scope: "client" },
  data_access: { tools: ["read_private_config"], data_classification: "confidential" },
};

const ACTION_TONE: Record<string, "success" | "danger" | "warning" | "info"> = {
  allow: "success",
  block: "danger",
  require_approval: "warning",
  monitor: "info",
};

function policyError(cause: unknown): string {
  if (cause instanceof ApiError) {
    const details = cause.details as { detail?: { message?: string; errors?: unknown } } | null;
    const errors = details?.detail?.errors;
    if (Array.isArray(errors) && errors.length) {
      return `${details?.detail?.message || cause.message} ${errors.join(" ")}`;
    }
    return cause.message;
  }
  return cause instanceof Error ? cause.message : "The operation failed.";
}

export default function PoliciesPage() {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("policies:write");
  const canEvaluate = hasPermission("policies:evaluate");
  const [type, setType] = useState("");
  const [enabled, setEnabled] = useState("");
  const [search, setSearch] = useState("");
  const [editor, setEditor] = useState<{ mode: "create" } | { mode: "edit"; policy: Policy } | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [dryRunOpen, setDryRunOpen] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const filters = useMemo(
    () => ({ policy_type: type || undefined, enabled: enabled || undefined }),
    [type, enabled],
  );
  const { data, error, loading, refreshing, reload } = useApiQuery<{
    items: Policy[];
    total: number;
    policy_types: string[];
    semantics: string;
  }>(`/policies${queryString(filters)}`, { pollMs: 30_000 });

  const visiblePolicies = useMemo(() => {
    const items = data?.items || [];
    const term = search.trim().toLowerCase();
    if (!term) return items;
    return items.filter(
      (policy) =>
        policy.name.toLowerCase().includes(term) ||
        policy.description.toLowerCase().includes(term) ||
        policy.policy_type.includes(term),
    );
  }, [data, search]);

  const summary = useMemo(() => {
    const items = data?.items || [];
    return {
      total: items.length,
      enabled: items.filter((policy) => policy.enabled).length,
      blocking: items.filter((policy) => policy.enabled && policy.action === "block").length,
      approvals: items.filter((policy) => policy.enabled && policy.action === "require_approval").length,
    };
  }, [data]);

  const toggleEnabled = async (policy: Policy, next: boolean) => {
    setBusyId(policy.id);
    try {
      await api.policies.update(policy.id, { enabled: next });
      toast.success(`${policy.name} ${next ? "enabled" : "disabled"}.`, {
        description: "A new policy version was recorded. New gateway evaluations use the change immediately.",
      });
      reload();
    } catch (cause) {
      toast.error(policyError(cause));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Enforcement"
        title="Security policies"
        description="Versioned, deny-overrides authorization. Block beats require-approval; require-approval beats allow. Higher priority is evaluated first, and every decision is explained."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              Refresh
            </Button>
            {canEvaluate ? (
              <Button variant="secondary" size="sm" onClick={() => setDryRunOpen(true)}>
                <FlaskConical /> Dry run
              </Button>
            ) : null}
            {canWrite ? (
              <Button size="sm" onClick={() => setEditor({ mode: "create" })}>
                <Plus /> New policy
              </Button>
            ) : null}
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>
            {data ? `${summary.total} policies · ${summary.enabled} enabled` : "Loading policies…"}
          </span>
          <span>{summary.blocking} blocking · {summary.approvals} approval-gated</span>
          <span>Dry runs use the production engine and never persist an event.</span>
        </div>
      </PageHeader>

      <Callout tone="info" title="Deny-overrides semantics" icon={<Scale className="h-4 w-4" />}>
        {data?.semantics ||
          "Deny-overrides: block > require_approval > allow. Higher priority is evaluated first."}{" "}
        Policies only affect new evaluations; historical request evidence is immutable. Disabling a policy is
        preferred over deletion when it is referenced by history.
      </Callout>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Policies", value: summary.total, hint: "In the selected view" },
          { label: "Enabled", value: summary.enabled, hint: "Evaluated by the gateway" },
          { label: "Blocking", value: summary.blocking, hint: "Hard deny precedence" },
          { label: "Approval gates", value: summary.approvals, hint: "Single-use human decisions" },
        ].map((item) => (
          <div key={item.label} className="rounded-xl border border-line/70 bg-[#0a1321] px-3.5 py-3">
            <p className="text-[9.5px] font-medium uppercase tracking-wider text-[#6d7f97]">{item.label}</p>
            <p className="mono mt-1 text-[22px] font-semibold text-[#e7eefb]">{item.value}</p>
            <p className="mt-0.5 text-[9.5px] text-[#5f7189]">{item.hint}</p>
          </div>
        ))}
      </div>

      <Card>
        <CardHeader className="pb-2">
          <div>
            <CardTitle>Policy catalogue</CardTitle>
            <CardDescription>Select a policy to inspect conditions, versions and deletion safety.</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="outline">{visiblePolicies.length} shown</Badge>
          </div>
        </CardHeader>
        <CardContent>
          <div className="mb-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <div className="relative">
              <Input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Filter by name or description…"
                className="pl-8 text-xs"
                aria-label="Filter policies"
              />
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
            </div>
            <Select
              value={type}
              onChange={(event) => setType(event.target.value)}
              className="text-xs"
              aria-label="Policy type filter"
            >
              <option value="">All policy types</option>
              {POLICY_TYPES.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
            <Select
              value={enabled}
              onChange={(event) => setEnabled(event.target.value)}
              className="text-xs"
              aria-label="Enabled filter"
            >
              <option value="">Enabled and disabled</option>
              <option value="true">Enabled</option>
              <option value="false">Disabled</option>
            </Select>
            <div className="flex items-center justify-end text-[10px] text-[#61738b]">
              {search ? "Client-side text filter" : "API filters applied"}
            </div>
          </div>

          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? (
            <LoadingRows rows={6} columns={6} />
          ) : visiblePolicies.length === 0 ? (
            <EmptyState
              icon={Scale}
              title={search || type || enabled ? "No policies match these filters" : "No policies configured"}
              description={
                search || type || enabled
                  ? "Adjust the filters. The engine returns only stored policies."
                  : "Create a policy to enforce authorization beyond role-based access control."
              }
              action={
                canWrite && !(search || type || enabled) ? (
                  <Button variant="outline" size="sm" onClick={() => setEditor({ mode: "create" })}>
                    <Plus /> Create a policy
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-line/60">
              <table className="w-full min-w-[980px] text-[11.5px]">
                <thead className="bg-white/[0.025]">
                  <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                    <th className="px-3 py-2 text-left font-medium">Policy</th>
                    <th className="px-3 py-2 text-left font-medium">Type</th>
                    <th className="px-3 py-2 text-left font-medium">Action</th>
                    <th className="px-3 py-2 text-right font-medium">Priority</th>
                    <th className="px-3 py-2 text-left font-medium">Version</th>
                    <th className="px-3 py-2 text-left font-medium">Updated</th>
                    <th className="px-3 py-2 text-left font-medium">Enabled</th>
                  </tr>
                </thead>
                <tbody>
                  {visiblePolicies.map((policy) => (
                    <tr
                      key={policy.id}
                      onClick={() => setDetailId(policy.id)}
                      className="cursor-pointer border-t border-line/50 align-top transition-colors hover:bg-white/[0.028]"
                    >
                      <td className="max-w-[360px] px-3 py-2.5">
                        <p className="text-[11.5px] font-medium text-[#dce7f5]">{policy.name}</p>
                        <p className="mt-0.5 line-clamp-2 text-[10px] leading-relaxed text-[#7d8fa7]">
                          {policy.description || "No description."}
                        </p>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone="violet">{titleCase(policy.policy_type)}</Badge>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone={ACTION_TONE[policy.action] || "neutral"}>{titleCase(policy.action)}</Badge>
                      </td>
                      <td className="mono px-3 py-2.5 text-right text-[#c6d3e4]">{policy.priority}</td>
                      <td className="mono px-3 py-2.5 text-[#93a4bb]">v{policy.version}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-[#7d8fa7]">
                        {policy.updated_at ? formatDateTime(policy.updated_at) : "—"}
                      </td>
                      <td className="px-3 py-2.5" onClick={(event) => event.stopPropagation()}>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={policy.enabled}
                            disabled={!canWrite || busyId === policy.id}
                            onCheckedChange={(checked) => void toggleEnabled(policy, checked)}
                            aria-label={`Toggle ${policy.name}`}
                          />
                          <span className={policy.enabled ? "text-emerald-300" : "text-muted"}>
                            {policy.enabled ? "on" : "off"}
                          </span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Callout tone="warning" title="Policy authoring guidance">
        Scope policies as narrowly as possible. Prefer tool allowlists and role permissions for durable
        least privilege; use argument regexes for specific abuse patterns. The visual editor writes the same
        JSON document the engine validates, and every save records a new immutable version.
      </Callout>

      {editor ? (
        <PolicyEditorDialog
          key={editor.mode === "edit" ? editor.policy.id : "new"}
          mode={editor.mode}
          policy={editor.mode === "edit" ? editor.policy : null}
          canWrite={canWrite}
          onClose={() => setEditor(null)}
          onSaved={() => {
            setEditor(null);
            reload();
          }}
        />
      ) : null}

      {detailId ? (
        <PolicyDetailDialog
          key={detailId}
          policyId={detailId}
          canWrite={canWrite}
          onClose={() => setDetailId(null)}
          onEdit={(policy) => {
            setDetailId(null);
            setEditor({ mode: "edit", policy });
          }}
          onChanged={reload}
        />
      ) : null}

      {dryRunOpen ? (
        <DryRunDialog
          canEvaluate={canEvaluate}
          onClose={() => setDryRunOpen(false)}
        />
      ) : null}
    </div>
  );
}

function PolicyEditorDialog({
  mode,
  policy,
  canWrite,
  onClose,
  onSaved,
}: {
  mode: "create" | "edit";
  policy: Policy | null;
  canWrite: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(policy?.name || "");
  const [description, setDescription] = useState(policy?.description || "");
  const [policyType, setPolicyType] = useState(policy?.policy_type || "argument_restriction");
  const [action, setAction] = useState<PolicyAction>(policy?.action || "block");
  const [priority, setPriority] = useState(policy?.priority ?? 50);
  const [enabled, setEnabled] = useState(policy?.enabled ?? true);
  const [conditionsText, setConditionsText] = useState(
    prettyJson(policy?.conditions || POLICY_TEMPLATES.argument_restriction),
  );
  const [changeNote, setChangeNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const parsed = safeJsonParse<Record<string, unknown>>(conditionsText);
  const conditionsValid = parsed.ok && parsed.value !== null && typeof parsed.value === "object" && !Array.isArray(parsed.value);

  const applyTemplate = () => {
    setConditionsText(prettyJson(POLICY_TEMPLATES[policyType] || {}));
    setError(null);
  };

  const formatJson = () => {
    if (!parsed.ok) {
      setError(`Conditions JSON is invalid: ${parsed.error}`);
      return;
    }
    setConditionsText(prettyJson(parsed.value));
    setError(null);
  };

  const save = async () => {
    setError(null);
    if (name.trim().length < 2) {
      setError("Policy name must be at least 2 characters.");
      return;
    }
    if (!conditionsValid) {
      setError(parsed.ok ? "Conditions must be a JSON object." : `Conditions JSON is invalid: ${parsed.error}`);
      return;
    }
    setBusy(true);
    try {
      if (mode === "create") {
        await api.policies.create({
          name: name.trim(),
          description: description.trim(),
          policy_type: policyType,
          conditions: parsed.value,
          action,
          priority,
          enabled,
        });
        toast.success("Policy created.", {
          description: "Version 1 was recorded in the audit trail and version history.",
        });
      } else if (policy) {
        await api.policies.update(policy.id, {
          name: name.trim(),
          description: description.trim(),
          conditions: parsed.value,
          action,
          priority,
          enabled,
          change_note: changeNote.trim(),
        });
        toast.success("Policy updated.", {
          description: "A new immutable version was recorded.",
        });
      }
      onSaved();
    } catch (cause) {
      setError(policyError(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>{mode === "create" ? "Create a policy" : `Edit ${policy?.name}`}</DialogTitle>
          <DialogDescription>
            Conditions are validated by the production policy engine when saved. The JSON editor is the
            source of truth; templates are starting points, not magic.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="policy-name">Name</Label>
              <Input
                id="policy-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="Block destructive tool arguments"
                className="text-xs"
                maxLength={200}
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="policy-description">Description</Label>
              <Textarea
                id="policy-description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder="What this policy protects and why it exists."
                rows={2}
                maxLength={4000}
                className="font-sans text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="policy-type">Policy type</Label>
              <Select
                id="policy-type"
                value={policyType}
                onChange={(event) => setPolicyType(event.target.value)}
                className="text-xs"
                disabled={mode === "edit"}
              >
                {POLICY_TYPES.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </Select>
              <p className="text-[9.5px] leading-relaxed text-[#61738b]">
                {mode === "edit"
                  ? "Type is immutable. Create a new policy to change the condition category."
                  : TYPE_DESCRIPTIONS[policyType]}
              </p>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1.5">
                <Label htmlFor="policy-action">Action</Label>
                <Select
                  id="policy-action"
                  value={action}
                  onChange={(event) => setAction(event.target.value as PolicyAction)}
                  className="text-xs"
                >
                  {ACTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="policy-priority">Priority (0–1000)</Label>
                <Input
                  id="policy-priority"
                  type="number"
                  min={0}
                  max={1000}
                  value={priority}
                  onChange={(event) => setPriority(Number(event.target.value))}
                  className="text-xs"
                />
              </div>
            </div>
            {mode === "edit" ? (
              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="policy-change-note">Change note</Label>
                <Input
                  id="policy-change-note"
                  value={changeNote}
                  onChange={(event) => setChangeNote(event.target.value)}
                  placeholder="Why this version changed (recorded in the audit trail)"
                  maxLength={1000}
                  className="text-xs"
                />
              </div>
            ) : null}
          </div>

          <div className="space-y-2 rounded-lg border border-line/70 bg-white/[0.015] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  <Braces className="h-3 w-3" /> Conditions JSON
                </p>
                <p className="mt-0.5 text-[9.5px] text-[#61738b]">
                  {conditionsValid ? (
                    <span className="flex items-center gap-1 text-emerald-300">
                      <CheckCircle2 className="h-2.5 w-2.5" /> Valid JSON object
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 text-red-300">
                      <AlertTriangle className="h-2.5 w-2.5" /> {parsed.ok ? "Not an object" : parsed.error}
                    </span>
                  )}
                </p>
              </div>
              <div className="flex gap-1.5">
                <Button variant="outline" size="xs" onClick={applyTemplate}>
                  <Layers /> Insert template
                </Button>
                <Button variant="ghost" size="xs" onClick={formatJson}>
                  Format
                </Button>
              </div>
            </div>
            <Textarea
              value={conditionsText}
              onChange={(event) => setConditionsText(event.target.value)}
              rows={10}
              className={cn(
                "text-[11px]",
                !conditionsValid && "border-red-500/40 focus-visible:border-red-500/50",
              )}
              spellCheck={false}
            />
            <p className="text-[9px] leading-relaxed text-[#53657d]">
              Inserting a template replaces the current document for the selected type. The engine rejects
              unsupported fields for argument restrictions and invalid rate-limit values.
            </p>
          </div>

          <label className="flex items-center gap-2 text-[11px] text-[#b9c6d8]">
            <Checkbox checked={enabled} onChange={(event) => setEnabled(event.target.checked)} />
            Enable this policy for new evaluations
          </label>

          {error ? (
            <div className="flex items-start gap-2 rounded-lg border border-red-500/25 bg-red-500/[0.055] px-3 py-2 text-[11px] text-red-200">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void save()} disabled={busy || !canWrite}>
            {busy ? "Saving…" : mode === "create" ? "Create policy" : "Save new version"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function PolicyDetailDialog({
  policyId,
  canWrite,
  onClose,
  onEdit,
  onChanged,
}: {
  policyId: string;
  canWrite: boolean;
  onClose: () => void;
  onEdit: (policy: Policy) => void;
  onChanged: () => void;
}) {
  const { data, error, loading, reload } = useApiQuery<PolicyDetail>(`/policies/${policyId}`);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const remove = async () => {
    if (!data) return;
    setBusy(true);
    try {
      await api.policies.remove(data.id);
      toast.success("Policy deleted.", { description: "Version history for the policy was removed." });
      setDeleteOpen(false);
      onChanged();
      onClose();
    } catch (cause) {
      toast.error(policyError(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <DialogTitle>{data?.name || "Policy detail"}</DialogTitle>
            {data ? <Badge tone={ACTION_TONE[data.action] || "neutral"}>{titleCase(data.action)}</Badge> : null}
            {data ? <StatusBadge status={data.enabled ? "enabled" : "disabled"} /> : null}
            {data ? <Badge tone="outline">v{data.version}</Badge> : null}
          </div>
          <DialogDescription>
            {data
              ? `${titleCase(data.policy_type)} · priority ${data.priority} · updated ${formatDateTime(data.updated_at)}`
              : "Loading policy…"}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
          {loading && !data ? <LoadingRows rows={5} columns={2} /> : null}
          {data ? (
            <>
              <p className="text-[11.5px] leading-relaxed text-[#b7c6da]">{data.description || "No description."}</p>
              <div>
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Conditions</p>
                <JsonBlock value={data.conditions} maxHeight={230} />
              </div>
              <div>
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Version history ({data.versions.length})
                </p>
                {data.versions.length ? (
                  <div className="space-y-1.5">
                    {data.versions.map((version) => (
                      <details
                        key={version.id}
                        className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2"
                      >
                        <summary className="cursor-pointer text-[10.5px] text-[#b7c6da]">
                          <span className="mono text-accent">v{version.version}</span> ·{" "}
                          {formatDateTime(version.created_at)}
                          <span className="ml-2 text-[9px] text-[#61738b]">changed by {version.changed_by || "system"}</span>
                        </summary>
                        <div className="mt-2">
                          <JsonBlock value={version.snapshot} maxHeight={160} />
                        </div>
                      </details>
                    ))}
                  </div>
                ) : (
                  <p className="text-[10.5px] text-muted">No versions recorded.</p>
                )}
              </div>
            </>
          ) : null}
        </DialogBody>
        <DialogFooter className="sm:justify-between">
          <div className="flex gap-2">
            {data && canWrite ? (
              <Button variant="secondary" size="sm" onClick={() => onEdit(data)}>
                <Pencil /> Edit
              </Button>
            ) : null}
          </div>
          <div className="flex gap-2">
            {data && canWrite ? (
              <Button variant="ghost" size="sm" onClick={() => setDeleteOpen(true)} disabled={busy}>
                <Trash2 /> Delete
              </Button>
            ) : null}
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="Delete this policy?"
        description="Deletion is refused when historical request evidence references the policy. Disable it instead to preserve audit integrity."
        confirmLabel="Delete policy"
        destructive
        busy={busy}
        onConfirm={remove}
      />
    </Dialog>
  );
}

function DryRunDialog({
  canEvaluate,
  onClose,
}: {
  canEvaluate: boolean;
  onClose: () => void;
}) {
  const { role } = useAuth();
  const { data: toolsData } = useApiQuery<Paginated<Tool>>("/tools?page_size=200", { pollMs: 60_000 });
  const [toolName, setToolName] = useState("");
  const [roleOverride, setRoleOverride] = useState<RoleName | "">("");
  const [argumentsText, setArgumentsText] = useState("{\n  \n}");
  const [draftText, setDraftText] = useState("");
  const [includeDraft, setIncludeDraft] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PolicyEvaluation | null>(null);

  const tools = toolsData?.items || [];
  const selectedTool = toolName || tools[0]?.qualified_name || "";
  const parsedArgs = safeJsonParse<Record<string, unknown>>(argumentsText);

  const evaluate = async () => {
    setError(null);
    setResult(null);
    if (!selectedTool) {
      setError("No tool is available in the registry. Register and approve a tool first.");
      return;
    }
    if (!parsedArgs.ok || !parsedArgs.value || typeof parsedArgs.value !== "object" || Array.isArray(parsedArgs.value)) {
      setError(parsedArgs.ok ? "Arguments must be a JSON object." : `Arguments JSON is invalid: ${parsedArgs.error}`);
      return;
    }
    let draftPolicy: Record<string, unknown> | undefined;
    if (includeDraft) {
      const parsedDraft = safeJsonParse<Record<string, unknown>>(draftText);
      if (!parsedDraft.ok || !parsedDraft.value || typeof parsedDraft.value !== "object") {
        setError(parsedDraft.ok ? "Draft policy must be a JSON object." : `Draft JSON is invalid: ${parsedDraft.error}`);
        return;
      }
      draftPolicy = parsedDraft.value;
    }
    setBusy(true);
    try {
      const evaluation = await api.policies.evaluate({
        tool_name: selectedTool,
        arguments: parsedArgs.value,
        role: roleOverride || undefined,
        draft_policy: draftPolicy,
      });
      setResult(evaluation);
      toast.success("Dry-run completed.", {
        description: "No request event or threat was created; the production engine was reused in isolation.",
      });
    } catch (cause) {
      setError(policyError(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>Production policy dry run</DialogTitle>
          <DialogDescription>
            Evaluates the real enabled policy engine, risk scoring and authorization checks against a tool
            call. The preview is not persisted as request evidence.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          {!canEvaluate ? (
            <Callout tone="warning" title="Read-only role">
              policies:evaluate is required to run the engine preview.
            </Callout>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="dry-tool">Tool</Label>
              <Select
                id="dry-tool"
                value={selectedTool}
                onChange={(event) => setToolName(event.target.value)}
                className="text-xs"
                disabled={!tools.length}
              >
                {tools.length ? (
                  tools.map((tool) => (
                    <option key={tool.id} value={tool.qualified_name}>
                      {tool.qualified_name}
                    </option>
                  ))
                ) : (
                  <option value="">No approved tools available</option>
                )}
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="dry-role">Role to evaluate</Label>
              <Select
                id="dry-role"
                value={roleOverride}
                onChange={(event) => setRoleOverride(event.target.value as RoleName | "")}
                className="text-xs"
              >
                <option value="">Use my role ({role ? titleCase(role) : "unknown"})</option>
                {ROLES.map((roleName) => (
                  <option key={roleName} value={roleName}>
                    {titleCase(roleName)}
                  </option>
                ))}
              </Select>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="dry-arguments">Tool arguments (JSON object)</Label>
            <Textarea
              id="dry-arguments"
              value={argumentsText}
              onChange={(event) => setArgumentsText(event.target.value)}
              rows={6}
              className={cn(
                "text-[11px]",
                !parsedArgs.ok && "border-red-500/40 focus-visible:border-red-500/50",
              )}
              spellCheck={false}
            />
            <p className="text-[9px] text-[#53657d]">
              {parsedArgs.ok ? "Valid JSON object." : parsedArgs.error}
            </p>
          </div>

          <label className="flex items-center gap-2 text-[11px] text-[#b9c6d8]">
            <Checkbox checked={includeDraft} onChange={(event) => setIncludeDraft(event.target.checked)} />
            Layer an unsaved draft policy on top of enabled production policies
          </label>

          {includeDraft ? (
            <div className="space-y-1.5">
              <Label htmlFor="dry-draft">Draft policy document</Label>
              <Textarea
                id="dry-draft"
                value={draftText}
                onChange={(event) => setDraftText(event.target.value)}
                rows={8}
                placeholder={prettyJson({
                  name: "Draft policy",
                  description: "Preview only",
                  policy_type: "argument_restriction",
                  conditions: { patterns: [{ label: "preview", regex: "(?i)secret" }] },
                  action: "block",
                  priority: 50,
                  enabled: true,
                })}
                className="text-[11px]"
                spellCheck={false}
              />
              <p className="text-[9px] text-[#53657d]">
                Requires the full PolicyCreate shape: name, description, policy_type, conditions, action,
                priority, enabled. The draft never changes stored policies.
              </p>
            </div>
          ) : null}

          {error ? (
            <div className="flex items-start gap-2 rounded-lg border border-red-500/25 bg-red-500/[0.055] px-3 py-2 text-[11px] text-red-200">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          ) : null}

          {result ? (
            <div className="space-y-3 rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <div className="flex flex-wrap items-center gap-2">
                <DecisionBadge decision={result.decision} />
                <RiskBadge level={result.risk_level} score={result.risk_score} />
                <Badge tone="violet">{titleCase(result.role)}</Badge>
                <Badge tone="outline">{result.persisted ? "persisted" : "not persisted"}</Badge>
                {result.draft_included ? <Badge tone="info">draft included</Badge> : null}
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
                  <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Tool</p>
                  <p className="mono mt-1 text-[10.5px] text-[#d2deed]">{result.tool.qualified_name}</p>
                </div>
                <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
                  <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Authorization</p>
                  <p className={cn("mt-1 text-[10.5px]", result.authorization.allowed ? "text-emerald-300" : "text-red-300")}>
                    {result.authorization.allowed ? "allowed" : result.authorization.failure || "denied"}
                  </p>
                </div>
              </div>
              {result.reasons.length ? (
                <div>
                  <p className="mb-1 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">Reasons</p>
                  <ul className="list-inside list-disc space-y-0.5 text-[10.5px] text-[#93a4bb]">
                    {result.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
              <div>
                <p className="mb-1 text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                  Policy matches ({result.policy_matches.length})
                </p>
                {result.policy_matches.length ? (
                  <div className="space-y-1">
                    {result.policy_matches.map((match) => (
                      <div key={`${match.policy}-${match.priority}`} className="rounded-md border border-line/60 px-2 py-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={ACTION_TONE[match.action] || "neutral"}>{titleCase(match.action)}</Badge>
                          <span className="text-[10.5px] text-[#d2deed]">{match.policy}</span>
                          <span className="mono text-[9px] text-[#61738b]">priority {match.priority}</span>
                        </div>
                        <p className="mt-0.5 text-[9.5px] text-[#7d8fa7]">{match.reason}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-[10px] text-muted">No policy triggered for this input.</p>
                )}
              </div>
              <JsonBlock
                value={{
                  risk_breakdown: result.risk_breakdown,
                  authorization: result.authorization,
                  findings: result.findings,
                }}
                maxHeight={240}
              />
              <p className="text-[9px] leading-relaxed text-[#61738b]">{result.notes.join(" ")}</p>
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            Close
          </Button>
          <Button size="sm" onClick={() => void evaluate()} disabled={busy || !canEvaluate}>
            <ShieldCheck /> {busy ? "Evaluating…" : "Evaluate production engine"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
