"use client";

import { useState } from "react";
import {
  BookOpen,
  KeyRound,
  Layers,
  Link2,
  RefreshCw,
  RotateCcw,
  Save,
  Settings as SettingsIcon,
  UserPlus,
  Users,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type {
  Client,
  ClientCreated,
  GatewaySetting,
  HealthResponse,
  Paginated,
  Role,
  RoleName,
  SettingsResponse,
  User,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatNumber, titleCase } from "@/lib/utils";
import { PageHeader } from "@/components/shared/page-header";
import { Callout } from "@/components/shared/callout";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { RelativeTime } from "@/components/shared/time";
import { Badge } from "@/components/ui/badge";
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
const RISK_FIELDS = [
  "prompt_injection",
  "behavioral",
  "graph",
  "tool_sensitivity",
  "data_sensitivity",
  "tool_integrity",
];
const THRESHOLD_FIELDS = ["medium_min", "allow_max", "approval_min", "block_min", "critical_min"];
const RETENTION_FIELDS = ["audit_log_days", "request_event_days", "test_result_days"];
const NOTIFICATION_FIELDS = ["critical_alerts", "approval_requests", "daily_digest"];
const GATEWAY_NUMBERS = ["rate_limit_per_minute", "approval_ttl_minutes", "upstream_timeout_seconds"];
const DETECTION_NUMBERS: Array<{
  name: string;
  min: number;
  max: number;
  step: number;
}> = [
  { name: "prompt_injection_threshold", min: 0, max: 1, step: 0.05 },
  { name: "semantic_threshold", min: 0, max: 1, step: 0.05 },
  { name: "graph_lookback_minutes", min: 1, max: 120, step: 1 },
  { name: "behavior_anomaly_threshold", min: 0, max: 1, step: 0.05 },
];
const DETECTION_BOOLS = [
  "semantic_classifier_enabled",
  "graph_analysis_enabled",
  "behavior_analysis_enabled",
  "store_sanitized_evidence",
];

function asNumber(value: unknown, fallback = 0) {
  return typeof value === "number" ? value : Number(value) || fallback;
}

function asString(value: unknown) {
  return typeof value === "string" ? value : "";
}

function asBoolean(value: unknown) {
  return Boolean(value);
}

function backendUrl() {
  return (process.env.NEXT_PUBLIC_BACKEND_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
}

function wsUrl() {
  if (process.env.NEXT_PUBLIC_WS_URL) return process.env.NEXT_PUBLIC_WS_URL;
  return `${backendUrl().replace(/^http/, "ws")}/ws/security-events`;
}

export default function SettingsPage() {
  const { hasPermission } = useAuth();
  const canManageSettings = hasPermission("policies:write");
  const canManageUsers = hasPermission("users:write");
  const canReadClients = hasPermission("clients:read");
  const [tab, setTab] = useState("runtime");

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Configuration"
        title="Settings"
        description="Runtime security configuration, dashboard identities and MCP client credentials. Secrets are stored as hashes; API keys are revealed only at creation or rotation."
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-[#61738b]">
          <span>For multi-replica deployments, replace the in-memory rate limiter with a shared backend.</span>
          <span>Secrets are environment-managed and are never returned by the settings API.</span>
        </div>
      </PageHeader>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="runtime">
            <SettingsIcon /> Runtime config
          </TabsTrigger>
          <TabsTrigger value="identity">
            <Users /> Users & clients
          </TabsTrigger>
          <TabsTrigger value="integration">
            <Link2 /> Integration
          </TabsTrigger>
        </TabsList>

        <TabsContent value="runtime">
          <RuntimeTab canManage={canManageSettings} />
        </TabsContent>

        <TabsContent value="identity">
          {canManageUsers || canReadClients ? (
            <div className="space-y-4">
              {canManageUsers ? <UsersCard /> : null}
              {canReadClients ? <ClientsCard canManage={hasPermission("clients:write")} /> : null}
              {!canManageUsers && canReadClients ? (
                <Callout tone="info" title="Limited identity access">
                  Your role can inspect MCP client credentials but cannot create dashboard users. User
                  management requires users:write, which the seeded role model grants to administrators.
                </Callout>
              ) : null}
            </div>
          ) : (
            <PermissionNotice permission="users:write or clients:read" />
          )}
        </TabsContent>

        <TabsContent value="integration">
          <IntegrationTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function RuntimeTab({ canManage }: { canManage: boolean }) {
  const { data, error, loading, refreshing, reload } = useApiQuery<SettingsResponse>(
    canManage ? "/settings" : null,
    { pollMs: 60_000 },
  );

  if (!canManage) {
    return <PermissionNotice permission="policies:write" />;
  }

  return (
    <div className="space-y-4">
      {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
      {loading && !data ? <LoadingRows rows={6} columns={3} /> : null}

      {data ? (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            {data.items.map((setting) => (
              <SettingSection
                key={`${setting.key}-${setting.updated_at || ""}`}
                setting={setting}
                onSaved={() => {
                  reload();
                }}
              />
            ))}
          </div>

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Runtime guarantees</CardTitle>
                <CardDescription>Read-only facts from the running backend process.</CardDescription>
              </div>
              <Button variant="outline" size="sm" onClick={reload} disabled={refreshing}>
                <RefreshCw className={cn(refreshing && "animate-spin")} /> Refresh
              </Button>
            </CardHeader>
            <CardContent className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              <RuntimeFact label="Environment" value={data.runtime.environment} />
              <RuntimeFact label="Gateway path" value={data.runtime.mcp_gateway_path} mono />
              <RuntimeFact label="Transport" value={data.runtime.transport} />
              <RuntimeFact label="Rate limiter" value={data.runtime.rate_limiter_backend} />
              <RuntimeFact label="Transactional approvals" value={data.runtime.transactional_approvals ? "Enabled" : "Disabled"} />
              <RuntimeFact label="Audit destination" value={data.runtime.audit_destination} />
            </CardContent>
          </Card>

          <Callout tone="info" title="Change semantics">
            {data.notes.join(" ")} Saved settings apply to new evaluations; in-flight calls keep their
            snapshot and historical evidence is immutable. Every change is written to the audit trail.
          </Callout>
        </>
      ) : null}
    </div>
  );
}

function SettingSection({
  setting,
  onSaved,
}: {
  setting: GatewaySetting;
  onSaved: () => void;
}) {
  const [values, setValues] = useState<Record<string, unknown>>({ ...setting.value });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const update = (name: string, value: unknown) => setValues((current) => ({ ...current, [name]: value }));

  const weightTotal = RISK_FIELDS.reduce((sum, name) => sum + asNumber(values[name]), 0);

  const save = async () => {
    setError(null);
    setBusy(true);
    try {
      await api.settings.update(setting.key, values);
      toast.success(`${titleCase(setting.key)} updated.`, {
        description: "New evaluations use the saved configuration immediately.",
      });
      onSaved();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to save the setting.");
    } finally {
      setBusy(false);
    }
  };

  const renderFields = () => {
    if (setting.key === "risk_weights") {
      return (
        <div className="space-y-2">
          {RISK_FIELDS.map((name) => (
            <div key={name} className="grid grid-cols-[1fr_110px] items-center gap-2">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Input
                id={`setting-${name}`}
                type="number"
                min={0}
                max={1}
                step={0.01}
                value={asNumber(values[name])}
                onChange={(event) => update(name, Number(event.target.value))}
                className="h-8 text-xs"
              />
            </div>
          ))}
          <div
            className={cn(
              "rounded-md border px-2.5 py-1.5 text-[9.5px]",
              Math.abs(weightTotal - 1) <= 0.001
                ? "border-emerald-500/20 bg-emerald-500/[0.04] text-emerald-200"
                : "border-amber-500/20 bg-amber-500/[0.04] text-amber-200",
            )}
          >
            Weight total: <span className="mono">{weightTotal.toFixed(2)}</span>
            {Math.abs(weightTotal - 1) > 0.001 ? " — the documented configuration expects 1.00." : " — normalized."}
          </div>
        </div>
      );
    }

    if (setting.key === "thresholds") {
      return (
        <div className="space-y-2">
          {THRESHOLD_FIELDS.map((name) => (
            <div key={name} className="grid grid-cols-[1fr_110px] items-center gap-2">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Input
                id={`setting-${name}`}
                type="number"
                min={0}
                max={100}
                value={asNumber(values[name])}
                onChange={(event) => update(name, Number(event.target.value))}
                className="h-8 text-xs"
              />
            </div>
          ))}
          <p className="text-[9px] leading-relaxed text-[#53657d]">
            Required ordering: medium_min ≤ allow_max and approval_min ≤ block_min ≤ critical_min.
            Confirmed policy violations still override these bands.
          </p>
        </div>
      );
    }

    if (setting.key === "retention") {
      return (
        <div className="space-y-2">
          {RETENTION_FIELDS.map((name) => (
            <div key={name} className="grid grid-cols-[1fr_110px] items-center gap-2">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Input
                id={`setting-${name}`}
                type="number"
                min={1}
                max={3650}
                value={asNumber(values[name])}
                onChange={(event) => update(name, Number(event.target.value))}
                className="h-8 text-xs"
              />
            </div>
          ))}
          <p className="text-[9px] text-[#53657d]">Applied by the maintenance script; there is no destructive auto-purge here.</p>
        </div>
      );
    }

    if (setting.key === "gateway") {
      return (
        <div className="space-y-2">
          {GATEWAY_NUMBERS.map((name) => (
            <div key={name} className="grid grid-cols-[1fr_130px] items-center gap-2">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Input
                id={`setting-${name}`}
                type="number"
                min={1}
                max={name === "rate_limit_per_minute" ? 10000 : name === "approval_ttl_minutes" ? 1440 : 120}
                step={1}
                value={asNumber(values[name])}
                onChange={(event) => update(name, Number(event.target.value))}
                className="h-8 text-xs"
              />
            </div>
          ))}
          <div className="space-y-1">
            <Label htmlFor="setting-default_tool_sensitive_policy">Default sensitive-data policy</Label>
            <Select
              id="setting-default_tool_sensitive_policy"
              value={asString(values.default_tool_sensitive_policy)}
              onChange={(event) => update("default_tool_sensitive_policy", event.target.value)}
              className="h-8 text-xs"
            >
              <option value="allow">Allow</option>
              <option value="redact">Redact</option>
              <option value="block">Block</option>
            </Select>
          </div>
        </div>
      );
    }

    if (setting.key === "detection") {
      return (
        <div className="space-y-2">
          {DETECTION_BOOLS.map((name) => (
            <div key={name} className="flex items-center justify-between gap-2 rounded-md border border-line/60 px-2.5 py-1.5">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Switch
                id={`setting-${name}`}
                checked={asBoolean(values[name])}
                onCheckedChange={(checked) => update(name, checked)}
                aria-label={titleCase(name)}
              />
            </div>
          ))}
          {DETECTION_NUMBERS.map((field) => (
            <div key={field.name} className="grid grid-cols-[1fr_110px] items-center gap-2">
              <Label htmlFor={`setting-${field.name}`}>{titleCase(field.name)}</Label>
              <Input
                id={`setting-${field.name}`}
                type="number"
                min={field.min}
                max={field.max}
                step={field.step}
                value={asNumber(values[field.name])}
                onChange={(event) => update(field.name, Number(event.target.value))}
                className="h-8 text-xs"
              />
            </div>
          ))}
          <p className="text-[9px] leading-relaxed text-[#53657d]">
            Prompt-injection detection is hybrid: lexical rules stay active, while the local semantic
            classifier adds probabilistic evidence and never blocks on its own. Graph sequence analysis
            uses the lookback window, and behavioral scores come from per-client Isolation Forest baselines
            that never block autonomously. Saved settings apply to new evaluations; in-flight calls keep
            their original configuration.
          </p>
        </div>
      );
    }

    if (setting.key === "notifications") {
      return (
        <div className="space-y-2">
          {NOTIFICATION_FIELDS.map((name) => (
            <div key={name} className="flex items-center justify-between gap-2 rounded-md border border-line/60 px-2.5 py-1.5">
              <Label htmlFor={`setting-${name}`}>{titleCase(name)}</Label>
              <Switch
                id={`setting-${name}`}
                checked={asBoolean(values[name])}
                onCheckedChange={(checked) => update(name, checked)}
                aria-label={titleCase(name)}
              />
            </div>
          ))}
          <p className="text-[9px] text-[#53657d]">Local preferences only; no external delivery channel is assumed.</p>
        </div>
      );
    }

    return <JsonBlock value={setting.value} maxHeight={180} />;
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="text-[12.5px]">{titleCase(setting.key)}</CardTitle>
          <CardDescription>{setting.description}</CardDescription>
        </div>
        <Badge tone="outline">{setting.updated_at ? <RelativeTime value={setting.updated_at} /> : "seed"}</Badge>
      </CardHeader>
      <CardContent className="space-y-3">
        {renderFields()}
        <div className="flex items-center justify-between gap-2 border-t border-line/60 pt-2.5">
          <span className="text-[9px] text-[#53657d]">Validated by the backend; changes are audited.</span>
          <Button variant="secondary" size="xs" onClick={() => void save()} disabled={busy}>
            <Save /> {busy ? "Saving…" : "Save"}
          </Button>
        </div>
        {error ? (
          <div className="rounded-lg border border-red-500/20 bg-red-500/[0.04] px-2.5 py-1.5 text-[10px] text-red-200">
            {error}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function RuntimeFact({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/60 bg-white/[0.015] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className={cn("mt-1 break-words text-[10.5px] text-[#d2deed]", mono && "mono")}>{value}</p>
    </div>
  );
}

function UsersCard() {
  const { data: roles } = useApiQuery<{ items: Role[]; total: number }>("/roles");
  const { data, error, loading, reload } = useApiQuery<Paginated<User>>("/users?page_size=100", {
    pollMs: 60_000,
  });
  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const toggleActive = async (user: User, active: boolean) => {
    setBusyId(user.id);
    try {
      await api.identity.updateUser(user.id, { is_active: active });
      toast.success(`${user.email} ${active ? "activated" : "deactivated"}.`);
      reload();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update the user.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Dashboard users</CardTitle>
          <CardDescription>
            {data ? `${formatNumber(data.pagination.total)} user(s). Role changes are audit-logged.` : "Loading users…"}
          </CardDescription>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={reload}>
            <RefreshCw /> Refresh
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <UserPlus /> New user
          </Button>
        </div>
      </CardHeader>
      <CardContent className="px-3 pb-3">
        {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
        {loading && !data ? (
          <LoadingRows rows={5} columns={4} />
        ) : (data?.items.length || 0) === 0 ? (
          <EmptyState icon={Users} title="No dashboard users" description="Create the first operator account." compact />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line/60">
            <table className="w-full min-w-[760px] text-[11.5px]">
              <thead className="bg-white/[0.025]">
                <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                  <th className="px-3 py-2 text-left font-medium">User</th>
                  <th className="px-3 py-2 text-left font-medium">Role</th>
                  <th className="px-3 py-2 text-left font-medium">Active</th>
                  <th className="px-3 py-2 text-left font-medium">Last login</th>
                  <th className="px-3 py-2 text-right font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {data?.items.map((user) => (
                  <tr key={user.id} className="border-t border-line/50 hover:bg-white/[0.02]">
                    <td className="px-3 py-2">
                      <p className="text-[11px] text-[#dce7f5]">{user.full_name}</p>
                      <p className="text-[9.5px] text-[#61738b]">{user.email}</p>
                    </td>
                    <td className="px-3 py-2">
                      <Badge tone="violet">{titleCase(user.role)}</Badge>
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={user.is_active}
                          disabled={busyId === user.id}
                          onCheckedChange={(checked) => void toggleActive(user, checked)}
                          aria-label={`Toggle ${user.email}`}
                        />
                        <span className={user.is_active ? "text-emerald-300" : "text-muted"}>
                          {user.is_active ? "active" : "disabled"}
                        </span>
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-[#93a4bb]">
                      {user.last_login_at ? <RelativeTime value={user.last_login_at} /> : "Never"}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <Button variant="outline" size="xs" onClick={() => setEditing(user)}>
                        Edit
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>

      <UserCreateDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        roles={roles?.items || []}
        onCreated={() => {
          reload();
          setCreateOpen(false);
        }}
      />
      <UserEditDialog
        key={editing?.id || "none"}
        user={editing}
        roles={roles?.items || []}
        onClose={() => setEditing(null)}
        onSaved={() => {
          setEditing(null);
          reload();
        }}
      />
    </Card>
  );
}

function UserCreateDialog({
  open,
  onOpenChange,
  roles,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  roles: Role[];
  onCreated: () => void;
}) {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<RoleName>("viewer");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setError(null);
    if (fullName.trim().length < 1) {
      setError("Full name is required.");
      return;
    }
    if (!email.trim()) {
      setError("Email is required.");
      return;
    }
    if (password.length < 10) {
      setError("Password must be at least 10 characters.");
      return;
    }
    setBusy(true);
    try {
      await api.identity.createUser({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        role,
      });
      toast.success("Dashboard user created.", {
        description: "The password is stored as a hash and cannot be retrieved later.",
      });
      setFullName("");
      setEmail("");
      setPassword("");
      setRole("viewer");
      onCreated();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create the user.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Create a dashboard user</DialogTitle>
          <DialogDescription>Accounts are local to MCPGuard. Passwords are hashed with the backend password hasher.</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="new-user-name">Full name</Label>
            <Input id="new-user-name" value={fullName} onChange={(event) => setFullName(event.target.value)} maxLength={150} className="text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-user-email">Email</Label>
            <Input id="new-user-email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} className="text-xs" />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="new-user-password">Password (min 10)</Label>
              <Input id="new-user-password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} className="text-xs" autoComplete="new-password" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-user-role">Role</Label>
              <Select id="new-user-role" value={role} onChange={(event) => setRole(event.target.value as RoleName)} className="text-xs">
                {ROLES.map((name) => (
                  <option key={name} value={name}>
                    {titleCase(name)}
                  </option>
                ))}
              </Select>
            </div>
          </div>
          {roles.length ? (
            <p className="text-[9.5px] leading-relaxed text-[#61738b]">
              {roles.find((item) => item.name === role)?.description}
            </p>
          ) : null}
          {error ? <ErrorLine message={error} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void submit()} disabled={busy}>
            {busy ? "Creating…" : "Create user"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function UserEditDialog({
  user,
  roles,
  onClose,
  onSaved,
}: {
  user: User | null;
  roles: Role[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [role, setRole] = useState<RoleName>(user?.role || "viewer");
  const [active, setActive] = useState(user?.is_active ?? true);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async () => {
    if (!user) return;
    setError(null);
    if (password && password.length < 10) {
      setError("A new password must be at least 10 characters.");
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        full_name: fullName.trim(),
        role,
        is_active: active,
      };
      if (password) body.password = password;
      await api.identity.updateUser(user.id, body);
      toast.success(`${user.email} updated.`);
      onSaved();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update the user.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={user !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Edit {user?.email}</DialogTitle>
          <DialogDescription>
            Deactivating the last active administrator or your own account is rejected by the backend.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="edit-user-name">Full name</Label>
            <Input id="edit-user-name" value={fullName} onChange={(event) => setFullName(event.target.value)} maxLength={150} className="text-xs" />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="edit-user-role">Role</Label>
              <Select id="edit-user-role" value={role} onChange={(event) => setRole(event.target.value as RoleName)} className="text-xs">
                {ROLES.map((name) => (
                  <option key={name} value={name}>
                    {titleCase(name)}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="edit-user-password">New password (optional)</Label>
              <Input
                id="edit-user-password"
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Leave blank to keep current"
                className="text-xs"
                autoComplete="new-password"
              />
            </div>
          </div>
          <label className="flex items-center gap-2 text-[11px] text-[#b9c6d8]">
            <Checkbox checked={active} onChange={(event) => setActive(event.target.checked)} />
            Account is active
          </label>
          {roles.length ? (
            <p className="text-[9.5px] leading-relaxed text-[#61738b]">
              {roles.find((item) => item.name === role)?.description}
            </p>
          ) : null}
          {error ? <ErrorLine message={error} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void save()} disabled={busy || !user}>
            {busy ? "Saving…" : "Save user"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ClientsCard({ canManage }: { canManage: boolean }) {
  const { data, error, loading, reload } = useApiQuery<Paginated<Client>>("/clients?page_size=100", {
    pollMs: 60_000,
  });
  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<Client | null>(null);
  const [rotating, setRotating] = useState<Client | null>(null);
  const [rotatingBusy, setRotatingBusy] = useState(false);
  const [secret, setSecret] = useState<{ key: string; warning: string; title: string } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const toggleActive = async (client: Client, active: boolean) => {
    setBusyId(client.id);
    try {
      await api.identity.updateClient(client.id, { is_active: active });
      toast.success(`${client.name} ${active ? "activated" : "deactivated"}.`);
      reload();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update the client.");
    } finally {
      setBusyId(null);
    }
  };

  const rotate = async () => {
    if (!rotating) return;
    setRotatingBusy(true);
    try {
      const created = await api.identity.rotateClient(rotating.id);
      setRotating(null);
      setSecret({
        key: created.api_key,
        warning: created.warning,
        title: `New API key for ${created.client.name}`,
      });
      reload();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to rotate the key.");
    } finally {
      setRotatingBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>MCP client credentials</CardTitle>
          <CardDescription>
            {data
              ? `${formatNumber(data.pagination.total)} identity(ies). Keys are shown once and stored as hashes.`
              : "Loading clients…"}
          </CardDescription>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={reload}>
            <RefreshCw /> Refresh
          </Button>
          {canManage ? (
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <KeyRound /> New client key
            </Button>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="px-3 pb-3">
        {error && !data ? <ErrorState message={error} onRetry={reload} /> : null}
        {loading && !data ? (
          <LoadingRows rows={5} columns={5} />
        ) : (data?.items.length || 0) === 0 ? (
          <EmptyState
            icon={KeyRound}
            title="No MCP client credentials"
            description={
              canManage
                ? "Create an API key to connect an MCP client to /mcp/gateway. The plaintext key is revealed once."
                : "No client credentials exist."
            }
            action={
              canManage ? (
                <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
                  <KeyRound /> Create client key
                </Button>
              ) : undefined
            }
            compact
          />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line/60">
            <table className="w-full min-w-[900px] text-[11.5px]">
              <thead className="bg-white/[0.025]">
                <tr className="text-[9.5px] uppercase tracking-wide text-[#6d7f97]">
                  <th className="px-3 py-2 text-left font-medium">Client</th>
                  <th className="px-3 py-2 text-left font-medium">Role</th>
                  <th className="px-3 py-2 text-left font-medium">Key prefix</th>
                  <th className="px-3 py-2 text-left font-medium">Last seen</th>
                  <th className="px-3 py-2 text-left font-medium">Active</th>
                  <th className="px-3 py-2 text-right font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {data?.items.map((client) => (
                  <tr key={client.id} className="border-t border-line/50 hover:bg-white/[0.02]">
                    <td className="px-3 py-2">
                      <p className="text-[11px] text-[#dce7f5]">{client.name}</p>
                      <p className="mono text-[9px] text-[#61738b]">{client.client_id}</p>
                    </td>
                    <td className="px-3 py-2">
                      <Badge tone="violet">{titleCase(client.role)}</Badge>
                    </td>
                    <td className="mono px-3 py-2 text-[10px] text-[#93a4bb]">{client.api_key_prefix}…</td>
                    <td className="px-3 py-2 text-[#93a4bb]">
                      {client.last_seen_at ? <RelativeTime value={client.last_seen_at} /> : "Never"}
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={client.is_active}
                          disabled={!canManage || busyId === client.id}
                          onCheckedChange={(checked) => void toggleActive(client, checked)}
                          aria-label={`Toggle ${client.name}`}
                        />
                        <span className={client.is_active ? "text-emerald-300" : "text-muted"}>
                          {client.is_active ? "active" : "disabled"}
                        </span>
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      {canManage ? (
                        <div className="flex justify-end gap-1.5">
                          <Button variant="outline" size="xs" onClick={() => setEditing(client)}>
                            Edit
                          </Button>
                          <Button variant="ghost" size="xs" onClick={() => setRotating(client)}>
                            <RotateCcw /> Rotate
                          </Button>
                        </div>
                      ) : (
                        <span className="text-[9.5px] text-muted">read-only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>

      <ClientCreateDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(created) => {
          setCreateOpen(false);
          setSecret({
            key: created.api_key,
            warning: created.warning,
            title: `API key for ${created.client.name}`,
          });
          reload();
        }}
      />
      <ClientEditDialog
        key={editing?.id || "none"}
        client={editing}
        onClose={() => setEditing(null)}
        onSaved={() => {
          setEditing(null);
          reload();
        }}
      />
      <ConfirmDialog
        open={rotating !== null}
        onOpenChange={(open) => (!open ? setRotating(null) : undefined)}
        title="Rotate this client API key?"
        description={`The current key for ${rotating?.name || "this client"} becomes invalid immediately. The new plaintext key is shown once and cannot be retrieved later.`}
        confirmLabel="Rotate key"
        destructive
        busy={rotatingBusy}
        onConfirm={rotate}
      />
      <SecretDialog secret={secret} onClose={() => setSecret(null)} />
    </Card>
  );
}

function ClientCreateDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (created: ClientCreated) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [role, setRole] = useState<RoleName>("developer");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setError(null);
    if (name.trim().length < 2) {
      setError("Client name must be at least 2 characters.");
      return;
    }
    setBusy(true);
    try {
      const created = await api.identity.createClient({
        name: name.trim(),
        description: description.trim(),
        role,
      });
      setName("");
      setDescription("");
      setRole("developer");
      onCreated(created);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create the client key.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Create an MCP client key</DialogTitle>
          <DialogDescription>
            The client identity carries the selected role. Gateway RBAC and tool permissions are evaluated
            against this role on every request.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="new-client-name">Client name</Label>
            <Input id="new-client-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={150} className="text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-client-description">Description</Label>
            <Textarea
              id="new-client-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={1000}
              rows={2}
              className="font-sans text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-client-role">Role</Label>
            <Select id="new-client-role" value={role} onChange={(event) => setRole(event.target.value as RoleName)} className="text-xs">
              {ROLES.map((name) => (
                <option key={name} value={name}>
                  {titleCase(name)}
                </option>
              ))}
            </Select>
          </div>
          <Callout tone="info" title="Key handling">
            The plaintext API key is displayed once after creation. MCPGuard stores only a SHA-256 hash and
            the first 12 characters as a display prefix.
          </Callout>
          {error ? <ErrorLine message={error} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void submit()} disabled={busy}>
            {busy ? "Creating…" : "Create credential"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ClientEditDialog({
  client,
  onClose,
  onSaved,
}: {
  client: Client | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(client?.name || "");
  const [description, setDescription] = useState(client?.description || "");
  const [role, setRole] = useState<RoleName>(client?.role || "developer");
  const [active, setActive] = useState(client?.is_active ?? true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async () => {
    if (!client) return;
    setError(null);
    setBusy(true);
    try {
      await api.identity.updateClient(client.id, {
        name: name.trim(),
        description: description.trim(),
        role,
        is_active: active,
      });
      toast.success(`${client.name} updated.`);
      onSaved();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update the client.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={client !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Edit {client?.name}</DialogTitle>
          <DialogDescription>
            Client ID <span className="mono">{client?.client_id}</span>. API keys cannot be read; use Rotate
            to issue a replacement.
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="edit-client-name">Name</Label>
            <Input id="edit-client-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={150} className="text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="edit-client-description">Description</Label>
            <Textarea
              id="edit-client-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={1000}
              rows={2}
              className="font-sans text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="edit-client-role">Role</Label>
            <Select id="edit-client-role" value={role} onChange={(event) => setRole(event.target.value as RoleName)} className="text-xs">
              {ROLES.map((name) => (
                <option key={name} value={name}>
                  {titleCase(name)}
                </option>
              ))}
            </Select>
          </div>
          <label className="flex items-center gap-2 text-[11px] text-[#b9c6d8]">
            <Checkbox checked={active} onChange={(event) => setActive(event.target.checked)} />
            Credential is active
          </label>
          {error ? <ErrorLine message={error} /> : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void save()} disabled={busy || !client}>
            {busy ? "Saving…" : "Save client"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function SecretDialog({
  secret,
  onClose,
}: {
  secret: { key: string; warning: string; title: string } | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={secret !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{secret?.title || "API key"}</DialogTitle>
          <DialogDescription>This is the only time the plaintext key is displayed.</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <Callout tone="warning" title="Store this key now">
            {secret?.warning}
          </Callout>
          <div className="relative rounded-lg border border-line bg-[#070e18] p-3 pr-10">
            <p className="mono break-all text-[11px] leading-relaxed text-accent">{secret?.key}</p>
            <div className="absolute right-1.5 top-1.5">
              {secret ? <CopyButton value={secret.key} size="icon-xs" label="Copy API key" /> : null}
            </div>
          </div>
          <p className="text-[9.5px] leading-relaxed text-[#61738b]">
            Configure your MCP client with header <span className="mono">Authorization: Bearer &lt;key&gt;</span>{" "}
            against the gateway endpoint shown on the Integration tab.
          </p>
        </DialogBody>
        <DialogFooter>
          <Button size="sm" onClick={onClose}>
            I stored the key
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function IntegrationTab() {
  const { data: health, error, loading, reload } = useApiQuery<HealthResponse>("/health", {
    pollMs: 30_000,
  });
  const gateway = `${backendUrl()}${health?.gateway.endpoint || "/mcp/gateway"}`;
  const snippet = JSON.stringify(
    {
      mcpServers: {
        mcpguard: {
          url: gateway,
          headers: { Authorization: "Bearer <client-api-key>" },
        },
      },
    },
    null,
    2,
  );

  return (
    <div className="space-y-4">
      {error && !health ? <ErrorState message={error} onRetry={reload} /> : null}
      {loading && !health ? <LoadingRows rows={4} columns={3} /> : null}

      {health ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <RuntimeFact label="Service" value={`${health.service} v${health.version}`} />
            <RuntimeFact label="Status" value={health.status} />
            <RuntimeFact label="Database" value={health.database.ok ? "Reachable" : health.database.error || "Unavailable"} />
            <RuntimeFact label="Live subscribers" value={String(health.events.live_subscribers)} />
            <RuntimeFact label="Registered servers" value={String(health.gateway.registered_servers)} />
            <RuntimeFact label="Trusted servers" value={String(health.gateway.trusted_servers)} />
            <RuntimeFact label="Registered tools" value={String(health.gateway.registered_tools)} />
            <RuntimeFact label="Stored request events" value={formatNumber(health.events.stored)} />
          </div>

          {health.components ? (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Security components</CardTitle>
                  <CardDescription>
                    Best-effort component status reported by <span className="mono">/health</span>. A
                    degraded component is reported as unavailable rather than simulated.
                  </CardDescription>
                </div>
                <Layers className="h-4 w-4 text-[#5f7189]" />
              </CardHeader>
              <CardContent className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {health.components.semantic_classifier ? (
                  <div className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[10px] font-medium text-[#cfdaea]">Semantic classifier</p>
                      <Badge tone={health.components.semantic_classifier.available ? "success" : "danger"}>
                        {health.components.semantic_classifier.available ? "available" : "unavailable"}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[9.5px] leading-relaxed text-[#7d8fa7]">
                      {health.components.semantic_classifier.available
                        ? `${health.components.semantic_classifier.model_version || "unknown version"} · threshold ${health.components.semantic_classifier.threshold ?? "—"}`
                        : health.components.semantic_classifier.error || "Artifact not loaded."}
                    </p>
                  </div>
                ) : null}
                {health.components.behavior_models ? (
                  <div className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[10px] font-medium text-[#cfdaea]">Behavioral baselines</p>
                      <Badge tone={health.components.behavior_models.error ? "warning" : "success"}>
                        {health.components.behavior_models.error ? "degraded" : "ok"}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[9.5px] leading-relaxed text-[#7d8fa7]">
                      {health.components.behavior_models.error
                        ? health.components.behavior_models.error
                        : `${formatNumber(health.components.behavior_models.active_profiles)} active / ${formatNumber(health.components.behavior_models.profiles)} profiles · ${formatNumber(health.components.behavior_models.model_versions)} versions`}
                    </p>
                  </div>
                ) : null}
                {health.components.graph ? (
                  <div className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[10px] font-medium text-[#cfdaea]">Threat graph</p>
                      <Badge tone="info">{health.components.graph.backend}</Badge>
                    </div>
                    <p className="mt-1 text-[9.5px] leading-relaxed text-[#7d8fa7]">
                      Neo4j {health.components.graph.neo4j_configured ? "configured (sync is explicit)" : "not configured"}
                    </p>
                  </div>
                ) : null}
                {health.components.evaluation ? (
                  <div className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[10px] font-medium text-[#cfdaea]">MCPBench-Security dataset</p>
                      <Badge tone={health.components.evaluation.dataset_available ? "success" : "danger"}>
                        {health.components.evaluation.dataset_available ? "available" : "unavailable"}
                      </Badge>
                    </div>
                    <p className="mt-1 truncate text-[9.5px] leading-relaxed text-[#7d8fa7]">
                      {health.components.evaluation.dataset_available
                        ? `v${health.components.evaluation.version || "?"} · ${formatNumber(health.components.evaluation.scenario_count)} scenarios · ${health.components.evaluation.dataset_sha256?.slice(0, 12) || "no checksum"}…`
                        : health.components.evaluation.error || "Dataset file unavailable."}
                    </p>
                  </div>
                ) : null}
                {health.components.sandbox ? (
                  <div className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[10px] font-medium text-[#cfdaea]">Docker sandbox</p>
                      <Badge tone={health.components.sandbox.execution_available ? "success" : "warning"}>
                        {health.components.sandbox.execution_available ? "available" : "fail-closed"}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[9.5px] leading-relaxed text-[#7d8fa7]">
                      {health.components.sandbox.execution_available
                        ? "Execution available for administrators."
                        : health.components.sandbox.reason || "No code is executed while unavailable."}
                    </p>
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : null}

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Gateway endpoint</CardTitle>
                  <CardDescription>Authenticated MCP Streamable HTTP with stateful sessions.</CardDescription>
                </div>
                <Link2 className="h-4 w-4 text-[#5f7189]" />
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="rounded-md border border-line/70 bg-[#070e18] px-3 py-2">
                  <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">MCP gateway URL</p>
                  <div className="mt-1 flex items-start justify-between gap-2">
                    <p className="mono break-all text-[10.5px] text-accent">{gateway}</p>
                    <CopyButton value={gateway} size="icon-xs" label="Copy gateway URL" />
                  </div>
                </div>
                <div className="rounded-md border border-line/70 bg-[#070e18] px-3 py-2">
                  <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">Security event WebSocket</p>
                  <div className="mt-1 flex items-start justify-between gap-2">
                    <p className="mono break-all text-[10.5px] text-[#b7c6da]">{wsUrl()}</p>
                    <CopyButton value={wsUrl()} size="icon-xs" label="Copy WebSocket URL" />
                  </div>
                  <p className="mt-1 text-[9px] text-[#53657d]">
                    The console obtains a one-time, short-lived ticket before connecting. Bearer tokens are not
                    placed in the URL.
                  </p>
                </div>
                <p className="text-[10px] leading-relaxed text-[#61738b]">
                  Transport: {health.gateway.transport}. Unauthenticated requests are rejected before MCP
                  protocol handling.
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Example client configuration</CardTitle>
                  <CardDescription>Replace the placeholder with a real client key from Users & clients.</CardDescription>
                </div>
                <BookOpen className="h-4 w-4 text-[#5f7189]" />
              </CardHeader>
              <CardContent>
                <JsonBlock value={snippet} maxHeight={240} />
                <p className="mt-2 text-[9.5px] leading-relaxed text-[#61738b]">
                  Tool names are namespaced as <span className="mono">server_slug__tool_name</span>. Only
                  approved tools on trusted, enabled servers are returned by <span className="mono">tools/list</span>.
                </p>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <div>
                <CardTitle>Connect an MCP client</CardTitle>
                <CardDescription>Real protocol steps; no shortcut or simulated mode.</CardDescription>
              </div>
              <Button asChild variant="outline" size="sm">
                <a href={`${backendUrl()}/docs`} target="_blank" rel="noreferrer">
                  <BookOpen /> OpenAPI docs
                </a>
              </Button>
            </CardHeader>
            <CardContent className="space-y-2">
              {[
                "Create an MCP client key in Users & clients and store the plaintext value immediately.",
                "Configure the client with the gateway URL and an Authorization: Bearer header.",
                "Complete initialize and tools/list. Approved baseline tools are exposed with namespaced names.",
                "Every call is evaluated by RBAC, policy, argument constraints, rate limits and detection before forwarding.",
              ].map((step, index) => (
                <div key={step} className="flex items-start gap-2.5 rounded-md border border-line/60 bg-white/[0.012] px-2.5 py-2">
                  <span className="mono flex h-5 w-5 shrink-0 items-center justify-center rounded border border-line text-[9px] text-accent">
                    {index + 1}
                  </span>
                  <p className="text-[10.5px] leading-relaxed text-[#93a4bb]">{step}</p>
                </div>
              ))}
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  );
}

function ErrorLine({ message }: { message: string }) {
  return (
    <div className="rounded-lg border border-red-500/20 bg-red-500/[0.04] px-2.5 py-1.5 text-[10px] text-red-200">
      {message}
    </div>
  );
}
