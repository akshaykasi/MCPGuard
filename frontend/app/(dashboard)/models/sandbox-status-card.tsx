"use client";

import { useState } from "react";
import { Box, RefreshCw, ShieldQuestion } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { SandboxStatus } from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { useAuth } from "@/lib/auth-context";
import { cn, formatDateTime } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { EmptyState, ErrorState, LoadingRows, PermissionNotice } from "@/components/shared/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

function YesNo({ value, yes = "Yes", no = "No" }: { value: boolean; yes?: string; no?: string }) {
  return (
    <Badge tone={value ? "success" : "neutral"} className="normal-case tracking-normal">
      {value ? yes : no}
    </Badge>
  );
}

export function SandboxStatusCard() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("sandbox:read");
  const { data, error, loading, setData, reload } = useApiQuery<SandboxStatus>(
    canRead ? "/sandbox/status" : null,
  );
  const [rechecking, setRechecking] = useState(false);
  const [recheckError, setRecheckError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);

  const recheck = async () => {
    setRechecking(true);
    setRecheckError(null);
    try {
      const fresh = await api.sandbox.status(true);
      setData(fresh);
      setCheckedAt(Date.now());
    } catch (cause) {
      setRecheckError(cause instanceof ApiError ? cause.message : "Unable to probe the Docker sandbox.");
    } finally {
      setRechecking(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <Box className="h-4 w-4 text-sky-300" />
            Docker sandbox
          </CardTitle>
          <CardDescription>
            Fail-closed isolated execution environment used for research snippets. This inventory is read-only and
            intentionally exposes no execution form.
          </CardDescription>
        </div>
        {canRead ? (
          <Button variant="outline" size="sm" onClick={() => void recheck()} disabled={rechecking}>
            <RefreshCw className={cn(rechecking && "animate-spin")} />
            {rechecking ? "Probing…" : "Recheck Docker"}
          </Button>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-3">
        {!canRead ? (
          <PermissionNotice permission="sandbox:read" />
        ) : loading && !data ? (
          <LoadingRows rows={3} columns={4} />
        ) : error && !data ? (
          <ErrorState message={error} onRetry={reload} compact />
        ) : data ? (
          <>
            {recheckError ? (
              <Callout tone="warning" title="Fresh probe failed">
                {recheckError} The last successfully loaded status is still shown.
              </Callout>
            ) : null}
            {checkedAt ? (
              <p className="text-[10px] text-[#61738b]">Fresh Docker probe completed at {formatDateTime(new Date(checkedAt).toISOString())}.</p>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={data.execution_available ? "success" : "warning"}>
                {data.execution_available ? "execution available" : "fail-closed · no execution"}
              </Badge>
              <Badge tone={data.enabled ? "success" : "neutral"}>
                SANDBOX_ENABLED {data.enabled ? "true" : "false"}
              </Badge>
              <Badge tone="outline" className="normal-case tracking-normal">
                fail_closed: {String(data.fail_closed)}
              </Badge>
            </div>

            {data.reason ? (
              <Callout tone="warning" title="Why execution is unavailable">
                {data.reason}
              </Callout>
            ) : (
              <Callout tone="success" title="Sandbox prerequisites satisfied">
                Docker daemon is reachable and image <span className="mono">{data.image.name}</span> is present
                locally. Execution remains restricted to administrators through the backend{" "}
                <span className="mono">sandbox:execute</span> permission.
              </Callout>
            )}

            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <Fact label="Docker CLI found" value={<YesNo value={data.docker.cli_found} />} />
              <Fact
                label="Daemon reachable"
                value={<YesNo value={data.docker.daemon_reachable} yes="Reachable" no="Unreachable" />}
              />
              <Fact label="Docker server version" value={data.docker.server_version || "—"} mono />
              <Fact
                label="Image present"
                value={
                  <YesNo
                    value={data.image.present === true}
                    yes="Present"
                    no={data.image.present === false ? "Missing" : "Unknown"}
                  />
                }
              />
            </div>

            <div className="rounded-lg border border-line/70 bg-white/[0.015] p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
                Container limits
              </p>
              <div className="mt-2.5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
                <Limit label="Timeout" value={`${data.limits.timeout_seconds}s`} />
                <Limit label="Memory" value={String(data.limits.memory_limit)} />
                <Limit label="CPU" value={String(data.limits.cpu_limit)} />
                <Limit label="PIDs" value={String(data.limits.pids_limit)} />
                <Limit label="User" value={String(data.limits.user)} />
                <Limit label="Network" value={String(data.limits.network)} />
                <Limit label="Read-only root" value={data.limits.read_only_root ? "true" : "false"} />
                <Limit label="Capabilities dropped" value={(data.limits.cap_drop || []).join(", ") || "—"} />
                <Limit label="No new privileges" value={data.limits.no_new_privileges ? "true" : "false"} />
                <Limit label="Image" value={data.image.name} />
              </div>
              <p className="mt-2.5 text-[10px] leading-relaxed text-[#6d7f97]">
                Invocation: <span className="mono text-[#a9bbd2]">{data.invocation}</span>. Program code and output
                are not logged with the request body.
              </p>
            </div>

            {data.notes.length ? (
              <ul className="space-y-1.5 text-[10px] leading-relaxed text-[#6d7f97]">
                {data.notes.map((note) => (
                  <li key={note} className="flex gap-2">
                    <ShieldQuestion className="mt-0.5 h-3 w-3 shrink-0 text-[#5f7189]" />
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            ) : null}

            <p className="text-[9.5px] leading-relaxed text-[#5f7189]">
              Snippet execution is an administrator-only backend endpoint and is deliberately not wired into this
              read-only model inventory.
            </p>
          </>
        ) : (
          <EmptyState icon={Box} title="Sandbox status unavailable" compact />
        )}
      </CardContent>
    </Card>
  );
}

function Fact({ label, value, mono }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className={cn("mt-1.5 break-words text-[11.5px] text-[#d2deed]", mono && "mono")}>{value}</div>
    </div>
  );
}

function Limit({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[9.5px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <p className="mono mt-0.5 break-words text-[11px] text-[#c2cfe0]">{value}</p>
    </div>
  );
}
