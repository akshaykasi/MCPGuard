"use client";

import { useMemo, useState, type FormEvent } from "react";
import { Play, ScanSearch } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { GraphAnalyzeResponse, GraphNode } from "@/lib/types";
import { formatRate, parseJsonRecord, titleCase } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { JsonBlock } from "@/components/shared/copy";
import { RiskBar } from "@/components/shared/charts";
import { Badge, DecisionBadge, RiskBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const ROLE_OPTIONS = [
  { value: "", label: "Caller's role (default)" },
  { value: "administrator", label: "administrator" },
  { value: "security_analyst", label: "security_analyst" },
  { value: "developer", label: "developer" },
  { value: "viewer", label: "viewer" },
];

function fixed(value: number | null | undefined, digits = 1): string {
  return typeof value === "number" && Number.isFinite(value) ? value.toFixed(digits) : "—";
}

export function GraphAnalyzeCard({ nodes }: { nodes: GraphNode[] }) {
  const { user } = useAuth();
  const [toolName, setToolName] = useState("");
  const [argumentsText, setArgumentsText] = useState("{}");
  const [role, setRole] = useState("");
  const [clientId, setClientId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GraphAnalyzeResponse | null>(null);

  const toolOptions = useMemo(
    () =>
      nodes
        .filter((node) => node.type === "tool")
        .map((node) => ({
          value: node.label,
          label: `${node.label}${node.sensitive ? " · sensitive" : ""}`,
        }))
        .sort((a, b) => a.value.localeCompare(b.value)),
    [nodes],
  );
  const clientOptions = useMemo(
    () =>
      nodes
        .filter((node) => node.type === "client")
        .map((node) => ({ value: node.label, label: node.role ? `${node.label} · ${node.role}` : node.label }))
        .sort((a, b) => a.value.localeCompare(b.value)),
    [nodes],
  );

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmedTool = toolName.trim();
    if (!trimmedTool) {
      setError("Enter a registered tool name (qualified as server__tool or the bare tool name).");
      return;
    }
    const parsed = parseJsonRecord(argumentsText);
    if (!parsed.ok) {
      setError(`Arguments are invalid: ${parsed.error}`);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const response = await api.graph.analyze({
        tool_name: trimmedTool,
        arguments: parsed.value,
        role: role || undefined,
        client_id: clientId.trim() || undefined,
      });
      setResult(response);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to run the dry-run analysis.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <ScanSearch className="h-4 w-4 text-sky-300" />
            Dry-run graph analysis
          </CardTitle>
          <CardDescription>
            Preview the graph analyzer and six-factor risk score for a hypothetical tool call. This is a dry run: no
            event is persisted, explicit policies are not evaluated and no upstream MCP server is contacted.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={(event) => void submit(event)} className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="graph-analyze-tool">Tool name</Label>
              <Input
                id="graph-analyze-tool"
                list="graph-analyze-tools"
                value={toolName}
                onChange={(event) => setToolName(event.target.value)}
                placeholder={toolOptions[0]?.value || "server__tool"}
                className="mono h-8 text-[11px]"
                autoComplete="off"
                disabled={busy}
              />
              <datalist id="graph-analyze-tools">
                {toolOptions.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </datalist>
              <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                Suggestions come from tool nodes in the current projection. The tool must exist in the MCP registry.
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="graph-analyze-client">
                Client ID <span className="font-normal text-[#6d7f97]">(optional)</span>
              </Label>
              <Input
                id="graph-analyze-client"
                list="graph-analyze-clients"
                value={clientId}
                onChange={(event) => setClientId(event.target.value)}
                placeholder="Leave blank for an unattached dry run"
                className="mono h-8 text-[11px]"
                autoComplete="off"
                disabled={busy}
              />
              <datalist id="graph-analyze-clients">
                {clientOptions.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </datalist>
              <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                When supplied, the client&apos;s role is used unless a role override is selected.
              </p>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-[220px_minmax(0,1fr)]">
            <div className="space-y-1.5">
              <Label htmlFor="graph-analyze-role">Role override</Label>
              <Select
                id="graph-analyze-role"
                value={role}
                onChange={(event) => setRole(event.target.value)}
                className="h-8 text-xs"
                disabled={busy}
              >
                {ROLE_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.value === "" ? `Caller's role${user?.role ? ` (${user.role})` : ""}` : option.label}
                  </option>
                ))}
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="graph-analyze-arguments">Arguments (JSON object)</Label>
              <Textarea
                id="graph-analyze-arguments"
                value={argumentsText}
                onChange={(event) => setArgumentsText(event.target.value)}
                rows={4}
                spellCheck={false}
                placeholder='{"query": "SELECT 1"}'
                className="text-[11px]"
                disabled={busy}
              />
            </div>
          </div>

          {error ? (
            <Callout tone="danger" title="Analysis not completed">
              {error}
            </Callout>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" disabled={busy}>
              <Play /> {busy ? "Analyzing…" : "Run dry-run analysis"}
            </Button>
            <span className="text-[10px] text-[#61738b]">
              Nothing is stored. Dry-run findings never create incidents or request events.
            </span>
          </div>
        </form>

        {result ? <AnalyzeResult result={result} /> : null}
      </CardContent>
    </Card>
  );
}

function AnalyzeResult({ result }: { result: GraphAnalyzeResponse }) {
  const categories = Object.entries(result.risk_breakdown?.categories || {});
  const overrides = result.risk_breakdown?.overrides || [];

  return (
    <div className="space-y-3 rounded-xl border border-sky-500/20 bg-sky-500/[0.03] p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-sky-300/80">Dry-run preview</p>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-[12.5px] font-medium text-[#e2ebf8]">
            <span className="mono">{result.tool}</span>
            <DecisionBadge decision={result.decision_preview} />
            <RiskBadge level={result.risk_level} score={result.risk_score} />
          </p>
          <p className="mt-1 text-[10px] text-[#7387a1]">
            server <span className="mono text-[#a9bbd2]">{result.server}</span> · client{" "}
            <span className="mono text-[#a9bbd2]">{result.client_id}</span> · role{" "}
            <span className="mono text-[#a9bbd2]">{result.role}</span> · mode{" "}
            <span className="mono text-[#a9bbd2]">{result.mode}</span>
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          <Badge tone="outline">persisted: {String(result.persisted)}</Badge>
          <Badge tone="outline" className="normal-case tracking-normal">
            dry-run
          </Badge>
        </div>
      </div>

      <Callout tone="info">{result.note}</Callout>

      <div className="grid gap-2.5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
          <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            Findings ({result.findings.length})
          </p>
          {result.findings.length === 0 ? (
            <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted">
              The graph analyzer produced no findings for this call. An empty finding list is not proof of safety.
            </p>
          ) : (
            <div className="mt-2 space-y-2">
              {result.findings.map((finding, index) => (
                <div key={`${finding.rule_id}-${index}`} className="rounded-md border border-line/70 bg-white/[0.012] px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone="outline" className="mono normal-case tracking-normal">
                      {finding.rule_id}
                    </Badge>
                    <span className="text-[11px] font-medium text-[#dce7f6]">{finding.rule_name}</span>
                    <SeverityBadge severity={finding.severity} />
                    <span className="text-[9.5px] text-[#6d7f97]">
                      {finding.category} · confidence {fixed(finding.confidence, 2)}
                    </span>
                  </div>
                  {finding.explanation ? (
                    <p className="mt-1 text-[10px] leading-relaxed text-[#9fb0c6]">{finding.explanation}</p>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-line/70 bg-white/[0.015] p-2.5">
          <p className="text-[9.5px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
            Risk breakdown · total {result.risk_score} ({result.risk_level})
          </p>
          <div className="mt-2">
            <RiskBar score={result.risk_score} />
          </div>
          {categories.length === 0 ? (
            <p className="mt-2 text-[10.5px] text-muted">No risk categories were returned.</p>
          ) : (
            <div className="mt-2 overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="h-7 px-2">Category</TableHead>
                    <TableHead className="h-7 px-2 text-right">Raw</TableHead>
                    <TableHead className="h-7 px-2 text-right">Weight</TableHead>
                    <TableHead className="h-7 px-2 text-right">Weighted</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {categories.map(([key, item]) => (
                    <TableRow key={key}>
                      <TableCell className="px-2 py-1.5 text-[10.5px] text-[#c2cfe0]">
                        {titleCase(key.replace(/_/g, " "))}
                        {item.finding_rule_ids?.length ? (
                          <p className="mono mt-0.5 text-[9px] text-[#61738b]">{item.finding_rule_ids.join(", ")}</p>
                        ) : null}
                      </TableCell>
                      <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">{fixed(item.raw_score)}</TableCell>
                      <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">{formatRate(item.weight)}</TableCell>
                      <TableCell className="mono px-2 py-1.5 text-right text-[10.5px]">
                        {fixed(item.weighted_contribution)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {overrides.length > 0 ? (
            <div className="mt-2 rounded-md border border-amber-500/25 bg-amber-500/[0.06] px-2.5 py-1.5 text-[10px] leading-relaxed text-amber-100/90">
              Risk overrides applied: {overrides.join(", ")}
            </div>
          ) : null}
          {result.risk_breakdown?.methodology ? (
            <p className="mt-2 text-[9.5px] leading-relaxed text-[#5f7189]">{result.risk_breakdown.methodology}</p>
          ) : null}
        </div>
      </div>

      <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
        <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
          Full dry-run response (JSON)
        </summary>
        <div className="mt-2">
          <JsonBlock value={result} maxHeight={260} />
        </div>
      </details>
    </div>
  );
}
