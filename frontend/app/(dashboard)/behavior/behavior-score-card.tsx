"use client";

import { useMemo, useState, type FormEvent } from "react";
import { FlaskConical, Gauge, Play } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type {
  BehaviorScoreResponse,
  BehaviorSubject,
  Paginated,
  Tool,
} from "@/lib/types";
import { useApiQuery } from "@/lib/use-api-query";
import { parseJsonRecord } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import { BehaviorScoreResult } from "./behavior-score-result";

export function BehaviorScoreCard({
  subjects,
  highThreshold,
}: {
  subjects: BehaviorSubject[];
  highThreshold: number;
}) {
  const toolsQuery = useApiQuery<Paginated<Tool>>("/tools?page_size=200");
  const [subjectId, setSubjectId] = useState("");
  const [toolName, setToolName] = useState("");
  const [argumentsText, setArgumentsText] = useState("{}");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BehaviorScoreResponse | null>(null);

  const toolOptions = useMemo(
    () =>
      (toolsQuery.data?.items || [])
        .map((tool) => ({
          value: tool.qualified_name,
          label: `${tool.qualified_name}${tool.server_name ? ` · ${tool.server_name}` : ""}${
            tool.enabled ? "" : " · disabled"
          }`,
        }))
        .sort((a, b) => a.value.localeCompare(b.value)),
    [toolsQuery.data],
  );

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const subject = subjectId.trim();
    if (!subject) {
      setError("Select an MCP client to score as the behavioral subject.");
      return;
    }
    const tool = toolName.trim();
    if (!tool) {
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
      const response = await api.behavior.score({
        subject_id: subject,
        tool_name: tool,
        arguments: parsed.value,
      });
      setResult(response);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "Unable to run the dry-run score.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2">
            <FlaskConical className="h-4 w-4 text-sky-300" />
            Dry-run behavioral score
          </CardTitle>
          <CardDescription>
            Score a hypothetical call against a client&apos;s active baseline and preview how the
            behavioral signal feeds the six-factor risk score. This is a pure read: nothing is persisted,
            no request is forwarded, no policy is evaluated and no upstream MCP server is contacted.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={(event) => void submit(event)} className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="behavior-score-subject">Client (behavioral subject)</Label>
              <Select
                id="behavior-score-subject"
                value={subjectId}
                onChange={(event) => setSubjectId(event.target.value)}
                className="h-8 text-xs"
                disabled={busy}
              >
                <option value="">Select an MCP client…</option>
                {subjects.map((subject) => (
                  <option key={subject.subject_id} value={subject.subject_id}>
                    {subject.subject_name} · {subject.subject_id} ({subject.status.replace(/_/g, " ")})
                  </option>
                ))}
              </Select>
              <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                {subjects.length === 0
                  ? "No MCP clients are registered yet, so there is no subject to score."
                  : "Subjects with an active baseline are scored; cold-start and unprofiled clients return no score."}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="behavior-score-tool">Tool name</Label>
              <Input
                id="behavior-score-tool"
                list="behavior-score-tools"
                value={toolName}
                onChange={(event) => setToolName(event.target.value)}
                placeholder={toolOptions[0]?.value || "server__tool"}
                className="mono h-8 text-[11px]"
                autoComplete="off"
                disabled={busy}
              />
              <datalist id="behavior-score-tools">
                {toolOptions.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </datalist>
              <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                {toolsQuery.loading
                  ? "Loading registered tools from the MCP registry…"
                  : toolsQuery.error
                    ? "Tool suggestions are unavailable (registry request failed); you can still type any registered tool name."
                    : `Suggestions come from the ${toolOptions.length} tool${toolOptions.length === 1 ? "" : "s"} in the MCP registry. The tool must exist there for scoring to resolve.`}
              </p>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="behavior-score-arguments">Arguments (JSON object)</Label>
            <Textarea
              id="behavior-score-arguments"
              value={argumentsText}
              onChange={(event) => setArgumentsText(event.target.value)}
              rows={3}
              spellCheck={false}
              placeholder='{"query": "SELECT 1"}'
              className="text-[11px]"
              disabled={busy}
            />
            <p className="text-[9.5px] leading-relaxed text-[#53657d]">
              Arguments are used only to derive payload size and coarse resource classes for the feature
              vector. They are not stored by this dry run.
            </p>
          </div>

          {error ? (
            <Callout tone="danger" title="Dry-run score not completed">
              {error}
            </Callout>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? <Gauge className="animate-pulse" /> : <Play />} {busy ? "Scoring…" : "Run dry-run score"}
            </Button>
            <span className="text-[10px] text-[#61738b]">
              Nothing is persisted. Dry-run scores never create assessments, events, findings or approvals.
            </span>
          </div>
        </form>

        {result ? <BehaviorScoreResult result={result} highThreshold={highThreshold} /> : null}
      </CardContent>
    </Card>
  );
}
