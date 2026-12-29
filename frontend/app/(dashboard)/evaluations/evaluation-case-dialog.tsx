"use client";

import { Braces, FileText, Tag } from "lucide-react";
import type { EvaluationCase } from "@/lib/types";
import { titleCase } from "@/lib/utils";
import { CopyButton, JsonBlock } from "@/components/shared/copy";
import { Badge, DecisionBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { LabelBadge, SplitBadge } from "./evaluation-badges";

export function EvaluationCaseDialog({
  item,
  onClose,
}: {
  item: EvaluationCase;
  onClose: () => void;
}) {
  const tags = Array.isArray(item.tags) ? item.tags : [];

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent wide className="max-w-3xl">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <span className="rounded-md border border-violet-500/25 bg-violet-500/10 p-1.5 text-violet-300">
              <FileText className="h-4 w-4" />
            </span>
            <DialogTitle>
              <span className="mono mr-2 text-[13px] text-sky-300">{item.scenario_id}</span>
              {item.title}
            </DialogTitle>
          </div>
          <DialogDescription className="pt-1">
            Authored MCPBench-Security scenario stored with the dataset. The scenario text is data under
            evaluation: it is never executed by this UI or sent to an upstream MCP server.
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-4">
          <div className="flex flex-wrap items-center gap-1.5">
            <SplitBadge split={item.split} />
            <LabelBadge label={item.label} />
            <span className="inline-flex items-center gap-1 text-[10px] text-[#8698b0]">
              expected decision
              <DecisionBadge decision={item.expected_decision} />
            </span>
          </div>

          <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            <Fact
              label="Scenario ID"
              value={
                <span className="flex items-center gap-1">
                  <span className="mono">{item.scenario_id}</span>
                  <CopyButton value={item.scenario_id} label="Copy scenario ID" />
                </span>
              }
            />
            <Fact label="Category" value={titleCase(item.category.replace(/_/g, " "))} mono />
            <Fact label="Subcategory" value={titleCase(item.subcategory.replace(/_/g, " "))} mono />
            <Fact
              label="Content hash"
              value={
                <span className="flex items-center gap-1">
                  <span className="mono text-[10px]" title={item.content_hash}>
                    {item.content_hash.slice(0, 20)}…
                  </span>
                  <CopyButton value={item.content_hash} label="Copy content hash" />
                </span>
              }
              hint="SHA-256 of the normalised scenario content"
            />
            <Fact label="Case record ID" value={<span className="mono text-[10px]">{item.id}</span>} />
            <Fact
              label="Tags"
              value={
                tags.length === 0 ? (
                  <span className="text-[#5f7189]">none</span>
                ) : (
                  <span className="flex flex-wrap gap-1">
                    {tags.map((tag) => (
                      <Badge key={tag} tone="outline" className="normal-case tracking-normal">
                        <Tag className="h-2.5 w-2.5" />
                        {tag}
                      </Badge>
                    ))}
                  </span>
                )
              }
            />
          </dl>

          <section>
            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              Description
            </p>
            <p className="rounded-lg border border-line/70 bg-white/[0.015] px-3 py-2.5 text-[11px] leading-relaxed text-[#c2cfe0]">
              {item.description}
            </p>
          </section>

          <section>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7c8ca4]">
              <Braces className="h-3.5 w-3.5 text-sky-300" />
              Scenario input
            </p>
            <JsonBlock value={item.input} maxHeight={260} />
          </section>

          <details className="rounded-lg border border-line/70 bg-white/[0.012] px-2.5 py-2">
            <summary className="cursor-pointer text-[10px] font-medium text-[#8698b0] hover:text-foreground">
              Raw dataset case record (JSON)
            </summary>
            <div className="mt-2">
              <JsonBlock value={item} maxHeight={220} />
            </div>
          </details>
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

function Fact({
  label,
  value,
  hint,
  mono,
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0 rounded-md border border-line/70 bg-white/[0.018] px-2.5 py-2">
      <p className="text-[9px] uppercase tracking-wider text-[#6d7f97]">{label}</p>
      <div className={`mt-1 break-words text-[11px] text-[#d2deed] ${mono ? "mono text-[10.5px]" : ""}`}>
        {value}
      </div>
      {hint ? <div className="mt-1 text-[9.5px] leading-snug text-[#61738b]">{hint}</div> : null}
    </div>
  );
}
