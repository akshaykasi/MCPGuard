"use client";

import { useState } from "react";
import { Plus } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { IncidentDetail, Severity } from "@/lib/types";
import { isUuid } from "@/lib/utils";
import { Callout } from "@/components/shared/callout";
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
import { Input, Label, Select, Textarea } from "@/components/ui/input";

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

function parseEventIds(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\s,;]+/)
        .map((value) => value.trim())
        .filter(Boolean),
    ),
  );
}

export function CreateIncidentDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (incident: IncidentDetail) => void;
}) {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<Severity>("medium");
  const [category, setCategory] = useState("");
  const [assignee, setAssignee] = useState("");
  const [relatedEvents, setRelatedEvents] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const reset = () => {
    setTitle("");
    setDescription("");
    setSeverity("medium");
    setCategory("");
    setAssignee("");
    setRelatedEvents("");
    setFormError(null);
    setFieldErrors({});
  };

  const close = () => {
    if (busy) return;
    reset();
    onOpenChange(false);
  };

  const submit = async () => {
    const errors: Record<string, string> = {};
    const trimmedTitle = title.trim();
    if (trimmedTitle.length < 3) errors.title = "Title must be at least 3 characters.";
    if (trimmedTitle.length > 250) errors.title = "Title must be at most 250 characters.";
    if (description.length > 4000) errors.description = "Description must be at most 4000 characters.";
    if (category.trim().length > 60) errors.category = "Category must be at most 60 characters.";
    const trimmedAssignee = assignee.trim();
    if (trimmedAssignee && !isUuid(trimmedAssignee)) {
      errors.assignee = "Assignee must be a user UUID (8-4-4-4-12 hex), or left blank.";
    }
    const eventIds = parseEventIds(relatedEvents);
    const invalidEvents = eventIds.filter((value) => !isUuid(value));
    if (invalidEvents.length) {
      errors.relatedEvents = `These values are not valid UUIDs: ${invalidEvents.slice(0, 3).join(", ")}${invalidEvents.length > 3 ? "…" : ""}`;
    }
    if (eventIds.length > 50) errors.relatedEvents = "At most 50 related request events can be linked.";

    setFieldErrors(errors);
    if (Object.keys(errors).length) {
      setFormError("Fix the highlighted fields before creating the incident.");
      return;
    }

    setBusy(true);
    setFormError(null);
    try {
      const incident = await api.incidents.create({
        title: trimmedTitle,
        description,
        severity,
        category: category.trim(),
        assigned_to: trimmedAssignee || null,
        related_event_ids: eventIds,
      });
      toast.success("Incident created.");
      reset();
      onOpenChange(false);
      onCreated(incident);
    } catch (cause) {
      setFormError(cause instanceof ApiError ? cause.message : "Unable to create the incident.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) close();
        else onOpenChange(true);
      }}
    >
      <DialogContent wide className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Plus className="h-4 w-4 text-emerald-300" />
            New incident
          </DialogTitle>
          <DialogDescription>
            Open an investigation record. Incidents start in the open state; linked request events are snapshotted
            as evidence and become available for sanitized in-memory replay.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-3.5">
            {formError ? (
              <Callout tone="danger" title="Incident not created">
                {formError}
              </Callout>
            ) : null}

            <div className="space-y-1.5">
              <Label htmlFor="incident-title">Title</Label>
              <Input
                id="incident-title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                maxLength={250}
                placeholder="e.g. Suspected prompt injection via document fetch"
                className="h-8 text-xs"
                disabled={busy}
              />
              {fieldErrors.title ? (
                <p className="text-[10px] text-red-300">{fieldErrors.title}</p>
              ) : (
                <p className="text-[9.5px] text-[#53657d]">3–250 characters.</p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-description">Description</Label>
              <Textarea
                id="incident-description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                rows={3}
                maxLength={4000}
                placeholder="What was observed, what is affected and what has been checked so far…"
                className="font-sans text-xs"
                disabled={busy}
              />
              {fieldErrors.description ? (
                <p className="text-[10px] text-red-300">{fieldErrors.description}</p>
              ) : null}
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="incident-severity">Severity</Label>
                <Select
                  id="incident-severity"
                  value={severity}
                  onChange={(event) => setSeverity(event.target.value as Severity)}
                  className="h-8 text-xs"
                  disabled={busy}
                >
                  {SEVERITIES.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="incident-category">Category</Label>
                <Input
                  id="incident-category"
                  value={category}
                  onChange={(event) => setCategory(event.target.value)}
                  maxLength={60}
                  placeholder="prompt_injection, data_exfiltration, …"
                  className="h-8 text-xs"
                  disabled={busy}
                />
                {fieldErrors.category ? (
                  <p className="text-[10px] text-red-300">{fieldErrors.category}</p>
                ) : null}
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-assignee">
                Assignee user UUID <span className="font-normal text-[#6d7f97]">(optional)</span>
              </Label>
              <Input
                id="incident-assignee"
                value={assignee}
                onChange={(event) => setAssignee(event.target.value)}
                placeholder="00000000-0000-0000-0000-000000000000"
                className="mono h-8 text-[11px]"
                disabled={busy}
              />
              {fieldErrors.assignee ? (
                <p className="text-[10px] text-red-300">{fieldErrors.assignee}</p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  The user directory requires <span className="mono">users:write</span>, so the assignee UUID is
                  entered manually. It must reference an existing active user; ownership can be changed later.
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-related-events">
                Related request event UUIDs <span className="font-normal text-[#6d7f97]">(optional)</span>
              </Label>
              <Textarea
                id="incident-related-events"
                value={relatedEvents}
                onChange={(event) => setRelatedEvents(event.target.value)}
                rows={2}
                placeholder="One UUID per line or comma-separated (max 50). Each event is snapshotted as evidence."
                className="text-[11px]"
                disabled={busy}
              />
              {fieldErrors.relatedEvents ? (
                <p className="text-[10px] text-red-300">{fieldErrors.relatedEvents}</p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  Every referenced event must exist; otherwise the backend rejects the request. Events can also be
                  linked from the incident workspace after creation.
                </p>
              )}
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" size="sm" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button size="sm" onClick={() => void submit()} disabled={busy}>
            <Plus /> {busy ? "Creating…" : "Create incident"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
