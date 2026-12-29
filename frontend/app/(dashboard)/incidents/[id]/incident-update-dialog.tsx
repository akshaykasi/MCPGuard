"use client";

import { useState } from "react";
import { Save } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import type { IncidentDetail, IncidentStatus, Severity } from "@/lib/types";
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
const STATUSES: IncidentStatus[] = ["open", "investigating", "contained", "resolved", "closed"];
const CLOSED_STATUSES: IncidentStatus[] = ["resolved", "closed"];

export function IncidentUpdateDialog({
  incident,
  open,
  onOpenChange,
  onUpdated,
}: {
  incident: IncidentDetail;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onUpdated: (incident: IncidentDetail) => void;
}) {
  const [title, setTitle] = useState(incident.title);
  const [description, setDescription] = useState(incident.description || "");
  const [severity, setSeverity] = useState<Severity>(incident.severity);
  const [status, setStatus] = useState<IncidentStatus>(incident.status);
  const [assignee, setAssignee] = useState(incident.assigned_to || "");
  const [resolution, setResolution] = useState(incident.resolution_summary || "");
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const close = () => {
    if (busy) return;
    onOpenChange(false);
  };

  const submit = async () => {
    const errors: Record<string, string> = {};
    const trimmedTitle = title.trim();
    if (trimmedTitle.length < 3) errors.title = "Title must be at least 3 characters.";
    if (trimmedTitle.length > 250) errors.title = "Title must be at most 250 characters.";
    if (description.length > 4000) errors.description = "Description must be at most 4000 characters.";
    if (resolution.length > 4000) errors.resolution = "Resolution summary must be at most 4000 characters.";
    const trimmedAssignee = assignee.trim();
    if (trimmedAssignee && !isUuid(trimmedAssignee)) {
      errors.assignee = "Assignee must be a user UUID (8-4-4-4-12 hex), or left blank.";
    }
    if (
      CLOSED_STATUSES.includes(status) &&
      (status !== incident.status || incident.status === "open" || incident.status === "investigating" || incident.status === "contained") &&
      !resolution.trim()
    ) {
      errors.resolution = "A resolution summary is required before resolving or closing an incident.";
    }
    setFieldErrors(errors);
    if (Object.keys(errors).length) {
      setFormError("Fix the highlighted fields before saving.");
      return;
    }

    const patch: Parameters<typeof api.incidents.update>[1] = {};
    if (trimmedTitle !== incident.title) patch.title = trimmedTitle;
    if (description !== (incident.description || "")) patch.description = description;
    if (severity !== incident.severity) patch.severity = severity;
    if (status !== incident.status) patch.status = status;
    if (trimmedAssignee !== (incident.assigned_to || "")) patch.assigned_to = trimmedAssignee || null;
    if (resolution !== (incident.resolution_summary || "")) patch.resolution_summary = resolution;

    if (Object.keys(patch).length === 0) {
      toast.info("No changes to save.");
      close();
      return;
    }

    setBusy(true);
    setFormError(null);
    try {
      const updated = await api.incidents.update(incident.id, patch);
      toast.success("Incident updated.");
      onUpdated(updated);
      onOpenChange(false);
    } catch (cause) {
      setFormError(cause instanceof ApiError ? cause.message : "Unable to update the incident.");
    } finally {
      setBusy(false);
    }
  };

  const closingNow = CLOSED_STATUSES.includes(status) && status !== incident.status;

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
            <Save className="h-4 w-4 text-emerald-300" />
            Update incident
          </DialogTitle>
          <DialogDescription>
            Status changes append a timeline entry. Resolving or closing requires a non-blank resolution summary;
            reopening clears the closed timestamp.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-3.5">
            {formError ? (
              <Callout tone="danger" title="Incident not updated">
                {formError}
              </Callout>
            ) : null}

            <div className="space-y-1.5">
              <Label htmlFor="incident-update-title">Title</Label>
              <Input
                id="incident-update-title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                maxLength={250}
                className="h-8 text-xs"
                disabled={busy}
              />
              {fieldErrors.title ? <p className="text-[10px] text-red-300">{fieldErrors.title}</p> : null}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-update-description">Description</Label>
              <Textarea
                id="incident-update-description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                rows={3}
                maxLength={4000}
                className="font-sans text-xs"
                disabled={busy}
              />
              {fieldErrors.description ? (
                <p className="text-[10px] text-red-300">{fieldErrors.description}</p>
              ) : null}
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="incident-update-severity">Severity</Label>
                <Select
                  id="incident-update-severity"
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
                <Label htmlFor="incident-update-status">Status</Label>
                <Select
                  id="incident-update-status"
                  value={status}
                  onChange={(event) => setStatus(event.target.value as IncidentStatus)}
                  className="h-8 text-xs"
                  disabled={busy}
                >
                  {STATUSES.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </Select>
                {closingNow ? (
                  <p className="text-[9.5px] text-amber-200/80">
                    Moving to {status} requires a resolution summary below.
                  </p>
                ) : null}
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-update-assignee">
                Assignee user UUID <span className="font-normal text-[#6d7f97]">(blank to unassign)</span>
              </Label>
              <div className="flex gap-2">
                <Input
                  id="incident-update-assignee"
                  value={assignee}
                  onChange={(event) => setAssignee(event.target.value)}
                  placeholder="00000000-0000-0000-0000-000000000000"
                  className="mono h-8 text-[11px]"
                  disabled={busy}
                />
                {assignee ? (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setAssignee("")}
                    disabled={busy}
                  >
                    Unassign
                  </Button>
                ) : null}
              </div>
              {fieldErrors.assignee ? (
                <p className="text-[10px] text-red-300">{fieldErrors.assignee}</p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  Current assignee: {incident.assigned_to_email || incident.assigned_to || "unassigned"}. Must
                  reference an existing active user.
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="incident-update-resolution">Resolution summary</Label>
              <Textarea
                id="incident-update-resolution"
                value={resolution}
                onChange={(event) => setResolution(event.target.value)}
                rows={3}
                maxLength={4000}
                placeholder="Root cause, containment and follow-up actions…"
                className="font-sans text-xs"
                disabled={busy}
              />
              {fieldErrors.resolution ? (
                <p className="text-[10px] text-red-300">{fieldErrors.resolution}</p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  Required when resolving or closing. Recorded in the timeline and included in the next status
                  change entry.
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
            <Save /> {busy ? "Saving…" : "Save changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
