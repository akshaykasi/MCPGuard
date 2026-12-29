"use client";

import { useState } from "react";
import { Plus } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import { isUuid, parseJsonRecord } from "@/lib/utils";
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

type ManualEvidenceType = "note" | "request_event" | "evidence" | "timeline" | "control";

const EVIDENCE_TYPES: Array<{ value: ManualEvidenceType; label: string; hint: string }> = [
  { value: "note", label: "Analyst note", hint: "Free-text observation or reasoning recorded by an analyst." },
  {
    value: "request_event",
    label: "Request event snapshot",
    hint: "Links an existing request event by UUID and captures its event and control snapshots. Required for replay.",
  },
  { value: "evidence", label: "External evidence", hint: "Artifact or observation from another system, with optional reference ID." },
  { value: "timeline", label: "Timeline record", hint: "Externally observed event added to the investigation timeline." },
  { value: "control", label: "Control record", hint: "Containment or remediation control applied during the investigation." },
];

export function AddEvidenceDialog({
  incidentId,
  open,
  onOpenChange,
  onCreated,
}: {
  incidentId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [evidenceType, setEvidenceType] = useState<ManualEvidenceType>("note");
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [refId, setRefId] = useState("");
  const [dataText, setDataText] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const reset = () => {
    setEvidenceType("note");
    setTitle("");
    setSummary("");
    setRefId("");
    setDataText("");
    setFormError(null);
    setFieldErrors({});
  };

  const close = () => {
    if (busy) return;
    reset();
    onOpenChange(false);
  };

  const selectedType = EVIDENCE_TYPES.find((entry) => entry.value === evidenceType) || EVIDENCE_TYPES[0];

  const submit = async () => {
    const errors: Record<string, string> = {};
    const trimmedTitle = title.trim();
    if (!trimmedTitle) errors.title = "Title is required.";
    if (trimmedTitle.length > 250) errors.title = "Title must be at most 250 characters.";
    if (summary.length > 4000) errors.summary = "Summary must be at most 4000 characters.";
    const trimmedRef = refId.trim();
    if (evidenceType === "request_event") {
      if (!trimmedRef) errors.refId = "A request event UUID is required for request_event evidence.";
      else if (!isUuid(trimmedRef)) errors.refId = "Reference must be a request event UUID (8-4-4-4-12 hex).";
    } else if (trimmedRef.length > 120) {
      errors.refId = "Reference must be at most 120 characters.";
    }
    const parsedData = parseJsonRecord(dataText);
    if (!parsedData.ok) errors.data = parsedData.error;

    setFieldErrors(errors);
    if (Object.keys(errors).length || !parsedData.ok) {
      setFormError("Fix the highlighted fields before adding evidence.");
      return;
    }

    setBusy(true);
    setFormError(null);
    try {
      await api.incidents.addEvidence(incidentId, {
        evidence_type: evidenceType,
        title: trimmedTitle,
        summary,
        ref_id: trimmedRef || null,
        data: parsedData.value,
      });
      toast.success(
        evidenceType === "request_event"
          ? "Request event snapshotted and linked to the incident."
          : "Evidence added to the incident.",
      );
      reset();
      onOpenChange(false);
      onCreated();
    } catch (cause) {
      setFormError(cause instanceof ApiError ? cause.message : "Unable to add incident evidence.");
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
            Add evidence
          </DialogTitle>
          <DialogDescription>
            Evidence entries are immutable and appear on the investigation timeline. Linked request events are
            the only evidence type eligible for sanitized replay.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-3.5">
            {formError ? (
              <Callout tone="danger" title="Evidence not added">
                {formError}
              </Callout>
            ) : null}

            <div className="space-y-1.5">
              <Label htmlFor="evidence-type">Evidence type</Label>
              <Select
                id="evidence-type"
                value={evidenceType}
                onChange={(event) => {
                  setEvidenceType(event.target.value as ManualEvidenceType);
                  setFieldErrors({});
                }}
                className="h-8 text-xs"
                disabled={busy}
              >
                {EVIDENCE_TYPES.map((entry) => (
                  <option key={entry.value} value={entry.value}>
                    {entry.label}
                  </option>
                ))}
              </Select>
              <p className="text-[9.5px] leading-relaxed text-[#53657d]">{selectedType.hint}</p>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="evidence-title">Title</Label>
              <Input
                id="evidence-title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                maxLength={250}
                placeholder={evidenceType === "request_event" ? "e.g. Blocked document.fetch call" : "Short label for this evidence"}
                className="h-8 text-xs"
                disabled={busy}
              />
              {fieldErrors.title ? <p className="text-[10px] text-red-300">{fieldErrors.title}</p> : null}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="evidence-summary">Summary</Label>
              <Textarea
                id="evidence-summary"
                value={summary}
                onChange={(event) => setSummary(event.target.value)}
                rows={3}
                maxLength={4000}
                placeholder={
                  evidenceType === "request_event"
                    ? "Optional: leave blank to use the backend's generated decision summary."
                    : "What this evidence shows and why it matters…"
                }
                className="font-sans text-xs"
                disabled={busy}
              />
              {fieldErrors.summary ? <p className="text-[10px] text-red-300">{fieldErrors.summary}</p> : null}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="evidence-ref">
                {evidenceType === "request_event" ? "Request event UUID" : "External reference"}{" "}
                <span className="font-normal text-[#6d7f97]">
                  {evidenceType === "request_event" ? "(required)" : "(optional, max 120 chars)"}
                </span>
              </Label>
              <Input
                id="evidence-ref"
                value={refId}
                onChange={(event) => setRefId(event.target.value)}
                maxLength={evidenceType === "request_event" ? 36 : 120}
                placeholder={
                  evidenceType === "request_event"
                    ? "00000000-0000-0000-0000-000000000000"
                    : "Ticket, alert or control reference"
                }
                className="mono h-8 text-[11px]"
                disabled={busy}
              />
              {fieldErrors.refId ? (
                <p className="text-[10px] text-red-300">{fieldErrors.refId}</p>
              ) : evidenceType === "request_event" ? (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  The event must exist. Its sanitized event snapshot and the currently enabled policy/configuration
                  snapshot are captured automatically.
                </p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  Free-form reference stored with the evidence; it is not resolved against other records.
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="evidence-data">
                Structured data <span className="font-normal text-[#6d7f97]">(optional JSON object)</span>
              </Label>
              <Textarea
                id="evidence-data"
                value={dataText}
                onChange={(event) => setDataText(event.target.value)}
                rows={3}
                placeholder='{"source": "ticket", "ticket_id": "SEC-123"}'
                className="text-[11px]"
                disabled={busy}
              />
              {fieldErrors.data ? (
                <p className="text-[10px] text-red-300">{fieldErrors.data}</p>
              ) : (
                <p className="text-[9.5px] leading-relaxed text-[#53657d]">
                  Blank is treated as {"{}"}. Secrets and personal data are sanitized by the backend before storage.
                  For request events this is merged as extra context alongside the snapshot.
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
            <Plus /> {busy ? "Adding…" : "Add evidence"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
