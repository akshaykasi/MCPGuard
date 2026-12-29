# 0010. Sanitized, side-effect-free incident replay

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

During an investigation analysts need to ask "would the current or historical
policy/config have decided this recorded event differently?" Re-sending the
original request to the live gateway is unacceptable: it could repeat a
destructive or exfiltration action, consume approvals, generate alerts or alter
rate limits. Simply displaying stored findings cannot test a policy change.
Evidence also contains sensitive values and must be sanitized and bounded.

## Decision

- Provide an incident workspace backed by `incidents` and `incident_evidence`
  tables and `/api/v1/incidents` endpoints:
  - statuses `open`, `investigating`, `contained`, `resolved`, `closed`;
  - create can link up to 50 existing request events (deduplicated, unknown IDs
    rejected) and set incident risk to the maximum linked event score;
  - resolving or closing requires a non-blank `resolution_summary`; status changes
    append timeline evidence; updates are sanitized and audited.
- When a request event is linked, capture a detached control snapshot in the
  evidence record: sanitized `event_snapshot` (including client key), enabled
  `policy_snapshot` documents, `config_snapshot` (`risk_weights`, `thresholds`,
  `semantic_threshold`), `captured_at` and snapshot metadata including the event
  SHA-256. Policy regexes are kept as detached documents so replay remains
  possible; treat incident evidence as sensitive. Evidence `data` is capped at
  64 KiB after sanitization.
- Implement replay as `REPLAY_MODE="sanitized_in_memory_replay"`:
  - re-evaluate stored sanitized arguments from each linked `request_event` using
    production `PatternRuleDetector`, optional local semantic classifier
    (`semantic_classifier_enabled`, default true; `SEM-001` never blocks alone),
    current tool/registry ACLs (removed server/tool fails closed with `DET-100`),
    the reconstructed snapshot policy engine plus optional current policies
    (`use_snapshot_policies` default true, `include_current_policies` default
    false, deduplicated by id), a fresh isolated `SlidingWindowCounter` seeded with
    one request, and `compute_risk` with snapshot weights/thresholds when
    available;
  - missing snapshots with no live event yield `status: "skipped"`; an incident
    with no linked request events returns 422;
  - **no upstream MCP call, no approval consumption, and no writes to request
    events, threats, alerts, approvals, policy versions or rate-limit state**;
  - persist only the replay report as `replay` evidence (summary/options, not the
    full per-event result payload), increment `replay_count`, update
    `last_replayed_at` and write one `incident.replay` audit row. Replay reports
    are not broadcast over WebSocket.
- Require RBAC `incidents:read` / `incidents:write` / `incidents:replay`; all
  create/update/evidence/replay actions are audited (`incident.create`,
  `incident.update`, `incident.evidence.add`, `incident.replay`).
- State clearly in docs and UI that replay works from sanitized stored arguments
  and current environment artifact/registry state; it cannot recover masked
  content or reproduce upstream/network effects.

## Consequences

- Analysts can compare original vs replayed decisions and risk deltas safely
  without touching an upstream server or live gateway counters. Repeated replays
  add evidence rows and are themselves audited.
- Because sanitized arguments may omit masked secrets/PII, replay can differ from
  the original decision for reasons unrelated to policy changes; reports expose
  original decisions, risk deltas, policy source and classifier metadata so this
  is visible.
- A caller can choose `include_current_policies=true` to test draft/new policy
  effects or leave it false to reproduce the snapshot. Replay does not modify the
  policy engine or create a policy version.
- Database administrators can still alter evidence; replay reports are not
  immutable or cryptographically chained. Incident snapshots can contain
  sensitive policy documents and must be protected like audit data.
- If a tool was removed from the registry, replay fails closed with `DET-100`
  instead of silently allowing; if the semantic artifact is unavailable, replay
  degrades to deterministic rules and reports classifier usage metadata.

## Alternatives considered

- **Resend events through the live gateway in shadow mode.** Rejected: risk of
  upstream side effects, duplicate approvals, false alerts and contention with
  live rate limits.
- **Recompute against current policies only.** Rejected: historical decisions
  would be confounded by later changes. Snapshot-first with optional current
  policies is reproducible.
- **Store a full event-sourcing log.** Deferred; heavier schema and no need for the
  current investigation scope. Current evidence snapshots cover linked events.

## Evidence

- `backend/app/services/incidents.py`: incident CRUD, evidence snapshots,
  timeline synthesis and replay isolation.
- `backend/app/api/routers/incidents.py`: `/api/v1/incidents` endpoints, RBAC and
  audit actions.
- `backend/tests/test_incidents.py` (10 tests: RBAC, CRUD/filter/pagination,
  sanitization, snapshot capture, validation, duplicate linking, workflow,
  timeline/audit, side-effect-free replay, semantic toggle, policy combinations,
  fail-closed removed registry, skipped snapshot, summary and OpenAPI).
- `scripts/demo_workflow.py` includes the incident/replay path; see
  [`../DEMO.md`](../DEMO.md) and [`../API.md`](../API.md) incidents section.
