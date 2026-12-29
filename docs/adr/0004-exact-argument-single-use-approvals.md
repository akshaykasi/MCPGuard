# 0004. Exact-argument, single-use approvals

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

Some sensitive operations (for example destructive writes or transfers) should
proceed only after a human explicitly reviews the call. The approval must not be
reusable for a different argument set, must not be replayable after execution,
and must not be bypassable by concurrent retries. It also must not let the
browser or an external client authorize itself. The inherited baseline already
had an approval table and endpoint; this delivery made the semantics explicit
and verified them end to end.

## Decision

- Bind every approval request to the client, server, tool, SHA-256 fingerprint of
  the canonicalized arguments and an expiry. Store sanitized arguments for display
  and triage, never rely on the sanitized copy for authorization.
- Deduplicate pending requests for the same client/server/tool/argument
  fingerprint; reuse the pending row and attach the latest request event if it had
  none.
- Default TTL is 15 minutes. When an analyst approves, the execution window is
  reset to `now + approval_ttl_minutes`; rejection closes the request. Decisions
  require the `approvals:decide` permission, write `decided_by`, `decided_at` and
  the decision note, and are audited.
- Consume an approval through an atomic conditional database update:
  `status = 'approved'`, `consumed_at IS NULL`; only one concurrent execution can
  observe a successful update. A failed consumption blocks the call rather than
  forwarding it.
- A valid approval is accepted only when the current request matches the bound
  client/server/tool and canonical argument fingerprint, is unexpired and
  unconsumed. After approval, validate the arguments against the registered tool
  schema before forwarding. Approval bypasses only `require_approval`, never an
  explicit `block` or hard authorization failure.
- Response content cannot be interactively approved. High-risk or
  approval-requiring tool responses are withheld and recorded instead.
- Failed, expired, rejected or replayed approvals produce sanitized blocking
  evidence; the raw upstream call is not repeated silently.

## Consequences

- Changing any argument (including canonicalized structure) requires a new
  approval; approval decisions are auditable and tied to a named user.
- A rejected/expired approval requires a fresh client request. There is no
  escalation path or quorum.
- There is one approver per request and no separation-of-duties enforcement; an
  administrator can approve their own earlier request if authorized.
- Single-use consumption is database-authoritative and survives process restart;
  an attacker with database write access can still tamper with state.
- Notifications are dashboard preferences only; there is no email/chat/webhook
  delivery.
- `approval_required` events are recorded before the decision; approved retries
  create new events and cannot execute twice.

## Alternatives considered

- **Approve a tool or client instead of an exact call.** Rejected: too broad; a
  one-time decision must not silently authorize later calls with different
  arguments.
- **Consume approval in process memory.** Rejected: lost on restart and unsafe
  across workers.
- **Auto-approve after timeout or on retry.** Rejected: violates explicit human
  control and makes replay/race behavior ambiguous.

## Evidence

- `backend/app/services/approvals.py`: pending deduplication, decision handling,
  TTL reset and atomic consumption.
- `backend/app/gateway/pipeline.py` and `backend/app/policies/engine.py`: approval
  lookup, policy interaction and pre-forward consumption.
- `backend/tests/test_approvals.py`: exact-argument binding, expiry, decision,
  atomic single consumption and replay rejection.
- `backend/tests/test_gateway.py`: live gateway approval, retry and replay checks.
- `scripts/verify_gateway.py` (21/21 checks) includes approval creation, single
  execution, consumption and replay rejection.
