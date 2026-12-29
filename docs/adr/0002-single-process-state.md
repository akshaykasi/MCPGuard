# 0002. Single backend process with explicit in-process runtime state

- Status: Accepted
- Date: 2026-12-29
- Deciders: MCPGuard maintainers

## Context

MCPGuard is a research-oriented reference implementation intended to run locally
with SQLite and optionally in a single Compose stack. Several controls need fast
per-request state: MCP Streamable HTTP sessions, sliding-window rate counters,
blocked-burst and failed-auth counters, WebSocket subscribers, one-time WebSocket
ticket replay tracking, model/artifact caches and serialization around training.
The project does not have a shared Redis or message bus in its verified runtime.
A deployment that looked highly available while silently splitting this state
across workers would weaken security controls and produce confusing behavior.

## Decision

- Scope the backend to **one process** (`uvicorn` without multiple workers or
  backend replicas behind a load balancer). Document this as a deployment
  invariant, not merely a performance note.
- Keep the following runtime state in-process and document it:
  - MCP session manager and the authenticated session-owner map;
  - sliding-window rate limiter and blocked/failed-auth counters;
  - WebSocket subscriber hub and single-use ticket replay set;
  - behavior training lock and artifact caches;
  - evaluation and incident replay execution synchronization.
- Keep authoritative security and investigation records in the database:
  users, roles, clients, policies/versions, baselines, approvals, request events,
  audit logs, threat aggregates, incident evidence, model versions, evaluations
  and behavior profiles/assessments.
- Approvals use database conditional updates for single-use consumption so replay
  protection does not depend on process memory. Audit rows and event persistence
  are committed before relying on them.
- The frontend is stateless apart from the signed backend JWT stored in its
  HttpOnly cookie and can be replicated behind a load balancer.

## Consequences

- Restarting the backend drops active MCP sessions, resets in-process rate
  windows, forgets used WebSocket tickets and can make cached artifacts reload.
  Clients must re-authenticate/re-initialize; approvals and audit history remain.
- Rate limits are bypassable by distributing requests across processes or
  restarting the process. Operators must account for this residual risk.
- Horizontal scaling requires redesigning session routing, rate limiting, WebSocket
  pub/sub, ticket replay storage and job execution with shared infrastructure,
  followed by load and failure testing. This is not implemented or verified.
- Keeping replay and evaluation execution synchronous avoids orphaned background
  jobs but can hold an HTTP request open for large inputs.
- Deployment checklists, security docs and limitations must all state the
  single-process constraint so operators do not enable multiple workers by habit.

## Alternatives considered

- **Run multiple workers with sticky sessions.** Rejected: sticky sessions do not
  share rate limits, ticket replay state, WebSocket delivery or session ownership;
  a restart still loses state.
- **Introduce Redis now.** Deferred. Redis is not part of the verified local or
  Compose runtime, and adding it would require failure-mode testing that was not
  possible in this environment.
- **Store all runtime state in SQL.** Rejected for hot-path counters, WebSocket
  subscriptions and SDK session objects because it would add database load and
  still not provide cross-process pub/sub.

## Evidence

- [`../DEPLOYMENT.md`](../DEPLOYMENT.md) section 10 lists the in-process state
  and scaling prerequisites.
- [`../LIMITATIONS.md`](../LIMITATIONS.md) sections 4 and 9 record rate-limit,
  session and operational limits.
- `backend/app/services/approvals.py` uses an atomic conditional `UPDATE` for
  approval consumption.
- `backend/tests/test_auth.py`, `test_approvals.py` and `test_gateway.py` cover
  single-use tickets, approval replay rejection and session binding.
