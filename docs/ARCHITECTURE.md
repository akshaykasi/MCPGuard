# Architecture

MCPGuard is one FastAPI process hosting two surfaces over a shared database:

1. a dashboard/management REST API with JWT sessions and RBAC, and
2. a standards-compatible MCP Streamable HTTP gateway authenticated with MCP API keys.

A separate Next.js application renders the dashboard and proxies browser API calls to
FastAPI. Upstream MCP servers are reached with the official MCP Python SDK.

```text
Browser ── HTTP ──▶ Next.js (App Router, server + client components)
   │                     │ /api/proxy/*, /api/auth/*
   │                     ▼
   │                FastAPI /api/*  ── SQLAlchemy async ──▶ SQLite / PostgreSQL
   │                     │
   └── WebSocket ────────┤ /ws/security-events (one-time ticket)
                         │
MCP client ── HTTP ────▶ /mcp/gateway (Streamable HTTP, mcp_ bearer key)
                         │
                         ├── auth → session binding
                         ├── registry → ACL → detection → policy → risk
                         ├── approval lifecycle (single-use, exact arguments)
                         ├── upstream MCP client (stdio / allowlisted HTTP)
                         └── response inspection → redaction → persist → broadcast
```

## Repository layout

| Path | Responsibility |
| --- | --- |
| `backend/app/main.py` | FastAPI app factory, routers, security headers, WebSocket, OpenAPI. |
| `backend/app/api/routers/` | Management API endpoints. |
| `backend/app/gateway/` | MCP transport, auth middleware, tool-call orchestration, upstream client. |
| `backend/app/services/` | Registry/discovery, approvals, event recording, lab runner, seeding, settings, rate limiting, WebSocket hub. |
| `backend/app/security/` | JWT, API-key hashing, authorization, sanitization, risk scoring, canonicalization. |
| `backend/app/policies/` | Deny-overrides policy engine and validation. |
| `backend/app/detectors/` | Configurable pattern rules and system-check findings. |
| `backend/app/models/entities.py` | SQLAlchemy entity model. |
| `backend/alembic/` | Production schema migrations. |
| `frontend/app/` | Next.js routes, dashboard pages and API proxy/auth routes. |
| `frontend/components/` | Shared layout, dialogs and UI primitives. |
| `frontend/lib/` | Typed API client, auth context, WebSocket provider, types, hooks. |
| `mcp_servers/` | Allowlisted local MCP servers; the bundled research lab server. |
| `scripts/` | Environment generation, seed, maintenance, real MCP verification. |

## Request lifecycle (tool call)

1. **Transport authentication.** Every HTTP request to `/mcp/gateway` must carry
   `Authorization: Bearer mcp_...`. The key format is checked, SHA-256 hashed and
   looked up among active clients. The actor's role is loaded from the database.
2. **Session binding.** If the request carries `Mcp-Session-Id`, the in-process owner
   map and the SDK's authenticated user context must agree with the current client.
   A session opened by one credential cannot be used by another.
3. **JSON-RPC handling.** The official SDK's `StreamableHTTPSessionManager` handles
   initialization, capability negotiation, SSE responses and session state. The
   gateway server advertises only approved tools from enabled/trusted servers.
4. **Registry mapping.** The qualified name `<server_slug>__<tool_name>` is resolved
   to a database tool, server and baseline.
5. **Detection.** Enabled detection rules scan flattened arguments. Normalization,
   hidden Unicode checks and bounded Base64 decoding are applied where a rule enables
   them.
6. **Authorization.** Deterministic checks run in `security/authorization.py`:
   server registration/trust, tool enablement/baseline approval, role ACL, client ACL,
   argument size, metadata fingerprint mismatch, and a viewer/read-only posture check.
   Any hard failure yields an immutable deny regardless of score.
7. **Policy evaluation.** Enabled policies are evaluated in descending priority.
   Matching `block` actions always override `allow` or `require_approval`. Tool-level
   approval and rate limits are additional hard controls. A previously approved,
   unconsumed approval bound to the exact argument fingerprint permits a
   `require_approval` call to proceed.
8. **Approval branch.** If approval is required, a pending request is created with a
   TTL, sanitized arguments and a SHA-256 argument fingerprint. The client receives a
   blocked result containing the approval ID. The event is persisted as
   `approval_required`.
9. **Pre-forward checks.** Approved calls still validate against the registered JSON
   Schema. Any prior approval is consumed atomically before forwarding, so concurrent
   or replayed attempts cannot execute twice.
10. **Upstream call.** The real MCP client launches the allowlisted stdio process or
    connects to an allowlisted HTTP upstream, initializes a session and calls the
    original tool name (not the namespaced name).
11. **Response inspection.** Response content is scanned by response-scoped rules.
    Risk is recomputed. High-risk responses and responses that require approval are
    withheld (a response cannot be interactively approved). PII/secret findings can
    trigger deterministic redaction before content is returned and logged.
12. **Persistence and broadcast.** A sanitized request event is stored with decision,
    risk, findings, policy outcome, rule IDs, latency and data origin. The event is
    broadcast over the WebSocket hub after commit.

Failures are fail-closed: evaluation errors, schema errors, timeouts and upstream
errors produce a blocked/error result and a persisted event where possible.

## Discovery and baseline lifecycle

```text
register (pending, disabled)
   └─▶ test connection (real MCP initialize + tools/list)
         └─▶ tool inventory synchronized; changed tools disabled
               └─▶ approve baselines (SHA-256 over name/description/schema/annotations)
                     └─▶ server trusted + enabled
                           └─▶ approved tools appear in gateway tools/list
```

- Registration never auto-trusts an upstream.
- Testing requires an allowlisted entrypoint or HTTP host.
- Approval fingerprints canonical JSON, not raw JSON key order or whitespace.
- A metadata mismatch disables the tool and emits a critical integrity finding.
- Removing or adding tools is detected on the next synchronization.
- A server cannot be marked trusted without a successful test and at least one
  approved tool; untrusting or disabling a server immediately removes its tools from
  the gateway listing.

## Data model

| Table | Purpose |
| --- | --- |
| `roles`, `users` | Dashboard identities and RBAC permissions. |
| `clients` | MCP client credentials, hashed API keys, role and active state. |
| `mcp_servers`, `mcp_tools` | Upstream inventory, transport config, trust/health, ACLs, restrictions, risk controls. |
| `tool_baselines` | Immutable approval history and canonical metadata snapshots. |
| `security_policies`, `policy_versions` | Versioned deny-overrides policies. |
| `detection_rules` | Data-driven lexical/system detection rules. |
| `request_events` | Sanitized live MCP call evidence. |
| `threat_events` | Aggregated findings grouped across request events. |
| `approval_requests` | Exact-argument, expiring, single-use approvals. |
| `audit_logs` | Administrative and security-relevant actions, including exports. |
| `security_alerts` | Operational alerts such as auth failure bursts. |
| `test_cases`, `test_results` | Labelled synthetic corpus and per-run outcomes. |
| `gateway_settings` | Runtime risk weights, thresholds, retention and gateway config. |

SQLite and PostgreSQL are both supported through SQLAlchemy's async engine. Alembic
owns production schema creation; development may use `AUTO_BOOTSTRAP=true`.

## Frontend architecture

- Next.js **App Router**, React 19, TypeScript, Tailwind CSS 4 and Radix-based local UI
  primitives. Framer Motion provides page transitions; Lucide supplies icons; Recharts
  and React Flow back the analytics and graph views where used.
- Each dashboard route is a server `page.tsx` that exports `instant = false` and
  renders a `*-view.tsx` client component. The client components fetch from the typed
  client in `lib/api.ts` through the Next proxy.
- The `mcpguard_access_token` JWT is stored in an **HttpOnly, SameSite=Lax cookie** by
  the Next.js login route. Browser JavaScript never reads the token.
- `proxy.ts` provides a fast cookie-presence redirect gate only. FastAPI performs all
  real authentication and authorization on every request.
- The dashboard is a client-data view; API data is never embedded or fabricated at
  build time. Time windows are sent to the server (`hours`) where possible so lists are
  deterministic.
- WebSocket authentication uses `POST /api/auth/ws-ticket`; the one-time ticket is
  consumed by `/ws/security-events` before the connection is accepted.

## Authentication and authorization

| Surface | Credential | Enforcement |
| --- | --- | --- |
| Dashboard API | JWT bearer or HttpOnly cookie | Signature, expiry, active user, RBAC permission per route. |
| MCP gateway | `mcp_` API key | SHA-256 lookup, active client, role ACL, session binding. |
| WebSocket | One-time JWT ticket | Origin check, ticket expiry/consumption, active user. |
| Approvals | Dashboard user | `approvals:decide`; exact request ID; pending/expiry checks. |

Roles are seeded as `administrator` (`*`), `security_analyst`, `developer` and
`viewer`. Tool ACLs are independent: a dashboard role does not automatically grant
access to an MCP tool.

## WebSocket

- Endpoint: `/ws/security-events?ticket=<one-time-ticket>`.
- Origin must be in `CORS_ORIGINS`.
- Server sends a `connected` message, then `security_event` messages for newly
  persisted live events. Only `ping` client messages are accepted.
- Security Lab results are never broadcast.
- The hub is in-process; multiple backend replicas need a shared pub/sub layer.

## Security controls in depth

- **Deny overrides.** Hard authorization failures and policy blocks cannot be rescued
  by a low risk score. Scores prioritize attention; explicit controls decide.
- **Risk scoring.** Category scores are weighted, normalized and explainable. Explicit
  overrides (authorization failure, rate limit, policy block) set floors and are
  recorded in the breakdown. Scores are heuristic and are not calibrated
  probabilities.
- **Sanitization.** Secret/PII masking runs before persistence, export and WebSocket
  broadcast. It is independent of detector toggles so evidence storage cannot be
  weakened by disabling a rule.
- **Rate limiting.** A bounded in-process sliding window tracks per-client and
  per-tool requests, decisions and authentication failures. Limits are enforced before
  forwarding.
- **Approvals.** Bound to client, server, tool, exact canonical arguments and an
  expiry. Consumption is a single atomic conditional update. Approval decisions and
  notes are audited.
- **Upstream isolation.** Stdio children run as the backend's OS user with a minimal
  environment. `ALLOWED_SERVER_ROOT` confines entrypoints. HTTP URLs must be explicitly
  host-allowlisted; credentials in URLs and redirects outside the configured client
  are rejected.

## Extension points

- Add detection rules by inserting `DetectionRule` rows (or extending the seed) with
  scoped patterns, weights, severity and remediation.
- Add policy types in `policies/engine.py` and validate them in
  `validate_policy_document`; persist versions through the policy API.
- Add upstream transports in `gateway/upstream.py` with explicit validation.
- Replace the in-memory rate limiter and WebSocket hub with shared infrastructure for
  horizontal scaling; keep the interfaces in `services/`.
- Add dashboard metrics as new `/api/dashboard/*` aggregates over persisted evidence.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the security analysis and
[LIMITATIONS.md](LIMITATIONS.md) for deliberate scope limits.
