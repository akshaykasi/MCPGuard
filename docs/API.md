# API and protocol reference

Base URL for local development: `http://127.0.0.1:8000`.

- Interactive OpenAPI: `/docs` (Swagger UI), `/redoc`, `/openapi.json`.
- Dashboard API prefix: `/api`.
- MCP gateway: `/mcp/gateway` (Streamable HTTP).
- WebSocket: `/ws/security-events`.

The OpenAPI schema declares two security schemes: `bearerAuth` (dashboard JWT or MCP
API key) and `sessionCookie` (`mcpguard_access_token`). Individual dashboard routes
still enforce their documented RBAC permission.

## Authentication

### Dashboard login

```http
POST /api/auth/login
Content-Type: application/json

{"email": "admin@mcpguard.dev", "password": "..."}
```

Response:

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 28800,
  "user": {
    "id": "...",
    "email": "admin@mcpguard.dev",
    "full_name": "...",
    "role": "administrator",
    "permissions": ["*"],
    "is_active": true
  }
}
```

The endpoint also sets the HttpOnly `mcpguard_access_token` cookie
(`SameSite=Lax`, `Secure` when `ENVIRONMENT=production`). Failed logins are throttled
per source+email after `FAILED_AUTH_THRESHOLD` failures in a minute and are audited
with a generic `Invalid email or password` response.

Send either:

```http
Authorization: Bearer <jwt>
```

or the session cookie. Other auth endpoints:

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/auth/logout` | Clear the cookie. |
| GET | `/api/auth/me` | Current user and effective permissions. |
| POST | `/api/auth/ws-ticket` | Single-use, short-lived WebSocket ticket. |

### MCP client authentication

Create a client under **Settings → MCP clients** or `POST /api/clients`. The response
contains the only plaintext copy of the key:

```json
{
  "client": {"id": "...", "client_id": "...", "name": "...", "role": "developer", "is_active": true},
  "api_key": "mcp_...",
  "note": "Store this key now. It is not shown again."
}
```

Keys must start with `mcp_` and be at least 32 characters. Only a SHA-256 hash is
stored. Use `Authorization: Bearer mcp_...` on every gateway request. Rotating a key
invalidates the old one immediately.

### RBAC roles

| Role | Permissions |
| --- | --- |
| `administrator` | `*` (all routes). |
| `security_analyst` | Dashboard/events/threats read, threat triage, policy read/evaluate, approvals read/decide, audit read, research read, lab run, servers/tools/clients read. |
| `developer` | Dashboard/events/threats read, policy read/evaluate, research read, lab run, servers/tools/approvals/clients read. |
| `viewer` | Dashboard/events/threats/policies/research/servers/tools read only. |

Permission failures return `403`; missing or invalid credentials return `401`.

## Common API conventions

- JSON request/response bodies. All timestamps are ISO 8601 UTC (`Z`).
- Paginated list responses:

```json
{
  "items": [],
  "pagination": {
    "total": 0, "page": 1, "page_size": 25,
    "pages": 0, "has_next": false, "has_previous": false
  }
}
```

- `page` ≥ 1, `page_size` 1–200 (default 25).
- Validation errors return `422` with a generic message and sanitized `loc`/`msg`/`type`
  entries. Submitted secret values are not echoed.
- Unexpected errors return `500` with a generic detail; the exception is logged
  server-side.
- Exports are CSV by default (`?format=csv|json`) and are capped at **50,000 rows**.
  CSV responses set `Content-Disposition`, `X-MCPGuard-Export-Rows` and
  `X-MCPGuard-Export-Truncated`; exports themselves are audited.
- All dashboard responses use `Cache-Control: no-store` where sensitive.
  Auth/client responses always set it.

## Endpoint catalog

### Health

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| GET | `/api/health` | public | Liveness, database check, gateway counts, stored event count and live subscriber count. |

### Dashboard

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/api/dashboard/overview` | `dashboard:read` | Live aggregates: decisions, risk trend, recent events, posture. Supports a server-side `hours` window. |

### Request events

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/events` | `events:read` |
| GET | `/api/events/categories` | `events:read` |
| GET | `/api/events/export` | `events:read` |
| GET | `/api/events/{event_id}` | `events:read` |

List/export filters: `decision` (`allow|block|require_approval`), `risk_level`
(`low|medium|high|critical`), `category`, `server_id`, `tool`, `client`,
`status`, `data_origin` (`live|security_lab|demo`), `start`, `end`, `hours` (1–8760),
`q`. List adds `page`/`page_size`; export uses `format`.

Event detail includes sanitized arguments and response excerpt, matched rules with
evidence/explanation, policy matches, latency, status, data origin and the structured
`risk_breakdown` (weights, per-category contributions, thresholds, overrides and
methodology).

### Threat intelligence

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/threats` | `threats:read` |
| GET | `/api/threats/summary` | `threats:read` |
| GET | `/api/threats/{threat_id}` | `threats:read` |
| PATCH | `/api/threats/{threat_id}` | `threats:write` |

Triage body:

```json
{"status": "investigating|resolved|false_positive|open", "resolution_note": "..."}
```

Threats aggregate repeated findings by rule/server/tool/client while open or
investigating. They survive retention deletion of their sample request event.

### MCP servers

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/servers/available-entrypoints` | `servers:write` |
| GET | `/api/servers` | `servers:read` |
| POST | `/api/servers` | `servers:write` |
| GET | `/api/servers/{server_id}` | `servers:read` |
| PATCH | `/api/servers/{server_id}` | `servers:write` |
| POST | `/api/servers/{server_id}/test` | `servers:write` |
| POST | `/api/servers/{server_id}/baseline/approve` | `servers:write` |
| DELETE | `/api/servers/{server_id}` | `servers:write` |

Create body:

```json
{
  "name": "MCPGuard Research Lab",
  "description": "Synthetic local stdio server",
  "transport": "stdio",
  "entrypoint": "research_lab_server.py"
}
```

For Streamable HTTP use `"transport": "streamable_http", "url": "https://host/path"`;
the host must be present in `ALLOWED_HTTP_SERVER_HOSTS`.

Patch body: `enabled`, `trust_status` (`pending|trusted|untrusted`), `description`.
Trust requires a successful protocol test and at least one approved baseline.
Untrusting or disabling removes the server's tools from the gateway immediately.

Baseline approval:

```json
{"tool_names": null, "notes": "Initial approval"}
```

`null` approves every discovered tool. Approval records are never modified; history is
available under the tool endpoint.

### Tool permissions

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/tools` | `tools:read` |
| GET | `/api/tools/{tool_id}` | `tools:read` |
| GET | `/api/tools/{tool_id}/baseline-history` | `tools:read` |
| PATCH | `/api/tools/{tool_id}` | `tools:write` |

Patch body (all fields optional):

```json
{
  "allowed_roles": ["administrator", "security_analyst"],
  "allowed_clients": ["local-demo-client"],
  "argument_restrictions": {
    "forbidden_patterns": [{"label": "traversal", "regex": "\\.\\."}],
    "deny_argument_names": ["password"],
    "maximum_string_length": 4000,
    "path_argument_names": ["path"],
    "allowed_path_prefixes": ["docs/", "public/"]
  },
  "rate_limit_per_minute": null,
  "requires_approval": true,
  "sensitive_data_policy": "redact",
  "enabled": true
}
```

`rate_limit_per_minute: null` explicitly clears a tool-specific limit. An empty
`allowed_roles` denies the tool to every role (default deny).

### Policies

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/policies` | `policies:read` |
| GET | `/api/policies/{policy_id}` | `policies:read` |
| POST | `/api/policies` | `policies:write` |
| PUT | `/api/policies/{policy_id}` | `policies:write` |
| DELETE | `/api/policies/{policy_id}` | `policies:write` |
| POST | `/api/policies/evaluate` | `policies:evaluate` |

Create/update body:

```json
{
  "name": "Require approval for customer export",
  "description": "Sensitive data operation",
  "policy_type": "sensitive_operation",
  "conditions": {"qualified_tools": ["mcpguard-research-lab__export_customer_data"]},
  "action": "require_approval",
  "priority": 80,
  "enabled": true
}
```

Policy types: `tool_denylist`, `tool_allowlist`, `server_restriction`,
`role_permission`, `argument_restriction`, `sensitive_operation`, `rate_limit`,
`data_access`. Actions: `allow`, `block`, `require_approval`, `monitor`.

Evaluation runs in descending priority; a `block` action always wins. Updates create a
new immutable `PolicyVersion` row. The dry-run endpoint evaluates the production engine
without persisting and accepts an optional `draft_policy`:

```json
{
  "tool_name": "mcpguard-research-lab__export_customer_data",
  "arguments": {"dataset": "customers"},
  "role": "developer",
  "draft_policy": { "...": "optional PolicyCreate document" }
}
```

Policies referenced by historical request evidence cannot be deleted; disable them
instead to preserve audit integrity.

### Approvals

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/approvals` | `approvals:read` |
| GET | `/api/approvals/summary` | `approvals:read` |
| GET | `/api/approvals/{approval_id}` | `approvals:read` |
| POST | `/api/approvals/{approval_id}/decision` | `approvals:decide` |

Decision body: `{"decision": "approve|reject", "note": "..."}`.

An approval is bound to the client, server, tool and the SHA-256 of canonical
arguments. It expires (`gateway.approval_ttl_minutes`, default 15). Approving extends
the execution window from the decision time. Consumption is atomic and single-use;
replaying the same approved call returns a block and an `approval_invalid` event.
A response cannot be interactively approved — high-risk responses are withheld.

### Audit logs

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/audit-logs` | `audit:read` |
| GET | `/api/audit-logs/export` | `audit:read` |
| GET | `/api/audit-logs/{log_id}` | `audit:read` |

Filters: `action`, `actor`, `resource_type`, `outcome` (`success|failure`), `q`,
`start`, `end`, page, page_size. Export supports `format`. The export action is
recorded after rows are materialized so the trail is complete.

### Security Lab

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/lab/cases` | `research:read` |
| POST | `/api/lab/run` | `lab:run` |
| GET | `/api/lab/latest` | `research:read` |
| GET | `/api/lab/runs` | `research:read` |
| GET | `/api/lab/runs/{run_id}` | `research:read` |

Run body: `{"categories": ["prompt_injection"]}` or `{}` for the full active corpus.
The run uses real detection/policy/risk code against an isolated in-memory registry and
mock responses. Results are `data_origin: "security_lab"` and never create request
events, threats or WebSocket messages. A run with no matching active cases returns
`409`.

### Research Analytics

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/research/overview` | `research:read` |
| POST | `/api/research/benchmark` | `lab:run` |
| GET | `/api/research/dataset` | `research:read` |

Overview returns the confusion matrix (TP/FP/FN/TN), precision/recall/F1/accuracy/FPR/
FNR/specificity, per-category and per-label metrics, risk distribution, corpus counts,
run counts, latency statistics and a methodology block.

Benchmark body: `{"iterations": 8, "categories": [], "arguments": {}, "tool_name": null}`;
`iterations` must be 3–20. It microbenchmarks enabled lexical rules via the production
path and returns latency statistics. It does not execute external tools.

Dataset export returns the labelled synthetic corpus joined with latest outcomes, in
CSV or JSON.

### Settings

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/settings` | `policies:write` |
| PUT | `/api/settings/{key}` | `policies:write` |

Supported keys: `risk_weights`, `thresholds`, `gateway`, `detection`, `notifications`,
`retention`.

```json
{"key": "gateway", "value": {"rate_limit_per_minute": 30}}
```

Values are strictly validated per key. Unknown fields are rejected. Changing weights or
thresholds affects new evaluations only; historical evidence is immutable. Every change
is audited with before/after values.

### Identity and access

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/roles` | `users:write` |
| GET | `/api/users` | `users:write` |
| POST | `/api/users` | `users:write` |
| PATCH | `/api/users/{user_id}` | `users:write` |
| GET | `/api/clients` | `clients:read` |
| POST | `/api/clients` | `clients:write` |
| PATCH | `/api/clients/{client_id}` | `clients:write` |
| POST | `/api/clients/{client_id}/rotate-key` | `clients:write` |

User create: `email`, `full_name`, `password` (≥10 chars), `role`. Update: full_name,
password, role, `is_active`. Client create: `name`, `description`, `role`; update adds
`is_active`. Deactivating a client invalidates its gateway credential immediately.
Rotating a key returns the new plaintext key once.

### Alerts and detection rules

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/alerts` | `threats:read` |
| GET | `/api/alerts/summary` | `threats:read` |
| GET | `/api/alerts/{alert_id}` | `threats:read` |
| POST | `/api/alerts/{alert_id}/acknowledge` | `threats:write` |
| GET | `/api/detection-rules` | `policies:read` |
| GET | `/api/detection-rules/{rule_pk}` | `policies:read` |
| PATCH | `/api/detection-rules/{rule_pk}` | `policies:write` |

Detection-rule updates are limited to `enabled` and `severity`; the seeded lexical
rule catalogue is otherwise maintained in code/seed data.

## MCP gateway contract

- Endpoint: **`POST /mcp/gateway`** (mounted MCP Streamable HTTP ASGI app).
- Transport: standard MCP Streamable HTTP. Stateful sessions, SSE responses, session
  ID header `Mcp-Session-Id`, protocol-version negotiation through `initialize`.
- Auth: `Authorization: Bearer mcp_...` on every HTTP request, including session
  continuation requests.
- Supported methods: standard MCP lifecycle, `tools/list`, `tools/call`, `ping`.
  The gateway exposes tools only; it does not proxy resources/prompts.
- Tool names are `<server-slug>__<upstream-tool-name>`.
- `tools/list` returns only enabled, baseline-approved tools on enabled/trusted servers.
- `tools/call` results:
  - allowed: the upstream `CallToolResult` (possibly redacted);
  - policy/authorization block: `isError: true` with a sanitized reason and matched
    rule IDs;
  - approval required: `isError: true` with the approval request ID in the text;
  - upstream failure: `isError: true`; the call is never silently retried.
- Request bodies are bounded by `max(MAX_TOOL_ARGUMENTS_BYTES * 2, 128000)` bytes.
- Sessions are idle-expired after 30 minutes; the in-process session-owner map is
  bounded.

Example with the Python SDK:

```python
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async with streamablehttp_client(
    "http://127.0.0.1:8000/mcp/gateway",
    headers={"Authorization": "Bearer mcp_..."},
) as (read, write, _):
    async with ClientSession(read, write) as session:
        await session.initialize()
        tools = await session.list_tools()
        result = await session.call_tool(tools.tools[0].name, {})
```

Unauthenticated/invalid gateway requests return `401` with
`WWW-Authenticate: Bearer realm="MCPGuard MCP Gateway"`. Repeated failures from one
source return `429` and create a high-severity alert. A session ID presented with a
different credential returns `403`.

## WebSocket

1. `POST /api/auth/ws-ticket` with the dashboard session.
2. Connect to
   `ws://127.0.0.1:8000/ws/security-events?ticket=<ticket>`.
3. The ticket is single-use, expires after `WS_TICKET_SECONDS` (60), and is bound to an
   active user. The `Origin` header must be in `CORS_ORIGINS`.

Server messages:

```json
{"type": "connected", "user": "...", "role": "administrator", "server_time": "...", "notice": "..."}
```

```json
{
  "type": "security_event",
  "event_id": "...",
  "timestamp": "...",
  "client": "Local Demo Client",
  "client_role": "developer",
  "server": "MCPGuard Research Lab",
  "tool": "secure_search",
  "threat_category": null,
  "threat_name": null,
  "severity": "low",
  "risk_score": 0,
  "risk_level": "low",
  "decision": "allow",
  "matched_policy": null,
  "matched_rules": [],
  "latency_ms": 12.3,
  "status": "completed",
  "data_origin": "live"
}
```

Only `ping` is accepted from the client and answered with `{"type": "pong"}`. Other
messages receive `{"type": "ignored"}`. Lab results are never broadcast.

## Data origin

`data_origin` is present on events and lab outputs. `live` means an actual gateway call
or administrative action. `security_lab` means isolated synthetic evaluation. The API
never invents `live` request, threat, alert or research records.

## Error status summary

| Status | Meaning |
| --- | --- |
| 400 | Malformed request body. |
| 401 | Missing/invalid credential; expired session. |
| 403 | Authenticated but lacks permission, or session bound to another credential. |
| 404 | Resource not found. |
| 409 | State conflict (expired/consumed approval, no lab cases, referenced policy). |
| 422 | Validated input violates schema/limits; generic details only. |
| 429 | Login throttling or gateway auth-failure burst. |
| 500 | Unexpected server error; details remain in server logs. |
| 503 | Backend/auth dependency unavailable or MCPGuard API unreachable from the proxy. |

Inspect the live schema at <http://127.0.0.1:8000/openapi.json> for the authoritative
current shape.
